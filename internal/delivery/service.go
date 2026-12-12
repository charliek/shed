package delivery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/gatecred"
)

// Service is the server's delivery: it asks a person's source for a shed's
// bundle (Request), judges the source's answer when the transport hands it
// over (Claim), and writes an accepted bundle into a shed one stage at a time
// (Write). The orchestrator and the remote job call Request and Write; the
// API's delivery routes call Claim. It keeps nothing durable: a bundle lives
// in memory, with its caller, until it is written or dropped, and is never
// logged, stored or put in an error.
type Service struct {
	pin     Pin
	timeout time.Duration
	// table is the machine source's pending requests, whose answers are
	// bound to the stream they went out on.
	table *table
	// admission is the limits every request is held to, whichever source
	// answers it.
	admission *admission
	// origin tells where a user name comes from (SetOrigin).
	origin func(user string) string
	// policy tells a user name's source policy (SetSourcePolicy).
	policy func(user string) string
	// hosted is the account service, late-bound (SetHosted).
	hosted atomic.Pointer[hostedHolder]
	// inflight is the cancel of every hosted request in flight (EndShed,
	// Close).
	inflight cancels
	// audit is the server's audit log, where each run's outcome is written
	// (nil: none).
	audit atomic.Pointer[audit.Log]
}

// SetAuditLog attaches the server's audit log: every run then writes its
// outcome there (a delivery event). nil writes none.
func (s *Service) SetAuditLog(l *audit.Log) {
	if s != nil {
		s.audit.Store(l)
	}
}

// NewService returns a Service over pin that waits up to timeout for a
// connected source's answer (delivery.timeout).
func NewService(pin Pin, timeout time.Duration) *Service {
	return &Service{
		pin:       pin,
		timeout:   timeout,
		table:     newTable(pin.DeliveryCurrent, time.Now),
		admission: newAdmission(),
	}
}

// Timeout is how long a request waits for a connected source's answer.
func (s *Service) Timeout() time.Duration { return s.timeout }

// Params is one delivery as its caller asks for it.
type Params struct {
	// Reason is create or provision.
	Reason Reason
	// User is the shed's user, the one whose source is asked: "" for the
	// implicit user of a server with no user list.
	User string
	// Shed is the shed the request is for, as the request carries it
	// (name, permanent id, backend, and repo, local_dir and project_dir
	// when it has them).
	Shed RequestShed

	// Owner is the service client that owns the shed ("" for a person's).
	// It is not sent: the run's audit event names it (whose the shed was).
	Owner string

	// What makes a delivery not applicable (section 3.2 of the plan): a
	// shed created by a service client, a create called with a script key,
	// a shed restored from a snapshot. No request is made for any of them.
	ServiceClient bool
	ScriptKey     bool
	FromSnapshot  bool

	// Origin is the shed's recorded user origin (user_origin, stamped at
	// create: OriginLocal or OriginDirectory), "" for a shed that has none.
	// A delivery to a shed whose origin is not its user's current one
	// (ErrShedOriginChanged), or that has none (ErrShedOriginUnknown), is
	// refused before anything is asked.
	Origin string

	// Placeholders are the placeholders of the shed's gate credentials, by
	// name, from its metadata (plan 045 G3): a version 3 answer's
	// credential keeps its name's placeholder, and a name not here gets a
	// fresh one. nil for a shed with none.
	Placeholders map[string]string
	// Gated says the shed's network mode is gated: an accepted answer's
	// gate values are kept, in memory, for stage 1's seam (GateHost). For
	// any other shed they are dropped as the answer is judged (plan 045
	// O2, P18e); its credentials keep their names, placeholders and rules.
	Gated bool
}

// Applicable reports whether a delivery for p would ask a source: false for
// a shed created by a service client, a create with a script key, a
// snapshot restore, and a local user with no bound machine (each
// not_applicable, with no warning); true for every directory user, whichever
// source answers them (a bound machine, or the account service), by their
// policy alone and with no read of the binding: an unbind between this check
// and Request's choice must not keep a request from the account service.
// Request makes the choice, and the machine source reads the binding again
// when it dispatches. It has no side effect and makes no network call.
func (s *Service) Applicable(p Params) bool {
	if s == nil || p.ServiceClient || p.ScriptKey || p.FromSnapshot {
		return false
	}
	if s.Policy(p.User) != PolicyMachine {
		return true
	}
	return machineSource{s: s}.Applicable(p)
}

// Result is what became of one Request.
type Result struct {
	// RequestID is the request's id ("" when none was sent).
	RequestID string
	// Outcome is accepted, refused, no_answer or not_requested.
	Outcome Outcome
	// Reason is "" for an accepted answer; not_applicable when no request
	// was made and none was due (no warning); otherwise the failure:
	// source_offline, source_timeout, source_disconnected, source_refused
	// or answer_refused.
	Reason StepReason
	// Rule is the rule an answer broke (answer_refused only).
	Rule Rule
	// Source is the source asked, as the record names it: the machine the
	// request went to, the bound machine that was not connected, or the
	// account service. Nil when no source was asked.
	Source *RecordSource
	// At is when the delivery ended.
	At time.Time
	// Bundle is the accepted answer (accepted only).
	Bundle *Bundle
}

// Failed reports whether the delivery failed: a reason other than
// not_applicable. A failed delivery is warned about; a not applicable one
// is not.
func (r Result) Failed() bool {
	return r.Reason != "" && r.Reason != ReasonNotApplicable
}

// Bundle is an accepted answer, held in memory for the stages that write it.
// It prints as its item count only, however it is formatted, so a stray log
// line or error cannot carry a delivered value.
type Bundle struct {
	answer *Answer
}

// NewBundle is the bundle of a, an answer ParseAnswer accepted (Request's
// own come from there; this is for a caller that judged one itself, and
// for tests).
func NewBundle(a *Answer) *Bundle { return &Bundle{answer: a} }

// Items is the answer's items, in its order.
func (b *Bundle) Items() []Item {
	if b == nil || b.answer == nil {
		return nil
	}
	return b.answer.Items
}

// Problems is what the source could not deliver.
func (b *Bundle) Problems() []Problem {
	if b == nil || b.answer == nil {
		return nil
	}
	return b.answer.Problems
}

// StageItems is the items written at stage: its file items, and for stage 1
// every env item, in the answer's order.
func (b *Bundle) StageItems(stage int) []Item {
	var out []Item
	for _, it := range b.Items() {
		if it.ItemStage() == stage {
			out = append(out, it)
		}
	}
	return out
}

// GateCredentials is the accepted answer's gate credentials: each with its
// placeholder and rules, and its value only for a gated shed until stage 1
// takes it (DropGateValues). nil for an answer with no gate member.
func (b *Bundle) GateCredentials() []GateCredential {
	if b == nil || b.answer == nil {
		return nil
	}
	return b.answer.Gate
}

// GateValues is the gate credentials' values that the bundle still holds
// (none once dropped, or for a shed that is not gated).
func (b *Bundle) GateValues() []gatecred.Value {
	var out []gatecred.Value
	for _, c := range b.GateCredentials() {
		if c.Value != "" {
			out = append(out, gatecred.Value{Name: c.Name, Value: c.Value})
		}
	}
	return out
}

// DropGateValues forgets the gate credentials' values: stage 1 calls it
// once its seam has taken them, before anything is written.
func (b *Bundle) DropGateValues() {
	if b == nil || b.answer == nil {
		return
	}
	b.answer.dropGateValues()
}

func (a *Answer) dropGateValues() {
	for i := range a.Gate {
		a.Gate[i].Value = ""
	}
}

func (b *Bundle) String() string {
	return fmt.Sprintf("delivery bundle (%d items, %d problems)", len(b.Items()), len(b.Problems()))
}

// GoString is String: %#v prints no value either.
func (b *Bundle) GoString() string { return b.String() }

// Format writes String for every verb.
func (b *Bundle) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, b.String()) }

// newRequestID is 32 lowercase hex digits, at random.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("delivery: no randomness for a request id: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// deadlineAfter is now plus d, rounded up to a whole second: the deadline
// a request carries is the one the server holds it to.
func deadlineAfter(now time.Time, d time.Duration) time.Time {
	t := now.Add(d).UTC()
	if r := t.Truncate(time.Second); !r.Equal(t) {
		return r.Add(time.Second)
	}
	return t
}

// Test hooks (nil in production): sentHook runs once a request has been
// queued on its stream.
var sentHook func(id string)

// Request asks the source of the shed's user for its bundle, as section 3.2
// of the plan decides:
//
//   - a shed created by a service client, a create with a script key, a
//     snapshot restore: no request, not_applicable (no warning);
//   - the user's source (Service.source: the pinned machine, or for a
//     directory user the account service) not applicable (a local user with
//     no bound machine): no request, not_applicable;
//   - otherwise the request is admitted (one per shed, maxActivePerUser per
//     user, whichever the source) and the source asked (Source.Ask), up to
//     the deadline.
//
// A request beyond the user's limit waits for a slot within the same
// deadline (source_timeout when none frees). The error is for what is not a
// delivery outcome: params that make no valid request, a request for a shed
// that already has one in flight (ErrShedPending), ctx ending first (ctx's
// error; the request is then dropped), and for a hosted request its shed's
// stop or delete (ErrShedEnded) or the shutdown (ErrServiceClosed).
func (s *Service) Request(ctx context.Context, p Params) (Result, error) {
	return s.request(ctx, p, nil)
}

// request is Request with dispatch, when not nil, called once the request
// is admitted for dispatch (its source chosen, the request valid, its
// admission taken, and the source checked applicable again), just before
// the source is asked: its error ends the request unsent (the admission
// given back) and is returned. Then a person's source is chosen again: one
// other than the first (a bind, a move or an unbind meanwhile) ends the
// request not_applicable, unsent (plan 048 Z5). The source may still find
// the request not applicable when it asks (an unbind in between):
// not_applicable, as before dispatch.
func (s *Service) request(ctx context.Context, p Params, dispatch func(ctx context.Context) error) (Result, error) {
	if p.ServiceClient || p.ScriptKey || p.FromSnapshot {
		return Result{Outcome: OutcomeNotRequested, Reason: ReasonNotApplicable, At: time.Now().UTC()}, nil
	}
	src, key := s.choose(p.User)
	if !src.Applicable(p) {
		return Result{Outcome: OutcomeNotRequested, Reason: ReasonNotApplicable, At: time.Now().UTC()}, nil
	}
	deadline := deadlineAfter(time.Now(), s.timeout)
	// The hosted source speaks version 3 (the contract's section 3b): it has
	// no negotiation. A machine source's request goes out in its stream's
	// version (machineSource.Ask).
	version := Version
	if _, hosted := src.(hostedSource); hosted {
		version = VersionGate
	}
	req := &Request{
		Version:  version,
		ID:       newRequestID(),
		Reason:   p.Reason,
		Deadline: FormatTime(deadline),
		User:     p.User,
		Shed:     p.Shed,
	}
	line, err := req.Marshal()
	if err != nil {
		return Result{}, fmt.Errorf("delivery request for shed %q: %w", p.Shed.Name, err)
	}
	// The server's own request is held to the contract it sends: one that
	// would not parse is a bug in the caller, never sent.
	if _, refusal := ParseRequest(line); refusal != nil {
		return Result{}, fmt.Errorf("delivery request for shed %q is not a valid request: %w", p.Shed.Name, refusal)
	}
	if _, hosted := src.(hostedSource); hosted {
		// A hosted request, from its wait for a slot to the end of its call,
		// ends at a stop or delete of its shed and at the shutdown.
		var stop func()
		ctx, stop = s.inflight.watch(ctx, shedKey(p.Shed.Name, p.Shed.ID))
		defer stop()
	}
	if err := ended(ctx); err != nil {
		// Ended before it began: nothing is asked.
		return Result{}, err
	}

	release, err := s.admit(ctx, p.Shed.ID, p.User, deadline)
	if err != nil || release == nil {
		if err == nil {
			log.Printf("delivery: request for shed %q%s not sent: the user had %d requests waiting until its deadline",
				p.Shed.Name, forUser(p.User), maxActivePerUser)
			return Result{Outcome: OutcomeNoAnswer, Reason: ReasonSourceTimeout, Source: src.Named(p), At: time.Now().UTC()}, nil
		}
		return Result{}, err
	}
	defer release()

	if dispatch != nil {
		// The source is checked again at dispatch (a binding gone since
		// the admission began): a request not applicable now never
		// dispatches.
		if !src.Applicable(p) {
			return Result{Outcome: OutcomeNotRequested, Reason: ReasonNotApplicable, At: time.Now().UTC()}, nil
		}
		if err := dispatch(ctx); err != nil {
			return Result{}, err
		}
	}
	// A person's source chosen again, once the request is numbered (plan
	// 048 Z5): a request chosen for one source that waited for its slot
	// across a bind, a move or an unbind would otherwise ask the source just
	// replaced, numbered after the change had made every request out stale.
	// Another source now (the service, or another machine or binding
	// generation) ends it as an unbind in between does: nobody is asked, and
	// its gate step is stale. A request numbered before the change is made
	// stale by it (the gate-credential manager's SourceChanged). A local
	// user's choice is the machine source's own, read again when it asks.
	if s.Policy(p.User) != PolicyMachine {
		if _, now := s.choose(p.User); now != key {
			log.Printf("delivery: request for shed %q%s not sent: the user's credential source changed while it waited", p.Shed.Name, forUser(p.User))
			return Result{Outcome: OutcomeNotRequested, Reason: ReasonNotApplicable, At: time.Now().UTC()}, nil
		}
	}
	res, err := src.Ask(ctx, Asked{Params: p, Request: req, Line: line, Deadline: deadline})
	if err != nil {
		return Result{}, err
	}
	if res.RequestID != "" {
		log.Printf("delivery: request %s for shed %q%s: %s", res.RequestID, p.Shed.Name, forUser(p.User), res.describe())
	}
	return res, nil
}

// admit takes the request's admission, waiting for a user slot until the
// deadline. It returns the release; a nil release with no error is a
// request that had no slot by its deadline. The error is ErrShedPending,
// or ctx's end.
func (s *Service) admit(ctx context.Context, shedID, user string, deadline time.Time) (func(), error) {
	for {
		release, freed, err := s.admission.take(shedID, user)
		if err == nil {
			return release, nil
		}
		if !errors.Is(err, errUserFull) {
			return nil, err
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-freed:
			timer.Stop()
		case <-timer.C:
			return nil, nil
		case <-ctx.Done():
			timer.Stop()
			if err := ended(ctx); err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		}
	}
}

// describe is a log line's account of a result: no value, ever.
func (r Result) describe() string {
	switch r.Outcome {
	case OutcomeAccepted:
		return r.Bundle.String() + " accepted"
	case OutcomeRefused:
		return fmt.Sprintf("answer refused (%s)", r.Rule)
	}
	return fmt.Sprintf("no answer (%s)", r.Reason)
}

// claimGrace is how long past its deadline a request whose answer was
// claimed in time waits for the judgement. A var so tests can shorten it.
var claimGrace = AnswerReadTimeout + 5*time.Second

// wait waits for e's judgement until its deadline (and, for an answer
// claimed by then, claimGrace more), its stream's end or ctx's. how is the
// failure reason when it ended without an accepted or refused answer. A
// stream that ends, or a binding that moves, fails e even while an answer's
// body is being read: that answer is then refused (see table.judge), and
// the request is source_disconnected.
func (s *Service) wait(ctx context.Context, e *entry) (judged, StepReason, error) {
	timer := time.NewTimer(time.Until(e.deadline))
	defer timer.Stop()
	var grace <-chan time.Time
	done, deadline, ctxDone := e.done, timer.C, ctx.Done()
	for {
		select {
		case j := <-e.result:
			if j.gone {
				return judged{}, ReasonSourceDisconnected, nil
			}
			return j, "", nil
		case <-done:
			done = nil
			if s.table.endUnanswered(e, false) {
				return judged{}, ReasonSourceDisconnected, nil
			}
		case <-deadline:
			deadline = nil
			if s.table.endUnanswered(e, true) {
				return judged{}, ReasonSourceTimeout, nil
			}
			// An answer claimed the request in time: its judgement is coming.
			g := time.NewTimer(claimGrace)
			defer g.Stop()
			grace = g.C
		case <-grace:
			grace = nil
			if s.table.endUnanswered(e, false) {
				return judged{}, ReasonSourceTimeout, nil
			}
		case <-ctxDone:
			ctxDone = nil
			if s.table.endUnanswered(e, false) {
				return judged{}, "", ctx.Err()
			}
		}
	}
}

// Claim is a request an answer has claimed: the transport reads the body
// and hands it to Judge, or refuses it with Refuse. Either ends the request.
type Claim struct {
	s *Service
	e *entry
}

// Claim judges the binding of an answer from a to request id, reading no
// body, and claims the request when it holds: the request is then consumed,
// whatever its body. The errors are ErrUnknownRequest, ErrNotStreamOwner,
// ErrAlreadyAnswered and ErrDeadlinePassed (ClaimStatus maps them).
func (s *Service) Claim(id string, a Answerer) (*Claim, error) {
	if !ValidID(id) {
		return nil, ErrUnknownRequest
	}
	e, err := s.table.claim(id, a)
	if err != nil {
		return nil, err
	}
	return &Claim{s: s, e: e}, nil
}

// Judge judges body as the answer to the claimed request and ends it:
// accepted (nil, nil) or refused under the rule returned. The refusal names
// a rule and a place, never a value. err is ErrUnknownRequest when the
// request ended while its body was on its way (its stream ended, its
// binding moved, its caller gave up): nothing is accepted then.
//
// The answer is judged by judgeFor, as the hosted source's is: a version 3
// answer with the shed's placeholders (Params), its gate values replaced by
// them in the items; then, for a shed that is not gated, the values are
// dropped, and for a start or refresh request (ValuesRequester) every item
// and problem is dropped: only the gate credentials go on.
func (c *Claim) Judge(body []byte) (*Refusal, error) {
	a, refusal := judgeFor(body, c.e.req, judgeForOptions{placeholders: c.e.placeholders, gated: c.e.gated, valuesOnly: c.e.valuesOnly})
	if refusal != nil {
		if err := c.s.table.judge(c.e, judged{rule: refusal.Rule}); err != nil {
			return nil, err
		}
		return refusal, nil
	}
	if err := c.s.table.judge(c.e, judged{answer: a}); err != nil {
		return nil, err
	}
	return nil, nil
}

// Refuse ends the claimed request refused under rule, unread (a body over
// the limit) or unreadable (rule not_json). It does nothing once judged;
// ErrUnknownRequest, as for Judge, when the request ended meanwhile.
func (c *Claim) Refuse(rule Rule) error {
	return c.s.table.judge(c.e, judged{rule: rule})
}

// forUser names a named user in a log line; the implicit user is not named.
func forUser(user string) string {
	if user == "" {
		return ""
	}
	return fmt.Sprintf(" for user %q", user)
}
