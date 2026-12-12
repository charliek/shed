package delivery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Start and refresh requests (plan 045 G10, P2, P12, A1; plan 048 L3): a
// gated shed's gate credentials' values live in the server's memory only,
// so its start and a restart of the server or its gate ask the shed's
// user's source for them again: a machine source whose stream negotiated
// version 3, or the account service (the hosted source; a version 2
// stream carries no gate credentials). The answer is judged by the whole
// contract; its items and problems are dropped as it is judged, before
// anything could write or log them, and only its gate member goes on,
// filtered to the credentials the shed has, each with the rules the shed
// has for it (valuesFor). It never touches the shed's delivery record.
//
// From the account service (the contract's section 3b, "Values requests"):
// an accepted answer with a gate member replaces the values; an accepted
// answer without one is no answer (Z3: the values are kept, the request
// failed); not_applicable (404 NO_SOURCE, 403 INSUFFICIENT_SCOPE, the
// token request's invalid_scope, or the memory of either refusal) is
// nothing for this person: every value is removed (A3); every other reply
// is no answer. A call ended by the shed's stop or delete or the server's
// shutdown is stale (A14): nothing is applied, and it is not a failure.

// ErrNoGateSource is a start or refresh request with nobody to ask: the
// user's source is a machine whose stream is not connected or did not
// negotiate version 3. The values stay missing.
var ErrNoGateSource = errors.New("the user's source cannot send gate credentials (no machine source on a version 3 stream)")

// errNoGateMember is a hosted answer to a values request that has no gate
// member (Z3): a source that does not know values requests answers so. It
// is no answer: the values the gate holds are kept.
var errNoGateMember = errors.New("the account service's answer has no gate member: not an answer to a values request (the values the gate holds are kept)")

// ValuesRequester sends start and refresh requests: the gatecred.Requester
// shed-server gives each backend's gate-credential manager.
type ValuesRequester struct {
	svc *Service
	// shed reads a shed's request member (name, id, backend, repo, local
	// directory, project directory) by its name.
	shed func(name string) (RequestShed, error)
}

// NewValuesRequester returns the requester over svc; shed reads a shed's
// request member by name (its backend's metadata).
func NewValuesRequester(svc *Service, shed func(name string) (RequestShed, error)) *ValuesRequester {
	return &ValuesRequester{svc: svc, shed: shed}
}

// Periodic reports whether user's running gated sheds are asked again on
// the refresh timer (gatecred.Requester; plan 048 D3): when the account
// service answers them now, by their policy and binding. A local user and
// a person bound to a machine are not on the timer.
func (v *ValuesRequester) Periodic(user, origin string) bool {
	s := v.svc
	if s == nil || origin != OriginDirectory || s.Policy(user) == PolicyMachine {
		return false
	}
	_, hosted := s.source(Params{User: user, Origin: origin}).(hostedSource)
	return hosted
}

// RequestValues sends r's request and, when its answer is accepted, hands
// its gate values for r's credentials (valuesFor), and the names it gave
// none or bound otherwise, to r.Apply (which checks the shed again under
// its lock and applies them only for the newest request). An error is no
// answer (or Apply's): the values stay as they are. gatecred.ErrStale (as
// it is, or wrapped) is a request that was dropped: nothing was applied.
func (v *ValuesRequester) RequestValues(ctx context.Context, r gatecred.ValuesRequest) error {
	s := v.svc
	if s == nil || v.shed == nil {
		return ErrNoGateSource
	}
	var reason Reason
	switch r.Reason {
	case gatecred.ReasonStart:
		reason = ReasonStart
	case gatecred.ReasonRefresh:
		reason = ReasonRefresh
	default:
		return fmt.Errorf("delivery: a values request's reason is start or refresh, not %q", r.Reason)
	}
	if err := s.CheckOrigin(r.User, r.Origin); err != nil {
		return err
	}
	rs, err := v.shed(r.Shed.Name)
	if err != nil {
		return fmt.Errorf("delivery: %s request for shed %q: %w", reason, r.Shed.Name, err)
	}
	if rs.ID != r.ID {
		return fmt.Errorf("delivery: %s request for shed %q: %w", reason, r.Shed.Name, gatecred.ErrStale)
	}
	// The values only: placeholders do not matter (every item is dropped),
	// and the shed is gated (the manager asks for no other).
	p := Params{Reason: reason, User: r.User, Shed: rs, Origin: r.Origin, Gated: true}
	src := s.source(p)
	_, hosted := src.(hostedSource)
	switch src.(type) {
	case machineSource:
		if st, connected := s.pin.DeliveryStream(r.User); !connected || streamVersion(st) != VersionGate {
			return ErrNoGateSource
		}
	case hostedSource:
	default:
		return ErrNoGateSource
	}
	stale := func() error {
		return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, gatecred.ErrStale)
	}
	if hosted {
		// From its wait for a slot to the end of its call, a hosted
		// request ends at a stop or delete of its shed and at the
		// shutdown (A14): stale, never a failure.
		var stop func()
		ctx, stop = s.inflight.watch(ctx, shedKey(rs.Name, rs.ID))
		defer stop()
		if endedByShed(ctx) {
			return stale()
		}
	}
	deadline := deadlineAfter(time.Now(), s.timeout)
	req := &Request{
		Version:  VersionGate,
		ID:       newRequestID(),
		Reason:   reason,
		Deadline: FormatTime(deadline),
		User:     r.User,
		Shed:     rs,
	}
	line, err := req.Marshal()
	if err != nil {
		return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, err)
	}
	if _, refusal := ParseRequest(line); refusal != nil {
		return fmt.Errorf("delivery %s request for shed %q is not a valid request: %w", reason, r.Shed.Name, refusal)
	}
	// The user's slot only (takeValues), waited for within the deadline: a
	// start or refresh request never keeps a provision of its shed or an
	// explicit request out, and gives the slot back once its answer is in,
	// before it is applied.
	release, err := s.admitValues(ctx, r.User, deadline)
	if err != nil {
		if endedByShed(ctx) {
			return stale()
		}
		return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, err)
	}
	// Its final dispatch: a request whose shed was stopped or started
	// again, or that a newer one overtook, while it waited for its slot is
	// not sent; nor is its line once queued (the stream asks live just
	// before it writes), which ends its wait at once.
	actx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	live := func() bool {
		if r.Live == nil || r.Live() {
			return true
		}
		cancel(gatecred.ErrStale)
		return false
	}
	if !live() {
		release()
		log.Printf("delivery: %s request for shed %q%s not sent: the shed was stopped or started again, or a newer request was made, while it waited",
			reason, r.Shed.Name, forUser(r.User))
		return stale()
	}
	res, err := src.Ask(actx, Asked{Params: p, Request: req, Line: line, Deadline: deadline, valuesOnly: true, live: live})
	release()
	if err != nil {
		if errors.Is(context.Cause(actx), gatecred.ErrStale) {
			log.Printf("delivery: %s request for shed %q%s dropped before it was sent: the shed was stopped or started again, or a newer request was made",
				reason, r.Shed.Name, forUser(r.User))
			return stale()
		}
		if errors.Is(err, ErrShedEnded) || errors.Is(err, ErrServiceClosed) {
			log.Printf("delivery: %s request for shed %q%s ended unanswered: %v", reason, r.Shed.Name, forUser(r.User), err)
			return stale()
		}
		return err
	}
	if res.RequestID != "" {
		log.Printf("delivery: request %s for shed %q%s: %s", res.RequestID, r.Shed.Name, forUser(r.User), res.describe())
	}
	// Nothing is applied for a shed stopped, deleted or started again, a
	// request a newer one overtook, or a server that is stopping, since
	// the call.
	if (hosted && endedByShed(ctx)) || !live() {
		return stale()
	}
	if hosted && res.Outcome == OutcomeNotRequested && res.Reason == ReasonNotApplicable {
		// Nothing for this person (A3): every value is removed.
		log.Printf("delivery: %s request for shed %q%s: the account service has nothing for this person here: every gate credential's value is removed",
			reason, r.Shed.Name, forUser(r.User))
		return r.Apply(ctx, nil, metaNames(r.Credentials), nil)
	}
	if res.Outcome != OutcomeAccepted {
		if res.Outcome == OutcomeRefused {
			return fmt.Errorf("delivery %s request for shed %q: the answer was refused (%s)", reason, r.Shed.Name, res.Rule)
		}
		return fmt.Errorf("delivery %s request for shed %q: no answer (%s)", reason, r.Shed.Name, res.Reason)
	}
	b := res.Bundle
	res.Bundle = nil
	// The stream may have been replaced by a version 2 one between the
	// check above and the send: a version 2 answer carries no gate member
	// and must not clear the values.
	if b.answer == nil || b.answer.Version != VersionGate {
		b.DropGateValues()
		if hosted {
			return fmt.Errorf("delivery %s request for shed %q: the account service's answer is not of version %d", reason, r.Shed.Name, VersionGate)
		}
		return ErrNoGateSource
	}
	if hosted && !b.answer.GatePresent {
		b.DropGateValues()
		return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, errNoGateMember)
	}
	values, absent, changed := valuesFor(b.GateCredentials(), r.Credentials)
	b.DropGateValues()
	for _, name := range changed {
		log.Printf("delivery: %s request for shed %q%s: the source binds gate credential %s to other rules than the shed has: no value is taken for it until the next shed provision",
			reason, r.Shed.Name, forUser(r.User), name)
	}
	return r.Apply(ctx, values, absent, changed)
}

// endedByShed reports whether ctx (a hosted request's watched context)
// was ended by its shed's stop or delete or the server's shutdown.
func endedByShed(ctx context.Context) bool {
	err := ended(ctx)
	return errors.Is(err, ErrShedEnded) || errors.Is(err, ErrServiceClosed)
}

// metaNames are metas' names.
func metaNames(metas []gatecred.Meta) []string {
	out := make([]string, 0, len(metas))
	for _, m := range metas {
		out = append(out, m.Name)
	}
	return out
}

// valuesFor are the values of answered (an answer's gate credentials) for
// the credentials the shed has (have): each only for a credential of the
// same name whose rules equal the stored ones as a set (policy.SameRules).
// absent are the names have holds that answered gives no value; changed
// those whose rules answered changed, which get no value (never anything
// but their names leaves here). A name the shed lacks waits for the next
// create or provision. have is what the request read when it was numbered;
// a delivery that replaced the set since makes the request stale
// (gatecred.Store.Replace), so an answer that is applied was always judged
// against the shed's current set.
func valuesFor(answered []GateCredential, have []gatecred.Meta) (values []gatecred.Value, absent, changed []string) {
	for _, m := range have {
		i := slices.IndexFunc(answered, func(c GateCredential) bool { return c.Name == m.Name })
		switch {
		case i < 0 || answered[i].Value == "":
			absent = append(absent, m.Name)
		case !policy.SameRules(answered[i].Rules, m.Rules):
			changed = append(changed, m.Name)
		default:
			values = append(values, gatecred.Value{Name: m.Name, Value: answered[i].Value})
		}
	}
	return values, absent, changed
}

// errNoValuesSlot is a start or refresh request that had no slot by its
// deadline: it is not sent, and counts as no answer.
var errNoValuesSlot = errors.New("not sent: the user had as many start and refresh requests waiting as they may until its deadline")

// admitValues takes a start or refresh request's admission, waiting for a
// values slot until deadline (errNoValuesSlot) or ctx's end.
func (s *Service) admitValues(ctx context.Context, user string, deadline time.Time) (func(), error) {
	for {
		release, freed, err := s.admission.takeValues(user)
		if err == nil {
			return release, nil
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-freed:
			timer.Stop()
		case <-timer.C:
			return nil, errNoValuesSlot
		case <-ctx.Done():
			timer.Stop()
			if err := ended(ctx); err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		}
	}
}
