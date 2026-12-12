package delivery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/charliek/shed/internal/gatecred"
)

// Who is asked (plan 040, section 3.2; plan 042, section 3.4). The Service
// chooses one Source per request by the source policy of the shed's user,
// read from the server's static configuration alone (SetSourcePolicy), and,
// for policy PolicyServiceOrMachine, whether the user has a bound machine at
// that moment: no lookup snapshot, no trust state, no caller. So the choice
// is the same for an HTTP caller, a delayed cloud job and a resumed one, and
// does not change when a directory's trust time ends.
//
//	not a directory server               anyone          the pinned machine
//	a directory server                   a local admin   the pinned machine
//	a directory server, remote backend   anyone else     the account service, and nothing else
//	a directory server, other backends   anyone else     the machine they bound, else the account service
//
// The choice is made once per request, where Request calls source, and for
// a person made again once the request is numbered (plan 048 Z5): another
// source then (a bind, a move or an unbind while it waited for its slot)
// ends it not_applicable, nobody asked. There is no fallback and no switch
// in flight: a binding cleared after the choice leaves the request
// not_applicable (the machine source's own read finds none), a bound
// machine that is not connected is source_offline, and a binding made
// during a hosted call does not affect that call (its gate step is stale:
// the change made it so).

// The source policies of a user name (plan 042, section 3.1), as
// SetSourcePolicy's function answers them (config.ServerConfig.SourcePolicy).
const (
	// PolicyMachine is a local user: their pinned machine answers, and the
	// first machine of theirs to connect is bound.
	PolicyMachine = "machine"
	// PolicyServiceOrMachine is a directory user on a server whose machines
	// are its own (Firecracker, VZ): the account service answers unless the
	// user has bound a machine (POST /api/sources/use), which then answers
	// instead. No machine is bound by connecting.
	PolicyServiceOrMachine = "service_or_machine"
	// PolicyService is a directory user on a server whose machines come from
	// the account service (the remote backend): the account service answers,
	// and nothing else.
	PolicyService = "service"
)

// The origins of a user name, as SetOrigin's function answers them and as a
// shed's metadata records the origin of its user at create (user_origin).
const (
	// OriginLocal is a user of a server with no directory, or a name in a
	// directory server's local-admin set: their pinned machine answers.
	OriginLocal = "local"
	// OriginDirectory is every other name on a directory server: the
	// account service answers, unless the policy lets the user bind a
	// machine and they have (PolicyServiceOrMachine).
	OriginDirectory = "directory"
	// OriginUnknown is the recorded origin of a shed recovered with no
	// evidence of where its user came from (a cloud VM adopted, or a lost
	// user restored, from an instance with no origin label). Unlike an
	// empty origin (a record v0.11 wrote, which the start-up migration
	// fills from the decision the first successful migration recorded) it is never filled
	// by the migration or by a later read of the instance; only an explicit
	// assignment replaces it. A delivery to such a shed is refused
	// (ErrShedOriginUnknown).
	OriginUnknown = "unknown"
)

// ErrShedOriginChanged refuses a delivery to a shed whose recorded user
// origin (user_origin, stamped at create) is not the current origin of its
// user's name: a configuration change moved the name between the local
// admins and the directory, so the principal of that name now is not the
// one who made the shed. Nothing is requested and the record is unchanged.
var ErrShedOriginChanged = errors.New("the shed's user is no longer the one who created it (the name moved between this server's local admins and the account service); no delivery is made to it: create a new shed")

// ErrShedOriginUnknown refuses a delivery to a shed that has no recorded
// user origin: one made before user_origin whose one-time stamp at start-up
// has not been saved (durably) yet. It fails closed: such a shed gets
// nothing until a start stamps it, so no principal's credentials can reach
// a shed whose maker is not known. Nothing is requested and the record is
// unchanged.
var ErrShedOriginUnknown = errors.New("the shed has no record of where its user came from; no credentials are delivered to it; recreate the shed (a shed made before this version is recorded by this version's first successful origin migration, at a start; until a decision is recorded nothing is stamped and the next start decides again; once it is, a shed whose stamp failed is stamped from it at a later start; one made after that by an older shed-server stays unknown)")

// Source is who answers a delivery request: the user's bound machine (the
// machine source, the contract's section 3a) or the account service (the
// hosted source, section 3b).
type Source interface {
	// Applicable reports whether a request for p would ask this source.
	// It has no side effect and makes no network call. Run.request calls it
	// (through Service.Applicable) before it probes the shed's agent; a
	// resumed run never does.
	Applicable(p Params) bool
	// Named is the source a failure before the ask (no slot by the
	// deadline) records: the bound machine, or the service. Nil when there
	// is none to name.
	Named(p Params) *RecordSource
	// Ask asks the source for the answer to q, holding the request's
	// admission (taken by the Service before it). It returns the result (an
	// accepted bundle, not_applicable, or a failure with its reason, and
	// the source to record), or an error for what is not a delivery
	// outcome: ctx ending first, and for the hosted source the shed's stop
	// or delete (ErrShedEnded) and the shutdown (ErrServiceClosed).
	Ask(ctx context.Context, q Asked) (Result, error)
}

// Asked is one request as a source is asked it.
type Asked struct {
	Params   Params
	Request  *Request
	Line     []byte
	Deadline time.Time
	// valuesOnly marks a start or refresh request (ValuesRequester): its
	// answer's items are dropped as it is judged.
	valuesOnly bool
	// live, when set, is asked with the table's own check just before the
	// queued line is written: false drops it unsent (ValuesRequester).
	live func() bool
}

// SetOrigin sets how the Service tells where a user name comes from:
// OriginLocal or OriginDirectory, from the server's static configuration
// (config.ServerConfig.UserOrigin). Unset, every user is local. Called once,
// before the Service is used.
func (s *Service) SetOrigin(origin func(user string) string) {
	if s != nil {
		s.origin = origin
	}
}

// Origin is where user comes from: OriginDirectory for a directory user,
// OriginLocal otherwise.
func (s *Service) Origin(user string) string {
	if s == nil || s.origin == nil {
		return OriginLocal
	}
	if s.origin(user) == OriginDirectory {
		return OriginDirectory
	}
	return OriginLocal
}

// CheckOrigin refuses a delivery to a shed whose recorded origin is not
// user's current origin (ErrShedOriginChanged), and to a shed with no
// recorded origin (ErrShedOriginUnknown): it fails closed.
func (s *Service) CheckOrigin(user, recorded string) error {
	switch recorded {
	case "", OriginUnknown:
		return ErrShedOriginUnknown
	case s.Origin(user):
		return nil
	}
	return ErrShedOriginChanged
}

// SetSourcePolicy sets how the Service tells a user name's source policy:
// PolicyMachine, PolicyServiceOrMachine or PolicyService, from the server's
// static configuration (config.ServerConfig.SourcePolicy). Unset, the
// policy follows the origin alone: PolicyService for a directory user,
// PolicyMachine otherwise. Called once, before the Service is used.
func (s *Service) SetSourcePolicy(policy func(user string) string) {
	if s != nil {
		s.policy = policy
	}
}

// Policy is user's source policy. An answer the policy function does not
// know is PolicyService: no machine answers for a name the server cannot
// place.
func (s *Service) Policy(user string) string {
	if s == nil || s.policy == nil {
		if s.Origin(user) == OriginDirectory {
			return PolicyService
		}
		return PolicyMachine
	}
	switch p := s.policy(user); p {
	case PolicyMachine, PolicyServiceOrMachine:
		return p
	}
	return PolicyService
}

// source is the Source that answers p's user: the machine source for
// policy PolicyMachine, the hosted source for PolicyService, and for
// PolicyServiceOrMachine the machine source when the user has a bound
// machine at this moment, else the hosted source.
func (s *Service) source(p Params) Source {
	src, _ := s.choose(p.User)
	return src
}

// sourceKey names the source a choice made (plan 048 Z5): the account
// service, or a machine at one binding generation (a move away and back is
// another), so a choice made again can be compared with it.
type sourceKey struct {
	hosted  bool
	machine string
	gen     uint64
}

// gatecred is the key as a gate record names its source
// (gatecred.SourceService, gatecred.SourceMachine).
func (k sourceKey) gatecred() string {
	if k.hosted {
		return gatecred.SourceService
	}
	return gatecred.SourceMachine(k.machine)
}

// GateSource is r as a gate record names its source (plan 048 Z5):
// gatecred.SourceService for the account service, gatecred.SourceMachine
// for a machine, "" for none.
func (r *RecordSource) GateSource() string {
	switch {
	case r == nil:
		return ""
	case r.Kind == SourceKindService:
		return gatecred.SourceService
	case r.Kind == SourceKindMachine && r.MachineID != "":
		return gatecred.SourceMachine(r.MachineID)
	}
	return ""
}

// choose is source with its key, from one read of the binding.
func (s *Service) choose(user string) (Source, sourceKey) {
	switch s.Policy(user) {
	case PolicyMachine:
		id, gen, _ := s.pin.DeliveryBinding(user)
		return machineSource{s: s}, sourceKey{machine: id, gen: gen}
	case PolicyServiceOrMachine:
		if id, gen, bound := s.pin.DeliveryBinding(user); bound {
			return machineSource{s: s}, sourceKey{machine: id, gen: gen}
		}
	}
	return hostedSource{s: s}, sourceKey{hosted: true}
}

// SourceOf is who answers a person's requests now, as a gate record names
// it (gatecred.SourceService, or gatecred.SourceMachine with the bound
// machine's id): for a directory user whose policy is not PolicyMachine;
// false for a local user, whose source never changes hands this way (plan
// 048 Z5). The gate-credential manager compares it with a record's source
// at start-up.
func (s *Service) SourceOf(user string) (string, bool) {
	if s == nil || s.Origin(user) != OriginDirectory || s.Policy(user) == PolicyMachine {
		return "", false
	}
	_, key := s.choose(user)
	return key.gatecred(), true
}

// machineSource is the user's pinned machine, over the pin: today's
// delivery, moved behind Source with no change.
type machineSource struct{ s *Service }

func (m machineSource) Applicable(p Params) bool {
	_, ok := m.s.pin.DeliveryBound(p.User)
	return ok
}

func (m machineSource) Named(p Params) *RecordSource {
	if bound, ok := m.s.pin.DeliveryBound(p.User); ok {
		return bound.Record()
	}
	return nil
}

// streamVersion is st's version: VersionGate, or Version for anything else.
func streamVersion(st Stream) int {
	if st.Version() == VersionGate {
		return VersionGate
	}
	return Version
}

// Ask sends the request on the user's delivery stream and waits for its
// answer, up to the deadline: the accepted bundle, or source_offline (the
// bound machine does not hold its stream: at once), source_timeout,
// source_disconnected (the stream ended, or the binding moved), or
// answer_refused with the rule.
func (m machineSource) Ask(ctx context.Context, q Asked) (Result, error) {
	s, p, req := m.s, q.Params, q.Request
	// One read of the binding, whose machine an offline request names: an
	// unbind since Applicable leaves no binding, and no request.
	bound, ok := s.pin.DeliveryBound(p.User)
	if !ok {
		return Result{Outcome: OutcomeNotRequested, Reason: ReasonNotApplicable, At: time.Now().UTC()}, nil
	}
	st, connected := s.pin.DeliveryStream(p.User)
	if !connected {
		log.Printf("delivery: request for shed %q%s not sent: its source, machine %s (%q), is not connected",
			p.Shed.Name, forUser(p.User), bound.MachineID, bound.MachineName)
		return Result{Outcome: OutcomeNoAnswer, Reason: ReasonSourceOffline, Source: bound.Record(), At: time.Now().UTC()}, nil
	}
	// A start or refresh request goes out on a version 3 stream only (P-B):
	// the stream may have been replaced since the requester looked, so the
	// one selected here decides, before anything is marshalled or offered.
	if q.valuesOnly && streamVersion(st) != VersionGate {
		return Result{}, ErrNoGateSource
	}
	// The request goes out in the stream's version, and its answer is
	// judged by that version, whatever it claims.
	line := q.Line
	if v := streamVersion(st); v != req.Version {
		sent := *req
		sent.Version = v
		b, err := sent.Marshal()
		if err != nil {
			return Result{}, fmt.Errorf("delivery request for shed %q: %w", p.Shed.Name, err)
		}
		req, line = &sent, b
	}
	e := &entry{
		id: req.ID, req: req, user: p.User, machine: st.Machine(), gen: st.Generation(),
		serial: st.Serial(), stream: st.ID(), done: st.Done(), deadline: q.Deadline,
		placeholders: p.Placeholders, gated: p.Gated, valuesOnly: q.valuesOnly,
	}
	if err := s.table.add(e); err != nil {
		return Result{}, fmt.Errorf("delivery request for shed %q: %w", p.Shed.Name, err)
	}

	src := st.Machine()
	res := Result{RequestID: req.ID, Source: src.Record()}
	id := req.ID
	live := func() bool { return s.table.live(id) && (q.live == nil || q.live()) }
	if !st.Offer(Outgoing{ID: id, Line: line, Live: live}) {
		s.table.endUnanswered(e, false)
		log.Printf("delivery: request %s for shed %q%s: the stream of machine %s (%q) is not taking requests",
			id, p.Shed.Name, forUser(p.User), src.MachineID, src.MachineName)
		res.Outcome, res.Reason, res.At = OutcomeNoAnswer, ReasonSourceDisconnected, time.Now().UTC()
		return res, nil
	}
	log.Printf("delivery: request %s (%s) for shed %q%s sent to machine %s (%q), deadline %s",
		id, p.Reason, p.Shed.Name, forUser(p.User), src.MachineID, src.MachineName, req.Deadline)
	if sentHook != nil {
		sentHook(id)
	}

	j, how, err := s.wait(ctx, e)
	res.At = time.Now().UTC()
	switch {
	case err != nil:
		return Result{}, err
	case how != "":
		res.Outcome, res.Reason = OutcomeNoAnswer, how
	case j.answer != nil:
		res.Outcome, res.Bundle = OutcomeAccepted, &Bundle{answer: j.answer}
	default:
		res.Outcome, res.Reason, res.Rule = OutcomeRefused, ReasonAnswerRefused, j.rule
	}
	return res, nil
}
