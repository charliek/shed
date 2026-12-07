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

// Start and refresh requests (plan 045 G10, P2, P12, A1): a gated shed's
// gate credentials' values live in the server's memory only, so its start
// and a restart of the server or its gate ask the shed's user's source for
// them again. Only a machine source whose stream negotiated version 3 is
// asked: the account service and a version 2 stream cannot carry gate
// credentials. The answer is judged by the whole contract; its items and
// problems are dropped as it is judged, before anything could write or log
// them, and only its gate member goes on, filtered to the credentials the
// shed has, each with the rules the shed has for it (valuesFor). It never
// touches the shed's delivery record.

// ErrNoGateSource is a start or refresh request with nobody to ask: the
// user's source is the account service, or a machine whose stream is not
// connected or did not negotiate version 3. The values stay missing.
var ErrNoGateSource = errors.New("the user's source cannot send gate credentials (no machine source on a version 3 stream)")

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

// RequestValues sends r's request and, when its answer is accepted, hands
// its gate values for r's credentials (valuesFor) to r.Apply (which checks
// the shed again under its lock and applies them only for the newest
// request). An error is no answer (or Apply's): the values stay missing.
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
	src, ok := s.source(p).(machineSource)
	if !ok {
		return ErrNoGateSource
	}
	if st, connected := s.pin.DeliveryStream(r.User); !connected || streamVersion(st) != VersionGate {
		return ErrNoGateSource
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
		return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, gatecred.ErrStale)
	}
	res, err := src.Ask(actx, Asked{Params: p, Request: req, Line: line, Deadline: deadline, valuesOnly: true, live: live})
	release()
	if err != nil {
		if errors.Is(context.Cause(actx), gatecred.ErrStale) {
			log.Printf("delivery: %s request for shed %q%s dropped before it was sent: the shed was stopped or started again, or a newer request was made",
				reason, r.Shed.Name, forUser(r.User))
			return fmt.Errorf("delivery %s request for shed %q: %w", reason, r.Shed.Name, gatecred.ErrStale)
		}
		return err
	}
	if res.RequestID != "" {
		log.Printf("delivery: request %s for shed %q%s: %s", res.RequestID, r.Shed.Name, forUser(r.User), res.describe())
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
		return ErrNoGateSource
	}
	values := valuesFor(b.GateCredentials(), r.Credentials, func(name string) {
		log.Printf("delivery: %s request for shed %q%s: the source binds gate credential %s to other rules than the shed has: no value is taken for it until the next shed provision",
			reason, r.Shed.Name, forUser(r.User), name)
	})
	b.DropGateValues()
	return r.Apply(ctx, values)
}

// valuesFor are the values of answered (an answer's gate credentials) for
// the shed's credentials have: each only for a credential of the same
// name whose rules equal the stored ones as a set (policy.SameRules). A
// name the shed has whose rules the source changed is left without a
// value, and changed is told its name (never anything else); a name the
// shed lacks waits for the next create or provision. have is what the
// request read when it was numbered; a delivery that replaced the set
// since makes the request stale (gatecred.Store.Replace), so an answer
// that is applied was always judged against the shed's current set.
func valuesFor(answered []GateCredential, have []gatecred.Meta, changed func(name string)) []gatecred.Value {
	var values []gatecred.Value
	for _, c := range answered {
		if c.Value == "" {
			continue
		}
		i := slices.IndexFunc(have, func(m gatecred.Meta) bool { return m.Name == c.Name })
		if i < 0 {
			continue
		}
		if !policy.SameRules(c.Rules, have[i].Rules) {
			changed(c.Name)
			continue
		}
		values = append(values, gatecred.Value{Name: c.Name, Value: c.Value})
	}
	return values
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
