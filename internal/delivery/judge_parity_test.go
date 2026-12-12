package delivery

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// One judgement for both sources (plan 048, section 3.2.1, L2): each row
// sends the same request for the same shed to a bound machine (its answer
// posted on a version 3 stream and judged by the real Claim.Judge) and to
// the account service (a stub Hosted, its reply judged by the real
// hostedSource.Ask), and holds both answers to the same outcome. Row 4, the
// gatetest build's switch, is in judge_parity_gatetest_test.go.

const (
	parityUser  = "ada"
	parityValue = "parity-sentinel-value-0123456789"
)

// parityHosted is the account service: it answers every request with the
// body answer writes for its id, and keeps each request's version.
type parityHosted struct {
	mu       sync.Mutex
	answer   func(id string) []byte
	versions []int
}

func (h *parityHosted) Deliver(_ context.Context, request []byte) (HostedStatus, []byte) {
	req, refusal := ParseRequest(request)
	if refusal != nil {
		return HostedRefused, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.versions = append(h.versions, req.Version)
	return HostedAnswer, h.answer(req.ID)
}

func (*parityHosted) NotDelivering() bool { return false }

// paritySource is one of the two sources, behind its own Service.
type paritySource struct {
	name   string
	origin string
	svc    *Service
	st     *fakeStream   // the machine's stream
	hosted *parityHosted // the account service
}

func paritySources() []func() *paritySource {
	return []func() *paritySource{
		func() *paritySource {
			pin := newFakePin()
			st := pin.connect(parityUser)
			st.version = VersionGate
			return &paritySource{name: "machine", origin: OriginLocal, svc: NewService(pin, time.Minute), st: st}
		},
		func() *paritySource {
			svc := NewService(newFakePin(), time.Minute)
			svc.SetOrigin(func(string) string { return OriginDirectory })
			h := &parityHosted{}
			svc.SetHosted(h)
			return &paritySource{name: "hosted", origin: OriginDirectory, svc: svc, hosted: h}
		},
	}
}

// ask makes p's request of the source, answered with body, and returns its
// result: a create or provision by Service.Request, a start or refresh
// (valuesOnly) asked of the source as ValuesRequester asks it.
func (ps *paritySource) ask(t *testing.T, p Params, valuesOnly bool, body func(id string) []byte) Result {
	t.Helper()
	p.User, p.Origin = parityUser, ps.origin
	switch ps.svc.source(p).(type) {
	case machineSource:
		if ps.name != "machine" {
			t.Fatalf("the %s row asks the machine", ps.name)
		}
	case hostedSource:
		if ps.name != "hosted" {
			t.Fatalf("the %s row asks the account service", ps.name)
		}
		ps.hosted.answer = body
	}
	ch := make(chan Result, 1)
	go func() {
		var res Result
		var err error
		if valuesOnly {
			res, err = ps.askValues(p)
		} else {
			res, err = ps.svc.Request(context.Background(), p)
		}
		if err != nil {
			res = Result{Reason: StepReason("error: " + err.Error())}
		}
		ch <- res
	}()
	if ps.st != nil {
		o := ps.st.next(t)
		c, err := ps.svc.Claim(o.ID, owner(ps.st, parityUser))
		if err != nil {
			t.Fatal(err)
		}
		if r, err := c.Judge(body(o.ID)); r != nil || err != nil {
			t.Fatalf("the machine's answer: %v, %v", r, err)
		}
	}
	res := resultOf(t, ch)
	if ps.hosted != nil {
		ps.hosted.mu.Lock()
		versions := ps.hosted.versions
		ps.hosted.mu.Unlock()
		if len(versions) != 1 || versions[0] != VersionGate {
			t.Fatalf("the account service was sent requests of versions %v, want one of version %d", versions, VersionGate)
		}
	}
	return res
}

// askValues asks the source p's start or refresh request, as
// ValuesRequester.RequestValues builds it.
func (ps *paritySource) askValues(p Params) (Result, error) {
	deadline := deadlineAfter(time.Now(), ps.svc.timeout)
	req := &Request{Version: VersionGate, ID: newRequestID(), Reason: p.Reason, Deadline: FormatTime(deadline), User: p.User, Shed: p.Shed}
	line, err := req.Marshal()
	if err != nil {
		return Result{}, err
	}
	return ps.svc.source(p).Ask(context.Background(), Asked{Params: p, Request: req, Line: line, Deadline: deadline, valuesOnly: true})
}

// parityAnswer is a version 3 answer to id: an env item that carries the
// gate credential's value, a problem, and the gate credential k.
func parityAnswer(t *testing.T) func(id string) []byte {
	return func(id string) []byte {
		b, err := json.Marshal(map[string]any{
			"version": 3, "id": id,
			"items":    []map[string]any{{"name": "e", "provider": "api-keys", "kind": "env", "variable": "EXAMPLE", "value": "x " + parityValue, "fingerprint": "fp"}},
			"problems": []map[string]any{{"provider": "github", "code": "expired", "message": "a fixed text"}},
			"gate":     []map[string]any{{"name": "k", "value": parityValue, "rules": []map[string]any{{"host": "api.example.test", "header": "Authorization", "scheme": "bearer"}}}},
		})
		if err != nil {
			t.Error(err)
		}
		return b
	}
}

// accepted is res's answer, which must have been accepted with the one gate
// credential k.
func accepted(t *testing.T, res Result) *Answer {
	t.Helper()
	if res.Outcome != OutcomeAccepted || res.Bundle == nil || res.Bundle.answer == nil {
		t.Fatalf("not accepted: %+v", res)
	}
	a := res.Bundle.answer
	if len(a.Gate) != 1 || a.Gate[0].Name != "k" {
		t.Fatalf("gate credentials %d, want k", len(a.Gate))
	}
	return a
}

func TestJudgeParity(t *testing.T) {
	known := NewPlaceholder()
	for _, c := range []struct {
		name       string
		p          Params
		valuesOnly bool
		check      func(t *testing.T, a *Answer)
	}{
		{
			// (1) The shed's placeholders are substituted, not fresh ones.
			name: "the shed's placeholders",
			p:    Params{Reason: ReasonCreate, Shed: shedFor("box"), Gated: true, Placeholders: map[string]string{"k": known}},
			check: func(t *testing.T, a *Answer) {
				if a.Gate[0].Placeholder != known {
					t.Errorf("placeholder %q, want the shed's %q", a.Gate[0].Placeholder, known)
				}
				if len(a.Items) != 1 || a.Items[0].Value != "x "+known {
					t.Errorf("the item holds %q, want the shed's placeholder in the value's place", a.Items[0].Value)
				}
				if a.Gate[0].Value != parityValue {
					t.Error("a gated shed's value was not kept")
				}
			},
		},
		{
			// (2) A shed that is not gated keeps no value.
			name: "not gated",
			p:    Params{Reason: ReasonProvision, Shed: shedFor("box"), Placeholders: map[string]string{"k": known}},
			check: func(t *testing.T, a *Answer) {
				if a.Gate[0].Value != "" {
					t.Error("a shed that is not gated kept the value")
				}
				if a.Gate[0].Placeholder != known || len(a.Items) != 1 || a.Items[0].Value != "x "+known {
					t.Errorf("not substituted with the shed's placeholder: %q, %d items", a.Gate[0].Placeholder, len(a.Items))
				}
			},
		},
		{
			// (3) A values request's items and problems are empty after
			// judging; the gate credentials' values go on.
			name: "values request", valuesOnly: true,
			p: Params{Reason: ReasonRefresh, Shed: shedFor("box"), Gated: true, Placeholders: map[string]string{"k": known}},
			check: func(t *testing.T, a *Answer) {
				if len(a.Items) != 0 || len(a.Problems) != 0 {
					t.Errorf("%d items and %d problems after judging a values request", len(a.Items), len(a.Problems))
				}
				if a.Gate[0].Value != parityValue || a.Gate[0].Placeholder != known {
					t.Error("a values request's gate credential lost its value or the shed's placeholder")
				}
			},
		},
	} {
		for _, src := range paritySources() {
			ps := src()
			t.Run(c.name+"/"+ps.name, func(t *testing.T) {
				c.check(t, accepted(t, ps.ask(t, c.p, c.valuesOnly, parityAnswer(t))))
			})
		}
	}
}
