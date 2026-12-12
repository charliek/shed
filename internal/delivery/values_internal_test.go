package delivery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// The start and refresh requests' admission and stream choice, against the
// internal fakes (plan 045 C3 review).

func valuesReq(user, shedID string, apply func(context.Context, []gatecred.Value, []string, []string) error) gatecred.ValuesRequest {
	return gatecred.ValuesRequest{
		Shed: gatecred.Incarnation{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		ID:   shedID, User: user, Origin: OriginLocal, Reason: gatecred.ReasonStart, Seq: 1, Apply: apply,
		Credentials: []gatecred.Meta{{Name: "github", Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}},
	}
}

// swappingPin hands out user's stream once, then replaces it with another:
// a reconnect between the requester's check and the source's own choice of
// stream.
type swappingPin struct {
	*fakePin
	mu       sync.Mutex
	swapped  bool
	replaced *fakeStream
}

func (p *swappingPin) DeliveryStream(user string) (Stream, bool) {
	st, ok := p.fakePin.DeliveryStream(user)
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok && !p.swapped {
		p.swapped = true
		p.fakePin.mu.Lock()
		p.replaced = newFakeStream()
		p.replaced.gen = p.gen
		p.streams[user] = p.replaced
		p.fakePin.mu.Unlock()
	}
	return st, ok
}

// TestValuesRequestOnAReplacedStream (kept from version 2's P-B test): the
// requester saw one stream, which another replaced before the source chose
// its stream. Every stream is of version 3 and can carry gate credentials,
// so the request goes out on the stream that holds the user now, never on
// the one replaced, and is not ErrNoGateSource.
func TestValuesRequestOnAReplacedStream(t *testing.T) {
	fp := newFakePin()
	st := fp.connect("ada")
	pin := &swappingPin{fakePin: fp}
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.RequestValues(ctx, valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value, []string, []string) error {
			t.Error("applied")
			return nil
		}))
	}()
	var replaced *fakeStream
	deadline := time.After(5 * time.Second)
	for replaced == nil {
		pin.mu.Lock()
		replaced = pin.replaced
		pin.mu.Unlock()
		if replaced == nil {
			select {
			case <-deadline:
				t.Fatal("the stream was not replaced: the test proves nothing")
			case <-time.After(time.Millisecond):
			}
		}
	}
	o := replaced.next(t)
	if !strings.Contains(string(o.Line), `"version":3`) || !strings.Contains(string(o.Line), `"reason":"start"`) {
		t.Fatalf("offered %s", o.Line)
	}
	select {
	case o := <-st.out:
		t.Fatalf("offered on the replaced stream: %s", o.Line)
	default:
	}
	cancel()
	if err := <-done; err == nil || errors.Is(err, ErrNoGateSource) {
		t.Fatalf("err = %v, want the request's own end, not ErrNoGateSource", err)
	}
}

// TestProvisionDuringUnansweredStart: a start request waiting for its
// answer holds the user's slot only, never the shed's: a provision of the
// same shed goes out at once and is answered.
func TestProvisionDuringUnansweredStart(t *testing.T) {
	pin := newFakePin()
	st := pin.connect("ada")
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() {
		startDone <- r.RequestValues(ctx, valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value, []string, []string) error { return nil }))
	}()
	start := st.next(t)
	if sheds, users := svc.admission.inFlight("ada"); sheds != 0 || users != 1 {
		t.Fatalf("the start request holds %d sheds, %d of the user's", sheds, users)
	}
	ch := requestAsync(svc, Params{Reason: ReasonProvision, User: "ada", Shed: shed})
	prov := st.next(t)
	if prov.ID == start.ID {
		t.Fatal("the same request twice")
	}
	c, err := svc.Claim(prov.ID, owner(st, "ada"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Judge([]byte(`{"version":3,"id":"` + prov.ID + `","items":[],"problems":[]}`)); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if res := resultOf(t, ch); res.Outcome != OutcomeAccepted {
		t.Fatalf("the provision during the start: %+v", res)
	}
	cancel()
	select {
	case <-startDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the start request did not end")
	}
}

// TestValuesRequestReleasesItsSlotBeforeApply: the user's slot is given
// back once the answer is in, before Apply (a lock and a push) runs.
func TestValuesRequestReleasesItsSlotBeforeApply(t *testing.T) {
	pin := newFakePin()
	st := pin.connect("ada")
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	held := make(chan [2]int, 1)
	done := make(chan error, 1)
	go func() {
		done <- r.RequestValues(context.Background(), valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value, []string, []string) error {
			s, u := svc.admission.inFlight("ada")
			held <- [2]int{s, u}
			return nil
		}))
	}()
	o := st.next(t)
	c, err := svc.Claim(o.ID, owner(st, "ada"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Judge([]byte(`{"version":3,"id":"` + o.ID + `","items":[],"problems":[]}`)); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if h := <-held; h != [2]int{0, 0} {
		t.Fatalf("during Apply the request held %d sheds, %d of the user's", h[0], h[1])
	}
}

// TestValuesRequestsNeverStarveAProvision (C3 review rounds 2 and 3, item
// 3 and 4): a burst of start and refresh requests (a restart reporting
// every gated shed) takes at most half the user's slots, the rest waiting
// for one within their deadline: a provision made during the burst is sent
// at once and answered, and once the source answers, every request of the
// burst is sent and its values applied, each once.
func TestValuesRequestsNeverStarveAProvision(t *testing.T) {
	const burst = 12
	pin := newFakePin()
	st := pin.connect("ada")
	svc := NewService(pin, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	applied := map[string]int{}
	errs := make(chan error, burst)
	for i := 0; i < burst; i++ {
		shed := shedFor(fmt.Sprintf("box%d", i))
		r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
		q := valuesReq("ada", shed.ID, func(_ context.Context, v []gatecred.Value, _, _ []string) error {
			mu.Lock()
			defer mu.Unlock()
			if len(v) == 1 {
				applied[shed.ID]++
			}
			return nil
		})
		q.Reason = gatecred.ReasonRefresh
		go func() { errs <- r.RequestValues(ctx, q) }()
	}
	// Half the user's slots go to the burst, left unanswered for now; the
	// rest of it waits.
	var sent []Outgoing
	for i := 0; i < maxValuesPerUser(); i++ {
		sent = append(sent, st.next(t))
	}
	select {
	case o := <-st.out:
		t.Fatalf("a request beyond the cap was sent: %s", o.Line)
	case err := <-errs:
		t.Fatalf("a request of the burst ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, users := svc.admission.inFlight("ada"); users != maxValuesPerUser() {
		t.Fatalf("the user holds %d slots", users)
	}
	ch := requestAsync(svc, Params{Reason: ReasonProvision, User: "ada", Shed: shedFor("mine")})
	o := st.next(t)
	c, err := svc.Claim(o.ID, owner(st, "ada"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Judge([]byte(`{"version":3,"id":"` + o.ID + `","items":[],"problems":[]}`)); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if res := resultOf(t, ch); res.Outcome != OutcomeAccepted {
		t.Fatalf("a provision during a burst of %d refresh requests: %+v", burst, res)
	}
	// The source answers: every request of the burst goes out in turn.
	answer := func(o Outgoing) {
		t.Helper()
		c, err := svc.Claim(o.ID, owner(st, "ada"))
		if err != nil {
			t.Fatal(err)
		}
		body := `{"version":3,"id":"` + o.ID + `","items":[],"problems":[],"gate":[{"name":"github",` +
			`"value":"fixture-gate-value-0123456789","rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}]}`
		if r, err := c.Judge([]byte(body)); r != nil || err != nil {
			t.Fatal(r, err)
		}
	}
	for n := 0; n < burst; n++ {
		if n >= len(sent) {
			sent = append(sent, st.next(t))
		}
		answer(sent[n])
	}
	for i := 0; i < burst; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("a request of the burst: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d requests of the burst never ended", burst-i)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for i := 0; i < burst; i++ {
		if id := shedFor(fmt.Sprintf("box%d", i)).ID; applied[id] != 1 {
			t.Fatalf("%s: values applied %d times", id, applied[id])
		}
	}
	select {
	case o := <-st.out:
		t.Fatalf("a request too many: %s", o.Line)
	default:
	}
}

// C6 round 2, item 4: a start or refresh request is checked again at its
// final dispatch, once its user's slot is taken (ValuesRequest.Live): one
// whose shed was stopped or started again (or that a newer request
// overtook) while it waited is not sent, and holds no slot; one that turns
// stale once queued is not written (the stream asks Live before it writes)
// and ends at once, stale, not at its deadline.
func TestValuesRequestDroppedAtFinalDispatch(t *testing.T) {
	pin := newFakePin()
	st := pin.connect("ada")
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	noApply := func(context.Context, []gatecred.Value, []string, []string) error {
		t.Error("applied")
		return nil
	}

	// Stale at its final dispatch: nothing offered.
	q := valuesReq("ada", shed.ID, noApply)
	q.Live = func() bool { return false }
	if err := r.RequestValues(context.Background(), q); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
	select {
	case o := <-st.out:
		t.Fatalf("offered %s", o.Line)
	default:
	}
	if sheds, users := svc.admission.inFlight("ada"); sheds != 0 || users != 0 {
		t.Fatalf("slots held: %d sheds, %d of the user's", sheds, users)
	}

	// Stale once queued: the line is not written, and the request ends.
	var mu sync.Mutex
	live := true
	q = valuesReq("ada", shed.ID, noApply)
	q.Live = func() bool {
		mu.Lock()
		defer mu.Unlock()
		return live
	}
	done := make(chan error, 1)
	go func() { done <- r.RequestValues(context.Background(), q) }()
	o := st.next(t)
	mu.Lock()
	live = false
	mu.Unlock()
	if o.Live == nil || o.Live() {
		t.Fatal("the queued line is still to be written")
	}
	select {
	case err := <-done:
		if !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v, want ErrStale", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dropped request waited for its deadline")
	}
	if sheds, users := svc.admission.inFlight("ada"); sheds != 0 || users != 0 {
		t.Fatalf("slots held: %d sheds, %d of the user's", sheds, users)
	}
}

// ---- start and refresh from the hosted source (plan 048 H5) ----

// stubHosted is the account service as the hosted source reaches it: it
// records each request and replies as reply says (blocking until its
// context ends when reply is nil).
type stubHosted struct {
	mu    sync.Mutex
	reqs  []*Request
	reply func(ctx context.Context, req *Request) (HostedStatus, []byte)
	// in, when set, is told when a call is in.
	in chan struct{}
}

func (h *stubHosted) Deliver(ctx context.Context, line []byte) (HostedStatus, []byte) {
	req, refusal := ParseRequest(line)
	h.mu.Lock()
	h.reqs = append(h.reqs, req)
	reply, in := h.reply, h.in
	h.mu.Unlock()
	if refusal != nil {
		return HostedRefused, nil
	}
	if in != nil {
		in <- struct{}{}
	}
	if reply == nil {
		<-ctx.Done()
		return HostedOffline, nil
	}
	return reply(ctx, req)
}

func (*stubHosted) NotDelivering() bool { return false }

func (h *stubHosted) requests() []*Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.reqs)
}

// hostedRules are the rules the shed has for each of its two credentials.
var hostedRules = map[string]policy.CredentialRule{
	"github": {Host: "api.example.test", Header: "Authorization", Scheme: "bearer"},
	"model":  {Host: "api.model.example.test", Header: "x-api-key", Scheme: "raw"},
}

const hostedValue = "fixture-hosted-gate-value-0123456789"

// gateMember is a gate member of the named credentials, each with the
// shed's rules and a value of its own ("other:<name>" binds it to another
// host).
func gateMember(names ...string) string {
	parts := []string{}
	for _, n := range names {
		other := strings.HasPrefix(n, "other:")
		n = strings.TrimPrefix(n, "other:")
		r := hostedRules[n]
		if other {
			r.Host = "elsewhere.example.test"
		}
		parts = append(parts, fmt.Sprintf(`{"name":%q,"value":%q,"rules":[{"host":%q,"header":%q,"scheme":%q}]}`, n, hostedValue+"-"+n, r.Host, r.Header, r.Scheme))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// hostedAnswer answers req with an item (dropped as it is judged) and,
// when gate is not "", that gate member.
func hostedAnswer(gate string) func(context.Context, *Request) (HostedStatus, []byte) {
	return func(_ context.Context, req *Request) (HostedStatus, []byte) {
		b := `{"version":3,"id":"` + req.ID + `","items":[{"name":"e","provider":"api-keys","kind":"env","variable":"E","value":"item-sentinel","fingerprint":"f"}],"problems":[]`
		if gate != "" {
			b += `,"gate":` + gate
		}
		return HostedAnswer, []byte(b + "}")
	}
}

// hostedFixture is a service whose directory users the stub answers.
func hostedFixture(t *testing.T, h *stubHosted, timeout time.Duration) (*Service, *ValuesRequester, RequestShed) {
	t.Helper()
	svc := NewService(newFakePin(), timeout)
	svc.SetOrigin(func(string) string { return OriginDirectory })
	svc.SetHosted(h)
	shed := shedFor("box")
	return svc, NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil }), shed
}

// applied is one Apply call.
type applied struct {
	values          []gatecred.Value
	absent, changed []string
}

// hostedValuesReq is ada's values request for the shed's github and model,
// recording each Apply into got.
func hostedValuesReq(shedID, reason string, got *[]applied) gatecred.ValuesRequest {
	q := valuesReq("ada", shedID, func(_ context.Context, v []gatecred.Value, absent, changed []string) error {
		*got = append(*got, applied{values: slices.Clone(v), absent: absent, changed: changed})
		return nil
	})
	q.Origin, q.Reason = OriginDirectory, reason
	q.Credentials = []gatecred.Meta{
		{Name: "github", Rules: []policy.CredentialRule{hostedRules["github"]}},
		{Name: "model", Rules: []policy.CredentialRule{hostedRules["model"]}},
	}
	return q
}

func valueNames(vs []gatecred.Value) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Name)
	}
	return out
}

func noSlots(t *testing.T, svc *Service) {
	t.Helper()
	if sheds, users := svc.admission.inFlight("ada"); sheds != 0 || users != 0 {
		t.Fatalf("slots held: %d sheds, %d of the user's", sheds, users)
	}
}

// TestHostedValuesRequest: a start or refresh request of a directory user
// goes to the account service in version 3, with its reason and its shed;
// the answer's gate member replaces the values (an item in it is dropped
// unread), and the user's slot is given back.
func TestHostedValuesRequest(t *testing.T) {
	for _, reason := range []string{gatecred.ReasonStart, gatecred.ReasonRefresh} {
		t.Run(reason, func(t *testing.T) {
			h := &stubHosted{reply: hostedAnswer(gateMember("github", "model"))}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			if err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, reason, &got)); err != nil {
				t.Fatal(err)
			}
			reqs := h.requests()
			if len(reqs) != 1 || reqs[0].Version != Version || string(reqs[0].Reason) != reason || reqs[0].Shed.ID != shed.ID || reqs[0].User != "ada" {
				t.Fatalf("requests %+v", reqs)
			}
			if len(got) != 1 || !slices.Equal(valueNames(got[0].values), []string{"github", "model"}) ||
				string(got[0].values[0].Value) != hostedValue+"-github" || got[0].absent != nil || got[0].changed != nil {
				t.Fatalf("applied %+v", got)
			}
			noSlots(t, svc)
		})
	}
}

// TestHostedValuesAbsentAndChanged (P-e, D4): a name the answer lacks is
// handed to Apply as absent, one it binds to other rules as changed, and
// neither gets a value.
func TestHostedValuesAbsentAndChanged(t *testing.T) {
	for _, c := range []struct {
		name                    string
		gate                    string
		values, absent, changed []string
	}{
		{"model absent", gateMember("github"), []string{"github"}, []string{"model"}, nil},
		{"github bound otherwise", gateMember("other:github", "model"), []string{"model"}, nil, []string{"github"}},
		{"both", gateMember("other:github"), nil, []string{"model"}, []string{"github"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &stubHosted{reply: hostedAnswer(c.gate)}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			if err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got)); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !slices.Equal(valueNames(got[0].values), c.values) || !slices.Equal(got[0].absent, c.absent) || !slices.Equal(got[0].changed, c.changed) {
				t.Fatalf("%s: applied %+v, want values %v absent %v changed %v", c.gate, got, c.values, c.absent, c.changed)
			}
			noSlots(t, svc)
		})
	}
}

// TestHostedValuesNothingForThisPerson (A3): not applicable (the client's
// class for 404 NO_SOURCE, 403 INSUFFICIENT_SCOPE, invalid_scope and its
// memory) and a 200 with "gate": [] are answers with nothing in them: every
// value is removed, each name absent.
func TestHostedValuesNothingForThisPerson(t *testing.T) {
	for name, reply := range map[string]func(context.Context, *Request) (HostedStatus, []byte){
		"not applicable": func(context.Context, *Request) (HostedStatus, []byte) { return HostedNotApplicable, nil },
		"gate []":        hostedAnswer("[]"),
	} {
		t.Run(name, func(t *testing.T) {
			h := &stubHosted{reply: reply}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			if err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got)); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || len(got[0].values) != 0 || !slices.Equal(got[0].absent, []string{"github", "model"}) || got[0].changed != nil {
				t.Fatalf("applied %+v, want every value removed", got)
			}
			noSlots(t, svc)
		})
	}
}

// TestHostedValuesNoAnswerKeeps (Z3, §3.2.7): a 200 without a gate member,
// a 503 or 429 (offline), a service that cannot be reached, a refused
// server (SERVER_DISABLED) and a timeout are no answer: an error that is
// not stale (the manager marks the request failed and keeps the values),
// and nothing is applied.
func TestHostedValuesNoAnswerKeeps(t *testing.T) {
	status := func(st HostedStatus) func(context.Context, *Request) (HostedStatus, []byte) {
		return func(context.Context, *Request) (HostedStatus, []byte) { return st, nil }
	}
	for name, reply := range map[string]func(context.Context, *Request) (HostedStatus, []byte){
		"200 without gate": hostedAnswer(""),
		"offline":          status(HostedOffline),
		"refused":          status(HostedRefused),
		"timeout":          status(HostedTimeout),
		"answer refused": func(_ context.Context, req *Request) (HostedStatus, []byte) {
			return HostedAnswer, []byte(`{"version":3}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := &stubHosted{reply: reply}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got))
			if err == nil || errors.Is(err, gatecred.ErrStale) || errors.Is(err, ErrNoGateSource) {
				t.Fatalf("err = %v, want no answer", err)
			}
			if name == "200 without gate" && !errors.Is(err, errNoGateMember) {
				t.Fatalf("err = %v, want errNoGateMember", err)
			}
			if len(got) != 0 {
				t.Fatalf("applied %+v", got)
			}
			if len(h.requests()) != 1 {
				t.Fatalf("%d calls", len(h.requests()))
			}
			noSlots(t, svc)
		})
	}
	t.Run("no account service yet", func(t *testing.T) {
		svc := NewService(newFakePin(), time.Minute)
		svc.SetOrigin(func(string) string { return OriginDirectory })
		shed := shedFor("box")
		r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
		var got []applied
		if err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonStart, &got)); err == nil || errors.Is(err, gatecred.ErrStale) || len(got) != 0 {
			t.Fatalf("err = %v, applied %+v", err, got)
		}
		noSlots(t, svc)
	})
}

// TestHostedValuesEndedIsStale (A14): a stop or delete of the shed
// (EndShed) and the server's shutdown (Close) end a call in flight: the
// request is stale, never a failure, and nothing is applied; the slot is
// given back. Another shed's end does not touch it.
func TestHostedValuesEndedIsStale(t *testing.T) {
	for _, end := range []string{"stop", "delete", "close"} {
		t.Run(end, func(t *testing.T) {
			h := &stubHosted{in: make(chan struct{}, 1)}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			done := make(chan error, 1)
			go func() {
				done <- r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got))
			}()
			<-h.in
			svc.EndShed("other", "idother")
			select {
			case err := <-done:
				t.Fatalf("another shed's end ended it: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			switch end {
			case "close":
				svc.Close()
			default: // a stop and a delete both end the shed's requests
				svc.EndShed(shed.Name, shed.ID)
			}
			select {
			case err := <-done:
				if !errors.Is(err, gatecred.ErrStale) {
					t.Fatalf("err = %v, want ErrStale", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the call was not ended")
			}
			if len(got) != 0 {
				t.Fatalf("applied %+v", got)
			}
			noSlots(t, svc)
		})
	}
	t.Run("closed before", func(t *testing.T) {
		h := &stubHosted{reply: hostedAnswer(gateMember("github"))}
		svc, r, shed := hostedFixture(t, h, time.Minute)
		svc.Close()
		var got []applied
		if err := r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got)); !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v, want ErrStale", err)
		}
		if len(h.requests()) != 0 || len(got) != 0 {
			t.Fatalf("%d calls, applied %+v", len(h.requests()), got)
		}
		noSlots(t, svc)
	})
}

// TestHostedValuesStaleBeforeTheCallAndApply: a request that is no longer
// live at its final dispatch is not sent; one that turns stale while its
// call is out (its shed stopped and started again, a newer request made)
// is not applied, whatever the answer: an accepted one or nothing for
// this person.
func TestHostedValuesStaleBeforeTheCallAndApply(t *testing.T) {
	t.Run("before the call", func(t *testing.T) {
		h := &stubHosted{reply: hostedAnswer(gateMember("github"))}
		svc, r, shed := hostedFixture(t, h, time.Minute)
		var got []applied
		q := hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got)
		q.Live = func() bool { return false }
		if err := r.RequestValues(context.Background(), q); !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v, want ErrStale", err)
		}
		if len(h.requests()) != 0 || len(got) != 0 {
			t.Fatalf("%d calls, applied %+v", len(h.requests()), got)
		}
		noSlots(t, svc)
	})
	for name, reply := range map[string]func(context.Context, *Request) (HostedStatus, []byte){
		"accepted":       hostedAnswer(gateMember("github")),
		"not applicable": func(context.Context, *Request) (HostedStatus, []byte) { return HostedNotApplicable, nil },
	} {
		t.Run("before apply, "+name, func(t *testing.T) {
			var mu sync.Mutex
			live := true
			h := &stubHosted{reply: func(ctx context.Context, req *Request) (HostedStatus, []byte) {
				mu.Lock()
				live = false
				mu.Unlock()
				return reply(ctx, req)
			}}
			svc, r, shed := hostedFixture(t, h, time.Minute)
			var got []applied
			q := hostedValuesReq(shed.ID, gatecred.ReasonRefresh, &got)
			q.Live = func() bool {
				mu.Lock()
				defer mu.Unlock()
				return live
			}
			if err := r.RequestValues(context.Background(), q); !errors.Is(err, gatecred.ErrStale) {
				t.Fatalf("err = %v, want ErrStale", err)
			}
			if len(h.requests()) != 1 || len(got) != 0 {
				t.Fatalf("%d calls, applied %+v", len(h.requests()), got)
			}
			noSlots(t, svc)
		})
	}
}

// TestHostedValuesSlotReleasedWhileWaiting: a request that waits for a
// slot (the user's start and refresh slots all taken) and is ended by its
// shed's stop meanwhile is stale and holds no slot.
func TestHostedValuesSlotReleasedWhileWaiting(t *testing.T) {
	h := &stubHosted{reply: hostedAnswer(gateMember("github"))}
	svc, r, shed := hostedFixture(t, h, time.Minute)
	var releases []func()
	for range maxValuesPerUser() {
		rel, _, err := svc.admission.takeValues("ada")
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	var got []applied
	done := make(chan error, 1)
	go func() {
		done <- r.RequestValues(context.Background(), hostedValuesReq(shed.ID, gatecred.ReasonStart, &got))
	}()
	// The request watches its shed's end (inflight) before it waits for a
	// slot: once it is registered, the stop reaches it.
	key := shedKey(shed.Name, shed.ID)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		svc.inflight.mu.Lock()
		n := len(svc.inflight.byShed[key])
		svc.inflight.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the request never registered in flight")
		}
	}
	svc.EndShed(shed.Name, shed.ID)
	select {
	case err := <-done:
		if !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v, want ErrStale", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting request was not ended")
	}
	for _, rel := range releases {
		rel()
	}
	if len(h.requests()) != 0 || len(got) != 0 {
		t.Fatalf("%d calls, applied %+v", len(h.requests()), got)
	}
	noSlots(t, svc)
}
