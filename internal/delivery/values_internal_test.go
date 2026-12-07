package delivery

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// The start and refresh requests' admission and stream choice, against the
// internal fakes (plan 045 C3 review).

// swappingPin hands out user's version 3 stream once, then replaces it
// with a version 2 stream: a reconnect between the requester's check and
// the source's own choice of stream.
type swappingPin struct {
	*fakePin
	mu      sync.Mutex
	swapped bool
	v2      *fakeStream
}

func (p *swappingPin) DeliveryStream(user string) (Stream, bool) {
	st, ok := p.fakePin.DeliveryStream(user)
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok && !p.swapped {
		p.swapped = true
		p.fakePin.mu.Lock()
		p.v2 = newFakeStream()
		p.v2.gen = p.gen
		p.streams[user] = p.v2
		p.fakePin.mu.Unlock()
	}
	return st, ok
}

func valuesReq(user, shedID string, apply func(context.Context, []gatecred.Value) error) gatecred.ValuesRequest {
	return gatecred.ValuesRequest{
		Shed: gatecred.Incarnation{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		ID:   shedID, User: user, Origin: OriginLocal, Reason: gatecred.ReasonStart, Seq: 1, Apply: apply,
		Credentials: []gatecred.Meta{{Name: "github", Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}},
	}
}

// TestValuesRequestNotSentOnAReplacedV2Stream (P-B): the requester saw a
// version 3 stream, which a version 2 one replaced before the source chose
// its stream: nothing is offered on it, nothing enters the table, and the
// request ends ErrNoGateSource.
func TestValuesRequestNotSentOnAReplacedV2Stream(t *testing.T) {
	fp := newFakePin()
	st := fp.connect("ada")
	st.version = VersionGate
	pin := &swappingPin{fakePin: fp}
	// A short wait: without the check, the request offered on the version
	// 2 stream fails this test at its deadline, not a minute later.
	svc := NewService(pin, time.Second)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	err := r.RequestValues(context.Background(), valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value) error {
		t.Error("applied")
		return nil
	}))
	if !errors.Is(err, ErrNoGateSource) {
		t.Fatalf("err = %v, want ErrNoGateSource", err)
	}
	if pin.v2 == nil {
		t.Fatal("the stream was not replaced: the test proves nothing")
	}
	for _, s := range []*fakeStream{st, pin.v2} {
		select {
		case o := <-s.out:
			t.Fatalf("offered %s", o.Line)
		default:
		}
	}
	svc.table.mu.Lock()
	n := len(svc.table.entries)
	svc.table.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d entries in the table", n)
	}
	if sheds, users := svc.admission.inFlight("ada"); sheds != 0 || users != 0 {
		t.Fatalf("slots held: %d sheds, %d of the user's", sheds, users)
	}
}

// TestProvisionDuringUnansweredStart: a start request waiting for its
// answer holds the user's slot only, never the shed's: a provision of the
// same shed goes out at once and is answered.
func TestProvisionDuringUnansweredStart(t *testing.T) {
	pin := newFakePin()
	st := pin.connect("ada")
	st.version = VersionGate
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() {
		startDone <- r.RequestValues(ctx, valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value) error { return nil }))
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
	st.version = VersionGate
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	held := make(chan [2]int, 1)
	done := make(chan error, 1)
	go func() {
		done <- r.RequestValues(context.Background(), valuesReq("ada", shed.ID, func(context.Context, []gatecred.Value) error {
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
	st.version = VersionGate
	svc := NewService(pin, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	applied := map[string]int{}
	errs := make(chan error, burst)
	for i := 0; i < burst; i++ {
		shed := shedFor(fmt.Sprintf("box%d", i))
		r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
		q := valuesReq("ada", shed.ID, func(_ context.Context, v []gatecred.Value) error {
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
	st.version = VersionGate
	svc := NewService(pin, time.Minute)
	shed := shedFor("box")
	r := NewValuesRequester(svc, func(string) (RequestShed, error) { return shed, nil })
	noApply := func(context.Context, []gatecred.Value) error {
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
