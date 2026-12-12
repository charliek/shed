package api

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/authtoken"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/refsource"
	"github.com/charliek/shed/internal/gatecred"
)

// The wire of a stream opened with X-Shed-Delivery-Versions: 2,3 (what a
// v0.15 or v0.16 desktop sends) is the same before and after version 2 was
// deleted (plan 048, A20, B14): testdata/delivery-stream-2-3.golden was
// taken at plan 048's first pull request (before the deletion) and this
// test holds today's server to it. The 200's headers are compared exactly
// (the Date header aside, and the stream's random id, checked for its
// shape and written as <stream>); each event is compared byte for byte
// after its request's random id and its clock deadline are written as <id>
// and <deadline> (both checked for their shape first). The answer route's
// status and headers for each request are held too.
//
//	UPDATE_GOLDEN=1 go test ./internal/api/ -run TestDeliveryStreamGolden
//
// rewrites the golden; it must only ever be rewritten by a reviewed change
// that means to change a v0.15 desktop's wire.

const streamGolden = "testdata/delivery-stream-2-3.golden"

// deadlineRe is a request deadline as the contract writes it.
var deadlineRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// goldenHeaders writes h's headers, one line each, sorted, with Date left
// out and the stream id written as <stream>.
func goldenHeaders(t *testing.T, b *strings.Builder, h http.Header) {
	t.Helper()
	var keys []string
	for k := range h {
		if k != "Date" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h.Values(k) {
			if k == delivery.HeaderStream {
				if !delivery.ValidID(v) {
					t.Fatalf("stream id %q", v)
				}
				v = "<stream>"
			}
			fmt.Fprintf(b, "header %s: %s\n", k, v)
		}
	}
}

// readEvent reads one whole event (its lines up to the blank line that
// ends it) and returns it raw, and its request.
func readEvent(t *testing.T, r *bufio.Reader) (string, *delivery.Request) {
	t.Helper()
	var raw strings.Builder
	var req *delivery.Request
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("the stream ended inside an event: %v", err)
		}
		raw.WriteString(line)
		if data, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), "data: "); ok {
			parsed, refusal := delivery.ParseRequest([]byte(data))
			if refusal != nil {
				t.Fatalf("request on the stream: %v", refusal)
			}
			req = parsed
		}
		if line == "\n" {
			if req == nil {
				t.Fatalf("an event with no request: %q", raw.String())
			}
			return raw.String(), req
		}
	}
}

// normalised is an event with its request's id and deadline written as
// <id> and <deadline>, each replaced exactly once.
func normalised(t *testing.T, raw string, req *delivery.Request) string {
	t.Helper()
	if !delivery.ValidID(req.ID) || !deadlineRe.MatchString(req.Deadline) {
		t.Fatalf("request id %q, deadline %q", req.ID, req.Deadline)
	}
	for _, r := range []struct{ from, to string }{
		{`"id":"` + req.ID + `"`, `"id":"<id>"`},
		{`"deadline":"` + req.Deadline + `"`, `"deadline":"<deadline>"`},
	} {
		if strings.Count(raw, r.from) != 1 {
			t.Fatalf("%s is not in the event once: %q", r.from, raw)
		}
		raw = strings.Replace(raw, r.from, r.to, 1)
	}
	return raw
}

// TestDeliveryStreamGolden: a stream opened with 2,3 carries a create, a
// provision and a refresh request, each answered with an empty version 3
// answer; the transcript is the golden's.
func TestDeliveryStreamGolden(t *testing.T) {
	saved := deliveryKeepaliveInterval
	deliveryKeepaliveInterval = time.Hour // no keepalive inside the transcript
	t.Cleanup(func() { deliveryKeepaliveInterval = saved })

	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	machine := refsource.NewMachineID()
	resp := openRawStream(t, h, alice, machine, []string{"2,3"})
	defer func() { _ = resp.Body.Close() }()
	stream := resp.Header.Get(delivery.HeaderStream)
	body := bufio.NewReader(resp.Body)

	var b strings.Builder
	fmt.Fprintf(&b, "status %d\n", resp.StatusCode)
	goldenHeaders(t, &b, resp.Header)

	answer := func(name string, req *delivery.Request) {
		t.Helper()
		post := fmt.Sprintf(`{"version":%d,"id":%q,"items":[],"problems":[],"gate":[]}`, req.Version, req.ID)
		hreq, _ := http.NewRequest(http.MethodPost, h.srv.URL+delivery.AnswerPathPrefix+req.ID, strings.NewReader(post))
		hreq.Header.Set("Content-Type", "application/json")
		hreq.Header.Set(HeaderMachineID, machine)
		hreq.Header.Set(HeaderMachineName, "ada-laptop")
		hreq.Header.Set(delivery.HeaderStream, stream)
		ar, err := alice.Do(hreq)
		if err != nil {
			t.Fatalf("answering %s: %v", name, err)
		}
		_ = ar.Body.Close()
		fmt.Fprintf(&b, "answer %s: status %d\n", name, ar.StatusCode)
		goldenHeaders(t, &b, ar.Header)
	}

	for _, reason := range []delivery.Reason{delivery.ReasonCreate, delivery.ReasonProvision} {
		p := aliceShed("widgets")
		p.Reason = reason
		p.Gated = true
		ch := h.ask(p)
		raw, req := readEvent(t, body)
		fmt.Fprintf(&b, "event %s:\n%s", reason, normalised(t, raw, req))
		answer(string(reason), req)
		if res := waitResult(t, ch); res.Outcome != delivery.OutcomeAccepted {
			t.Fatalf("%s: result %+v", reason, res)
		}
	}

	shed := aliceShed("widgets").Shed
	applied := make(chan struct{}, 1)
	values := delivery.NewValuesRequester(h.s.delivery, func(string) (delivery.RequestShed, error) { return shed, nil })
	done := make(chan error, 1)
	go func() {
		done <- values.RequestValues(context.Background(), gatecred.ValuesRequest{
			Shed: gatecred.Incarnation{Name: shed.Name}, ID: shed.ID, User: "alice", Origin: delivery.OriginLocal,
			Reason: gatecred.ReasonRefresh,
			Apply: func(context.Context, []gatecred.Value, []string, []string) error {
				applied <- struct{}{}
				return nil
			},
		})
	}()
	raw, req := readEvent(t, body)
	fmt.Fprintf(&b, "event refresh:\n%s", normalised(t, raw, req))
	answer("refresh", req)
	if err := <-done; err != nil {
		t.Fatalf("refresh: %v", err)
	}
	select {
	case <-applied:
	default:
		t.Fatal("the refresh answer was not applied")
	}

	got := b.String()
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(streamGolden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(streamGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(streamGolden)
	if err != nil {
		t.Fatalf("read %s: %v", streamGolden, err)
	}
	if got != string(want) {
		t.Fatalf("a 2,3 stream's wire changed:\n have:\n%s\n want:\n%s", got, want)
	}
}
