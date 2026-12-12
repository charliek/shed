package refsource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// The reference source's transport (C3 review, item 5, kept from the
// version 2 tests when version 2 went): no redirect is followed or read,
// only the contract's codes and rules are reported, a stream without a
// valid stream id is closed, and a response net/http cannot read is
// reported without the server's bytes.

// TestNoRedirects: a 3xx to the stream or to an answer is an error; the
// place it points to is never asked, and its Location, malformed or not,
// is never read into an error or an event.
func TestNoRedirects(t *testing.T) {
	const peer = "PEER-SUPPLIED-LOCATION"
	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer elsewhere.Close()
	for _, loc := range []struct{ name, url string }{
		{"well formed", elsewhere.URL + "/" + peer},
		{"malformed", "http://[::1" + peer + "%zz"},
	} {
		redirect := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", loc.url)
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte(`{"error":{"code":"` + peer + `"}}`))
		}
		t.Run("stream "+loc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(redirect))
			defer srv.Close()
			var ev events
			s := newSource(t, srv, Config{Silent: true}, &ev)
			var refused *RefusedError
			if err := runStream(t, s); !errors.As(err, &refused) || refused.Status != http.StatusFound || refused.Code != "" {
				t.Fatalf("RunStream = %v", err)
			}
			if r := ev.of("refused"); len(r) != 1 || r[0].Error != errRedirect || r[0].Code != "" {
				t.Fatalf("refused events %+v", r)
			}
			ev.noneHolds(t, peer)
		})
		t.Run("answer "+loc.name, func(t *testing.T) {
			f := &fakeServer{tr: transcript(t, "request-event"), scale: 10 * time.Microsecond, hold: true, release: make(chan struct{}), answered: map[string]bool{}}
			posted := make(chan struct{}, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					redirect(w, r)
					posted <- struct{}{}
					return
				}
				f.ServeHTTP(w, r)
			}))
			defer srv.Close()
			var ev events
			s := newSource(t, srv, Config{}, &ev)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.RunStream(ctx) }()
			select {
			case <-posted:
			case err := <-done:
				t.Fatalf("the stream ended before the answer: %v", err)
			case <-time.After(5 * time.Second):
				cancel()
				f.end()
				t.Fatal("no answer posted in 5 s")
			}
			f.end()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if a := ev.of("answer"); len(a) != 1 || a[0].Status != http.StatusFound || a[0].Error != errRedirect || a[0].Code != "" {
				t.Fatalf("answer events %+v", a)
			}
			ev.noneHolds(t, peer)
		})
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect was followed %d times", n)
	}
}

// noneHolds fails when an event holds text.
func (e *events) noneHolds(t *testing.T, text string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), text) {
			t.Fatalf("an event holds the server's text: %s", b)
		}
	}
}

// TestStreamIDValidated: a stream whose X-Shed-Delivery-Stream is not a
// stream id is closed as refused, with a fixed error, and no event names
// it.
func TestStreamIDValidated(t *testing.T) {
	const peer = "PEER SUPPLIED TEXT not-an-id SENTINEL"
	for _, id := range []string{peer, "", "A1B2C3D4E5F60718293A4B5C6D7E8F90", "a1b2c3d4e5f60718293a4b5c6d7e8f9"} {
		t.Run(id, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set(delivery.HeaderStream, id)
				// A version 3 stream in every other way: the stream id
				// alone closes it.
				w.Header().Set(delivery.HeaderVersion, "3")
				w.WriteHeader(200)
				_, _ = w.Write([]byte("event: request\ndata: {}\n\n"))
			}))
			defer srv.Close()
			var ev events
			s := newSource(t, srv, Config{Silent: true}, &ev)
			if err := runStream(t, s); !errors.Is(err, errBadStream) {
				t.Fatalf("RunStream = %v", err)
			}
			if r := ev.of("refused"); len(r) != 1 || r[0].Error != errBadStream.Error() || r[0].Stream != "" {
				t.Fatalf("refused events %+v", r)
			}
			if n := len(ev.of("stream")) + len(ev.of("end")) + len(ev.of("request")); n != 0 {
				t.Fatalf("%d stream, end or request events", n)
			}
			if id != "" {
				ev.noneHolds(t, id)
			}
		})
	}
}

// TestOnlyKnownCodesReported: a code or rule the contract does not name is
// reported as unknown, never as the server wrote it.
func TestOnlyKnownCodesReported(t *testing.T) {
	for _, c := range []struct {
		code, rule, wantCode, wantRule string
	}{
		{"answer_refused", "gate_value_in_item", "answer_refused", "gate_value_in_item"},
		{"answer_refused", "not_json", "answer_refused", "not_json"},
		{"already_answered", "", "already_answered", ""},
		{"ghp_FixtureTokenNotACredential0001", "sk-fixture-rule", unknownText, unknownText},
		{"answer_refused", "Bearer x", "answer_refused", unknownText},
		{config.ErrDeliveryVersionUnsupported, "", config.ErrDeliveryVersionUnsupported, ""},
		{config.ErrDeliveryVersionUnsupported + "_x", "", unknownText, ""},
	} {
		t.Run(c.code+" "+c.rule, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeErr(w, 422, c.code, c.rule)
			}))
			defer srv.Close()
			resp, err := http.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			code, rule := errorCode(resp.Body)
			_ = resp.Body.Close()
			if code != c.wantCode || rule != c.wantRule {
				t.Errorf("%q %q reported as %q %q", c.code, c.rule, code, rule)
			}
		})
	}
	t.Run("the stream's refusal", func(t *testing.T) {
		fake, srv := newFake(t, transcript(t, "request-event"), false)
		fake.refuse = func(w http.ResponseWriter) bool {
			writeErr(w, 403, "SOURCE_NOT_BOUND_ghp_leak", "")
			return true
		}
		var ev events
		s := newSource(t, srv, Config{Silent: true}, &ev)
		_ = runStream(t, s)
		if r := ev.of("refused"); len(r) != 1 || r[0].Code != unknownText {
			t.Fatalf("refused events %+v", r)
		}
	})
	// A server refusing the stream for its version (426): the code is the
	// contract's, so it is reported as written, and RunStream returns it.
	t.Run("the stream refused for its version", func(t *testing.T) {
		fake, srv := newFake(t, transcript(t, "refused-no-header"), false)
		var ev events
		s := newSource(t, srv, Config{Silent: true}, &ev)
		var refused *RefusedError
		if err := runStream(t, s); !errors.As(err, &refused) || refused.Status != http.StatusUpgradeRequired ||
			refused.Code != config.ErrDeliveryVersionUnsupported {
			t.Fatalf("RunStream = %v", err)
		}
		if r := ev.of("refused"); len(r) != 1 || r[0].Status != http.StatusUpgradeRequired || r[0].Code != config.ErrDeliveryVersionUnsupported {
			t.Fatalf("refused events %+v", r)
		}
		if n := len(ev.of("stream")) + len(ev.of("request")) + len(fake.received()); n != 0 {
			t.Fatalf("%d stream or request events or answers on a refused stream", n)
		}
	})
}

// TestTransportErrorsCarryNoPeerText (C3 review round 3, item 5): a
// response net/http cannot read (a malformed status line, one with no
// space, a bare header line) is reported and returned as a fixed text,
// never with the server's bytes that net/http quotes, on the stream and on
// an answer.
func TestTransportErrorsCarryNoPeerText(t *testing.T) {
	const peer = "PEER-SENTINEL-TEXT-0001"
	replies := map[string]string{
		"status line": "HTTP/1.1 " + peer + " OK\r\n\r\n",
		"no space":    "HTTP/1.1" + peer + "\r\n\r\n",
		"header line": "HTTP/1.1 200 OK\r\n" + peer + "\r\n\r\n",
	}
	raw := func(w http.ResponseWriter, reply string) {
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = buf.WriteString(reply)
		_ = buf.Flush()
	}
	for name, reply := range replies {
		t.Run("stream "+name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { raw(w, reply) }))
			defer srv.Close()
			var ev events
			s := newSource(t, srv, Config{Silent: true}, &ev)
			err := runStream(t, s)
			if err == nil || !strings.HasPrefix(err.Error(), errTransport) || strings.Contains(err.Error(), peer) {
				t.Fatalf("RunStream = %v", err)
			}
			if r := ev.of("refused"); len(r) != 1 || !strings.HasPrefix(r[0].Error, errTransport) {
				t.Fatalf("refused events %+v", r)
			}
			ev.noneHolds(t, peer)
		})
		t.Run("answer "+name, func(t *testing.T) {
			f := &fakeServer{tr: transcript(t, "request-event"), scale: 10 * time.Microsecond, hold: true, release: make(chan struct{}), answered: map[string]bool{}}
			posted := make(chan struct{}, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					raw(w, reply)
					posted <- struct{}{}
					return
				}
				f.ServeHTTP(w, r)
			}))
			defer srv.Close()
			var ev events
			s := newSource(t, srv, Config{}, &ev)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.RunStream(ctx) }()
			select {
			case <-posted:
			case err := <-done:
				t.Fatalf("the stream ended before the answer: %v", err)
			case <-time.After(5 * time.Second):
				cancel()
				f.end()
				t.Fatal("no answer posted in 5 s")
			}
			f.end()
			<-done
			if a := ev.of("answer"); len(a) != 1 || a[0].Error != errTransport {
				t.Fatalf("answer events %+v", a)
			}
			ev.noneHolds(t, peer)
		})
	}
	t.Run("a deadline keeps its class", func(t *testing.T) {
		err := transportError(context.DeadlineExceeded)
		if !errors.Is(err, context.DeadlineExceeded) || err.Error() != errTransport+" (deadline)" {
			t.Fatalf("%v", err)
		}
	})
}
