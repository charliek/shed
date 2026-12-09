package refsource

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
)

// The reference source on a version 2 stream (C3 review rounds 1 and 2,
// item 4): every item and every problem holding a gate value, in any place
// and any of the forms the server's leftover rule knows, is held back;
// canned input it cannot read for certain is not sent at all. And its
// transport (item 5): no redirect is followed or read, only the contract's
// codes and rules are reported, and a stream without a valid stream id is
// closed.

const (
	leakV = "Fixture+Value/Not=A-Credential_07~~~"
	lowV  = "fixture-lowercase-value-07"
)

// leakGate is the canned gate member: leakV and lowV.
const leakGate = `[{"name":"leak","value":"` + leakV + `","rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]},` +
	`{"name":"low","value":"` + lowV + `","rules":[{"host":"api.example.test","header":"X-Key","scheme":"raw"}]}]`

func cannedItem(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func fileWith(name, path string, content []byte, extra map[string]any) string {
	m := map[string]any{"name": name, "provider": "files", "kind": "file", "stage": 1, "base": "home", "path": path,
		"mode": "0600", "content": base64.StdEncoding.EncodeToString(content), "fingerprint": "fp-" + name}
	for k, v := range extra {
		m[k] = v
	}
	return cannedItem(m)
}

func v2Request() *delivery.Request {
	return &delivery.Request{Version: delivery.Version, ID: "0123456789abcdef0123456789abcdef", Reason: delivery.ReasonCreate,
		Deadline: "2026-11-23T10:00:30Z", User: "ada",
		Shed: delivery.RequestShed{Name: "widgets", ID: "q6c3g4ymb5m2dkxwe7kyz5hhzu", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/widgets"}}
}

// downgrade is the source's answer to a version 2 request on a version 2
// stream, from the canned file raw.
func downgrade(t *testing.T, raw string) ([]byte, error) {
	t.Helper()
	canned, err := ParseCanned([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{cfg: Config{Canned: canned}}
	return s.answerBody(v2Request(), delivery.Version)
}

// TestDowngradeHoldsBackEveryPlaceAndForm: on a version 2 stream an item
// or a problem holding a gate value, in any place or form, or a file whose
// content the server would not decode, is held back, with a fixed
// missing_input problem naming its provider only when that holds no value;
// the clean item and problem go out.
func TestDowngradeHoldsBackEveryPlaceAndForm(t *testing.T) {
	bs := string(rune(92))
	leak := []byte(leakV)
	hexLeak := hex.EncodeToString(leak)
	cleanItem := fileWith("clean", ".config/clean", []byte("nothing here\n"), nil)
	cleanProblem := cannedItem(map[string]any{"provider": "ssh", "code": "signed_out", "message": "clean"})
	cases := []struct {
		name, item, problem, provider string
	}{
		{name: "content raw", item: fileWith("raw", ".config/raw", []byte("t: "+leakV+"\n"), nil), provider: "files"},
		{name: "content base64 inside", item: fileWith("b64", ".config/b64", []byte("t: "+base64.StdEncoding.EncodeToString(append(append([]byte("x"), leak...), '!', '!'))+"\n"), nil), provider: "files"},
		{name: "content hex upper", item: fileWith("hexu", ".config/hexu", []byte(strings.ToUpper(hexLeak)), nil), provider: "files"},
		{name: "content percent", item: fileWith("pct", ".config/pct", []byte("%46ixture%2BValue%2FNot%3DA-Credential_07~~~"), nil), provider: "files"},
		{name: "content json escape", item: fileWith("json", ".config/json", []byte(`{"t":"`+bs+"u0046ixture+Value"+bs+`/Not=A-Credential_07~~~"}`), nil), provider: "files"},
		{name: "env base64url", item: cannedItem(map[string]any{"name": "env", "provider": "api-keys", "kind": "env", "variable": "E",
			"value": base64.RawURLEncoding.EncodeToString(leak), "fingerprint": "fp-env"}), provider: "api-keys"},
		{name: "path", item: fileWith("path", ".config/"+lowV, []byte("x"), nil), provider: "files"},
		{name: "fingerprint", item: fileWith("fp", ".config/fp", []byte("x"), map[string]any{"fingerprint": lowV}), provider: "files"},
		{name: "name", item: fileWith("n."+lowV, ".config/n", []byte("x"), nil), provider: "files"},
		{name: "provider", item: fileWith("prov", ".config/prov", []byte("x"), map[string]any{"provider": lowV}), provider: heldBackProvider},
		// A content the server would not decode is not inspected as bytes,
		// so it is held back (here its bytes hold the value's hex).
		{name: "content base64url", item: fileWith("u", ".config/u", nil, map[string]any{"content": base64.URLEncoding.EncodeToString([]byte("k: " + hexLeak + "\n??>>"))}), provider: "files"},
		{name: "content unpadded", item: fileWith("r", ".config/r", nil, map[string]any{"content": base64.RawStdEncoding.EncodeToString([]byte("k: " + hexLeak + "\nx"))}), provider: "files"},
		{name: "content with a space", item: fileWith("s", ".config/s", nil, map[string]any{"content": strings.Replace(base64.StdEncoding.EncodeToString([]byte("k: "+hexLeak+"\n")), "a", " a", 1)}), provider: "files"},
		{name: "problem message hex", problem: cannedItem(map[string]any{"provider": "api-keys", "code": "command_failed", "message": hexLeak}), provider: "api-keys"},
		{name: "problem provider", problem: cannedItem(map[string]any{"provider": lowV, "code": "signed_out", "message": ""}), provider: heldBackProvider},
		// The message written with each % as a JSON escape: decoded, it is
		// the value percent-escaped.
		{name: "problem message percent behind json escapes", problem: `{"provider":"p","code":"signed_out","message":"` +
			strings.ReplaceAll(pctAll(leakV), "%", bs+"u0025") + `"}`, provider: "p"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			items, problems := []string{cleanItem}, []string{cleanProblem}
			if c.item != "" {
				items = append([]string{c.item}, items...)
			}
			if c.problem != "" {
				problems = append([]string{c.problem}, problems...)
			}
			body, err := downgrade(t, `{"items":[`+strings.Join(items, ",")+`],"problems":[`+strings.Join(problems, ",")+`],"gate":`+leakGate+`}`)
			if err != nil {
				t.Fatal(err)
			}
			if delivery.NewGateScanner([]string{leakV, lowV}).Holds(string(body)) {
				t.Fatalf("a gate value went out on version 2: %s", body)
			}
			d := decodeAnswer(t, body)
			if d.Version != 2 || d.Gate != nil || len(d.Items) != 1 || d.Items[0]["name"] != "clean" {
				t.Fatalf("items %v", d.Items)
			}
			if len(d.Problems) != 2 || d.Problems[0]["provider"] != "ssh" {
				t.Fatalf("problems %v", d.Problems)
			}
			if p := d.Problems[1]; p["code"] != "missing_input" || p["message"] != heldBackMessage || p["provider"] != c.provider {
				t.Fatalf("held back as %v, want provider %q", p, c.provider)
			}
		})
	}
}

// pctAll is s with every byte percent-escaped.
func pctAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{s[i]})))
	}
	return b.String()
}

// TestDowngradeFailsClosed: canned input the source cannot read for certain
// on a version 2 stream sends nothing: a list that is not one (null
// included), an element that is not an object, a member name given twice at
// any depth, an item's or a problem's member that is an object or a list, a
// gate entry whose value is not one string named exactly value.
func TestDowngradeFailsClosed(t *testing.T) {
	bs := string(rune(92))
	g := `[{"name":"leak","value":"` + leakV + `","rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}]`
	env := func(value string) string {
		return `{"name":"e","provider":"p","kind":"env","variable":"E","value":"` + value + `","fingerprint":"f"}`
	}
	rules := `"rules":[{"host":"api.example.test","header":"X-Key","scheme":"raw"}]`
	esc := strings.ReplaceAll(pctAll(leakV), "%", bs+"u0025")
	for name, raw := range map[string]string{
		"items not a list":           `{"items":{"k":"` + leakV + `"},"gate":` + g + `}`,
		"items null":                 `{"items":null,"gate":` + g + `}`,
		"problems null":              `{"problems":null,"gate":` + g + `}`,
		"gate null":                  `{"items":[` + env("x") + `],"gate":null}`,
		"an item not an object":      `{"items":["` + leakV + `"],"gate":` + g + `}`,
		"a problem not an object":    `{"problems":[7],"gate":` + g + `}`,
		"a gate value not a string":  `{"gate":[{"name":"k","value":7,"rules":[]}]}`,
		"gate not a list":            `{"gate":{"value":"` + leakV + `"}}`,
		"a gate entry with no value": `{"items":[` + env(leakV) + `],"gate":[{"name":"k",` + rules + `}]}`,
		"a gate value given twice":   `{"items":[` + env(leakV) + `],"gate":[{"name":"k","value":"` + leakV + `","value":"Fixture-Other-Value-01",` + rules + `}]}`,
		"a gate value named Value":   `{"items":[` + env(leakV) + `],"gate":[{"name":"k","value":"Fixture-Other-Value-01","Value":"` + leakV + `",` + rules + `}]}`,
		"a member twice in a rule":   `{"items":[` + env("x") + `],"gate":[{"name":"k","value":"` + leakV + `","rules":[{"host":"a.example.test","host":"b.example.test","header":"X","scheme":"raw"}]}]}`,
		"an item's content twice": `{"items":[{"name":"f","provider":"files","kind":"file","stage":1,"base":"home","path":".config/f","mode":"0600","content":"` +
			base64.StdEncoding.EncodeToString([]byte(pctAll(leakV))) + `","content":"eA==","fingerprint":"f"}],"gate":` + g + `}`,
		"a problem's message twice":        `{"problems":[{"provider":"p","code":"signed_out","message":"` + esc + `","message":"clean"}],"gate":` + g + `}`,
		"an item member that is a list":    `{"items":[{"name":"e","provider":"p","kind":"env","variable":"E","value":"x","fingerprint":"f","extra":["` + esc + `"]}],"gate":` + g + `}`,
		"an item member that is an object": `{"items":[{"name":"e","provider":"p","kind":"env","variable":"E","value":"x","fingerprint":"f","extra":{"k":"` + esc + `"}}],"gate":` + g + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			body, err := downgrade(t, raw)
			if !errors.Is(err, ErrFailClosed) {
				t.Fatalf("err %v, body %s", err, body)
			}
		})
	}
	t.Run("the source stops", func(t *testing.T) {
		canned, err := ParseCanned([]byte(`{"items":["` + leakV + `"],"gate":` + g + `}`))
		if err != nil {
			t.Fatal(err)
		}
		// The stream stays open until the source ends it.
		fake, srv := newFake(t, transcript(t, "request-event"), true)
		var ev events
		s := newSource(t, srv, Config{Canned: canned}, &ev)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if err := s.Run(ctx); !errors.Is(err, ErrFailClosed) {
			t.Fatalf("Run = %v, want ErrFailClosed", err)
		}
		if n := len(fake.received()); n != 0 {
			t.Fatalf("%d answers sent", n)
		}
		if a := ev.of("answer"); len(a) != 1 || a[0].Error == "" || strings.Contains(a[0].Error, leakV) {
			t.Fatalf("answer events %+v", a)
		}
	})
}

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
