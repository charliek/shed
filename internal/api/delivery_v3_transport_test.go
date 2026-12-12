package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/authtoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/refsource"
	"github.com/charliek/shed/internal/source"
)

// Contract version 3 on the machine transport (v3/CONTRACT.md, section 3a,
// "The version"): a stream opens only when X-Shed-Delivery-Versions names 3,
// and is then of version 3; any other is 426 DELIVERY_VERSION_UNSUPPORTED.

// openRawStream opens alice's delivery stream with exactly the given
// X-Shed-Delivery-Versions lines (none for nil) and returns the response.
func openRawStream(t *testing.T, h *deliveryHarness, client *http.Client, machine string, versions []string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.srv.URL+delivery.StreamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(HeaderMachineID, machine)
	req.Header.Set(HeaderMachineName, "ada-laptop")
	for _, v := range versions {
		req.Header.Add(delivery.HeaderVersions, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// readRequestEvent reads the stream until its first request event and
// returns that request.
func readRequestEvent(t *testing.T, r *bufio.Reader) *delivery.Request {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("the stream ended before a request: %v", err)
		}
		data, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), "data: ")
		if !ok {
			continue
		}
		req, refusal := delivery.ParseRequest([]byte(data))
		if refusal != nil {
			t.Fatalf("request on the stream: %v", refusal)
		}
		return req
	}
}

// TestDeliveryVersionNegotiation (P-a): exactly one well-formed
// X-Shed-Delivery-Versions line naming 3 opens the stream, whatever else it
// names; its 200 says version 3 and its requests are version 3.
func TestDeliveryVersionNegotiation(t *testing.T) {
	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	machine := refsource.NewMachineID()
	for _, versions := range []string{"2,3", "3", "2,3,4,999"} {
		t.Run(versions, func(t *testing.T) {
			resp := openRawStream(t, h, alice, machine, []string{versions})
			defer func() {
				_ = resp.Body.Close()
				waitNoStream(t, h.s, "alice")
			}()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if got := resp.Header.Values(delivery.HeaderVersion); len(got) != 1 || got[0] != "3" {
				t.Fatalf("%s %q, want 3", delivery.HeaderVersion, got)
			}
			ch := h.ask(aliceShed("widgets"))
			if req := readRequestEvent(t, bufio.NewReader(resp.Body)); req.Version != delivery.Version {
				t.Fatalf("a version %d request", req.Version)
			}
			_ = resp.Body.Close()
			if res := waitResult(t, ch); res.Outcome != delivery.OutcomeNoAnswer {
				t.Fatalf("result %+v", res)
			}
		})
	}
}

// refusedVersions are the X-Shed-Delivery-Versions lines a stream is
// refused for (426): no header, an empty one, one sent twice, a malformed
// list, and a well-formed list without 3.
var refusedVersions = []struct {
	name     string
	versions []string
}{
	{"no header", nil},
	{"empty", []string{""}},
	{"twice", []string{"2,3", "2,3"}},
	{"a space", []string{"2, 3"}},
	{"a repeated number", []string{"3,3"}},
	{"a leading zero", []string{"2,03"}},
	{"over 64 bytes", []string{strings.Repeat("9,", 31) + "3,4"}},
	{"too many numbers", []string{"1,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,3"}},
	{"no 3", []string{"2,4"}},
	{"2 alone", []string{"2"}},
}

// versionRefusalBody is the 426's body, exactly.
const versionRefusalBody = `{"error":{"code":"DELIVERY_VERSION_UNSUPPORTED","message":"this server speaks delivery version 3 only: upgrade the shed app to v0.15 or later"}}` + "\n"

// versionRefusalLog is what the once-per-machine log line says.
const versionRefusalLog = "it names no delivery version this server speaks (version 3)"

// checkVersionRefusal fails the test unless resp is the 426: its status,
// its two headers (beside the ones net/http writes itself), and its body.
func checkVersionRefusal(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusUpgradeRequired {
		// An opened stream is not read: it would not end.
		t.Fatalf("status %d %v, want the 426 DELIVERY_VERSION_UNSUPPORTED", resp.StatusCode, resp.Header)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range resp.Header {
		if k != "Date" && k != "Content-Length" {
			names = append(names, k+": "+strings.Join(resp.Header.Values(k), ","))
		}
	}
	sort.Strings(names)
	if strings.Join(names, "; ") != "Cache-Control: no-store; Content-Type: application/json" || string(body) != versionRefusalBody {
		t.Fatalf("%d %q %s, want the 426 DELIVERY_VERSION_UNSUPPORTED", resp.StatusCode, names, body)
	}
}

// TestDeliveryVersionRefused (P-a): a stream that does not name version 3
// is 426 DELIVERY_VERSION_UNSUPPORTED with its one body, and nothing of the
// machine is remembered: not bound, not in the user's machines (GET
// /api/sources), no stream registered. It is logged once per user and
// machine. The same machine naming 3 is then admitted and bound.
func TestDeliveryVersionRefused(t *testing.T) {
	logs := &syncBuffer{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	bob := h.client(h.cert(bobFP, "bob", authtoken.ScopeCredentials))
	machine := refsource.NewMachineID()
	for _, c := range refusedVersions {
		t.Run(c.name, func(t *testing.T) {
			resp := openRawStream(t, h, alice, machine, c.versions)
			defer func() { _ = resp.Body.Close() }()
			checkVersionRefusal(t, resp)
		})
	}
	if _, ok := h.s.plugins.Bindings().Get("alice"); ok {
		t.Fatal("a refused machine was bound")
	}
	if ms := h.s.plugins.Bindings().Machines("alice"); len(ms) != 0 {
		t.Fatalf("a refused machine was remembered: %+v", ms)
	}
	if _, ok := h.s.plugins.DeliveryStream("alice"); ok {
		t.Fatal("a refused stream was registered")
	}
	control := h.client(h.cert(aliceFP, "alice", authtoken.ScopeControl))
	resp, err := control.Get(h.srv.URL + "/api/sources")
	if err != nil {
		t.Fatal(err)
	}
	var doc config.SourcesResponse
	err = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || len(doc.Machines) != 0 || doc.Binding.MachineID() != "" {
		t.Fatalf("GET /api/sources = %d %+v (%v), want no machine", resp.StatusCode, doc, err)
	}
	if n := strings.Count(logs.String(), versionRefusalLog); n != 1 {
		t.Fatalf("%d log lines for %d refusals of one user's machine, want 1:\n%s", n, len(refusedVersions), logs.String())
	}
	if !strings.Contains(logs.String(), machine) || !strings.Contains(logs.String(), "alice") {
		t.Fatalf("the log line names neither the machine nor the user:\n%s", logs.String())
	}
	// Another machine of the same user, and the same machine id for another
	// user: a line each, however often they are refused.
	other := refsource.NewMachineID()
	for i := 0; i < 2; i++ {
		for _, r := range []*http.Response{openRawStream(t, h, alice, other, nil), openRawStream(t, h, bob, machine, nil)} {
			checkVersionRefusal(t, r)
			_ = r.Body.Close()
		}
	}
	if n := strings.Count(logs.String(), versionRefusalLog); n != 3 {
		t.Fatalf("%d log lines, want one for each user and machine (3):\n%s", n, logs.String())
	}

	// Naming 3, the same machine opens its stream and is bound.
	opened := openRawStream(t, h, alice, machine, []string{"3"})
	defer func() { _ = opened.Body.Close() }()
	if opened.StatusCode != http.StatusOK {
		t.Fatalf("the stream naming 3 = %d", opened.StatusCode)
	}
	if b, bound := h.s.plugins.Bindings().Get("alice"); !bound || b.MachineID() != machine {
		t.Fatalf("binding %+v %v, want the machine bound", b, bound)
	}
}

// streamRefusal is GET /api/delivery/requests as fp's credentials
// certificate, naming machine m when it is not nil and sending versions as
// X-Shed-Delivery-Versions lines; it returns the refusal's status and code.
func streamRefusal(t *testing.T, h http.Handler, fp string, m *source.Machine, versions ...string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, delivery.StreamPath, nil)
	withClientCert(req, credsAs(fp))
	if m != nil {
		setMachineHeaders(req, *m)
	}
	for _, v := range versions {
		req.Header.Add(delivery.HeaderVersions, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var e config.APIError
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return rec.Code, e.Error.Code
}

// TestDeliveryVersionRefusalOrder (Z13): the 426 comes after a person's 409
// SOURCE_IS_SERVICE on a remote-backend server and after the machine
// headers' 403, and before everything that admitting the machine would
// answer: a person's 409 SOURCE_IS_SERVICE once the machine is remembered,
// and 403 SOURCE_NOT_BOUND for a machine that is not the one bound. Each
// later refusal is shown to be what the same call gets once it names 3.
func TestDeliveryVersionRefusalOrder(t *testing.T) {
	alice := testMachineFor(aliceFP)
	other := testMachineFor("another-key")
	_, remote := directoryServer(t, config.BackendRemote, false)
	fcServer, fc := directoryServer(t, config.BackendFirecracker, false)
	steps := []struct {
		name     string
		h        http.Handler
		m        *source.Machine
		versions []string
		status   int
		code     string
		before   func()
	}{
		{name: "1. service only, before the machine headers", h: remote, status: http.StatusConflict, code: config.ErrSourceIsService},
		{name: "1. service only, before the version", h: remote, m: &alice, status: http.StatusConflict, code: config.ErrSourceIsService},
		{name: "2. no machine headers, before the version", h: fc, status: http.StatusForbidden, code: config.ErrSourceMachineIDRequired},
		{name: "3. the version, before admission", h: fc, m: &alice, status: http.StatusUpgradeRequired, code: config.ErrDeliveryVersionUnsupported},
		{name: "   naming 3: a person with no bound machine", h: fc, m: &alice, versions: []string{"3"}, status: http.StatusConflict, code: config.ErrSourceIsService},
		{name: "3. the version, before the binding", h: fc, m: &other, status: http.StatusUpgradeRequired, code: config.ErrDeliveryVersionUnsupported,
			before: func() {
				if _, err := fcServer.plugins.Move(context.Background(), "alice", alice.ID, "user alice"); err != nil {
					t.Fatalf("binding alice's machine: %v", err)
				}
			}},
		{name: "   naming 3: not the bound machine", h: fc, m: &other, versions: []string{"3"}, status: http.StatusForbidden, code: config.ErrSourceNotBound},
	}
	for _, st := range steps {
		if st.before != nil {
			st.before()
		}
		if code, ec := streamRefusal(t, st.h, aliceFP, st.m, st.versions...); code != st.status || ec != st.code {
			t.Fatalf("%s: %d %s, want %d %s", st.name, code, ec, st.status, st.code)
		}
	}
}

const (
	v3Token = "ghp_FixtureTokenNotACredential0001"
	v3Key   = "sk-fixture-model-key-not-a-key-0001"
)

func gateSourceConfig() refsource.Config {
	return refsource.Config{
		GitHub:   &refsource.GitHubGate{Token: v3Token, Login: "ada-example"},
		ModelKey: &refsource.ModelKeyGate{Key: v3Key},
		HostMap:  map[string]string{"github.com": "git.example.test", "api.anthropic.com": "api.model.example.test"},
	}
}

// TestDeliveryTransportGateCredentials: a version 3 source's gate
// credentials are accepted; the items hold placeholders, never the values;
// a shed that is not gated keeps no value, a gated one keeps them for its
// stage 1; a placeholder the shed has is kept, a new name gets a new one.
func TestDeliveryTransportGateCredentials(t *testing.T) {
	const known = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	for _, gated := range []bool{false, true} {
		t.Run(map[bool]string{false: "not gated", true: "gated"}[gated], func(t *testing.T) {
			h := newDeliveryHarness(t, 30*time.Second)
			alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
			cfg := gateSourceConfig()
			cfg.Client, cfg.MachineID = alice, refsource.NewMachineID()
			src := startSource(t, h.srv.URL, cfg)
			if ev := src.next("stream"); ev.Version != delivery.Version {
				t.Fatalf("stream %+v", ev)
			}
			p := aliceShed("widgets")
			p.Gated = gated
			p.Placeholders = map[string]string{"github": known}
			ch := h.ask(p)
			if ans := src.next("answer"); ans.Status != http.StatusNoContent {
				t.Fatalf("answer %+v", ans)
			}
			res := waitResult(t, ch)
			if res.Outcome != delivery.OutcomeAccepted {
				t.Fatalf("result %+v", res)
			}
			creds := res.Bundle.GateCredentials()
			if len(creds) != 2 || creds[0].Placeholder != known || creds[1].Placeholder == known || !strings.HasPrefix(creds[1].Placeholder, "shedgate_") {
				t.Fatalf("gate credentials %+v", creds)
			}
			for _, it := range res.Bundle.Items() {
				for _, v := range []string{v3Token, v3Key} {
					if strings.Contains(string(it.Content), v) || strings.Contains(it.Value, v) {
						t.Fatalf("item %s holds a gate value", it.Name)
					}
				}
			}
			if hosts := string(res.Bundle.Items()[0].Content); !strings.Contains(hosts, "oauth_token: "+known+"\n") {
				t.Fatalf("hosts.yml %q", hosts)
			}
			values := res.Bundle.GateValues()
			if gated != (len(values) == 2) || gated && (string(values[0].Value) != v3Token || string(values[1].Value) != v3Key) {
				t.Fatalf("gated %v: %d values", gated, len(values))
			}
		})
	}
}
