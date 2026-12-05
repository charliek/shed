//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/api"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/supervisor"
	"github.com/charliek/shed/internal/netpolicy"
)

// The network routes through the backend the server really holds: the API
// server's Guard over a FirecrackerBackend over its Client, with a running
// gated shed and a refusal the gate recorded for it. Both routes see the
// gate (its state, and the line), so neither depends on a wrapper that
// hides the Client's GateReporter.
func TestNetworkRoutesThroughTheFirecrackerBackend(t *testing.T) {
	dir := t.TempDir()
	cfg := testFirecrackerConfig(filepath.Join(dir, "instances"))
	c, _ := newResumeTestClient(t, cfg, nil)

	const name = "box"
	meta := createTestInstance(t, cfg.InstanceDir, name)
	meta.Status = config.StatusRunning
	meta.PID = mustSpawnLiveChild(t)
	meta.NetworkProfile = config.NetworkProfileGated
	meta.NetworkRules = []string{"github"}
	meta.CreatedAt = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	if err := meta.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	swapPIDCmdlineReader(t, readerOwns(cfg, name, meta.PID))
	addr := netip.MustParseAddr(meta.IPAddress)
	g := &fakeGate{
		states: map[netip.Addr][2]string{addr: {supervisor.StateRefused, "policy: an entry the gate cannot hold"}},
		held:   map[netip.Addr]*config.Shed{addr: metadataToShed(meta)},
	}
	c.gate = g

	// The gate refused a connection of this shed, and one of a shed of the
	// same name made earlier (not this one's, R17).
	if err := os.MkdirAll(filepath.Dir(c.GateAuditPath(nil)), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := gate.OpenAuditLog(c.GateAuditPath(nil), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []gate.Record{
		{Event: gate.EventDecision, Shed: name, ShedCreatedAt: meta.CreatedAt.Add(-time.Hour).Format(time.RFC3339Nano), Protocol: gate.ProtoTLS, Verdict: "deny", Reason: "not_in_rules", Host: "earlier.example.test", Port: 443},
		{Event: gate.EventDecision, Shed: name, ShedCreatedAt: meta.CreatedAt.Format(time.RFC3339Nano), Protocol: gate.ProtoTLS, Verdict: "deny", Reason: "not_in_rules", Host: "evil.example.test", Port: 443},
	} {
		if err := l.Record(r); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	srvCfg := &config.ServerConfig{Name: "test", DefaultBackend: config.BackendFirecracker, Firecracker: cfg}
	h := api.NewServer(NewBackend(c), srvCfg, "", nil, nil).Router()
	get := func(path string, v any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
			t.Fatal(err)
		}
	}

	var status config.ShedNetworkResponse
	get("/api/sheds/box/network", &status)
	if status.Mode != config.NetworkProfileGated || status.Gate == nil || status.Gate.State != config.GateStateRefused || status.Gate.Reason != "policy: an entry the gate cannot hold" {
		t.Errorf("status %+v gate %+v", status, status.Gate)
	}
	var logResp config.NetworkLogResponse
	get("/api/sheds/box/network/log?verdict=deny", &logResp)
	if len(logResp.Lines) != 1 || logResp.Lines[0].Host != "evil.example.test" || logResp.Name != name || !logResp.CreatedAt.Equal(meta.CreatedAt) {
		t.Errorf("log %+v", logResp)
	}

	// The address now held for another shed: no state is reported for
	// this one (never the other's).
	g.mu.Lock()
	g.held[addr] = &config.Shed{Name: "bob-shed", CreatedAt: meta.CreatedAt}
	g.mu.Unlock()
	status = config.ShedNetworkResponse{}
	get("/api/sheds/box/network", &status)
	if status.Gate != nil {
		t.Errorf("another shed's state at the reused address: %+v", status.Gate)
	}
}

// A guarded create through the server's own chain (the API over a
// FirecrackerBackend over its Client), streamed as the CLI asks for it:
// a gate that cannot bind its port, or network rules that are held, is a
// plain 503 NETWORK_ENFORCEMENT_UNAVAILABLE before the stream's 200, and
// nothing of the shed is made.
func TestGuardedCreateUnavailableThroughTheFirecrackerBackend(t *testing.T) {
	dir := t.TempDir()
	cfg := testFirecrackerConfig(filepath.Join(dir, "instances"))
	c, _ := newResumeTestClient(t, cfg, nil)
	withFakeNetpol(c, netpolicy.Open)
	g := &fakeGate{availErr: fmt.Errorf("%w: the gate: shed-gate did not start: listen tcp 172.30.0.1:15443: bind: address already in use", config.ErrNetworkEnforcementUnavailableSentinel)}
	c.gate = g
	srvCfg := &config.ServerConfig{Name: "test", DefaultBackend: config.BackendFirecracker, Firecracker: cfg,
		Network: &config.NetworkConfig{DefaultRules: []string{"github"}}}
	h := api.NewServer(NewBackend(c), srvCfg, "", nil, nil).Router()
	create := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/sheds", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	check := func(what string, rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		var e config.APIError
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != http.StatusServiceUnavailable || e.Error.Code != config.ErrNetworkEnforcementUnavailable || !strings.Contains(e.Error.Message, want) {
			t.Errorf("%s: %d %s", what, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "event:") {
			t.Errorf("%s: a stream was started", what)
		}
		if entries, _ := os.ReadDir(cfg.InstanceDir); len(entries) != 0 {
			t.Errorf("%s: something of the shed was made: %v", what, entries)
		}
	}
	check("gated, a gate that cannot bind", create(`{"name":"g1","network":"gated"}`), "address already in use")

	g.availErr = nil
	_, _ = c.netpol.Hold(context.Background(), nil, "shed x could not be read")
	check("isolated, rules held", create(`{"name":"i1","network":"isolated"}`), "held")
	check("gated, rules held", create(`{"name":"g2","network":"gated"}`), "held")
	if g.holds != 0 {
		t.Errorf("a hold was left: %d", g.holds)
	}
}
