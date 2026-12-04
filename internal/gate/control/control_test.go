package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var (
	t0    = time.Date(2026, 12, 3, 10, 4, 5, 123456789, time.UTC)
	alpha = gate.ShedIdentity{Name: "alpha", CreatedAt: t0, ID: "shed_01"}
	bravo = gate.ShedIdentity{Name: "bravo", CreatedAt: t0.Add(time.Hour)}
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// golden compares got with testdata/<name>.json (rewritten with -update).
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".json")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s:\n got %s\nwant %s", name, got, want)
	}
}

func encodeReq(t *testing.T, id uint64, call string, params any) []byte {
	t.Helper()
	req, err := NewRequest(id, call, params)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func encodeResult(t *testing.T, id uint64, result any) []byte {
	t.Helper()
	resp, err := NewResult(id, result)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Encode(resp)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// samplePolicy is a resolved policy as the server builds it.
func samplePolicy(t *testing.T) json.RawMessage {
	t.Helper()
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{
			{Host: "db.staging.example.test", Ports: []int{5432}},
			{Host: "*.cdn.example.test"},
		}},
	}}}
	r, err := cfg.ResolveShedNetworkPolicy(&config.Shed{Name: "alpha", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"staging"}})
	if err != nil {
		t.Fatal(err)
	}
	return r.JSON
}

func sampleState(t *testing.T) SetStateParams {
	return SetStateParams{Generation: 7, Sheds: map[netip.Addr]gate.ShedState{
		mustAddr("172.30.0.12"): {Identity: bravo, Policy: json.RawMessage(`{"version":1,"mode":"gated","audit":true,"allow":[]}`)},
		mustAddr("172.30.0.5"):  {Identity: alpha, Policy: samplePolicy(t)},
	}}
}

func TestGoldenMessages(t *testing.T) {
	golden(t, "hello_request", encodeReq(t, 1, CallHello, HelloParams{Protocol: ProtocolVersion}))
	golden(t, "hello_result", encodeResult(t, 1, HelloResult{Protocol: ProtocolVersion, Build: "v0.14.0", Instance: "3f9a1c0e"}))
	golden(t, "set_state_request", encodeReq(t, 2, CallSetState, sampleState(t)))
	golden(t, "set_state_result", encodeResult(t, 2, SetStateResult{Generation: 7, Closed: 2, Sheds: map[netip.Addr]gate.ShedResult{
		mustAddr("172.30.0.5"):  {State: gate.ShedLoaded},
		mustAddr("172.30.0.12"): {State: gate.ShedRefused, Reason: "policy: unknown member \"credentials\""},
	}}))
	golden(t, "status_request", encodeReq(t, 4, CallStatus, nil))
	golden(t, "status_result", encodeResult(t, 4, StatusResult{Generation: 7, Sheds: map[netip.Addr]gate.ShedStatus{
		mustAddr("172.30.0.5"):  {Identity: alpha, State: gate.ShedLoaded, Connections: 3},
		mustAddr("172.30.0.12"): {Identity: bravo, State: gate.ShedRefused, Reason: "no policy"},
	}}))
	stale, err := Encode(NewError(5, CodeStaleGeneration, "generation 6 is not newer than 7"))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "error_response", stale)
}

func TestSetStateRoundTrip(t *testing.T) {
	want := sampleState(t)
	msg := encodeReq(t, 2, CallSetState, want)
	if bytes.Count(msg, []byte("\n")) != 1 || msg[len(msg)-1] != '\n' {
		t.Fatalf("a message is one line: %q", msg)
	}
	req, err := DecodeRequest(msg[:len(msg)-1])
	if err != nil {
		t.Fatal(err)
	}
	if req.ID != 2 || req.Call != CallSetState {
		t.Fatalf("request %+v", req)
	}
	got, err := DecodeSetStateParams(req.Params)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != want.Generation || len(got.Sheds) != len(want.Sheds) {
		t.Fatalf("got %+v", got)
	}
	for addr, w := range want.Sheds {
		g, ok := got.Sheds[addr]
		if !ok {
			t.Fatalf("%s missing", addr)
		}
		if !g.Identity.SameIncarnation(w.Identity) || g.Identity.ID != w.Identity.ID {
			t.Errorf("%s identity %+v, want %+v", addr, g.Identity, w.Identity)
		}
		if !bytes.Equal(g.Policy, w.Policy) {
			t.Errorf("%s policy %s, want %s", addr, g.Policy, w.Policy)
		}
		// The gate takes the policy as sent.
		if _, err := policy.Parse(g.Policy); err != nil {
			t.Errorf("%s policy refused: %v", addr, err)
		}
	}
}

func TestStrictDecoding(t *testing.T) {
	tests := []struct {
		name    string
		decode  func() error
		wantErr string
	}{
		{"unknown request member", func() error {
			_, err := DecodeRequest([]byte(`{"id":1,"call":"status","extra":1}`))
			return err
		}, "unknown member \"extra\""},
		{"no call", func() error {
			_, err := DecodeRequest([]byte(`{"id":1}`))
			return err
		}, "no call"},
		{"trailing data", func() error {
			_, err := DecodeRequest([]byte(`{"id":1,"call":"status"} {}`))
			return err
		}, "trailing"},
		{"not an object", func() error {
			_, err := DecodeRequest([]byte(`[1]`))
			return err
		}, "not a JSON object"},
		{"unknown set_state member", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":1,"sheds":{},"mode":"x"}`))
			return err
		}, "unknown member \"mode\""},
		{"unknown shed member", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":1,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{},"rules":[]}}}`))
			return err
		}, "sheds[172.30.0.5]: unknown member \"rules\""},
		{"unknown identity member", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":1,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z","owner":"x"},"policy":{}}}}`))
			return err
		}, "sheds[172.30.0.5].identity: unknown member \"owner\""},
		{"bad address", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":1,"sheds":{"shed-a":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{}}}}`))
			return err
		}, "ParseAddr"},
		{"generation 0", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":0,"sheds":{}}`))
			return err
		}, "generation 0"},
		// Each member once, spelled exactly: encoding/json would keep the
		// last of two, merge two sheds maps, and match names in any case.
		{"sheds then a clear", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{}}},"sheds":{}}`))
			return err
		}, `member "sheds" given twice`},
		{"two generations", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"generation":10,"sheds":{}}`))
			return err
		}, `member "generation" given twice`},
		{"an address twice", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{}},"172.30.0.5":{"identity":{"name":"b","created_at":"2026-12-03T10:04:05Z"},"policy":{}}}}`))
			return err
		}, `sheds: member "172.30.0.5" given twice`},
		{"a policy twice", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{"version":1},"policy":{}}}}`))
			return err
		}, `member "policy" given twice`},
		{"a name twice", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{"172.30.0.5":{"identity":{"name":"a","name":"b","created_at":"2026-12-03T10:04:05Z"},"policy":{}}}}`))
			return err
		}, `identity: member "name" given twice`},
		{"Sheds", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"Sheds":{}}`))
			return err
		}, `unknown member "Sheds"`},
		{"sheds and Sheds", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{},"SHEDS":{}}`))
			return err
		}, `unknown member "SHEDS"`},
		{"Policy", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"Policy":{}}}}`))
			return err
		}, `unknown member "Policy"`},
		{"two calls", func() error {
			_, err := DecodeRequest([]byte(`{"id":1,"call":"status","call":"set_state"}`))
			return err
		}, `member "call" given twice`},
		{"Call", func() error {
			_, err := DecodeRequest([]byte(`{"id":1,"Call":"status"}`))
			return err
		}, `unknown member "Call"`},
		{"two results", func() error {
			_, err := DecodeResponse([]byte(`{"id":1,"result":{},"result":{}}`))
			return err
		}, `member "result" given twice`},
		{"no sheds", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9}`))
			return err
		}, "no sheds"},
		{"null sheds", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":null}`))
			return err
		}, "no sheds"},
		{"no generation", func() error {
			_, err := DecodeSetStateParams([]byte(`{"sheds":{}}`))
			return err
		}, "generation 0"},
		{"negative generation", func() error {
			_, err := DecodeSetStateParams([]byte(`{"generation":-1,"sheds":{}}`))
			return err
		}, "cannot unmarshal"},
		{"response with both", func() error {
			_, err := DecodeResponse([]byte(`{"id":1,"result":{},"error":{"code":"internal","message":"x"}}`))
			return err
		}, "exactly one"},
		{"response with neither", func() error {
			_, err := DecodeResponse([]byte(`{"id":1}`))
			return err
		}, "exactly one"},
		{"unknown status member", func() error {
			_, err := DecodeStatusResult([]byte(`{"generation":1,"sheds":{},"x":1}`))
			return err
		}, "unknown field"},
		{"unknown set_state result member", func() error {
			_, err := DecodeSetStateResult([]byte(`{"generation":1,"sheds":{},"closed":0,"x":1}`))
			return err
		}, "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.decode()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// A policy is opaque to the channel: its members are the gate's to refuse,
// one shed at a time, not a reason to refuse the whole state.
func TestPolicyIsOpaque(t *testing.T) {
	p, err := DecodeSetStateParams([]byte(`{"generation":3,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{"version":1,"mode":"gated","allow":[],"credentials":[]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Parse(p.Sheds[mustAddr("172.30.0.5")].Policy); !errors.Is(err, policy.ErrNeedsTermination) {
		t.Fatalf("the gate's parse: %v", err)
	}
}

func TestHelloIsLenient(t *testing.T) {
	// A server of a newer protocol may send more; the gate must still read
	// the version to answer that it differs.
	p, err := DecodeHelloParams([]byte(`{"protocol":2,"features":["x"]}`))
	if err != nil || p.Protocol != 2 {
		t.Fatalf("hello params %+v %v", p, err)
	}
	r, err := DecodeHelloResult([]byte(`{"protocol":2,"build":"v9","instance":"t","more":true}`))
	if err != nil || r.Protocol != 2 || r.Build != "v9" || r.Instance != "t" {
		t.Fatalf("hello result %+v %v", r, err)
	}
	resp, err := DecodeResponse([]byte(`{"id":9,"error":{"code":"unsupported_version","message":"this gate speaks 1"}}`))
	if err != nil || resp.Error.Code != CodeUnsupportedVersion || resp.ID != 9 {
		t.Fatalf("response %+v %v", resp, err)
	}
}

func TestSizeLimit(t *testing.T) {
	small := map[string]string{"a": strings.Repeat("x", 100)}
	if _, err := encode(small, 50); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("encode over the limit: %v", err)
	}
	msg, err := encode(small, 200)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly at the limit, the newline included, is fine.
	if _, err := encode(small, len(msg)); err != nil {
		t.Fatalf("encode at the limit: %v", err)
	}
	if _, err := encode(small, len(msg)-1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("encode one over: %v", err)
	}

	// The reader: messages at the limit pass, one over is refused even when
	// it spans the reader's buffer.
	line := append(bytes.Repeat([]byte("y"), 99), '\n')
	r := NewReader(bytes.NewReader(append(append([]byte{}, line...), line...)))
	r.max = 100
	for i := 0; i < 2; i++ {
		got, err := r.Next()
		if err != nil || len(got) != 99 {
			t.Fatalf("message %d: %d bytes, %v", i, len(got), err)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last message: %v", err)
	}
	r = NewReader(bytes.NewReader(append(bytes.Repeat([]byte("z"), 200<<10), '\n')))
	r.max = 100 << 10
	if _, err := r.Next(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a long message: %v", err)
	}
	r = NewReader(strings.NewReader(`{"id":1`))
	if _, err := r.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a cut message: %v", err)
	}
	if err := strictDecode(make([]byte, MaxMessageBytes+1), new(Request)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("decode over the limit: %v", err)
	}
}

// The config's default gate ports are the gate's own defaults.
func TestDefaultPortsAgree(t *testing.T) {
	p := (&config.ServerConfig{}).GatePorts()
	if got := (gate.Ports{HTTP: p.HTTP, TLS: p.TLS, TCP: p.TCP, DNS: p.DNS}); got != gate.DefaultPorts {
		t.Fatalf("config defaults %+v, gate defaults %+v", got, gate.DefaultPorts)
	}
}

// Only an explicit empty map clears the gate.
func TestSetStateExplicitClear(t *testing.T) {
	p, err := DecodeSetStateParams([]byte(`{"generation":9,"sheds":{}}`))
	if err != nil || p.Sheds == nil || len(p.Sheds) != 0 {
		t.Fatalf("explicit clear: %+v %v", p, err)
	}
	if _, err := EncodeSetState(1, &SetStateParams{Generation: 9}); err == nil || !strings.Contains(err.Error(), "no sheds") {
		t.Fatalf("encoding a nil map: %v", err)
	}
	msg, err := EncodeSetState(3, &SetStateParams{Generation: 8, Sheds: map[netip.Addr]gate.ShedState{}})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "set_state_empty_request", msg)
}

func TestEncodeSetState(t *testing.T) {
	st := sampleState(t)
	msg, err := EncodeSetState(2, &st)
	if err != nil {
		t.Fatal(err)
	}
	// The same bytes as the plain encoding.
	golden(t, "set_state_request", msg)
	if _, err := EncodeSetState(2, &SetStateParams{Sheds: st.Sheds}); err == nil || !strings.Contains(err.Error(), "generation 0") {
		t.Fatalf("generation 0: %v", err)
	}

	// The bound is never below the real size, HTML escaping and
	// whitespace in a policy included.
	odd := json.RawMessage("{ \"a\" : \"<&>\u2028<<>>&&\" ,\n \"b\": [1, 2] }")
	states := []SetStateParams{
		st,
		{Generation: 18446744073709551615, Sheds: map[netip.Addr]gate.ShedState{
			mustAddr("255.255.255.255"): {Identity: gate.ShedIdentity{Name: "x<y>&z", CreatedAt: t0, ID: "\u2029"}, Policy: odd},
		}},
	}
	for i := range states {
		real, err := Encode(mustRequest(t, 18446744073709551615, CallSetState, states[i]))
		if err != nil {
			t.Fatal(err)
		}
		bound, err := setStateBound(&states[i], MaxMessageBytes)
		if err != nil {
			t.Fatal(err)
		}
		if bound < len(real) {
			t.Errorf("state %d: bound %d below the real %d bytes", i, bound, len(real))
		}
	}

	// Over the limit: a typed error the lifecycle can act on, and
	// errors.Is ErrTooLarge.
	big := SetStateParams{Generation: 4, Sheds: map[netip.Addr]gate.ShedState{}}
	pol := samplePolicy(t)
	for i := 0; i < 50; i++ {
		big.Sheds[netip.AddrFrom4([4]byte{172, 30, 1, byte(i)})] = gate.ShedState{Identity: alpha, Policy: pol}
	}
	_, err = encodeSetState(5, &big, 4096)
	var tooLarge *StateTooLargeError
	if !errors.As(err, &tooLarge) || !errors.Is(err, ErrTooLarge) || tooLarge.Limit != 4096 || tooLarge.Sheds != 50 || tooLarge.Bytes <= 4096 {
		t.Fatalf("over the limit: %v (%+v)", err, tooLarge)
	}
	if _, err := encodeSetState(5, &big, MaxMessageBytes); err != nil {
		t.Fatalf("within the limit: %v", err)
	}
}

func mustRequest(t *testing.T, id uint64, call string, params any) *Request {
	t.Helper()
	req, err := NewRequest(id, call, params)
	if err != nil {
		t.Fatal(err)
	}
	return req
}
