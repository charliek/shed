package helper

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

// Plan 045 P2: "keep" at the holder.

const (
	credVal   = "SENTINELholder00000000valueA"
	credVal2  = "SENTINELholder11111111valueB"
	credPH    = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	credPH2   = "shedgate_zyxwvutsrqponmlkjihgfedcba765432"
	credKeyPE = "-----BEGIN EC PRIVATE KEY-----\nSENTINELkey\n-----END EC PRIVATE KEY-----\n"
)

var credID = gate.ShedIdentity{Name: "alpha", CreatedAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}

func credPolicyJSON(t *testing.T, names ...string) json.RawMessage {
	t.Helper()
	p := policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test"}, Allow: []policy.Entry{{Host: "api.example.test", Sets: []int{0}}}}
	phs := map[string]string{"forge": credPH, "model": credPH2}
	for _, n := range names {
		p.Credentials = append(p.Credentials, policy.Credential{Name: n, Placeholder: phs[n],
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "x-" + n, Scheme: "raw"}}})
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func credState(t *testing.T, gen uint64, id gate.ShedIdentity, creds *gate.CredentialSet, names ...string) ShedState {
	ca := testCA(t)
	return ShedState{Generation: gen, Mode: ModeGated, Identity: id, Policy: credPolicyJSON(t, names...),
		Credentials: creds, CA: &ca}
}

var (
	testCAOnce sync.Once
	testCAMat  gate.CAMaterial
)

// testCA is a CA the gate loads (ECDSA P-256, MaxPathLen 0).
func testCA(t *testing.T) gate.CAMaterial {
	t.Helper()
	testCAOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kder, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		testCAMat = gate.CAMaterial{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			Key: gate.Secret(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))}
	})
	return testCAMat
}

func values(pairs ...string) *gate.CredentialSet {
	s := &gate.CredentialSet{Values: []gate.CredentialValue{}}
	for i := 0; i+1 < len(pairs); i += 2 {
		s.Values = append(s.Values, gate.CredentialValue{Name: pairs[i], Value: gate.Secret(pairs[i+1])})
	}
	return s
}

func keep() *gate.CredentialSet { return &gate.CredentialSet{Keep: true} }

// lastGot is the last state child n received.
func lastGot(t *testing.T, sp *spawner, n int) ShedState {
	t.Helper()
	c := sp.child(n)
	c.gotMu.Lock()
	defer c.gotMu.Unlock()
	if len(c.got) == 0 {
		t.Fatalf("child %d got no state", n)
	}
	return c.got[len(c.got)-1]
}

// heldValues renders a state's credentials as "name=value,...".
func heldValues(t *testing.T, st ShedState) string {
	t.Helper()
	if st.Credentials == nil {
		return "<absent>"
	}
	if st.Credentials.Keep {
		t.Fatal("a child was given keep")
	}
	var parts []string
	for _, v := range st.Credentials.Values {
		parts = append(parts, v.Name+"="+string(v.Value))
	}
	return strings.Join(parts, ",")
}

func TestHolderMergesKeep(t *testing.T) {
	sp := &spawner{}
	logs := &logCapture{}
	ip := startInproc(t, sp, func(c *HolderConfig) { c.Logf = logs.logf })
	set := func(st ShedState) *ApplyResult {
		t.Helper()
		r, err := ip.k.SetShedState(ip.ctx(), st)
		if err != nil {
			t.Fatalf("generation %d: %v", st.Generation, err)
		}
		<-sp.child(1).states
		return r
	}
	r := set(credState(t, 1, credID, values("forge", credVal, "model", credVal2), "forge", "model"))
	if strings.Join(r.Credentials, ",") != "forge,model" {
		t.Fatalf("applied %+v", r)
	}
	if s := ip.status(); strings.Join(s.Credentials, ",") != "forge,model" {
		t.Fatalf("status %+v", s)
	}
	// keep, same incarnation: the stored values reach the child.
	set(credState(t, 2, credID, keep(), "forge", "model"))
	if got := heldValues(t, lastGot(t, sp, 1)); got != "forge="+credVal+",model="+credVal2 {
		t.Fatalf("after keep the child got %q", got)
	}
	// keep with a policy that binds forge only: filtered.
	set(credState(t, 3, credID, keep(), "forge"))
	if got := heldValues(t, lastGot(t, sp, 1)); got != "forge="+credVal {
		t.Fatalf("after a narrower keep %q", got)
	}
	// And keep again: model is gone for good (the stored state was merged).
	set(credState(t, 4, credID, keep(), "forge", "model"))
	if got := heldValues(t, lastGot(t, sp, 1)); got != "forge="+credVal {
		t.Fatalf("model came back: %q", got)
	}
	// The stored state never holds the word keep.
	if b, _ := json.Marshal(storedState(t, ip)); strings.Contains(string(b), `"keep"`) {
		t.Fatalf("stored keep: %s", b)
	}

	// A restarted child is replayed the merged values.
	sp.child(1).exit()
	eventually(t, 5*time.Second, "the restarted child", func() bool {
		s := ip.status()
		return sp.count() == 2 && s.ChildPID != 0 && s.AppliedGeneration == 4
	})
	if got := heldValues(t, lastGot(t, sp, 2)); got != "forge="+credVal {
		t.Fatalf("the replay carried %q", got)
	}
	if s := ip.status(); strings.Join(s.Credentials, ",") != "forge" {
		t.Fatalf("status after the replay %+v", s)
	}
	set2 := func(st ShedState) {
		t.Helper()
		if _, err := ip.k.SetShedState(ip.ctx(), st); err != nil {
			t.Fatalf("generation %d: %v", st.Generation, err)
		}
		<-sp.child(2).states
	}
	<-sp.child(2).states // the replay
	// An empty loaded set clears; keep after it keeps nothing.
	set2(credState(t, 5, credID, values(), "forge", "model"))
	set2(credState(t, 6, credID, keep(), "forge", "model"))
	if got := heldValues(t, lastGot(t, sp, 2)); got != "" {
		t.Fatalf("keep after an empty set: %q", got)
	}
	// Values, then keep for a new incarnation: nothing kept.
	set2(credState(t, 7, credID, values("forge", credVal), "forge"))
	other := gate.ShedIdentity{Name: "alpha", CreatedAt: credID.CreatedAt.Add(time.Hour)}
	set2(credState(t, 8, other, keep(), "forge"))
	if got := heldValues(t, lastGot(t, sp, 2)); got != "" {
		t.Fatalf("a new incarnation kept %q", got)
	}
	if s := ip.status(); len(s.Credentials) != 0 {
		t.Fatalf("status %+v", s)
	}
	// Absent credentials: absent (the empty set).
	set2(credState(t, 9, other, nil, "forge"))
	if got := heldValues(t, lastGot(t, sp, 2)); got != "<absent>" {
		t.Fatalf("absent became %q", got)
	}
	noHolderSecrets(t, ip)
	if strings.Contains(logs.text(), "SENTINEL") {
		t.Fatalf("a log line holds a secret: %s", logs.text())
	}
}

// Branch review #1: the holder's "keep" carries a value only to a
// credential bound exactly as in the stored state (the same placeholder
// and rules): the same name with another host loses its value, so the old
// value never goes to the credential's new host (and a restarted server's
// refresh asks for it again); an unchanged credential keeps its own.
func TestHolderKeepDropsAValueWhoseBindingChanged(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	set := func(st ShedState) {
		t.Helper()
		if _, err := ip.k.SetShedState(ip.ctx(), st); err != nil {
			t.Fatalf("generation %d: %v", st.Generation, err)
		}
		<-sp.child(1).states
	}
	set(credState(t, 1, credID, values("forge", credVal, "model", credVal2), "forge", "model"))
	// forge now names another host; model is unchanged.
	p := policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test"},
		Allow: []policy.Entry{{Host: "api.example.test", Sets: []int{0}}, {Host: "new.example.test", Sets: []int{0}}},
		Credentials: []policy.Credential{
			{Name: "forge", Placeholder: credPH, Rules: []policy.CredentialRule{{Host: "new.example.test", Header: "x-forge", Scheme: "raw"}}},
			{Name: "model", Placeholder: credPH2, Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "x-model", Scheme: "raw"}}},
		}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	st := credState(t, 2, credID, keep(), "forge", "model")
	st.Policy = raw
	set(st)
	if got := heldValues(t, lastGot(t, sp, 1)); got != "model="+credVal2 {
		t.Fatalf("after a keep that moved forge the child got %q", got)
	}
	if s := ip.status(); strings.Join(s.Credentials, ",") != "model" {
		t.Fatalf("status %+v", s)
	}
	// And it stays gone: keep again under the same (moved) policy.
	st = credState(t, 3, credID, keep(), "forge", "model")
	st.Policy = raw
	set(st)
	if got := heldValues(t, lastGot(t, sp, 1)); got != "model="+credVal2 {
		t.Fatalf("forge came back: %q", got)
	}
	noHolderSecrets(t, ip)
}

type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logCapture) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// storedState is the holder's stored state.
func storedState(t *testing.T, ip *inproc) ShedState {
	t.Helper()
	ip.sp.mu.Lock()
	h := ip.sp.holder
	ip.sp.mu.Unlock()
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.state == nil {
		t.Fatal("no stored state")
	}
	return *h.state
}

// Credentials and a CA apply to gated only; a refused state's error says
// no value or key, and status lists names only.
func TestHolderCredentialRefusals(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	st := noneState(1)
	st.Credentials = values("forge", credVal)
	_, err := ip.k.SetShedState(ip.ctx(), st)
	if err == nil || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatalf("credentials on none: %v", err)
	}
	st = noneState(1)
	st.CA = &gate.CAMaterial{Cert: "c", Key: credKeyPE}
	if _, err := ip.k.SetShedState(ip.ctx(), st); err == nil || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatalf("a CA on none: %v", err)
	}
	noHolderSecrets(t, ip)
}

func noHolderSecrets(t *testing.T, ip *inproc) {
	t.Helper()
	b, err := json.Marshal(ip.status())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "SENTINEL") {
		t.Fatalf("status holds a secret: %s", b)
	}
}

// credNet is a recNet that holds the names of the values it was given.
type credNet struct {
	recNet
	names []string
}

func (n *credNet) Apply(ps *ParsedState) (bool, error) {
	n.mu.Lock()
	n.names = nil
	if ps.Credentials != nil {
		for _, v := range ps.Credentials.Values {
			n.names = append(n.names, v.Name)
		}
	}
	n.mu.Unlock()
	return n.recNet.Apply(ps)
}

func (n *credNet) CredentialNames() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.names...)
}

// The child never takes "keep" (the holder merges it) and reports the
// names its gate holds, never a value.
func TestChildRefusesKeepAndReportsNames(t *testing.T) {
	n := &credNet{recNet: recNet{active: true}}
	a, b := net.Pipe()
	p := newPipe(a)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunChild(ChildConfig{Pipe: b, NewNet: func(NetConfig) (Net, error) { return n, nil },
			Build: "b", Procs: &fakeProcs{gone: make(chan struct{})}, Logf: t.Logf, Exit: func(int) { _ = b.Close() }})
	}()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
		<-done
	})
	if err := p.send(&pipeMsg{Type: msgHello, Version: ChildProtocolVersion, HolderPID: 1, HolderStart: 1, Dir: "/x", GuestMAC: testMAC.String()}); err != nil {
		t.Fatal(err)
	}
	recv := func() *pipeMsg {
		t.Helper()
		for {
			_ = p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
			m, err := p.recv()
			if err != nil {
				t.Fatal(err)
			}
			if m.Type == msgApplied {
				return m
			}
		}
	}
	_ = p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if m, err := p.recv(); err != nil || m.Type != msgHello {
		t.Fatalf("hello: %+v %v", m, err)
	}
	st := credState(t, 1, credID, keep(), "forge")
	if err := p.send(&pipeMsg{Type: msgState, State: &st}); err != nil {
		t.Fatal(err)
	}
	if m := recv(); m.Active || m.Error == "" || len(n.entries()) != 0 {
		t.Fatalf("keep at the child: %+v, stack %v", m, n.entries())
	}
	st = credState(t, 2, credID, values("forge", credVal), "forge")
	if err := p.send(&pipeMsg{Type: msgState, State: &st}); err != nil {
		t.Fatal(err)
	}
	m := recv()
	if !m.Active || strings.Join(m.Credentials, ",") != "forge" {
		t.Fatalf("applied %+v", m)
	}
	if b, _ := json.Marshal(m); strings.Contains(string(b), "SENTINEL") {
		t.Fatalf("applied holds a value: %s", b)
	}
}

// An explicit list is stored filtered to its policy's names (sol 4): a
// value carried for a credential the policy dropped is not kept, so a later
// "keep" that binds the credential again does not bring it back, not even to
// a restarted child.
func TestHolderStoresAnExplicitListFiltered(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	child := 1
	set := func(st ShedState) {
		t.Helper()
		if _, err := ip.k.SetShedState(ip.ctx(), st); err != nil {
			t.Fatalf("generation %d: %v", st.Generation, err)
		}
		<-sp.child(child).states
	}
	set(credState(t, 1, credID, values("forge", credVal, "model", credVal2), "forge", "model"))
	// model leaves the policy; the push still carries its value.
	set(credState(t, 2, credID, values("forge", credVal, "model", credVal2), "forge"))
	if got := heldValues(t, storedState(t, ip)); got != "forge="+credVal {
		t.Fatalf("stored %q", got)
	}
	// model comes back with keep: no value for it.
	set(credState(t, 3, credID, keep(), "forge", "model"))
	if got := heldValues(t, lastGot(t, sp, 1)); got != "forge="+credVal {
		t.Fatalf("keep brought back %q", got)
	}
	sp.child(1).exit()
	eventually(t, 5*time.Second, "the restarted child", func() bool {
		s := ip.status()
		return sp.count() == 2 && s.ChildPID != 0 && s.AppliedGeneration == 3
	})
	if got := heldValues(t, lastGot(t, sp, 2)); got != "forge="+credVal {
		t.Fatalf("the replay carried %q", got)
	}
}

// A value the gate would refuse, or a CA it would refuse, is refused by the
// holder and never stored; the refusal says no value or key.
func TestHolderNeverStoresInvalidValues(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	if _, err := ip.k.SetShedState(ip.ctx(), credState(t, 1, credID, values("forge", credVal), "forge")); err != nil {
		t.Fatal(err)
	}
	<-sp.child(1).states
	bad := map[string]ShedState{
		"short value":    credState(t, 2, credID, values("forge", "SENTINELshort"), "forge"),
		"bad characters": credState(t, 2, credID, values("forge", "SENTINEL value with spaces"), "forge"),
		"a name twice":   credState(t, 2, credID, values("forge", credVal, "forge", credVal2), "forge"),
		"a CA it refuses": func() ShedState {
			s := credState(t, 2, credID, nil, "forge")
			s.CA = &gate.CAMaterial{Cert: "c", Key: credKeyPE}
			return s
		}(),
	}
	for name, st := range bad {
		_, err := ip.k.SetShedState(ip.ctx(), st)
		if err == nil || Code(err) != "bad_request" || strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if s := ip.status(); s.StoredGeneration != 1 {
		t.Fatalf("a refused state was stored: %+v", s)
	}
	if got := heldValues(t, storedState(t, ip)); got != "forge="+credVal {
		t.Fatalf("stored %q", got)
	}
}

// The shed state is read exactly: a member given twice or in another case,
// and an unknown one, are refused, and no error quotes the input.
func TestShedStateDecodesExactly(t *testing.T) {
	ok := `{"generation":1,"mode":"gated","identity":{"name":"a","created_at":"2026-12-06T10:00:00Z"},"policy":{"version":2,"mode":"gated"},"audit":false,"credentials":[]}`
	var st ShedState
	if err := json.Unmarshal([]byte(ok), &st); err != nil || st.Credentials == nil || st.Credentials.Keep {
		t.Fatalf("%+v %v", st, err)
	}
	for name, in := range map[string]string{
		"credentials twice":        strings.Replace(ok, `"credentials":[]`, `"credentials":[],"credentials":"keep"`, 1),
		"Credentials":              strings.Replace(ok, `"credentials":[]`, `"Credentials":"keep"`, 1),
		"ca twice":                 strings.Replace(ok, `"credentials":[]`, `"ca":{"cert":"c","key":"SENTINELk"},"ca":{"cert":"c","key":"SENTINELk"}`, 1),
		"ca key twice":             strings.Replace(ok, `"credentials":[]`, `"ca":{"cert":"c","key":"SENTINELk","key":"SENTINELk"}`, 1),
		"ca Key":                   strings.Replace(ok, `"credentials":[]`, `"ca":{"cert":"c","Key":"SENTINELk"}`, 1),
		"a secret as a key":        strings.Replace(ok, `"credentials":[]`, `"SENTINELvalue0000000":1`, 1),
		"in the identity":          strings.Replace(ok, `"name":"a"`, `"name":"a","SENTINEL":1`, 1),
		"identity name twice":      strings.Replace(ok, `"name":"a"`, `"name":"a","name":"b"`, 1),
		"a value entry's twice":    strings.Replace(ok, `"credentials":[]`, `"credentials":[{"name":"a","value":"SENTINELaaaaaaaaaaaa","value":"SENTINELbbbbbbbbbbbb"}]`, 1),
		"a secret as an entry key": strings.Replace(ok, `"credentials":[]`, `"credentials":[{"name":"a","SENTINELvalue0000000":"x"}]`, 1),
	} {
		var st ShedState
		err := json.Unmarshal([]byte(in), &st)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
}

// The child pipe's envelope and a state's identity are read with fixed
// diagnostics: an unknown key, a malformed created_at or a value of the
// wrong type is never quoted (the child logs pipe errors).
func TestPipeAndStateErrorsQuoteNothing(t *testing.T) {
	const s = "SENTINELpipe0123456789"
	for _, line := range []string{
		`{"type":"state","` + s + `":1}`,
		`{"type":"state","Type":"` + s + `"}`,
		`{"type":"state","state":{"generation":1,"mode":"gated","identity":{"name":"a","created_at":"` + s + `"}}}`,
		`{"type":"state","state":{"generation":1,"mode":"gated","identity":{"name":"a"},"allow_cidrs":["` + s + `"]}}`,
		`{"type":"state","state":{"generation":1,"mode":"gated","identity":{"name":"a"},"upstreams":["` + s + `"]}}`,
		`{"type":"state","pid":"` + s + `"}`,
	} {
		a, b := net.Pipe()
		p := newPipe(b)
		go func() { _, _ = a.Write([]byte(line + "\n")) }()
		m, err := p.recv()
		_ = a.Close()
		_ = b.Close()
		if err == nil && m.State != nil {
			_, err = m.State.Parse() // the child's next step
		}
		if err == nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatalf("%s: %v", line, err)
		}
	}
}
