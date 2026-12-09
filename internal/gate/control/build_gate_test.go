package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

func credential(name, placeholder, host string) policy.Credential {
	return policy.Credential{Name: name, Placeholder: placeholder,
		Rules: []policy.CredentialRule{{Host: host, Header: "Authorization", Scheme: policy.SchemeBearer}}}
}

// Plan 045 P3: two sheds that share rule sets share the cached rule-set
// part only; each one's credentials, values and CA are its own, and a shed
// without any keeps the shared encoding byte for byte.
func TestBuildSetStatePerShedGate(t *testing.T) {
	cfg := buildCfg()
	alphaVal := gate.Secret("alpha-value-0123456789")
	bravoVal := gate.Secret("bravo-value-0123456789")
	alpha := &ShedGate{
		Credentials: []policy.Credential{credential("github", "shedgate_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "api.example.test")},
		Values:      &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: alphaVal}}},
		CA:          &gate.CAMaterial{Cert: "alpha-cert", Key: "alpha-key"},
	}
	bravo := &ShedGate{
		Credentials: []policy.Credential{credential("model", "shedgate_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "model.example.test")},
		Values:      &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "model", Value: bravoVal}}},
	}
	keep := &ShedGate{
		Credentials: []policy.Credential{credential("github", "shedgate_cccccccccccccccccccccccccccccccc", "api.example.test")},
		Values:      &gate.CredentialSet{Keep: true},
	}
	b, err := BuildSetState(cfg, 1, 1, []StateShed{
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("alpha", "staging"), Gate: alpha},
		{Addr: mustAddr("172.30.0.6"), Shed: gatedShed("bravo", "staging"), Gate: bravo},
		{Addr: mustAddr("172.30.0.7"), Shed: gatedShed("charlie", "staging"), Gate: keep},
		{Addr: mustAddr("172.30.0.8"), Shed: gatedShed("delta", "staging")},
		{Addr: mustAddr("172.30.0.9"), Shed: gatedShed("echo", "staging")},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(a string) gate.ShedState { return b.Params.Sheds[mustAddr(a)] }
	pa, err := policy.Parse(get("172.30.0.5").Policy)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := policy.Parse(get("172.30.0.6").Policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.Credentials) != 1 || pa.Credentials[0].Name != "github" || len(pb.Credentials) != 1 || pb.Credentials[0].Name != "model" {
		t.Fatalf("credentials crossed: %+v / %+v", pa.Credentials, pb.Credentials)
	}
	if len(pa.Allow) != 2 || len(pb.Allow) != 2 {
		t.Fatalf("the rule-set part is not shared: %+v / %+v", pa.Allow, pb.Allow)
	}
	if v := get("172.30.0.5").Credentials; v == nil || len(v.Values) != 1 || v.Values[0].Value != alphaVal {
		t.Fatal("alpha's values")
	}
	if v := get("172.30.0.6").Credentials; v == nil || len(v.Values) != 1 || v.Values[0].Value != bravoVal {
		t.Fatal("bravo's values")
	}
	if get("172.30.0.5").CA == nil || get("172.30.0.6").CA != nil {
		t.Fatal("CA crossed")
	}
	if v := get("172.30.0.7").Credentials; v == nil || !v.Keep {
		t.Fatal("charlie's keep")
	}
	// A shed with no gate members: the shared policy, no member added.
	d, e := get("172.30.0.8"), get("172.30.0.9")
	if d.Credentials != nil || d.CA != nil || &d.Policy[0] != &e.Policy[0] {
		t.Fatal("a shed without gate credentials gained a member or lost the shared policy")
	}
	if bytes.Contains(d.Policy, []byte("credentials")) {
		t.Fatal("the shared policy carries credentials")
	}
	// Bravo's value is only in bravo's entry of the message.
	var msg struct {
		Params struct {
			Sheds map[string]json.RawMessage `json:"sheds"`
		} `json:"params"`
	}
	if err := json.Unmarshal(b.Message, &msg); err != nil {
		t.Fatal(err)
	}
	for addr, raw := range msg.Params.Sheds {
		if addr != "172.30.0.6" && bytes.Contains(raw, []byte(bravoVal)) {
			t.Fatalf("bravo's value in %s's state", addr)
		}
	}
}

// The values and the CA count against the message limit (P3).
func TestBuildSetStateGateCountsBytes(t *testing.T) {
	cfg := buildCfg()
	sh := []StateShed{{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("alpha", "staging")}}
	base, err := buildSetState(cfg.ResolveShedNetworkRules, 1, 1, sh, MaxMessageBytes)
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 4096)
	for i := range big {
		big[i] = 'k'
	}
	sh[0].Gate = &ShedGate{CA: &gate.CAMaterial{Cert: "c", Key: gate.Secret(big)}}
	var tooLarge *StateTooLargeError
	if _, err := buildSetState(cfg.ResolveShedNetworkRules, 1, 1, sh, len(base.Message)+1024); !errors.As(err, &tooLarge) {
		t.Fatalf("a CA past the limit: %v", err)
	}
}
