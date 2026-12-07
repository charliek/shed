package gate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// Gate credentials' values and the shed's CA travel beside the policy, in
// the shed's state (plan 045 G9): the policy names credentials, never
// their values. Neither is ever written to an error, a reason, a status, a
// log or an audit line (P18d): a value is a Secret, which prints redacted.

// Value limits (plan 045 P5a), checked again at the gate.
const (
	MinValueLen = 16
	MaxValueLen = 1024
)

// KeepCredentials is the credentials member that keeps the values the gate
// holds for the same incarnation (plan 045 G10, P18b).
const KeepCredentials = "keep"

// Secret is a credential value or a CA key. It prints as "[redacted]"
// (fmt's %v, %s, %q and %#v), so a value that reaches a format string by
// mistake does not show. Its JSON form is the value itself: the control
// wire carries it.
type Secret string

// String hides the secret.
func (Secret) String() string { return "[redacted]" }

// GoString hides the secret from %#v.
func (Secret) GoString() string { return `"[redacted]"` }

// Format hides the secret from every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[redacted]") }

// CredentialValue is one credential's value.
type CredentialValue struct {
	Name  string `json:"name"`
	Value Secret `json:"value"`
}

// CredentialSet is a shed state's credentials member: either the word
// "keep" (Keep: the values the gate holds for the same incarnation stay,
// filtered to the names of the new policy) or a list of values. Absent from
// a state, it is the empty set.
type CredentialSet struct {
	Keep   bool
	Values []CredentialValue
}

// Format prints "keep" or the credential names, never a value, for every
// verb: fmt prints a bad verb's operand without its fields' own Format
// methods, so the set hides its values itself.
func (c CredentialSet) Format(f fmt.State, _ rune) {
	if c.Keep {
		_, _ = io.WriteString(f, "{keep}")
		return
	}
	names := make([]string, 0, len(c.Values))
	for _, v := range c.Values {
		names = append(names, v.Name)
	}
	_, _ = fmt.Fprintf(f, "{values for %v}", names)
}

// MarshalJSON writes "keep" or the list.
func (c CredentialSet) MarshalJSON() ([]byte, error) {
	if c.Keep {
		return []byte(`"keep"`), nil
	}
	if c.Values == nil {
		return []byte(`[]`), nil
	}
	return json.Marshal(c.Values)
}

// UnmarshalJSON reads "keep" or a list of {name, value}, strictly: no other
// word, no unknown or repeated member. Its errors carry no value.
func (c *CredentialSet) UnmarshalJSON(data []byte) error {
	return strictjson.Fixed(c.unmarshal(data))
}

func (c *CredentialSet) unmarshal(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var w string
		if err := json.Unmarshal(data, &w); err != nil || w != KeepCredentials {
			return errors.New(`credentials: a string other than "keep"`)
		}
		*c = CredentialSet{Keep: true}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '[' {
		return errors.New(`credentials: neither "keep" nor a list`)
	}
	out := CredentialSet{Values: []CredentialValue{}}
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return errors.New("credentials: a malformed entry")
		}
		v, err := decodeCredentialValue(raw)
		if err != nil {
			return fmt.Errorf("credentials[%d]: %w", len(out.Values), err)
		}
		out.Values = append(out.Values, v)
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("credentials: a malformed list")
	}
	*c = out
	return nil
}

// decodeCredentialValue reads {"name", "value"}: both strings, each once,
// nothing else (strictjson: no error quotes a name or a value).
func decodeCredentialValue(raw json.RawMessage) (CredentialValue, error) {
	m, err := strictjson.Members(raw, "name", "value")
	if err != nil {
		return CredentialValue{}, err
	}
	nr, okN := m["name"]
	vr, okV := m["value"]
	if !okN || !okV {
		return CredentialValue{}, errors.New("needs a name and a value")
	}
	name, err := strictjson.String(nr)
	if err != nil {
		return CredentialValue{}, errors.New("name is not a string")
	}
	value, err := strictjson.String(vr)
	if err != nil {
		return CredentialValue{}, errors.New("value is not a string")
	}
	return CredentialValue{Name: name, Value: Secret(value)}, nil
}

// CAMaterial is a shed's CA (plan 045 G5): the certificate and its key,
// PEM. The key is a Secret.
type CAMaterial struct {
	Cert string `json:"cert"`
	Key  Secret `json:"key"`
}

// UnmarshalJSON reads {"cert", "key"} exactly: both strings, each once,
// nothing else; the errors quote neither.
func (m *CAMaterial) UnmarshalJSON(data []byte) error {
	return strictjson.Fixed(m.unmarshal(data))
}

func (m *CAMaterial) unmarshal(data []byte) error {
	mm, err := strictjson.Members(data, "cert", "key")
	if err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	cr, okC := mm["cert"]
	kr, okK := mm["key"]
	if !okC || !okK {
		return errors.New("ca: needs a cert and a key")
	}
	cert, err := strictjson.String(cr)
	if err != nil {
		return errors.New("ca: cert is not a string")
	}
	key, err := strictjson.String(kr)
	if err != nil {
		return errors.New("ca: key is not a string")
	}
	*m = CAMaterial{Cert: cert, Key: Secret(key)}
	return nil
}

// Format prints the CA redacted, for every verb (as CredentialSet.Format).
func (CAMaterial) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "{ca [redacted]}") }

// validValue reports whether v is 16 to 1,024 bytes of [A-Za-z0-9._~+/=-]
// (plan 045 P5a): always header-safe and Basic-safe.
func validValue(v Secret) bool {
	if len(v) < MinValueLen || len(v) > MaxValueLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' || c == '-':
		default:
			return false
		}
	}
	return true
}

// shedSecrets are what a loaded shed holds beside its policy: its values,
// by credential name, and its CA (nil: none, so a terminated host is
// reset).
type shedSecrets struct {
	values map[string]Secret
	ca     *shedCA
}

// buildValues checks a state's values against the shed's policy
// (CheckValues); keep is what the gate holds for the same incarnation (its
// zero value: none), which a Keep set takes (KeepValues).
func buildValues(pol *policy.Policy, set *CredentialSet, keep heldSecrets) (map[string]Secret, string) {
	out := map[string]Secret{}
	if set == nil {
		return out, ""
	}
	if set.Keep {
		for name, v := range keep.values {
			if KeepsValue(keep.pol, pol, name) {
				out[name] = v
			}
		}
		return out, ""
	}
	kept, why := CheckValues(pol, set.Values)
	if why != "" {
		return nil, why
	}
	for _, cv := range kept {
		out[cv.Name] = cv.Value
	}
	return out, ""
}

// KeepsValue reports whether "keep" carries the value held for the
// credential name under prev (the policy it was held under, for the same
// incarnation) into next, for the Firecracker gate and the VZ holder alike
// (plan 045 P2, branch review #1): only when next binds name exactly as
// prev did (policy.SameBinding: the same placeholder and rules). A
// credential whose rules or placeholder changed under its name loses its
// value (it is then missing, and the server asks for it again), so an old
// value never goes to a host its credential no longer names, nor a new
// one to a host it no longer names.
func KeepsValue(prev, next *policy.Policy, name string) bool {
	nc, ok := next.Credential(name)
	if !ok {
		return false
	}
	pc, ok := prev.Credential(name)
	return ok && policy.SameBinding(pc, nc)
}

// CheckValues checks an explicit list of values against pol (plan 045
// P5a, G9), for the Firecracker gate and the VZ holder alike: a name pol
// does not bind is dropped (whatever its value); a value outside the
// grammar, or a name given twice, refuses the shed with a reason that names
// the credential, never the value. It returns the values kept, in order.
func CheckValues(pol *policy.Policy, values []CredentialValue) ([]CredentialValue, string) {
	kept := make([]CredentialValue, 0, len(values))
	seen := map[string]bool{}
	for i, cv := range values {
		if pol == nil || !pol.HasCredential(cv.Name) {
			continue // not a credential of the policy: dropped
		}
		label := fmt.Sprintf("credentials[%d] (%s)", i, cv.Name)
		if seen[cv.Name] {
			return nil, fmt.Sprintf("%s: the name is given twice", label)
		}
		seen[cv.Name] = true
		if !validValue(cv.Value) {
			return nil, fmt.Sprintf("%s: the value is not %d to %d bytes of [A-Za-z0-9._~+/=-]", label, MinValueLen, MaxValueLen)
		}
		kept = append(kept, cv)
	}
	return kept, ""
}

// CheckCA checks a state's CA as the gate loads it (nil: none) and returns
// the refusal's reason, "" when it loads; the reason names the member,
// never its bytes.
func CheckCA(m *CAMaterial) string {
	_, why := parseCA(m)
	return why
}

// parseCA checks a state's CA: one PEM certificate that is an ECDSA P-256
// CA with MaxPathLen 0, and its key (SEC 1 or PKCS #8), matching. The
// reason names the member, never its bytes.
func parseCA(m *CAMaterial) (*shedCA, string) {
	if m == nil {
		return nil, ""
	}
	cblk, rest := pem.Decode([]byte(m.Cert))
	if cblk == nil || cblk.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "ca: cert is not one PEM certificate"
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, "ca: cert does not parse"
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, "ca: cert's key is not ECDSA P-256"
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return nil, "ca: cert is not a CA with MaxPathLen 0"
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, "ca: cert may not sign certificates"
	}
	kblk, rest := pem.Decode([]byte(m.Key))
	if kblk == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "ca: key is not one PEM key"
	}
	var key *ecdsa.PrivateKey
	switch kblk.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kblk.Bytes)
	case "PRIVATE KEY":
		var k any
		k, err = x509.ParsePKCS8PrivateKey(kblk.Bytes)
		if err == nil {
			var isEC bool
			if key, isEC = k.(*ecdsa.PrivateKey); !isEC {
				err = errors.New("not ECDSA")
			}
		}
	default:
		err = errors.New("type")
	}
	if err != nil || key == nil {
		return nil, "ca: key is not an ECDSA private key"
	}
	if key.Curve != elliptic.P256() || !key.PublicKey.Equal(pub) {
		return nil, "ca: key does not match cert"
	}
	return &shedCA{cert: cert, key: key}, ""
}

// shedCA is a loaded shed's CA.
type shedCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// same reports whether o is the same CA (its certificate's bytes).
func (c *shedCA) same(o *shedCA) bool {
	if c == nil || o == nil {
		return c == o
	}
	return bytes.Equal(c.cert.Raw, o.cert.Raw)
}

// usable reports whether the CA can sign a leaf now.
func (c *shedCA) usable(now time.Time) bool {
	return c != nil && now.Before(c.cert.NotAfter) && !now.Before(c.cert.NotBefore)
}

// names returns the credential names held with a value, sorted.
func (s *shedSecrets) names() []string {
	if s == nil || len(s.values) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.values))
	for n := range s.values {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
