// Package gatecred is a shed's gate credentials on the server (plan 045):
// their metadata on disk, their values in memory, and the shed's CA.
//
//   - Metadata (P2, P18d): for each gate credential its name, the
//     placeholder the guest holds instead of its value, and the rules that
//     say where the gate may put the value; with the user and the user's
//     origin it was delivered for (A4). None of it is secret. It lives in
//     its own file beside the shed's metadata (FileName), which no fork or
//     snapshot copies (P14), and never in the shed's API record or
//     snapshot.json.
//   - Values (G10, P2): in memory only, per shed incarnation (name and
//     created_at). After a server restart they are unknown: a push then asks
//     the gate to keep what it holds for the same incarnation. Once a
//     source answers they are loaded: an answer replaces the whole set, and
//     only if its request is newer than the last applied (P12).
//   - The CA (G5, P10): ECDSA P-256, made only for a shed whose policy
//     terminates a host. Its certificate and key are written together, in
//     one write, to their own 0600 file (KeyFileName) beside the metadata;
//     the metadata holds the certificate too, which binds that file to the
//     incarnation. Deleting the shed's instance directory deletes both.
//
// This package is a leaf (the standard library and the gate's policy
// grammar): the delivery code can use it without linking the gate.
// internal/gatecred/lifecycle drives it for the backends.
package gatecred

import (
	"fmt"
	"io"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// Incarnation is one shed incarnation: its name and created_at (plan 043
// M7). A shed deleted and created again under the same name, a fork and a
// create from a snapshot are each another incarnation; a reset is not.
type Incarnation struct {
	Name      string
	CreatedAt time.Time
}

// key is the incarnation as a map key.
func (i Incarnation) key() string {
	return i.Name + "\x00" + i.CreatedAt.UTC().Format(time.RFC3339Nano)
}

// Same reports whether o is the same incarnation.
func (i Incarnation) Same(o Incarnation) bool {
	return i.Name == o.Name && i.CreatedAt.Equal(o.CreatedAt)
}

// Meta is one gate credential's metadata (plan 045 P2): its name, its
// placeholder and its rules. Never its value.
type Meta struct {
	Name        string                  `json:"name"`
	Placeholder string                  `json:"placeholder"`
	Rules       []policy.CredentialRule `json:"rules"`
}

// Hosts are the meta's rule hosts, each once, in rule order.
func (m Meta) Hosts() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range m.Rules {
		if !seen[r.Host] {
			seen[r.Host] = true
			out = append(out, r.Host)
		}
	}
	return out
}

// Owner is the user a shed's gate credentials were delivered for, and that
// user's origin then (plan 045 A4): every push, start and refresh compares
// them with the shed's user and the user's origin now.
type Owner struct {
	User   string `json:"user"`
	Origin string `json:"origin"`
}

// Secret is a credential value or a CA key. It prints as "[redacted]" for
// every fmt verb, so a value that reaches a format string by mistake does
// not show.
type Secret string

// String hides the secret.
func (Secret) String() string { return "[redacted]" }

// GoString hides the secret from %#v.
func (Secret) GoString() string { return `"[redacted]"` }

// Format hides the secret from every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[redacted]") }

// Value is one gate credential's value, as an answer gives it.
type Value struct {
	Name  string
	Value Secret
}

// Format prints the name only, for every verb.
func (v Value) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "{%s [redacted]}", v.Name) }
