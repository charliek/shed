// Package vzstack is the VZ helper's stack child's network: a helper.Net
// over internal/vznet's user-mode stack, with the audit file of a gated shed
// (plan 044 V17).
//
// Like internal/vznet it carries no build tag, so it is tested on Linux, and
// it is imported only from darwin/arm64 code (cmd/shed-server's vz-net
// subcommand), so no Linux or darwin/amd64 binary links gVisor (P9, V18).
package vzstack

import (
	"errors"
	"sync"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/vznet"
	"github.com/charliek/shed/internal/vznet/helper"
)

// Build is the child's build string, as it reports it to the holder and the
// server compares it with its own to decide a replace_child: the version
// and commit (043's gate build), marked when the binary carries the
// admit-all negative control (P10), so such a child is never mistaken for a
// release one.
func Build() string {
	b := channel.Build()
	if vznet.NegativeControlBuilt() {
		b += " +vznet_negctl"
	}
	return b
}

// NewNet builds the stack on the child's NIC socket. It reads nothing
// until Start.
func NewNet(cfg helper.NetConfig) (helper.Net, error) {
	sink := &auditSink{path: cfg.AuditPath}
	st, err := vznet.New(vznet.Config{
		Conn:      cfg.NIC,
		SocketDir: cfg.SocketDir,
		VfkitPID:  cfg.VfkitPID,
		GuestMAC:  cfg.GuestMAC,
		Audit:     sink,
		Logf:      cfg.Logf,
	})
	if err != nil {
		return nil, err
	}
	return &stackNet{st: st, sink: sink}, nil
}

type stackNet struct {
	st   *vznet.Stack
	sink *auditSink
}

// Apply applies ps through the stack. A gated state opens the shed's audit
// file first: if it cannot be opened, the gated policy is not applied, as
// the gate refuses to run without its audit log. With no state applied yet
// nothing is (the stack stays closed and reads nothing); after an earlier
// state, none's is applied at the requested generation instead, so the
// generation reported applied is the one the stack runs, and the earlier
// state (an isolated one, say) does not go on forwarding under it.
//
// The audit file is switched off only once a state that is not gated has
// been applied: a gated policy still in force (a refused state changes
// nothing) keeps writing its lines.
func (n *stackNet) Apply(ps *helper.ParsedState) (bool, error) {
	if ps.Mode == helper.ModeGated {
		if err := n.sink.setMode(ps.Mode); err != nil {
			if _, gen := n.st.PolicyActive(); gen > 0 {
				if aerr := n.st.Apply(vznet.State{Generation: ps.Generation, Mode: vznet.ModeNone}); aerr != nil {
					return false, errors.Join(err, aerr)
				}
			}
			return false, err
		}
	}
	defer n.sinkFollows(ps.Generation, ps.Mode)
	err := n.st.Apply(vznet.State{
		Generation:  ps.Generation,
		Mode:        vznet.Mode(ps.Mode),
		Identity:    ps.Identity,
		Gated:       ps.Gated,
		Audit:       ps.Audit,
		AllowCIDRs:  ps.AllowCIDRs,
		Upstreams:   ps.Upstreams,
		Credentials: ps.Credentials,
		CA:          ps.CA,
	})
	active, _ := n.st.PolicyActive()
	return active, err
}

// CredentialNames are the names of the gate credentials the stack's gate
// holds a value for (plan 045); never a value.
func (n *stackNet) CredentialNames() []string { return n.st.CredentialNames() }

// sinkFollows switches the audit file off once the stack runs mode, not
// gated, at gen; a state not applied leaves it as it was.
func (n *stackNet) sinkFollows(gen uint64, mode string) {
	if _, applied := n.st.PolicyActive(); applied != gen || mode == helper.ModeGated {
		return
	}
	_ = n.sink.setMode(mode)
}

func (n *stackNet) Start() error        { return n.st.Start() }
func (n *stackNet) SetVfkitPID(pid int) { n.st.SetVfkitPID(pid) }

// Stop resets every guest connection (A5) and closes the audit file.
func (n *stackNet) Stop() {
	n.st.Stop()
	n.sink.close()
}

// auditSink is a gated shed's audit file: a size-rotated JSONL file
// (gate.OpenAuditLog), the incarnation on every line (the gate stamps it).
// It writes only while the state is gated: isolated and none write none.
type auditSink struct {
	path string

	mu    sync.Mutex
	gated bool
	log   *audit.Log
}

var errNoAuditPath = errors.New("vzstack: a gated shed needs an audit path")

// setMode switches the sink for mode, opening the file for gated.
func (s *auditSink) setMode(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode != helper.ModeGated {
		s.gated = false
		return nil
	}
	if s.log == nil {
		if s.path == "" {
			return errNoAuditPath
		}
		l, err := gate.OpenAuditLog(s.path, 0, 0)
		if err != nil {
			return err
		}
		s.log = l
	}
	s.gated = true
	return nil
}

func (s *auditSink) Record(v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gated || s.log == nil {
		return nil
	}
	return s.log.Record(v)
}

func (s *auditSink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log != nil {
		_ = s.log.Close()
		s.log = nil
	}
	s.gated = false
}
