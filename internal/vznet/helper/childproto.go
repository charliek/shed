package helper

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// ChildProtocolVersion is the holder↔child pipe protocol (fd 4) this build
// speaks. The holder opens with hello carrying it; a child of another
// version exits without answering, and the network stays closed (V5).
// Version 2 (plan 045) carries a gated state's credentials and ca, and the
// credential names in applied.
const ChildProtocolVersion = 2

// Pipe message types. Holder to child: hello, state, vfkit, stop. Child to
// holder: hello, applied, stopped.
const (
	msgHello   = "hello"
	msgState   = "state"
	msgVfkit   = "vfkit"
	msgStop    = "stop"
	msgApplied = "applied"
	msgStopped = "stopped"
)

// pipeMsg is one message on the pipe: one JSON object per line (043's
// framing, control.Reader), its members by type.
type pipeMsg struct {
	Type    string `json:"type"`
	Version int    `json:"version,omitempty"`

	// hello from the holder.
	HolderPID   int    `json:"holder_pid,omitempty"`
	HolderStart uint64 `json:"holder_start,omitempty"`
	Dir         string `json:"dir,omitempty"`
	GuestMAC    string `json:"guest_mac,omitempty"`
	AuditPath   string `json:"audit_path,omitempty"`
	// VfkitPID: hello (when known) and vfkit.
	VfkitPID int `json:"vfkit_pid,omitempty"`

	// hello from the child.
	PID   int    `json:"pid,omitempty"`
	Build string `json:"build,omitempty"`

	// state.
	State *ShedState `json:"state,omitempty"`

	// applied.
	Generation uint64 `json:"generation,omitempty"`
	Active     bool   `json:"active,omitempty"`
	Error      string `json:"error,omitempty"`
	// Credentials: applied's credential names (never a value).
	Credentials []string `json:"credentials,omitempty"`
}

// pipeMsgMembers are pipeMsg's members.
var pipeMsgMembers = []string{"type", "version", "holder_pid", "holder_start", "dir", "guest_mac", "audit_path",
	"vfkit_pid", "pid", "build", "state", "generation", "active", "error", "credentials"}

// pipe is one end of the holder↔child pipe: writes serialised, reads by one
// reader.
type pipe struct {
	c  net.Conn
	r  *control.Reader
	mu sync.Mutex
}

func newPipe(c net.Conn) *pipe { return &pipe{c: c, r: control.NewReader(c)} }

// send writes one message.
func (p *pipe) send(m *pipeMsg) error {
	data, err := control.Encode(m)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = p.c.Write(data)
	_ = p.c.SetWriteDeadline(time.Time{})
	return err
}

// recv reads one message.
func (p *pipe) recv() (*pipeMsg, error) {
	data, err := p.r.Next()
	if err != nil {
		return nil, err
	}
	// The envelope exactly (strictjson): no error quotes a name that is
	// not a member, nor a value.
	if _, err := strictjson.Members(data, pipeMsgMembers...); err != nil {
		return nil, fmt.Errorf("pipe: %w", err)
	}
	var m pipeMsg
	if err := decodeStrict(data, &m); err != nil {
		return nil, fmt.Errorf("pipe: %w", err)
	}
	if m.Type == "" {
		return nil, fmt.Errorf("pipe: a message with no type")
	}
	return &m, nil
}
