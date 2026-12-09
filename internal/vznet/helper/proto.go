package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// ProtocolVersion is the server↔holder control protocol this build speaks.
// The version is carried by hello: a holder answers a server of another
// version unsupported_version and closes; a server refuses a holder of
// another version (and stops its shed, V15). Version 2 (plan 045) adds a
// gated state's credentials and ca and the credential names in status and
// in set_shed_state's answer.
const ProtocolVersion = 2

// The calls, framed as 043's control channel frames them (one JSON object
// per line, a request answered by a response with its id; control.Reader).
const (
	// CallHello opens a connection: the protocol and the server's nonce,
	// answered by the holder's protocol, nonce and phase.
	CallHello = "hello"
	// CallAuth carries the server's proof; the holder answers with its own.
	CallAuth = "auth"
	// CallSetShedState stores a state and returns once the child applied it.
	CallSetShedState = "set_shed_state"
	// CallSetVfkit gives the holder vfkit's identity (V14).
	CallSetVfkit = "set_vfkit"
	// CallStatus reports the holder and its child.
	CallStatus = "status"
	// CallStop stops the child (its guest connections reset) and the holder.
	CallStop = "stop"
	// CallReplaceChild replaces the child with one from another executable.
	CallReplaceChild = "replace_child"
)

// Error codes besides control's (bad_request, unknown_call,
// unsupported_version, stale_generation, too_large, internal).
const (
	// CodeUnauthenticated: the challenge failed; the connection is closed.
	CodeUnauthenticated = "unauthenticated"
	// CodeNoChild: no stack child runs (the network is closed); a state
	// was stored and is applied by the next child.
	CodeNoChild = "no_child"
	// CodeNotApplied: the child did not apply the state in time and was
	// killed (or, when it is not reaped, sent SIGKILL and reported not
	// verified gone, the network closed); the state is stored and the next
	// child gets it first.
	CodeNotApplied = "not_applied"
	// CodeChildFailed: a new child could not be started (the network is
	// closed).
	CodeChildFailed = "child_failed"
	// CodeVfkitRefused: vfkit's identity does not check, or another one is
	// already set.
	CodeVfkitRefused = "vfkit_refused"
	// CodeVfkitGone: vfkit's process is gone; the holder exits.
	CodeVfkitGone = "vfkit_gone"
	// CodeStopping: the holder is stopping.
	CodeStopping = "stopping"
)

// Phases a holder reports.
const (
	// PhaseBound: the sockets are bound and the first child started; no
	// vfkit identity yet.
	PhaseBound = "bound"
	// PhaseRunning: vfkit's identity is set and watched.
	PhaseRunning = "running"
)

// NonceSize is the size of each side's challenge nonce.
const NonceSize = 32

// CredentialSize is the size of a helper's credential.
const CredentialSize = 32

// HelloParams opens a connection.
type HelloParams struct {
	Protocol int `json:"protocol"`
	// Nonce is the server's fresh nonce (hex).
	Nonce string `json:"nonce"`
}

// HelloResult answers hello.
type HelloResult struct {
	Protocol int `json:"protocol"`
	// Nonce is the holder's fresh nonce (hex).
	Nonce string `json:"nonce"`
	// Phase is PhaseBound or PhaseRunning.
	Phase string `json:"phase"`
}

// AuthParams carry the server's proof (hex).
type AuthParams struct {
	Proof string `json:"proof"`
}

// AuthResult carries the holder's proof (hex).
type AuthResult struct {
	Proof string `json:"proof"`
}

// ApplyResult answers set_shed_state: the child applied Generation, and
// whether forwarding is enabled (policy_active). Error is set when the
// state was applied but leaves the shed closed (the gate refused a gated
// policy, say).
type ApplyResult struct {
	Generation   uint64 `json:"generation"`
	PolicyActive bool   `json:"policy_active"`
	Error        string `json:"error,omitempty"`
	// Credentials are the names of the gate credentials the child's gate
	// holds a value for (plan 045); never a value.
	Credentials []string `json:"credentials,omitempty"`
}

// VfkitIdentity is vfkit's process as the server spawned it (V14): its pid,
// its start time (Procs.StartTime) and the exact virtio-net argument, which
// must name this holder's NIC socket and appear in vfkit's argv.
type VfkitIdentity struct {
	PID       int    `json:"pid"`
	StartTime uint64 `json:"start_time"`
	NICArg    string `json:"nic_arg"`
}

// ReplaceChildParams name the executable a new child is started from.
type ReplaceChildParams struct {
	Path string `json:"path"`
}

// Status is the holder's report (V13: the child's pid, start time and build
// are read from it, not pinned in the server's record).
type Status struct {
	Protocol    int    `json:"protocol"`
	Phase       string `json:"phase"`
	HolderPID   int    `json:"holder_pid"`
	HolderStart uint64 `json:"holder_start"`
	// ChildPID and ChildStart are 0 while no child runs.
	ChildPID   int    `json:"child_pid"`
	ChildStart uint64 `json:"child_start"`
	// ChildPath is the executable children are started from (the last the
	// server gave); ChildBuild is the running child's own build string
	// (its version and commit, as it reports it; "" while none runs).
	ChildPath  string `json:"child_path"`
	ChildBuild string `json:"child_build"`
	// ChildError says why no child runs, or why the last start failed.
	ChildError string `json:"child_error,omitempty"`
	// StoredGeneration is the newest state the holder holds; Applied the
	// one the running child applied.
	StoredGeneration  uint64 `json:"stored_generation"`
	AppliedGeneration uint64 `json:"applied_generation"`
	// PolicyActive: a child runs, applied the stored state, and forwards.
	PolicyActive bool           `json:"policy_active"`
	Vfkit        *VfkitIdentity `json:"vfkit,omitempty"`
	// Credentials are the names of the gate credentials the running
	// child's gate holds a value for, as it reported them when it applied
	// the stored state (plan 045); never a value.
	Credentials []string `json:"credentials,omitempty"`
}

// StopResult answers stop: the child that was stopped and reaped, by its
// pid and start time (0: none ran). The holder answers only once that
// child is reaped, so this is the child the stop targeted, whatever a
// status before it said.
type StopResult struct {
	ChildPID   int    `json:"child_pid"`
	ChildStart uint64 `json:"child_start"`
}

// launchCredential is the first message on the launch connection.
type launchCredential struct {
	Credential string `json:"credential"`
}

// Errors the server side returns.
var (
	// ErrUnsupportedVersion: the holder speaks another protocol.
	ErrUnsupportedVersion = errors.New("vz-net helper: unsupported protocol version")
	// ErrUnauthenticated: the holder's proof (or ours) did not check.
	ErrUnauthenticated = errors.New("vz-net helper: the challenge failed")
	// ErrIdentity: the process is not the one the record names (pid, start
	// time, argv or the socket's peer).
	ErrIdentity = errors.New("vz-net helper: not the recorded holder")
	// ErrConnDead: the control connection ended.
	ErrConnDead = errors.New("vz-net helper: the control connection ended")
)

// codeError is a holder's error answer as a Go error. errors.Is matches
// ErrUnsupportedVersion and ErrUnauthenticated by code.
type codeError struct{ e *control.Error }

func (c *codeError) Error() string { return "vz-net helper: " + c.e.Error() }
func (c *codeError) Unwrap() error { return c.e }
func (c *codeError) Is(target error) bool {
	switch target {
	case ErrUnsupportedVersion:
		return c.e.Code == control.CodeUnsupportedVersion
	case ErrUnauthenticated:
		return c.e.Code == CodeUnauthenticated
	}
	return false
}

// Code returns the holder's error code of err ("" when err is not a holder's
// error answer).
func Code(err error) string {
	var ce *control.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// decodeStrict decodes exactly one JSON value with no unknown member.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return strictjson.Clean(err) // never a quoted value or name
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the value")
	}
	return nil
}

// params decodes a request's parameters strictly into v.
func params(req *control.Request, v any) error {
	if len(req.Params) == 0 {
		return fmt.Errorf("%s: no parameters", req.Call)
	}
	if err := decodeStrict(req.Params, v); err != nil {
		return fmt.Errorf("%s: %w", req.Call, err)
	}
	return nil
}
