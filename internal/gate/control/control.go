// Package control holds the messages of the control channel between
// shed-server and its gate (plan 043 §3.5), protocol version 2. The server
// makes three calls: hello, set_state and status. Each message is one
// compact JSON object and a newline, at most MaxMessageBytes; a request
// carries an id that its response echoes.
//
// set_state replaces the gate's whole state (EncodeSetState builds it): a
// generation number (a gate
// refuses one that is not newer than the last it applied) and, per gated
// shed's source IPv4 address, the shed's identity (name and created_at, the
// incarnation; plan 043 M7) and its resolved policy (internal/gate/policy),
// and beside the policy its gate credentials' values and its CA (plan 045
// G9; version 2). A policy the gate refuses is reported per shed, and that
// shed stays closed.
//
// This package is the message types and their encoding; the transport (the
// unix socket, the peer checks) is not here.
package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// ProtocolVersion is the control protocol this build speaks. Version 2
// (plan 045) adds a shed's credentials and ca members to set_state and its
// credentials names to status; a gate of version 1 refuses the hello, and
// the server replaces it.
const ProtocolVersion = 2

// MaxMessageBytes bounds one message, the newline included. set_state carries
// every gated shed's policy (each at most 1,024 entries), so the bound is
// generous; a message over it is refused by both ends, and a state the
// server cannot send leaves the gate on its last one.
const MaxMessageBytes = 64 << 20

// The calls.
const (
	// CallHello asks the gate for its protocol version, build and instance
	// token.
	CallHello = "hello"
	// CallSetState replaces the gate's whole state.
	CallSetState = "set_state"
	// CallStatus asks for each shed's state at the gate.
	CallStatus = "status"
)

// Error codes of a failed call.
const (
	// CodeBadRequest: the message did not decode, or failed validation.
	CodeBadRequest = "bad_request"
	// CodeUnknownCall: the call is not one this gate knows.
	CodeUnknownCall = "unknown_call"
	// CodeUnsupportedVersion: the protocol versions differ.
	CodeUnsupportedVersion = "unsupported_version"
	// CodeStaleGeneration: set_state's generation is not newer than the
	// last one the gate applied; nothing changed.
	CodeStaleGeneration = "stale_generation"
	// CodeTooLarge: the message was over MaxMessageBytes.
	CodeTooLarge = "too_large"
	// CodeInternal: the gate failed (it is closing, say).
	CodeInternal = "internal"
)

// ErrTooLarge is wrapped by the refusal of a message over MaxMessageBytes.
var ErrTooLarge = fmt.Errorf("control message over %d bytes", MaxMessageBytes)

// Request is one call from the server.
type Request struct {
	// ID is echoed by the response.
	ID uint64 `json:"id"`
	// Call is one of the Call constants.
	Call string `json:"call"`
	// Params are the call's parameters (HelloParams, SetStateParams; none
	// for status).
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is the gate's answer to one request: Result on success (HelloResult,
// SetStateResult, StatusResult), Error otherwise.
type Response struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error is a failed call.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// HelloParams are hello's parameters.
type HelloParams struct {
	// Protocol is the server's protocol version.
	Protocol int `json:"protocol"`
}

// HelloResult is hello's answer.
type HelloResult struct {
	// Protocol is the gate's protocol version.
	Protocol int `json:"protocol"`
	// Build is the gate's build (its version string); the server replaces
	// a gate of another build.
	Build string `json:"build"`
	// Instance is the random token the server gave the gate when it started
	// it. The server compares it with its record before it adopts the gate
	// (plan 043 R16).
	Instance string `json:"instance"`
}

// SetStateParams are set_state's parameters: the whole new state.
type SetStateParams struct {
	// Generation must be newer than the last one the gate applied (1 or
	// more).
	Generation uint64 `json:"generation"`
	// Sheds maps each running gated shed's source IPv4 address to its
	// identity and resolved policy. A shed absent from it is closed.
	Sheds map[netip.Addr]gate.ShedState `json:"sheds"`
}

// Validate checks what the gate cannot report per shed: the generation, and
// that sheds is there at all. A state with no sheds member (or null) is
// refused rather than read as "no sheds": only an explicit empty map clears
// the gate. Each shed's address, identity and policy are the gate's to
// refuse, one shed at a time (gate.SetState).
func (p *SetStateParams) Validate() error {
	if p.Generation == 0 {
		return errors.New("set_state: generation 0 (generations start at 1)")
	}
	if p.Sheds == nil {
		return errors.New("set_state: no sheds (send an empty map to clear the state)")
	}
	return nil
}

// StateTooLargeError is EncodeSetState's refusal of a state whose message
// would be over the limit. Nothing was sent, so the gate keeps its last
// state, which may admit what the new one would not.
//
// For the lifecycle (B3): the server must not leave it there. On this error
// it must close the traffic the unsent state was to change: treat the gate
// as down for the gated sheds (set their TAPs down, or stop the gate) until
// a state that fits is acknowledged, and report the reason.
type StateTooLargeError struct {
	// Bytes is the bound on the message's size that was over Limit.
	Bytes int
	// Limit is the message limit.
	Limit int
	// Sheds is how many sheds the state carried.
	Sheds int
	// Assembled is how many sheds' policies fitted before BuildSetState
	// stopped (0 from EncodeSetState, which checks the whole state at once).
	Assembled int
}

func (e *StateTooLargeError) Error() string {
	return fmt.Sprintf("control: set_state for %d sheds needs at least %d bytes, over the %d-byte message limit", e.Sheds, e.Bytes, e.Limit)
}

// Unwrap makes errors.Is(err, ErrTooLarge) hold.
func (e *StateTooLargeError) Unwrap() error { return ErrTooLarge }

// setStateOverhead bounds the bytes of one set_state message besides its
// sheds' addresses, identities and policies: the envelope, its id and the
// generation. shedOverhead bounds the bytes one shed adds besides those.
const (
	setStateOverhead = 128
	shedOverhead     = 64
)

// setStateBound bounds the size of p's message, stopping once it passes
// limit.
func setStateBound(p *SetStateParams, limit int) (int, error) {
	bound := setStateOverhead
	for addr, st := range p.Sheds {
		ident, err := json.Marshal(st.Identity)
		if err != nil {
			return 0, fmt.Errorf("control: set_state: %s: %w", addr, err)
		}
		bound += shedOverhead + len(addr.String()) + len(ident) + encodedBound(st.Policy)
		secrets, err := secretsBytes(st)
		if err != nil {
			return 0, fmt.Errorf("control: set_state: %s: %w", addr, err)
		}
		bound += secrets
		if bound > limit {
			break
		}
	}
	return bound, nil
}

// secretsBytes is the encoded size of a shed's credentials and ca members
// (their member names included). A marshal error carries no value: the
// members marshal from strings.
func secretsBytes(st gate.ShedState) (int, error) {
	n := 0
	if st.Credentials != nil {
		b, err := json.Marshal(st.Credentials)
		if err != nil {
			return 0, errors.New("credentials do not encode")
		}
		n += len(`,"credentials":`) + len(b)
	}
	if st.CA != nil {
		b, err := json.Marshal(st.CA)
		if err != nil {
			return 0, errors.New("ca does not encode")
		}
		n += len(`,"ca":`) + len(b)
	}
	return n, nil
}

// encodedBound bounds the bytes json.Marshal writes for raw: compacting
// only removes bytes, and HTML escaping turns each '<', '>' and '&' into six
// bytes and each U+2028 and U+2029 (three bytes) into six.
func encodedBound(raw json.RawMessage) int {
	n := len(raw)
	n += 5 * (bytes.Count(raw, []byte("<")) + bytes.Count(raw, []byte(">")) + bytes.Count(raw, []byte("&")))
	n += 3 * (bytes.Count(raw, []byte("\u2028")) + bytes.Count(raw, []byte("\u2029")))
	return n
}

// EncodeSetState validates p and encodes it as request id. Before it builds
// the message it bounds the message's size from the parts (each policy's
// length as given is at least its compact length): a state over
// MaxMessageBytes is refused with a *StateTooLargeError without allocating
// the message.
func EncodeSetState(id uint64, p *SetStateParams) ([]byte, error) {
	return encodeSetState(id, p, MaxMessageBytes)
}

func encodeSetState(id uint64, p *SetStateParams, limit int) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	bound, err := setStateBound(p, limit)
	if err != nil {
		return nil, err
	}
	if bound > limit {
		return nil, &StateTooLargeError{Bytes: bound, Limit: limit, Sheds: len(p.Sheds)}
	}
	req, err := NewRequest(id, CallSetState, p)
	if err != nil {
		return nil, err
	}
	msg, err := encode(req, limit)
	if errors.Is(err, ErrTooLarge) {
		// The bound above is an upper bound, so this is not expected; it is
		// the same refusal if it happens.
		return nil, &StateTooLargeError{Bytes: bound, Limit: limit, Sheds: len(p.Sheds)}
	}
	return msg, err
}

// SetStateResult is set_state's answer: per shed, loaded or refused with
// the reason; and how many open connections the new state closed.
type SetStateResult = gate.SetStateResult

// StatusResult is status's answer.
type StatusResult struct {
	// Generation is the last generation applied (0: none yet).
	Generation uint64 `json:"generation"`
	// Sheds are the sheds of the current state, by source address.
	Sheds map[netip.Addr]gate.ShedStatus `json:"sheds"`
}

// NewRequest builds a request with params encoded.
func NewRequest(id uint64, call string, params any) (*Request, error) {
	req := &Request{ID: id, Call: call}
	if params != nil {
		raw, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("control: %s params: %w", call, err)
		}
		req.Params = raw
	}
	return req, nil
}

// NewResult builds a successful response with result encoded.
func NewResult(id uint64, result any) (*Response, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("control: result: %w", err)
	}
	return &Response{ID: id, Result: raw}, nil
}

// NewError builds a failed response.
func NewError(id uint64, code, message string) *Response {
	return &Response{ID: id, Error: &Error{Code: code, Message: message}}
}

// Encode is msg as one message: compact JSON and a newline. A message over
// MaxMessageBytes is refused (ErrTooLarge).
func Encode(msg any) ([]byte, error) { return encode(msg, MaxMessageBytes) }

func encode(msg any, limit int) ([]byte, error) {
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	if len(data)+1 > limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, len(data)+1)
	}
	return append(data, '\n'), nil
}

// Reader reads messages, one per line.
type Reader struct {
	br  *bufio.Reader
	max int
}

// NewReader reads messages from r.
func NewReader(r io.Reader) *Reader {
	return &Reader{br: bufio.NewReaderSize(r, 64<<10), max: MaxMessageBytes}
}

// Next returns the next message without its newline. A message over
// MaxMessageBytes is ErrTooLarge, and the stream cannot be read further. A
// stream that ends inside a message is io.ErrUnexpectedEOF; one that ends
// between messages is io.EOF.
func (r *Reader) Next() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.br.ReadSlice('\n')
		if len(buf)+len(chunk) > r.max {
			return nil, ErrTooLarge
		}
		buf = append(buf, chunk...)
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

// DecodeRequest decodes one request strictly: one JSON object, no unknown
// member, a call named.
func DecodeRequest(msg []byte) (*Request, error) {
	var req Request
	if err := exactMembers(msg, "id", "call", "params"); err != nil {
		return nil, fmt.Errorf("control: request: %w", err)
	}
	if err := strictDecode(msg, &req); err != nil {
		return nil, fmt.Errorf("control: request: %w", err)
	}
	if req.Call == "" {
		return nil, errors.New("control: request: no call")
	}
	return &req, nil
}

// DecodeResponse decodes one response strictly; exactly one of result and
// error is present.
func DecodeResponse(msg []byte) (*Response, error) {
	var resp Response
	if err := exactMembers(msg, "id", "result", "error"); err != nil {
		return nil, fmt.Errorf("control: response: %w", err)
	}
	if err := strictDecode(msg, &resp); err != nil {
		return nil, fmt.Errorf("control: response: %w", err)
	}
	if (resp.Error == nil) == (resp.Result == nil) {
		return nil, errors.New("control: response: needs exactly one of result and error")
	}
	return &resp, nil
}

// DecodeHelloParams decodes hello's parameters leniently: a server of a
// newer protocol may send more, and must still learn this gate's version.
func DecodeHelloParams(raw json.RawMessage) (HelloParams, error) {
	var p HelloParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return HelloParams{}, fmt.Errorf("control: hello: %w", err)
	}
	return p, nil
}

// DecodeHelloResult decodes hello's answer leniently, for the same reason.
func DecodeHelloResult(raw json.RawMessage) (HelloResult, error) {
	var r HelloResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return HelloResult{}, fmt.Errorf("control: hello result: %w", err)
	}
	return r, nil
}

// DecodeSetStateParams decodes set_state's parameters strictly (no unknown
// member, at any level but inside each policy, which the gate parses on its
// own) and validates them.
func DecodeSetStateParams(raw json.RawMessage) (*SetStateParams, error) {
	var p SetStateParams
	// Every member name exactly once, at every level the channel reads:
	// encoding/json keeps the last of two members and merges two maps, so a
	// state carrying sheds and then "sheds":{} would decode as the first
	// sheds while the second reads as a clear; and it matches member names
	// case-insensitively, so "Sheds" would count as sheds.
	if err := checkSetStateMembers(raw); err != nil {
		return nil, fmt.Errorf("control: set_state: %w", err)
	}
	// sheds must be an object; a null one would decode as a nil map,
	// which Validate refuses.
	if err := strictDecode(raw, &p); err != nil {
		return nil, fmt.Errorf("control: set_state: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	return &p, nil
}

// DecodeSetStateResult decodes set_state's answer strictly.
func DecodeSetStateResult(raw json.RawMessage) (*SetStateResult, error) {
	var r SetStateResult
	if err := strictDecode(raw, &r); err != nil {
		return nil, fmt.Errorf("control: set_state result: %w", err)
	}
	return &r, nil
}

// DecodeStatusResult decodes status's answer strictly.
func DecodeStatusResult(raw json.RawMessage) (*StatusResult, error) {
	var r StatusResult
	if err := strictDecode(raw, &r); err != nil {
		return nil, fmt.Errorf("control: status result: %w", err)
	}
	return &r, nil
}

// checkSetStateMembers checks set_state's member names: generation and
// sheds at the top, each address once in sheds, identity, policy,
// credentials and ca in each shed, name, created_at and id in each
// identity, cert and key in a ca, each exactly once and spelled exactly.
// The policy is the gate's to parse; credentials decode strictly on their
// own (gate.CredentialSet).
func checkSetStateMembers(raw []byte) error {
	top, err := objectMembers(raw, "generation", "sheds")
	if err != nil {
		return err
	}
	sheds, ok := top["sheds"]
	if !ok || bytes.Equal(bytes.TrimSpace(sheds), []byte("null")) {
		return nil // Validate refuses it with its own message
	}
	byAddr, err := objectMembers(sheds)
	if err != nil {
		return fmt.Errorf("sheds: %w", err)
	}
	for addr, st := range byAddr {
		// Checked here, so that the decoder's own error (which quotes the
		// key) is never reached.
		if _, err := netip.ParseAddr(addr); err != nil {
			return errors.New("sheds: a member that is not an IP address")
		}
		shed, err := objectMembers(st, "identity", "policy", "credentials", "ca")
		if err != nil {
			return fmt.Errorf("sheds[%s]: %w", addr, err)
		}
		if ident, ok := shed["identity"]; ok {
			if _, err := objectMembers(ident, "name", "created_at", "id"); err != nil {
				return fmt.Errorf("sheds[%s].identity: %w", addr, err)
			}
		}
		if ca, ok := shed["ca"]; ok && !bytes.Equal(bytes.TrimSpace(ca), []byte("null")) {
			if _, err := objectMembers(ca, "cert", "key"); err != nil {
				return fmt.Errorf("sheds[%s].ca: %w", addr, err)
			}
		}
	}
	return nil
}

// exactMembers checks that data is one JSON object whose member names are
// among allowed, each exactly once and spelled exactly.
func exactMembers(data []byte, allowed ...string) error {
	_, err := objectMembers(data, allowed...)
	return err
}

// objectMembers reads data as one JSON object and returns its members. A
// name given twice is refused, and so, when allowed is not empty, is a name
// that is not exactly one of allowed (case variants included). The errors
// quote no name that is not allowed (strictjson): a value misplaced as a
// key never reaches an error.
func objectMembers(data []byte, allowed ...string) (map[string]json.RawMessage, error) {
	return strictjson.Members(data, allowed...)
}

// strictDecode decodes exactly one JSON value with no unknown member.
func strictDecode(data []byte, v any) error {
	if len(data) > MaxMessageBytes {
		return ErrTooLarge
	}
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
