package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/gate/gatelog"
)

// Audit verdicts.
const (
	VerdictAllow     = "allow"
	VerdictDeny      = "deny"
	VerdictWouldDeny = "would_deny"
)

// Audit events. A decision line is written when the gate decides (one per
// TLS or TCP connection, per HTTP request, per DNS query). A close line is
// written when a connection the gate carried ends, with its byte counts.
const (
	EventDecision = "decision"
	EventClose    = "close"
)

// Audit protocols.
const (
	ProtoTLS  = "tls"
	ProtoHTTP = "http"
	ProtoTCP  = "tcp"
	ProtoDNS  = "dns"
)

// Audit reasons: a small fixed vocabulary.
const (
	// ReasonInRules: a rule allows it.
	ReasonInRules = "in_rules"
	// ReasonNotInRules: no rule allows the name and port (with audit on,
	// the verdict is would_deny and it is carried).
	ReasonNotInRules = "not_in_rules"
	// ReasonBlockedAddress: the address is in a blocked range, is one of
	// the host's own, or is the gate's own port; or every address the name
	// resolved to is.
	ReasonBlockedAddress = "blocked_address"
	// ReasonNoServerName: a TLS ClientHello with no server name.
	ReasonNoServerName = "no_server_name"
	// ReasonBadName: a server name, authority or question that is not a
	// valid host name (an address literal, a trailing dot, non-ASCII).
	ReasonBadName = "bad_name"
	// ReasonNotTLS: bytes on the TLS listener that are not a ClientHello.
	ReasonNotTLS = "not_tls"
	// ReasonNotHTTP: bytes on the HTTP listener that are not HTTP/1.x.
	ReasonNotHTTP = "not_http"
	// ReasonBadRequest: an HTTP request the gate refuses whatever the rules:
	// two authorities, an absolute URL that disagrees with Host, CONNECT,
	// an h2c or other non-WebSocket upgrade; or a malformed DNS query.
	ReasonBadRequest = "bad_request"
	// ReasonUnknownSource: the source address is not a shed of this gate.
	ReasonUnknownSource = "unknown_source"
	// ReasonNoPolicy: the shed's policy was refused; the shed is closed.
	ReasonNoPolicy = "no_policy"
	// ReasonRateLimited: the shed's DNS queries are over the rate limit.
	ReasonRateLimited = "rate_limited"
	// ReasonTooManyConnections: the shed is at its connection cap.
	ReasonTooManyConnections = "too_many_connections"
	// ReasonTimeout: no server name or request head within the limit; on a
	// terminated request (plan 045), an upstream that moved no byte, or
	// sent no answer, within the idle limit.
	ReasonTimeout = "timeout"
	// ReasonNotResolved: a connection on another port to an address the
	// gate did not resolve for any of the shed's allowed names (or no
	// longer holds as valid). An address resolved for an allowed name
	// whose rule does not list the port is not_in_rules.
	ReasonNotResolved = "not_resolved"
	// ReasonNoAddress: the name has no usable address.
	ReasonNoAddress = "no_address"
	// ReasonUpstreamUnreachable: the gate could not reach the destination
	// or the upstream resolver.
	ReasonUpstreamUnreachable = "upstream_unreachable"
	// ReasonNoOriginalDestination: the redirected connection's original
	// destination could not be read.
	ReasonNoOriginalDestination = "no_original_destination"
	// ReasonWrongListener: a connection on the generic TCP listener whose
	// original port is one another listener serves (53, 80, 443). The
	// fence never puts one there; another table's redirect did.
	ReasonWrongListener = "wrong_listener"
	// ReasonRevoked: a state change no longer admits the connection; the
	// gate closed it (close lines, and refusals raced by a state change).
	ReasonRevoked = "revoked"
	// ReasonClosed: the connection ended (close lines).
	ReasonClosed = "closed"
	// ReasonNoCA: a host the shed terminates, but the shed has no CA that
	// can sign now (plan 045): the connection is reset.
	ReasonNoCA = "no_ca"
	// ReasonTLSHandshake: the guest's TLS handshake with the gate on a
	// terminated connection failed.
	ReasonTLSHandshake = "tls_handshake"
	// ReasonPathRefused: a terminated request whose path the gate refuses
	// whatever the rules (a percent-encoded '.', '/' or '\', a ';', a dot
	// or empty segment), or that no rule for the host allows (plan 045
	// G12).
	ReasonPathRefused = "path_refused"
	// ReasonMethodRefused: a terminated request whose path a rule for the
	// host allows, but not with its method.
	ReasonMethodRefused = "method_refused"
)

// Record is one audit line. It names the shed by its incarnation (name and
// created_at, plus id where set; plan 043 R17 and M7) and carries no request
// content: no path, no header, no query, no body. A request on a terminated
// connection adds its method, the names of the credentials swapped into it
// and the path pattern of the rule that allowed it (the rule's own text,
// never the request's path; plan 045 G12). A line whose verdict an entry
// decided (allow, in_rules) names the rule sets of every entry that
// allowed it (plan 048a F8). The sink adds the time ("ts").
type Record struct {
	Event         string `json:"event"`
	Shed          string `json:"shed,omitempty"`
	ShedCreatedAt string `json:"shed_created_at,omitempty"`
	ShedID        string `json:"shed_id,omitempty"`
	// Source is the guest's address.
	Source   string `json:"source,omitempty"`
	Protocol string `json:"protocol"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	// Address is the address the gate dialled (tls, http, tcp) or the
	// addresses it answered, comma separated (dns).
	Address string `json:"address,omitempty"`
	// QType and RCode are the DNS question type and the answer's code.
	QType string `json:"qtype,omitempty"`
	RCode string `json:"rcode,omitempty"`
	// BytesUp (guest to destination), BytesDown and DurationMS are set on
	// close lines.
	BytesUp    *int64 `json:"bytes_up,omitempty"`
	BytesDown  *int64 `json:"bytes_down,omitempty"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	// Method is a terminated request's method; Credential the names of the
	// credentials the gate swapped into it (comma separated; set only
	// when a swap happened). Never a value.
	Method     string `json:"method,omitempty"`
	Credential string `json:"credential,omitempty"`
	// Rule is the path pattern of the rule that allowed a terminated
	// request, as the rule writes it (set only when a path rule allowed
	// it). Never the request's path.
	Rule string `json:"rule,omitempty"`
	// RuleSet names, comma separated in the policy's order, the rule sets
	// whose entries allowed the decision: set only on an allow line (no
	// refusal, would_deny or close line names a set).
	RuleSet string `json:"rule_set,omitempty"`
}

// Incarnation is the shed identity the record names (ok false when it names
// none: an unknown source).
func (r Record) Incarnation() (ShedIdentity, bool) {
	if r.Shed == "" || r.ShedCreatedAt == "" {
		return ShedIdentity{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, r.ShedCreatedAt)
	if err != nil {
		return ShedIdentity{}, false
	}
	return ShedIdentity{Name: r.Shed, CreatedAt: t, ID: r.ShedID}, true
}

// Of reports whether the record belongs to the shed incarnation id (name
// and created_at; never the name alone).
func (r Record) Of(id ShedIdentity) bool {
	got, ok := r.Incarnation()
	return ok && got.SameIncarnation(id)
}

// Line is a record read back from the log, with its time.
type Line struct {
	Record
	TS time.Time `json:"ts"`
}

// DecodeLines reads audit lines from r, oldest first, and hands each to fn
// until fn returns false. Lines that are not records are passed over.
func DecodeLines(r io.Reader, fn func(Line) bool) error {
	dec := json.NewDecoder(r)
	for {
		var l Line
		err := dec.Decode(&l)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !fn(l) {
			return nil
		}
	}
}

// AuditSink takes the gate's records. *audit.Log (internal/audit) is one:
// a size-rotated JSONL file that adds "ts" and "seq" and reads back newest
// first (OpenAuditLog).
type AuditSink interface {
	Record(v any) error
}

// Defaults for the gate's own audit file: rotate at 10 MiB, keep 3 old
// files.
const (
	DefaultAuditMaxBytes int64 = 10 << 20
	DefaultAuditKeep           = gatelog.Keep
)

// OpenAuditLog opens (or appends to) the gate's size-rotated audit file.
// maxBytes and keep <= 0 take DefaultAuditMaxBytes and DefaultAuditKeep.
func OpenAuditLog(path string, maxBytes int64, keep int) (*audit.Log, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultAuditMaxBytes
	}
	if keep <= 0 {
		keep = DefaultAuditKeep
	}
	return audit.Open(path, maxBytes, keep)
}

// WriterSink writes records as JSON lines to w, each with a "ts" first. Safe
// for concurrent use.
type WriterSink struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewWriterSink returns a sink that writes to w; now nil is time.Now.
func NewWriterSink(w io.Writer, now func() time.Time) *WriterSink {
	if now == nil {
		now = time.Now
	}
	return &WriterSink{w: w, now: now}
}

// Record writes v, which must marshal to a JSON object, as one line.
func (s *WriterSink) Record(v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	body = bytes.TrimSpace(body)
	if len(body) < 2 || body[0] != '{' {
		return fmt.Errorf("gate audit: record is not a JSON object")
	}
	line := make([]byte, 0, len(body)+48)
	line = append(line, `{"ts":`...)
	line = strconv.AppendQuote(line, s.now().UTC().Format(time.RFC3339Nano))
	if len(body) > 2 {
		line = append(line, ',')
		line = append(line, body[1:]...)
	} else {
		line = append(line, '}')
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(line)
	return err
}

type discardSink struct{}

func (discardSink) Record(any) error { return nil }

// auditor stamps records with the shed's identity and hands them to the
// sink. A failing sink is logged, at most once a minute.
type auditor struct {
	sink   AuditSink
	logf   func(string, ...any)
	now    func() time.Time
	mu     sync.Mutex
	lastEr time.Time
}

func (a *auditor) write(r Record) {
	if err := a.sink.Record(r); err != nil {
		a.mu.Lock()
		now := a.now()
		if now.Sub(a.lastEr) >= time.Minute {
			a.lastEr = now
			a.mu.Unlock()
			a.logf("gate: audit: %v", err)
			return
		}
		a.mu.Unlock()
	}
}

// stamp fills a record's shed identity.
func stamp(r *Record, id *ShedIdentity) {
	if id == nil {
		return
	}
	r.Shed = id.Name
	r.ShedCreatedAt = id.CreatedAt.UTC().Format(time.RFC3339Nano)
	r.ShedID = id.ID
}

func i64(v int64) *int64 { return &v }
