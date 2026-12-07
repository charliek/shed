// Package refsource is the provision contract's reference source, for tests:
// a machine that holds a user's delivery stream on a shed-server and answers
// each request from canned items (and, on a version 3 stream, canned gate
// credentials), or misbehaves on purpose (stays silent, answers late,
// answers twice, answers from a second connection or as another machine,
// sends any refuse fixture of the contract, names other versions, or sends
// gate credentials on version 2).
//
// It asks for version 3 (X-Shed-Delivery-Versions: 2,3) unless told
// otherwise, takes the stream as version 3 only when the server's 200 says
// X-Shed-Delivery-Version: 3, and answers each request in the request's
// version.
//
// It is the fake machine of the transport tests and of the integration
// suite, run as bin/test/shed-provision-ref (make provision-ref). It is part
// of no release, and a test checks that no other main package imports it.
package refsource

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// Canned is what the source answers every request with: the answer's items
// and problems, and on version 3 its gate credentials, in their wire form,
// sent as they are (nothing is checked, so a canned file can hold what the
// server must refuse). A nil list is sent as [] (gate: not sent).
type Canned struct {
	Items    json.RawMessage `json:"items,omitempty"`
	Problems json.RawMessage `json:"problems,omitempty"`
	Gate     json.RawMessage `json:"gate,omitempty"`
}

// ParseCanned reads a canned file: a JSON object with items, problems and
// gate, each optional, and no other member.
func ParseCanned(raw []byte) (Canned, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Canned
	if err := dec.Decode(&c); err != nil {
		return Canned{}, fmt.Errorf("canned items: %w", err)
	}
	return c, nil
}

// Config is one reference source.
type Config struct {
	// Server is the shed-server's base URL (https://127.0.0.1:18443, or
	// http://127.0.0.1:8080 for a server in open mode on loopback).
	Server string
	// Client makes the stream and the answers. It carries the machine's
	// client certificate for an mtls server. nil is a plain client.
	Client *http.Client
	// AnswerClient, when set, makes the answers instead of Client: its own
	// connections and, for the other-certificate case, its own certificate.
	// The answers still name the stream's machine and stream ids (unless
	// AnswerMachineID or SecondConnection change them), so a server that
	// compares the certificate is what refuses them.
	AnswerClient *http.Client
	// MachineID and MachineName name the machine (32 lowercase hex digits;
	// 1 to 63 bytes of UTF-8).
	MachineID   string
	MachineName string
	// AnswerMachineID, when set, is the machine id the answers name instead
	// of MachineID: an answer from another machine.
	AnswerMachineID string

	// Canned is the answer's items, problems and gate credentials.
	Canned Canned
	// GitHub and ModelKey, when set, add the built-in gate credentials and
	// their items (gate.go); HostMap rewrites the hosts they name.
	GitHub   *GitHubGate
	ModelKey *ModelKeyGate
	HostMap  map[string]string

	// Versions is the X-Shed-Delivery-Versions header the stream is opened
	// with: "" is "2,3", "none" sends none, anything else is sent as it is.
	Versions string
	// VersionsTwice sends that header twice (a duplicated header: the
	// server takes the stream as version 2).
	VersionsTwice bool
	// AnswerVersion, when set, is written as every answer's version, as it
	// is, instead of the request's.
	AnswerVersion string
	// GateOnV2 sends the gate member and every item on a version 2 request
	// too: the negative leak control, which a server refuses.
	GateOnV2 bool
	// AnswerReasons are the reasons answered (nil: all four); a request of
	// another reason is received and left unanswered.
	AnswerReasons []string
	// Refuse, when set, replaces every answer with this fixture's body.
	Refuse *AnswerFixture

	// Silent receives requests and answers none.
	Silent bool
	// Delay waits this long before answering.
	Delay time.Duration
	// Twice posts every answer a second time, after the first's response.
	Twice bool
	// SecondConnection posts answers as a second connection that did not
	// open the stream would: on connections of their own (AnswerClient's,
	// or a copy of Client's transport) and with a random stream id, not the
	// stream's.
	SecondConnection bool

	// Report, when set, is told every event.
	Report func(Event)
}

// Event is what the source reports: one JSON line each from the command.
type Event struct {
	// Kind is stream (a stream opened), refused (the stream was refused),
	// request (a request arrived), invalid_request (one that did not
	// parse; not answered), answer (an answer's response), dropped (a
	// request whose stream ended before its answer was sent) or end (the
	// stream ended). Version is a stream's version and a request's.
	Kind    string `json:"event"`
	Stream  string `json:"stream,omitempty"`
	Version int    `json:"version,omitempty"`
	ID      string `json:"id,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Shed    string `json:"shed,omitempty"`
	User    string `json:"user,omitempty"`
	Attempt int    `json:"attempt,omitempty"`
	Status  int    `json:"status,omitempty"`
	Code    string `json:"code,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Error   string `json:"error,omitempty"`
}

// RefusedError is a stream the server did not open: its status, code and
// Retry-After.
type RefusedError struct {
	Status     int
	Code       string
	RetryAfter time.Duration
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("stream refused: %d %s", e.Status, e.Code)
}

// Source is a configured reference source.
type Source struct {
	cfg     Config
	answers *http.Client
	// held is how long the last RunStream's stream stayed open (zero when
	// none opened). Run alone reads it, between streams.
	held time.Duration
}

// New checks cfg and returns its source.
func New(cfg Config) (*Source, error) {
	if cfg.Server == "" {
		return nil, errors.New("no server")
	}
	if _, err := url.Parse(cfg.Server); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if !delivery.ValidID(cfg.MachineID) {
		return nil, errors.New("the machine id is 32 lowercase hex digits")
	}
	if cfg.MachineName == "" || len(cfg.MachineName) > 63 {
		return nil, errors.New("the machine name is 1 to 63 bytes")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{}
	}
	answers := cfg.Client
	switch {
	case cfg.AnswerClient != nil:
		answers = cfg.AnswerClient
	case cfg.SecondConnection:
		answers = &http.Client{Transport: cloneTransport(cfg.Client.Transport)}
	}
	cfg.Client = noRedirects(cfg.Client)
	return &Source{cfg: cfg, answers: noRedirects(answers)}, nil
}

// noRedirects is a copy of c that follows no redirect: a 3xx to the stream
// or to an answer is its own response, an error, so neither the stream nor
// an answer (a body that may hold gate values) goes anywhere but the
// server. Its transport drops a 3xx's Location before the client sees it,
// so the client never reads it either (net/http parses it before asking
// CheckRedirect, and puts a malformed one in its error).
func noRedirects(c *http.Client) *http.Client {
	cp := *c
	cp.Transport = dropLocation{base: c.Transport}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

// dropLocation is a transport that removes a redirect's Location header.
type dropLocation struct{ base http.RoundTripper }

func (d dropLocation) RoundTrip(req *http.Request) (*http.Response, error) {
	base := d.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err == nil && isRedirect(resp.StatusCode) {
		resp.Header.Del("Location")
	}
	return resp, err
}

// isRedirect reports whether status is a redirect, which the source never
// follows.
func isRedirect(status int) bool { return status >= 300 && status < 400 }

// errTransport is the text of every error of a request the server did not
// answer with a response (transportError).
const errTransport = "the server could not be reached or sent a malformed response"

// transportError is err, a request's error from net/http, as the source
// reports and returns it: a fixed text, with only a classification of its
// own (a deadline, a cancel, or a network operation's name), since
// net/http quotes the server's bytes in its errors (a malformed status or
// header line, a redirect's Location). It unwraps to the context's error
// for a deadline or a cancel, and to nothing else.
func transportError(err error) error {
	te := &transportErr{}
	var op *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		te.class, te.ctx = "deadline", context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		te.class, te.ctx = "canceled", context.Canceled
	case errors.As(err, &op) && knownOp(op.Op):
		te.class = op.Op
	}
	return te
}

// knownOp reports whether op is one of net.OpError's own operation names.
func knownOp(op string) bool {
	switch op {
	case "dial", "read", "write", "close", "listen", "accept":
		return true
	}
	return false
}

// transportErr is transportError's error.
type transportErr struct {
	class string
	ctx   error
}

func (e *transportErr) Error() string {
	if e.class == "" {
		return errTransport
	}
	return errTransport + " (" + e.class + ")"
}

func (e *transportErr) Unwrap() error { return e.ctx }

// errRedirect is the error reported for a redirect.
const errRedirect = "the server answered with a redirect, which is not followed"

// errBadStream is a stream whose X-Shed-Delivery-Stream is not a stream id
// (32 lowercase hex digits): it is closed unread.
var errBadStream = errors.New("the server's stream carries no valid stream id: closed")

// cloneTransport is a transport with connections of its own.
func cloneTransport(rt http.RoundTripper) http.RoundTripper {
	if t, ok := rt.(*http.Transport); ok {
		return t.Clone()
	}
	if rt == nil {
		return http.DefaultTransport.(*http.Transport).Clone()
	}
	return rt
}

func (s *Source) report(e Event) {
	if s.cfg.Report != nil {
		s.cfg.Report(e)
	}
}

// The reconnect schedule, as CONTRACT.md gives it.
const (
	minBackoff  = time.Second
	maxBackoff  = 30 * time.Second
	resetHeldAt = 60 * time.Second
)

// nextBackoff is the wait before the next stream: back to the minimum
// after a stream that held resetHeldAt, else double the last wait (the
// minimum at first), at most maxBackoff; and never less than a
// Retry-After.
func nextBackoff(last, held, retryAfter time.Duration) time.Duration {
	wait := minBackoff
	if held < resetHeldAt && last > 0 {
		wait = min(last*2, maxBackoff)
	}
	return max(wait, retryAfter)
}

// Run holds a stream and opens a new one each time it ends, until ctx is
// done, waiting nextBackoff between streams. Requests of an ended stream
// are never answered on the next.
func (s *Source) Run(ctx context.Context) error {
	var wait time.Duration
	for {
		s.held = 0
		err := s.RunStream(ctx)
		if errors.Is(err, ErrFailClosed) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		var retryAfter time.Duration
		var refused *RefusedError
		if errors.As(err, &refused) {
			retryAfter = refused.RetryAfter
		}
		wait = nextBackoff(wait, s.held, retryAfter)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// RunStream opens one stream and answers its requests until the stream
// ends (or ctx is done). An answer not yet sent when the stream ends is
// dropped, not sent: the server failed that request when its stream ended.
// It returns once every answer it started has its response.
func (s *Source) RunStream(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer cancel()
	// fatal is an answer that failed closed: the stream ends, and so does
	// Run.
	var fatal atomic.Pointer[error]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(delivery.StreamPath), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	s.machineHeaders(req.Header, s.cfg.MachineID)
	if v := s.versionsHeader(); v != "" {
		req.Header.Add(delivery.HeaderVersions, v)
		if s.cfg.VersionsTwice {
			req.Header.Add(delivery.HeaderVersions, v)
		}
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		err = transportError(err)
		s.report(Event{Kind: "refused", Error: err.Error()})
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if isRedirect(resp.StatusCode) {
		// Before anything of the response is read.
		s.report(Event{Kind: "refused", Status: resp.StatusCode, Error: errRedirect})
		return &RefusedError{Status: resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		code, _ := errorCode(resp.Body)
		rerr := &RefusedError{Status: resp.StatusCode, Code: code}
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			rerr.RetryAfter = time.Duration(secs) * time.Second
		}
		s.report(Event{Kind: "refused", Status: resp.StatusCode, Code: code})
		return rerr
	}
	stream := resp.Header.Get(delivery.HeaderStream)
	if !delivery.ValidID(stream) {
		// Not the contract's id: never printed, never sent back.
		s.report(Event{Kind: "refused", Status: resp.StatusCode, Error: errBadStream.Error()})
		return errBadStream
	}
	// Version 3 if and only if the 200 says exactly 3.
	version := delivery.Version
	if v := resp.Header.Values(delivery.HeaderVersion); len(v) == 1 && v[0] == strconv.Itoa(delivery.VersionGate) {
		version = delivery.VersionGate
	}
	s.report(Event{Kind: "stream", Stream: stream, Version: version})
	opened := time.Now()

	err = readSSE(resp.Body, func(ev sseEvent) bool {
		if ev.Type != delivery.EventRequest {
			return true
		}
		r, refusal := delivery.ParseRequest([]byte(ev.Data))
		if refusal != nil {
			s.report(Event{Kind: "invalid_request", Stream: stream, Rule: string(refusal.Rule), Error: refusal.Error()})
			return true
		}
		s.report(Event{Kind: "request", Stream: stream, Version: r.Version, ID: r.ID, Reason: string(r.Reason), Shed: r.Shed.Name, User: r.User})
		if s.cfg.Silent || !s.answersReason(r.Reason) {
			return true
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.answer(ctx, stream, version, r); errors.Is(err, ErrFailClosed) {
				fatal.Store(&err)
				cancel()
			}
		}()
		return true
	})
	// How long the stream itself held, for Run's backoff: from its 200 to
	// its end, not counting the connect or the answers still finishing.
	s.held = time.Since(opened)
	// The stream has ended: answers still waiting are dropped, answers on
	// their way finish, and only then is the end reported, so a report never
	// shows a stream's end before its own answers.
	cancel()
	wg.Wait()
	s.report(Event{Kind: "end", Stream: stream})
	if f := fatal.Load(); f != nil {
		return *f
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return transportError(err)
	}
	return nil
}

// versionsHeader is the X-Shed-Delivery-Versions value to send ("" for
// none).
func (s *Source) versionsHeader() string {
	switch s.cfg.Versions {
	case "":
		return "2,3"
	case "none":
		return ""
	}
	return s.cfg.Versions
}

// answersReason reports whether requests of reason are answered.
func (s *Source) answersReason(reason delivery.Reason) bool {
	return s.cfg.AnswerReasons == nil || slices.Contains(s.cfg.AnswerReasons, string(reason))
}

// answer waits Delay, then posts the answer to r (twice when Twice). Its
// error is an answer it could not make (ErrFailClosed: none is sent, and
// the source stops).
func (s *Source) answer(ctx context.Context, stream string, streamVersion int, r *delivery.Request) error {
	id := r.ID
	if s.cfg.Delay > 0 {
		select {
		case <-ctx.Done():
			s.report(Event{Kind: "dropped", Stream: stream, ID: id})
			return nil
		case <-time.After(s.cfg.Delay):
		}
	}
	if ctx.Err() != nil {
		s.report(Event{Kind: "dropped", Stream: stream, ID: id})
		return nil
	}
	body, err := s.body(r, streamVersion)
	if err != nil {
		s.report(Event{Kind: "answer", Stream: stream, ID: id, Error: err.Error()})
		return err
	}
	attempts := 1
	if s.cfg.Twice {
		attempts = 2
	}
	for a := 1; a <= attempts; a++ {
		ev := s.post(stream, id, body)
		ev.Attempt = a
		s.report(ev)
	}
	return nil
}

// body is the answer to r: the refuse fixture's, or the canned answer
// (answerBody).
func (s *Source) body(r *delivery.Request, streamVersion int) ([]byte, error) {
	if s.cfg.Refuse != nil {
		return s.cfg.Refuse.Body(r.ID)
	}
	return s.answerBody(r, streamVersion)
}

// post sends one answer. It is not bound to the stream's context: an answer
// already on its way is sent whole, and the server judges it.
func (s *Source) post(stream, id string, body []byte) Event {
	ev := Event{Kind: "answer", Stream: stream, ID: id}
	client := s.answers
	if s.cfg.SecondConnection {
		stream = randomID()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url(delivery.AnswerPathPrefix+url.PathEscape(id)), bytes.NewReader(body))
	if err != nil {
		ev.Error = err.Error()
		return ev
	}
	req.Header.Set("Content-Type", "application/json")
	machine := s.cfg.MachineID
	if s.cfg.AnswerMachineID != "" {
		machine = s.cfg.AnswerMachineID
	}
	s.machineHeaders(req.Header, machine)
	req.Header.Set(delivery.HeaderStream, stream)
	resp, err := client.Do(req)
	if err != nil {
		ev.Error = transportError(err).Error()
		return ev
	}
	defer func() { _ = resp.Body.Close() }()
	ev.Status = resp.StatusCode
	if isRedirect(resp.StatusCode) {
		ev.Error = errRedirect
		return ev
	}
	if resp.StatusCode != http.StatusNoContent {
		ev.Code, ev.Rule = errorCode(resp.Body)
	}
	return ev
}

func (s *Source) url(path string) string {
	return strings.TrimSuffix(s.cfg.Server, "/") + path
}

func (s *Source) machineHeaders(h http.Header, machineID string) {
	h.Set(delivery.HeaderMachineID, machineID)
	h.Set(delivery.HeaderMachineName, url.PathEscape(s.cfg.MachineName))
}

// errorCode reads an error body's code and, for answer_refused, its rule.
func errorCode(r io.Reader) (code, rule string) {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		Rule string `json:"rule"`
	}
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil || json.Unmarshal(b, &body) != nil {
		return "", ""
	}
	return knownCode(body.Error.Code), knownRule(body.Rule)
}

// unknownText stands for a code or rule a response gave that the contract
// does not name: the source reports only names it knows, never text from
// the server as it came.
const unknownText = "unknown"

// knownCodes are the codes the contract names for the two routes (section
// 3a, "Error codes" and "Every refusal, in order").
var knownCodes = []string{
	config.ErrForbidden, config.ErrSourceIsService, config.ErrSourceMachineIDRequired, config.ErrSourceRateLimited,
	config.ErrSourceNotBound, config.ErrSourceDuplicateStream,
	delivery.CodeUnknownRequest, delivery.CodeNotStreamOwner, delivery.CodeAlreadyAnswered, delivery.CodeDeadlinePassed,
	delivery.CodeAnswerRefused,
}

// knownCode is code when the contract names it ("" stays ""), else
// unknownText.
func knownCode(code string) string {
	if code == "" || slices.Contains(knownCodes, code) {
		return code
	}
	return unknownText
}

// knownRule is rule when it is a rule of the contract ("" stays ""), else
// unknownText.
func knownRule(rule string) string {
	if rule == "" || delivery.ValidRule(delivery.Rule(rule)) {
		return rule
	}
	return unknownText
}

// randomID is 32 lowercase hex digits.
func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// NewMachineID is a fresh machine id.
func NewMachineID() string { return randomID() }
