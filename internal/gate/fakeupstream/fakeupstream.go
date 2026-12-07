// Package fakeupstream is the fake upstream of plan 045's live suite
// (tests/integration/test_gate_credentials.py): an HTTPS server (h2 and
// HTTP/1.1) that a gatetest gate reaches for *.example.test names
// (network.gate.test.hosts maps them to its address and port, its CA is
// network.gate.test.roots), and that checks every request carries the real
// credential the gate put in place of the guest's placeholder:
//
//   - the git hosts serve git smart HTTP (git http-backend over CGI on a
//     bare repository it creates, when git is on the host; otherwise a Go
//     fake that accepts a push), behind Authorization: Basic with the real
//     token as the password;
//   - the API hosts answer GET /user behind Authorization: Bearer or token
//     with the real token;
//   - the model hosts answer POST /v1/messages behind x-api-key with the
//     real key, with a streamed SSE body.
//
// Every credential value it receives is appended to a 0600 file (received,
// the suite's positive control); every request is logged without any value
// (requests.jsonl), and one with no, a wrong or a placeholder credential is
// answered 401.
//
// For tests only: its command (cmd/shed-fake-upstream) is built by `make
// fake-upstream` into bin/test/, no release ships it, and no other main
// package of the module reaches this package (imports_test.go).
package fakeupstream

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The files the fake writes in its state directory, beside the CA's.
const (
	// ReceivedFile holds every credential value received, one JSON line
	// each (0600): the positive control.
	ReceivedFile = "received.jsonl"
	// RequestsFile logs every request with its outcome, never a value.
	RequestsFile = "requests.jsonl"
	// GitDir is the git project root (the bare repository lies under it).
	GitDir = "git"
)

// The default names, as the live suite maps them (--gate-host-map), and
// github.com among the git hosts: the suite's shorthand case leaves it
// unmapped, since `--repo owner/name` on a gated shed clones it (plan 045
// G13). Only a gatetest gate trusts this server's CA.
var (
	DefaultGitHosts   = []string{"github.example.test", "gist.github.example.test", "github.com"}
	DefaultAPIHosts   = []string{"api.github.example.test"}
	DefaultModelHosts = []string{"api.anthropic.example.test"}
)

const (
	DefaultLogin = "shed-ref"
	DefaultRepo  = "shed-ref/fake.git"
)

// Outcomes of a request's credential check.
const (
	OutcomeOK          = "ok"
	OutcomeAbsent      = "absent"
	OutcomePlaceholder = "placeholder"
	OutcomeWrong       = "wrong"
	OutcomeMalformed   = "malformed"
)

// The placeholder's shape (plan 045 G3): `shedgate_` and 32 lower-case
// base32 characters.
var placeholderRE = regexp.MustCompile(`^shedgate_[a-z2-7]{32}$`)

// Config is one fake upstream.
type Config struct {
	// Dir is the state directory: the CA, the logs and the repository.
	Dir string
	// Listen is the address and port to listen on (port 0: any).
	Listen string
	// GitHosts, APIHosts and ModelHosts are the names served (nil: the
	// defaults). A name may be an IP address (tests).
	GitHosts, APIHosts, ModelHosts []string
	// TokenFile holds the real GitHub token, ModelKeyFile the real model
	// key: one accepted value per line, read again at every request (a
	// provision with a new value needs no restart).
	TokenFile, ModelKeyFile string
	// Login is the API's /user login and the repository's REMOTE_USER.
	Login string
	// Repo is the repository's path under the git root (`owner/name.git`).
	Repo string
	// Git is the git backend: auto (http-backend when git has one, else
	// the Go fake), http-backend or go.
	Git string
	// Log, when set, gets one line per request (no value).
	Log io.Writer
}

// Server is a running fake upstream.
type Server struct {
	cfg     Config
	ca      *CA
	ln      net.Listener
	srv     *http.Server
	git     http.Handler
	gitKind string
	goGit   *goGit

	mu       sync.Mutex
	received *os.File
	requests *os.File
}

// Ready is the line the command prints once it listens.
type Ready struct {
	Event      string   `json:"event"`
	Listen     string   `json:"listen"`
	CA         string   `json:"ca"`
	Git        string   `json:"git"`
	Repo       string   `json:"repo"`
	Login      string   `json:"login"`
	GitHosts   []string `json:"git_hosts"`
	APIHosts   []string `json:"api_hosts"`
	ModelHosts []string `json:"model_hosts"`
	Received   string   `json:"received"`
	Requests   string   `json:"requests"`
}

// New checks cfg, loads or makes the CA, prepares the git backend, and
// listens; Serve then serves.
func New(cfg Config) (*Server, error) {
	if cfg.Dir == "" {
		return nil, errors.New("no state directory")
	}
	if cfg.Listen == "" {
		return nil, errors.New("no listen address")
	}
	if cfg.GitHosts == nil {
		cfg.GitHosts = DefaultGitHosts
	}
	if cfg.APIHosts == nil {
		cfg.APIHosts = DefaultAPIHosts
	}
	if cfg.ModelHosts == nil {
		cfg.ModelHosts = DefaultModelHosts
	}
	cfg.GitHosts, cfg.APIHosts, cfg.ModelHosts = canonical(cfg.GitHosts), canonical(cfg.APIHosts), canonical(cfg.ModelHosts)
	all := slices.Concat(cfg.GitHosts, cfg.APIHosts, cfg.ModelHosts)
	if len(all) == 0 {
		return nil, errors.New("no host to serve")
	}
	seen := map[string]bool{}
	for _, h := range all {
		if h == "" || strings.ContainsAny(h, " /:*") {
			return nil, fmt.Errorf("%q is not a host name", h)
		}
		if seen[h] {
			return nil, fmt.Errorf("%s is named twice", h)
		}
		seen[h] = true
	}
	if cfg.Login == "" {
		cfg.Login = DefaultLogin
	}
	if cfg.Repo == "" {
		cfg.Repo = DefaultRepo
	}
	if err := checkRepo(cfg.Repo); err != nil {
		return nil, err
	}
	if cfg.Git == "" {
		cfg.Git = "auto"
	}
	ca, err := EnsureCA(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("the CA: %w", err)
	}
	s := &Server{cfg: cfg, ca: ca}
	if s.git, s.gitKind, s.goGit, err = gitBackend(cfg); err != nil {
		return nil, err
	}
	if s.received, err = openLog(filepath.Join(cfg.Dir, ReceivedFile)); err != nil {
		return nil, err
	}
	if s.requests, err = openLog(filepath.Join(cfg.Dir, RequestsFile)); err != nil {
		_ = s.received.Close()
		return nil, err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		s.closeLogs()
		return nil, err
	}
	s.ln = ln
	var names []string
	var ips []net.IP
	for _, h := range all {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			names = append(names, h)
		}
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); ok && !ta.IP.IsUnspecified() && !slices.ContainsFunc(ips, ta.IP.Equal) {
		ips = append(ips, ta.IP)
	}
	leaf, err := ca.Leaf(names, ips)
	if err != nil {
		_ = ln.Close()
		s.closeLogs()
		return nil, err
	}
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	s.srv = &http.Server{
		Handler:           s,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
		Protocols:         protos,
		ReadHeaderTimeout: 30 * time.Second,
	}
	return s, nil
}

func canonical(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// A file left from before keeps no wider mode.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (s *Server) closeLogs() {
	_ = s.received.Close()
	_ = s.requests.Close()
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// CA is the test CA (its PEM is network.gate.test.roots).
func (s *Server) CA() *CA { return s.ca }

// GitKind is the git backend in use: http-backend or go.
func (s *Server) GitKind() string { return s.gitKind }

// PushedRefs are the refs the Go fake accepted pushes to (nil with
// http-backend, whose repository holds them).
func (s *Server) PushedRefs() []string {
	if s.goGit == nil {
		return nil
	}
	return s.goGit.pushed()
}

// Ready describes the running server.
func (s *Server) Ready() Ready {
	return Ready{
		Event: "ready", Listen: s.ln.Addr().String(), CA: s.ca.PEMPath, Git: s.gitKind,
		Repo: "/" + s.cfg.Repo, Login: s.cfg.Login,
		GitHosts: s.cfg.GitHosts, APIHosts: s.cfg.APIHosts, ModelHosts: s.cfg.ModelHosts,
		Received: filepath.Join(s.cfg.Dir, ReceivedFile), Requests: filepath.Join(s.cfg.Dir, RequestsFile),
	}
}

// Serve serves until Shutdown (http.ErrServerClosed then).
func (s *Server) Serve() error { return s.srv.ServeTLS(s.ln, "", "") }

// Shutdown stops the server and closes its logs.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.srv.Shutdown(ctx)
	s.mu.Lock()
	s.closeLogs()
	s.mu.Unlock()
	return err
}

// --- requests -----------------------------------------------------------

type requestEntry struct {
	Time    string `json:"time"`
	Host    string `json:"host"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Service string `json:"service,omitempty"`
	Proto   string `json:"proto"`
	Route   string `json:"route"`
	Kind    string `json:"kind,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Status  int    `json:"status"`
}

type receivedEntry struct {
	Time    string `json:"time"`
	Host    string `json:"host"`
	Kind    string `json:"kind"`
	Outcome string `json:"outcome"`
	Value   string `json:"value"`
}

func (s *Server) logRequest(e requestEntry) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(e)
	s.mu.Lock()
	_, _ = s.requests.Write(append(b, '\n'))
	s.mu.Unlock()
	if s.cfg.Log != nil {
		fmt.Fprintf(s.cfg.Log, "fake-upstream: %d %s %s %s %s %s %s\n", e.Status, e.Outcome, e.Route, e.Host, e.Proto, e.Method, e.Path)
	}
}

func (s *Server) logReceived(host, kind, outcome, value string) {
	b, _ := json.Marshal(receivedEntry{Time: time.Now().UTC().Format(time.RFC3339Nano), Host: host, Kind: kind, Outcome: outcome, Value: value})
	s.mu.Lock()
	_, _ = s.received.Write(append(b, '\n'))
	s.mu.Unlock()
}

// readValues reads an accepted-value file: one value per line, blank lines
// skipped. A missing or unreadable file accepts nothing.
func readValues(path string) []string {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if v := strings.TrimSpace(sc.Text()); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// judge says what a presented value is against the accepted ones.
func judge(value string, accepted []string) string {
	for _, a := range accepted {
		if subtle.ConstantTimeCompare([]byte(value), []byte(a)) == 1 {
			return OutcomeOK
		}
	}
	if placeholderRE.MatchString(value) {
		return OutcomePlaceholder
	}
	return OutcomeWrong
}

func hostOf(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOf(r)
	e := requestEntry{Host: host, Method: r.Method, Path: r.URL.Path, Service: r.URL.Query().Get("service"), Proto: r.Proto}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		e.Status = sw.status
		s.logRequest(e)
	}()
	switch {
	case slices.Contains(s.cfg.GitHosts, host):
		e.Route = "git"
		if e.Kind, e.Outcome = s.checkBasic(r, host); e.Outcome != OutcomeOK {
			sw.Header().Set("WWW-Authenticate", `Basic realm="shed-fake-upstream"`)
			unauthorized(sw)
			return
		}
		s.git.ServeHTTP(sw, r)
	case slices.Contains(s.cfg.APIHosts, host):
		e.Route = "api"
		if e.Kind, e.Outcome = s.checkBearer(r, host); e.Outcome != OutcomeOK {
			unauthorized(sw)
			return
		}
		s.api(sw, r)
	case slices.Contains(s.cfg.ModelHosts, host):
		e.Route = "model"
		if e.Kind, e.Outcome = s.checkAPIKey(r, host); e.Outcome != OutcomeOK {
			unauthorized(sw)
			return
		}
		s.model(sw, r)
	default:
		e.Route = "unknown"
		http.Error(sw, "unknown host", http.StatusNotFound)
	}
}

// checkBasic: Authorization: Basic with the real token as the password
// (the user is whatever the client sent: the gate keeps the guest's).
func (s *Server) checkBasic(r *http.Request, host string) (kind, outcome string) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", OutcomeAbsent
	}
	_, pass, ok := r.BasicAuth()
	if !ok {
		s.logReceived(host, "authorization", OutcomeMalformed, h)
		return "authorization", OutcomeMalformed
	}
	outcome = judge(pass, readValues(s.cfg.TokenFile))
	s.logReceived(host, "basic", outcome, pass)
	return "basic", outcome
}

// checkBearer: Authorization: Bearer <real> or token <real>.
func (s *Server) checkBearer(r *http.Request, host string) (kind, outcome string) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", OutcomeAbsent
	}
	scheme, value, ok := strings.Cut(h, " ")
	scheme = strings.ToLower(scheme)
	value = strings.TrimSpace(value)
	if !ok || (scheme != "bearer" && scheme != "token") || value == "" {
		s.logReceived(host, "authorization", OutcomeMalformed, h)
		return "authorization", OutcomeMalformed
	}
	outcome = judge(value, readValues(s.cfg.TokenFile))
	s.logReceived(host, scheme, outcome, value)
	return scheme, outcome
}

// checkAPIKey: x-api-key: <real>.
func (s *Server) checkAPIKey(r *http.Request, host string) (kind, outcome string) {
	v := r.Header.Get("X-Api-Key")
	if v == "" {
		return "", OutcomeAbsent
	}
	outcome = judge(v, readValues(s.cfg.ModelKeyFile))
	s.logReceived(host, "x-api-key", outcome, v)
	return "x-api-key", outcome
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"message":"Bad credentials"}`+"\n")
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/user" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"login": s.cfg.Login, "id": 1, "type": "User"})
}

// model answers POST /v1/messages with a streamed SSE body, flushed event
// by event.
func (s *Server) model(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/messages" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	events := []struct{ name, data string }{
		{"message_start", `{"type":"message_start","message":{"id":"msg_fake","type":"message","role":"assistant","model":"fake","content":[]}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"fake "}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"upstream "}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"streamed"}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`},
		{"message_stop", `{"type":"message_stop"}`},
	}
	for i, ev := range events {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, ev.data); err != nil {
			return
		}
		_ = rc.Flush()
		if i < len(events)-1 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush lets the CGI handler and the Go fake stream through the wrapper.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
