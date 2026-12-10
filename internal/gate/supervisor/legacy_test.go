//go:build linux

package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/charliek/shed/internal/gate/control"
)

// v1Calls records every call a protocol-1 fixture gate received, as
// "call" or "hello/<protocol>".
type v1Calls struct {
	mu    sync.Mutex
	calls []string
}

func (c *v1Calls) add(s string) {
	c.mu.Lock()
	c.calls = append(c.calls, s)
	c.mu.Unlock()
}

func (c *v1Calls) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

// serveV1 starts an in-process gate of control protocol 1 (before plan
// 045) at the config's socket, answering token: hello in protocol 1 and
// status; any other protocol is refused with unsupported_version and the
// connection closed, as a gate of that build does. Every call is recorded,
// a set_state too (which it answers as a gate of protocol 1 would, with
// the state applied: so a test can see one was sent).
func (w *fakeWorld) serveV1(cfg *Config, token string) (*fakeGate, *v1Calls) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o700); err != nil {
		w.t.Fatal(err)
	}
	_ = os.Remove(cfg.SocketPath)
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		w.t.Fatal(err)
	}
	w.mu.Lock()
	w.nextST++
	st := w.nextST
	be := w.be()
	be.dead = make(chan struct{})
	w.mu.Unlock()
	w.writeProc(os.Getpid(), st, gateArgv(cfg.SocketPath), uint32(os.Getuid()))
	ctx, cancel := context.WithCancel(context.Background())
	fg := &fakeGate{start: st, cancel: cancel, served: make(chan struct{}), exited: make(chan struct{}), be: be}
	rec := &v1Calls{}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		defer close(fg.served)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveV1Conn(ctx, c, token, rec)
		}
	}()
	w.mu.Lock()
	w.gates = append(w.gates, fg)
	w.mu.Unlock()
	w.t.Cleanup(func() { w.kill(fg) })
	return fg, rec
}

func serveV1Conn(ctx context.Context, c net.Conn, token string, rec *v1Calls) {
	defer c.Close()
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		req, err := control.DecodeRequest(line)
		if err != nil {
			return
		}
		var resp *control.Response
		keep := true
		switch req.Call {
		case control.CallHello:
			p, _ := control.DecodeHelloParams(req.Params)
			rec.add(fmt.Sprintf("hello/%d", p.Protocol))
			if p.Protocol != 1 {
				resp, keep = control.NewError(req.ID, control.CodeUnsupportedVersion, "this gate speaks control protocol 1"), false
			} else {
				resp, _ = control.NewResult(req.ID, control.HelloResult{Protocol: 1, Build: "v0.14.1", Instance: token})
			}
		case control.CallStatus:
			rec.add(req.Call)
			resp, _ = control.NewResult(req.ID, control.StatusResult{Generation: 7})
		default:
			rec.add(req.Call)
			resp, _ = control.NewResult(req.ID, control.SetStateResult{Generation: 8})
		}
		data, _ := control.Encode(resp)
		if _, err := c.Write(data); err != nil || !keep {
			return
		}
	}
}

// legacyWorld runs a server that started a gate, stops the server, and
// puts a protocol-1 gate in the gate's place (an upgrade of the server
// binary while the earlier gate ran): the record names it (its start
// time, and socket, when given, else the configured one), and it answers
// token.
func legacyWorld(t *testing.T, socket string, token func(rec *Record) string) (*fakeWorld, *fakeGate, *v1Calls) {
	t.Helper()
	w := newFakeWorld(t)
	cfg := w.config()
	s1 := w.newSup(cfg)
	if err := s1.Add(context.Background(), addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	s1.Close()
	w.kill(w.current())
	rec, err := readRecord(cfg.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	at := cfg
	if socket != "" {
		at.SocketPath = socket
		rec.Socket = socket
	}
	old, calls := w.serveV1(&at, token(rec))
	rec.Start = old.start
	if err := writeRecord(cfg.RecordPath, rec); err != nil {
		t.Fatal(err)
	}
	return w, old, calls
}

// sol 2: a gate of control protocol 1 that answers the recorded token in
// that protocol (its pid, user and start time checked as for any gate) is
// stopped and replaced; it is never given a state.
func TestALegacyGateIsAuthenticatedAndReplaced(t *testing.T) {
	w, old, calls := legacyWorld(t, "", func(rec *Record) string { return rec.Instance })
	s2 := w.newSup(w.config())
	ctx := context.Background()
	if err := s2.Adopt(ctx); err != nil {
		t.Fatalf("Adopt = %v", err)
	}
	select {
	case <-old.exited:
	default:
		t.Fatal("the protocol-1 gate was not stopped")
	}
	if !w.logged("control protocol 1") {
		t.Fatalf("no log of the earlier protocol: %v", w.logs)
	}
	// It was asked hello in both protocols, and nothing else.
	if got := strings.Join(calls.all(), ","); got != "hello/2,hello/1" {
		t.Fatalf("the protocol-1 gate got %s", got)
	}
	if err := s2.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if n, _ := w.count(); n != 2 {
		t.Fatalf("spawns = %d, want the replacement", n)
	}
	if got := strings.Join(w.current().be.names(), ","); got != "alpha" {
		t.Fatalf("the replacement holds %q", got)
	}
}

// A protocol-1 gate that answers another token is a suspect: never
// signalled, by adoption or by the retry.
func TestALegacyGateWithAnotherTokenIsNeverSignalled(t *testing.T) {
	w, old, calls := legacyWorld(t, "", func(*Record) string { return "0123456789abcdef" })
	s2 := w.newSup(w.config())
	ctx := context.Background()
	if err := s2.Adopt(ctx); err == nil {
		t.Fatal("Adopt with a suspect = nil")
	}
	if err := s2.Add(ctx, addrA, shed("alpha")); err == nil {
		t.Fatal("Add with a suspect = nil")
	}
	if _, sigs := w.count(); len(sigs) != 0 {
		t.Fatalf("the suspect was signalled: %v", sigs)
	}
	select {
	case <-old.exited:
		t.Fatal("the suspect was stopped")
	default:
	}
	for _, c := range calls.all() {
		if !strings.HasPrefix(c, "hello/") {
			t.Fatalf("the suspect got %s", c)
		}
	}
}

// A record naming a socket outside this deployment's runtime directory (a
// record copied from another deployment of the same server name): a
// protocol-1 gate there is never asked in protocol 1, nor signalled.
func TestALegacyGateOutsideTheRuntimeDirectoryIsNeverSignalled(t *testing.T) {
	other := filepath.Join(t.TempDir(), "elsewhere", "control.sock")
	w, old, calls := legacyWorld(t, other, func(rec *Record) string { return rec.Instance })
	s2 := w.newSup(w.config())
	if err := s2.Adopt(context.Background()); err == nil {
		t.Fatal("Adopt with a suspect = nil")
	}
	if _, sigs := w.count(); len(sigs) != 0 {
		t.Fatalf("signalled: %v", sigs)
	}
	select {
	case <-old.exited:
		t.Fatal("stopped")
	default:
	}
	// Asked hello in this protocol only: the restarter's retry may ask it
	// again, never in protocol 1.
	got := calls.all()
	if len(got) == 0 {
		t.Fatal("the gate was never asked")
	}
	for _, c := range got {
		if c != "hello/2" {
			t.Fatalf("the gate got %s", strings.Join(got, ","))
		}
	}
	if !w.logged("outside this server's runtime directory") {
		t.Fatalf("no reason logged: %v", w.logs)
	}
}
