package api

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/users"
	"github.com/charliek/shed/internal/users/userstest"
)

// A network log follow is held to what a new request would be allowed, for
// as long as it runs, and to the server's bounds on reads and follows.

// testClock is a clock a test moves while a stream runs.
type testClock struct{ ns atomic.Int64 }

func newTestClock() *testClock {
	c := &testClock{}
	c.ns.Store(time.Now().UnixNano())
	return c
}
func (c *testClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *testClock) add(d time.Duration) { c.ns.Add(int64(d)) }
func (c *testClock) install(s *Server)   { s.busNow = c.now }

// followStream is an open follow: its lines as they come, empty ones (the
// heartbeat) included.
type followStream struct {
	resp *http.Response
	rd   *bufio.Reader
	ctx  context.Context
}

// openFollow opens a follow of path against h (over HTTP/2 and TLS when
// http2 is set), presenting
// cert on every request the server receives.
func openFollow(t *testing.T, h http.Handler, cert *x509.Certificate, path string, http2 bool) *followStream {
	t.Helper()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			cs := *r.TLS
			cs.PeerCertificates = []*x509.Certificate{cert}
			r.TLS = &cs
		} else {
			r = withClientCert(r, cert)
		}
		h.ServeHTTP(w, r)
	})
	var srv *httptest.Server
	if http2 {
		srv = httptest.NewUnstartedServer(wrapped)
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv = httptest.NewServer(wrapped)
	}
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if http2 && resp.ProtoMajor != 2 {
		t.Fatalf("not HTTP/2: %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("follow = %d %s", resp.StatusCode, b)
	}
	return &followStream{resp: resp, rd: bufio.NewReader(resp.Body), ctx: ctx}
}

// next returns the next line's host, "" for a heartbeat, and ok false when
// the stream ended (or failed).
func (f *followStream) next(t *testing.T) (host string, ok bool) {
	t.Helper()
	line, err := f.rd.ReadString('\n')
	if err != nil {
		return "", false
	}
	if strings.TrimSpace(line) == "" {
		return "", true
	}
	var l struct {
		Gap bool `json:"gap"`
		config.NetworkLogLine
	}
	if err := json.Unmarshal([]byte(line), &l); err != nil {
		t.Fatalf("line %q: %v", line, err)
	}
	if l.Gap {
		if strings.TrimSpace(line) != config.NetworkLogGapLine {
			t.Errorf("gap line %q", line)
		}
		return gapMark, true
	}
	return l.Host, true
}

// gapMark is what next returns for a gap line.
const gapMark = "<gap>"

// nextHost skips heartbeats.
func (f *followStream) nextHost(t *testing.T) (string, bool) {
	t.Helper()
	for {
		h, ok := f.next(t)
		if !ok || h != "" {
			return h, ok
		}
	}
}

// followServer is the network test server with a users fake the test
// changes, a clock it moves, and quick follow timing.
func followServer(t *testing.T) (*gateFakeBackend, *Server, http.Handler, *userstest.Fake, *testClock) {
	t.Helper()
	be := newGateFakeBackend(t)
	s, h := networkTestServer(t, be, false)
	f := userLookup()
	s.SetUserLookup(f)
	clock := newTestClock()
	clock.install(s)
	s.networkLogPoll = 10 * time.Millisecond
	return be, s, h, f, clock
}

// TestNetworkLogFollowEndsWhenAccessEnds: the caller of a follow is
// authenticated again before each batch: a key removed from the user list,
// an expired certificate (a person's or a service client's), and an admin
// following another person's shed who is no longer an admin each end the
// stream before another line is sent.
func TestNetworkLogFollowEndsWhenAccessEnds(t *testing.T) {
	const path = "/api/sheds/box/network/log?follow=true"
	t.Run("the key removed", func(t *testing.T) {
		be, _, h, f, _ := followServer(t)
		created := be.sheds["box"].CreatedAt
		st := openFollow(t, h, testClientCert(rootFP, "control", time.Hour), path, false)
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "before.example.test", 443))
		if got, _ := st.nextHost(t); got != "before.example.test" {
			t.Fatalf("before: %q", got)
		}
		f.RemoveKey(rootFP)
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "after.example.test", 443))
		if got, ok := st.nextHost(t); ok {
			t.Errorf("a removed key still gets lines: %q", got)
		}
	})
	t.Run("no longer an admin", func(t *testing.T) {
		be, _, h, f, _ := followServer(t)
		created := be.sheds["box"].CreatedAt
		st := openFollow(t, h, testClientCert(rootFP, "control", time.Hour), path, false)
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "before.example.test", 443))
		if got, _ := st.nextHost(t); got != "before.example.test" {
			t.Fatalf("before: %q", got)
		}
		f.AddUser(users.User{Name: "root"}) // root, as a user who is not an admin
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "after.example.test", 443))
		if got, ok := st.nextHost(t); ok {
			t.Errorf("alice's shed still followed by a user who is not an admin: %q", got)
		}
	})
	t.Run("the certificate expired", func(t *testing.T) {
		be, _, h, _, clock := followServer(t)
		created := be.sheds["box"].CreatedAt
		st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), path, false)
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "before.example.test", 443))
		if got, _ := st.nextHost(t); got != "before.example.test" {
			t.Fatalf("before: %q", got)
		}
		clock.add(2 * time.Hour)
		writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "after.example.test", 443))
		if got, ok := st.nextHost(t); ok {
			t.Errorf("an expired certificate still gets lines: %q", got)
		}
	})
	t.Run("a service certificate expired", func(t *testing.T) {
		created := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
		be := &gateFakeBackend{userFakeBackend: newUserFakeBackend(), auditPath: t.TempDir() + "/audit.jsonl", states: map[string]config.ShedGateState{}}
		be.setShed(config.Shed{Name: "nocturn-x", Owner: testClientName, Status: config.StatusRunning, CreatedAt: created, NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"github"}})
		s, h := clientTestServer(t, be, defaultTestPolicy())
		clock := newTestClock()
		clock.install(s)
		s.networkLogPoll = 10 * time.Millisecond
		st := openFollow(t, h, serviceLeaf(testClientName), "/api/sheds/nocturn-x/network/log?follow=true", false)
		writeGateLog(t, be.auditPath, 0, gateLine("nocturn-x", created, "deny", "not_in_rules", "before.example.test", 443))
		if got, _ := st.nextHost(t); got != "before.example.test" {
			t.Fatalf("before: %q", got)
		}
		clock.add(2 * time.Hour)
		writeGateLog(t, be.auditPath, 0, gateLine("nocturn-x", created, "deny", "not_in_rules", "after.example.test", 443))
		if got, ok := st.nextHost(t); ok {
			t.Errorf("an expired service certificate still gets lines: %q", got)
		}
	})
	t.Run("while idle", func(t *testing.T) {
		_, _, h, f, _ := followServer(t)
		st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), path, false)
		f.RemoveKey(aliceFP)
		// No line is written: the periodic check ends the stream.
		if _, ok := st.nextHost(t); ok {
			t.Error("the stream went on")
		}
		if st.ctx.Err() != nil {
			t.Error("the stream did not end on its own")
		}
	})
}

// TestNetworkLogFollowIdleOverHTTP2: a follow that wrote a line and then
// has nothing to send for longer than a write's deadline is not reset (the
// deadline is cleared once a write is flushed): it gets its heartbeat, then
// the next line.
func TestNetworkLogFollowIdleOverHTTP2(t *testing.T) {
	be, s, h, _, _ := followServer(t)
	s.networkLogWriteTimeout = 100 * time.Millisecond
	s.networkLogHeartbeat = 400 * time.Millisecond
	created := be.sheds["box"].CreatedAt
	writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "first.example.test", 443))
	st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), "/api/sheds/box/network/log?follow=true", true)
	if got, ok := st.next(t); !ok || got != "first.example.test" {
		t.Fatalf("backlog: %q %v", got, ok)
	}
	// Idle for four write deadlines: a heartbeat comes, not a reset.
	start := time.Now()
	if got, ok := st.next(t); !ok || got != "" {
		t.Fatalf("after idling: %q %v (after %s)", got, ok, time.Since(start))
	}
	if time.Since(start) < 300*time.Millisecond {
		t.Errorf("the heartbeat came after %s", time.Since(start))
	}
	writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "later.example.test", 443))
	if got, ok := st.nextHost(t); !ok || got != "later.example.test" {
		t.Fatalf("after the heartbeat: %q %v", got, ok)
	}
}

// TestNetworkLogAdmission: reads and follows of network logs are bounded
// per caller and in all; over a bound is 429 NETWORK_LOG_BUSY with
// Retry-After, and a slot is given back when its read or follow ends.
func TestNetworkLogAdmission(t *testing.T) {
	_, s, h, _, _ := followServer(t)
	busy := func(r apiResp, what string) {
		t.Helper()
		if r.code != http.StatusTooManyRequests || r.errCode(t) != config.ErrNetworkLogBusy || r.header.Get("Retry-After") == "" {
			t.Errorf("%s: %d %s (Retry-After %q)", what, r.code, r.body, r.header.Get("Retry-After"))
		}
	}
	// Reads: alice holds her two; another of hers is refused, root's is
	// not, until the server's are taken too.
	s.networkLogAdmit.maxScans = 3
	r1, _ := s.networkLogAdmit.acquire("user:alice", false)
	r2, _ := s.networkLogAdmit.acquire("user:alice", false)
	busy(doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""), "alice's third read")
	if r := doAs(h, rootFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusOK {
		t.Errorf("root's read: %d %s", r.code, r.body)
	}
	r3, _ := s.networkLogAdmit.acquire("user:root", false)
	busy(doAs(h, rootFP, "GET", "/api/sheds/box/network/log", ""), "a read past the server's bound")
	r1()
	r1() // twice is once
	if r := doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusOK {
		t.Errorf("alice's read once one ended: %d %s", r.code, r.body)
	}
	r2()
	r3()

	// Follows: one per caller here.
	s.networkLogAdmit.maxFollowsPer = 1
	st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), "/api/sheds/box/network/log?follow=true", false)
	busy(doAs(h, aliceFP, "GET", "/api/sheds/box/network/log?follow=true", ""), "alice's second follow")
	if r := doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusOK {
		t.Errorf("a read beside a follow: %d %s", r.code, r.body)
	}
	st.resp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.networkLogAdmit.mu.Lock()
		n := s.networkLogAdmit.follows
		s.networkLogAdmit.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a closed follow kept its slot")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The backlog is the first write of lines: it is sent only once the caller
// is authenticated again, so access lost while the first read ran sends
// nothing.
func TestNetworkLogFollowBacklogRechecked(t *testing.T) {
	be, s, h, f, _ := followServer(t)
	created := be.sheds["box"].CreatedAt
	writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "backlog.example.test", 443))
	s.networkLogScanned = func() { f.RemoveKey(rootFP) }
	st := openFollow(t, h, testClientCert(rootFP, "control", time.Hour), "/api/sheds/box/network/log?follow=true", false)
	if got, ok := st.nextHost(t); ok {
		t.Errorf("the backlog was sent after the key was removed: %q", got)
	}
	if st.ctx.Err() != nil {
		t.Error("the stream did not end on its own")
	}
}

// With every read slot taken (by others' reads), a follow is still
// checked every few polls and still sends its heartbeat: a revoked follow
// ends.
func TestNetworkLogFollowChecksWhileReadsAreFull(t *testing.T) {
	_, s, h, f, _ := followServer(t)
	s.networkLogHeartbeat = 30 * time.Millisecond
	s.networkLogAdmit.maxScans = 1
	st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), "/api/sheds/box/network/log?follow=true", false)
	release, ok := s.networkLogAdmit.acquire("user:other", false)
	if !ok {
		t.Fatal("the slot")
	}
	defer release()
	if got, ok := st.next(t); !ok || got != "" {
		t.Fatalf("no heartbeat while the reads are full: %q %v", got, ok)
	}
	f.RemoveKey(aliceFP)
	for {
		got, ok := st.next(t)
		if !ok {
			break
		}
		if got != "" {
			t.Fatalf("a line: %q", got)
		}
	}
	if st.ctx.Err() != nil {
		t.Error("the revoked follow did not end while the reads were full")
	}
}

// A follow that falls further behind than one read reaches says so with a
// gap line, then goes on with the newest lines.
func TestNetworkLogFollowGap(t *testing.T) {
	be, s, h, _, _ := followServer(t)
	// One read reaches 5 lines.
	s.networkLogBudget = audit.Budget{Lines: 5, Bytes: 1}
	created := be.sheds["box"].CreatedAt
	writeGateLog(t, be.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "first.example.test", 443))
	st := openFollow(t, h, testClientCert(aliceFP, "control", time.Hour), "/api/sheds/box/network/log?follow=true", false)
	if got, _ := st.nextHost(t); got != "first.example.test" {
		t.Fatalf("backlog: %q", got)
	}
	// 20 are written before the next poll can read them (the poll waits
	// on alice's read slots, which the test holds).
	release, _ := s.networkLogAdmit.acquire("user:alice", false)
	release2, _ := s.networkLogAdmit.acquire("user:alice", false)
	var recs []gate.Record
	for i := range 20 {
		recs = append(recs, gateLine("box", created, "deny", "not_in_rules", fmt.Sprintf("h%02d.example.test", i), 443))
	}
	writeGateLog(t, be.auditPath, 0, recs...)
	release()
	release2()
	if got, ok := st.nextHost(t); !ok || got != gapMark {
		t.Fatalf("no gap line: %q %v", got, ok)
	}
	var got []string
	for range 5 {
		h, _ := st.nextHost(t)
		got = append(got, h)
	}
	if got[0] != "h15.example.test" || got[4] != "h19.example.test" {
		t.Errorf("after the gap: %v", got)
	}
}

// A read's slot is given back however the read ends, a panic included.
func TestNetworkLogScanSlotReleasedOnPanic(t *testing.T) {
	var s Server
	s.networkLogAdmit.maxScansPer = 1
	func() {
		defer func() { _ = recover() }()
		s.withScanSlot("user:alice", func() { panic("a reader that fails") })
	}()
	if !s.withScanSlot("user:alice", func() {}) {
		t.Error("the slot was kept by the read that panicked")
	}
	s.networkLogAdmit.mu.Lock()
	defer s.networkLogAdmit.mu.Unlock()
	if s.networkLogAdmit.scans != 0 || len(s.networkLogAdmit.scansBy) != 0 {
		t.Errorf("slots held: %d %v", s.networkLogAdmit.scans, s.networkLogAdmit.scansBy)
	}
}

// A read whose reader never reads its answer keeps its slot only until the
// write's deadline.
func TestNetworkLogReadSlotBoundedByWrite(t *testing.T) {
	be, s, h, _, _ := followServer(t)
	s.networkLogWriteTimeout = 200 * time.Millisecond
	created := be.sheds["box"].CreatedAt
	long := strings.Repeat("a", 200)
	var recs []gate.Record
	for i := range 1000 {
		recs = append(recs, gateLine("box", created, "deny", "not_in_rules", fmt.Sprintf("%s%04d.example.test", long, i), 443))
	}
	writeGateLog(t, be.auditPath, 0, recs...)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, withClientCert(r, testClientCert(aliceFP, "control", time.Hour)))
	}))
	srv.Listener.Close()
	srv.Listener = smallWriteListener{ln}
	srv.Start()
	t.Cleanup(srv.Close)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(1024)
	if _, err := fmt.Fprintf(conn, "GET /api/sheds/box/network/log?limit=1000 HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	scans := func() int {
		s.networkLogAdmit.mu.Lock()
		defer s.networkLogAdmit.mu.Unlock()
		return s.networkLogAdmit.scans
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: scans %d", what, scans())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("the read to hold its slot", func() bool { return scans() == 1 })
	// The reader still reads nothing.
	waitFor("the slot given back at the write's deadline", func() bool { return scans() == 0 })
}

// smallWriteListener gives each connection a small send buffer, so a
// reader that does not read blocks the server's write.
type smallWriteListener struct{ net.Listener }

func (l smallWriteListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(4096)
	}
	return c, err
}
