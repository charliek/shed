package gate

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The barrier: a connection or datagram a shed left queued in the gate's
// sockets when a state removed it is never read after the acknowledgement,
// so it is never judged as the next holder of its address. Here every loop
// is paused before it reads; alpha's HTTP connection and DNS datagram are
// queued; the server removes alpha and then gives its address to bravo
// (whose rules allow the same name); the loops then run. The queued
// connection is reset, the datagram gets no answer, and nothing is
// recorded as bravo's; bravo's own traffic after works.
func TestABarrierDropsWhatARemovedShedLeftQueued(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unpause := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unpause)
	e := newEnv(t, func(c *Config) {
		c.beforeRead = func(string) { <-release }
	})
	bravo := ShedIdentity{Name: "bravo", CreatedAt: t0.Add(time.Hour), ID: "id-bravo"}
	e.load(entry("api.example.test"))

	queued := e.connect(e.g.Addrs().HTTP)
	if _, err := io.WriteString(queued, "GET /queued HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	m.SetQuestion("api.example.test.", dns.TypeA)
	wire, _ := m.Pack()
	udp, err := net.Dial("udp4", e.g.Addrs().DNSUDP.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if _, err := udp.Write(wire); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		if _, err := e.g.SetState(2, nil); err != nil {
			done <- err
			return
		}
		_, err := e.g.SetState(3, map[netip.Addr]ShedState{loopback: {Identity: bravo, Policy: polJSON(t, true, entry("api.example.test"))}})
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	unpause()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the states were not acknowledged")
	}
	e.gen = 3

	_ = queued.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, err := http.ReadResponse(bufio.NewReader(queued), nil); err == nil {
		t.Fatalf("alpha's queued connection was served after its removal: %s", resp.Status)
	} else if strings.Contains(err.Error(), "timeout") {
		t.Fatalf("alpha's queued connection is still open: %v", err)
	}
	_ = udp.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	if n, err := udp.Read(buf); err == nil {
		t.Fatalf("alpha's queued datagram was answered after its removal (%d bytes)", n)
	}
	e.mu.Lock()
	for _, r := range e.reqs {
		if r.requestURI == "/queued" {
			t.Errorf("alpha's queued request reached the upstream")
		}
	}
	e.mu.Unlock()
	for _, r := range e.sink.all() {
		if r.Shed == "bravo" {
			t.Errorf("alpha's queued traffic was recorded as bravo's: %+v", r)
		}
	}
	// The listeners that replaced them serve bravo.
	in, err := e.query("udp", "api.example.test", dns.TypeA)
	if err != nil || len(aAddrs(in)) == 0 {
		t.Fatalf("bravo's query after the barrier: %v %v", in, err)
	}
	_, send, _ := e.httpConn()
	if resp := send("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("bravo's request after the barrier: %s", resp.Status)
	}
}

// A state that removes nothing replaces no listener: the barrier is only
// for removals.
func TestAStateThatRemovesNothingKeepsTheListeners(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	e.g.lnMu.Lock()
	before := e.g.tcpLns[0]
	e.g.lnMu.Unlock()
	e.load(entry("api.example.test"), entry("ws.example.test"))
	e.g.lnMu.Lock()
	after := e.g.tcpLns[0]
	e.g.lnMu.Unlock()
	if before != after {
		t.Error("a state that adds a rule replaced the listeners")
	}
	e.setState(nil)
	e.g.lnMu.Lock()
	removed := e.g.tcpLns[0]
	e.g.lnMu.Unlock()
	if removed == after {
		t.Error("a state that removes a shed kept the listeners")
	}
}

// A kernel that would move a closed listener's queue to its successor
// (tcp_migrate_req) defeats the barrier: the gate refuses to listen, and a
// removal fails and stops the gate rather than be acknowledged.
func TestTheBarrierRefusesAKernelThatMovesTheQueue(t *testing.T) {
	if !barrierCheckable() {
		t.Skip("Linux only")
	}
	e := newEnv(t)
	g, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Listen(); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- g.Serve(context.Background()) }()
	if _, err := g.SetState(1, map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: polJSON(t, false, entry("api.example.test"))}}); err != nil {
		t.Fatal(err)
	}
	setMigrateReq(t, "1\n")
	if _, err := g.SetState(2, nil); err == nil || !strings.Contains(err.Error(), "tcp_migrate_req") {
		t.Fatalf("a removal with tcp_migrate_req on = %v, want refused", err)
	}
	select {
	case err := <-served:
		if err == nil || !strings.Contains(err.Error(), "tcp_migrate_req") {
			t.Fatalf("the gate ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the gate kept serving after a failed barrier")
	}
	g2, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g2.Listen(); err == nil || !strings.Contains(err.Error(), "tcp_migrate_req") {
		t.Fatalf("Listen with tcp_migrate_req on = %v", err)
	}
	_ = g2.Close()
}
