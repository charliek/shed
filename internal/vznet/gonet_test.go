package vznet

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// A4: the gate's timeout, reset, abandoned and graceful-close paths over
// real gVisor connections (C1 tested them over a fake with gVisor's error
// semantics).

// gatedWeb is a gated world with an HTTP and a TLS upstream for
// api.example.test.
func gatedWeb(t *testing.T, tweak func(*gate.Config)) (*world, *guest) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(rw, "ok %s", r.Host)
	})
	mux.HandleFunc("/stream", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(rw, "data: %d\n\n", i); err != nil {
				return
			}
			rw.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	})
	httpUp := httptest.NewServer(mux)
	t.Cleanup(httpUp.Close)
	tlsUp := httptest.NewTLSServer(mux)
	t.Cleanup(tlsUp.Close)
	w := newWorld(t, func(c *gate.Config) {
		c.Limits.HeadTimeout = 2 * time.Second
		if tweak != nil {
			tweak(c)
		}
	})
	w.dns.setA("api.example.test", pubA.String())
	w.route(ap(pubA, 80), httpUp.Listener.Addr().String())
	w.route(ap(pubA, 443), tlsUp.Listener.Addr().String())
	g := w.startGuest(w.state(ModeGated, policy.Entry{Host: "api.example.test"}))
	return w, g
}

// dialEP dials from the guest and keeps the endpoint (to reset from the
// guest's side).
func (g *guest) dialEP(t *testing.T, dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint) {
	t.Helper()
	var wq waiter.Queue
	ep, terr := g.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		t.Fatal(terr)
	}
	entry, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	terr = ep.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpAddr(dst.Addr()), Port: dst.Port()})
	if _, started := terr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("connect timed out")
		}
		terr = ep.LastError()
	}
	if terr != nil {
		t.Fatalf("connect %s: %v", dst, terr)
	}
	return gonet.NewTCPConn(&wq, ep), ep
}

func isDecision(proto, verdict, reason string) func(gate.Record) bool {
	return func(r gate.Record) bool {
		return r.Event == gate.EventDecision && r.Protocol == proto && r.Verdict == verdict && r.Reason == reason
	}
}

func expectReset(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.ReadAll(c)
	if !isReset(err) {
		t.Fatalf("read: %v, want a reset", err)
	}
}

// A head that does not come in time is a timeout, and the guest gets a
// reset (gonet's deadline is a net.Error timeout, not the kernel's).
func TestGonetHeadTimeout(t *testing.T) {
	for _, c := range []struct {
		proto string
		port  uint16
		send  string
	}{{gate.ProtoTLS, 443, ""}, {gate.ProtoHTTP, 80, "GET / HTTP/1.1\r\n"}} {
		t.Run(c.proto, func(t *testing.T) {
			w, g := gatedWeb(t, func(cfg *gate.Config) { cfg.Limits.HeadTimeout = 300 * time.Millisecond })
			conn := g.mustDial(t, ap(pubB, c.port))
			if c.send != "" {
				if _, err := io.WriteString(conn, c.send); err != nil {
					t.Fatal(err)
				}
			}
			expectReset(t, conn)
			w.sink.wait(t, "timeout", isDecision(c.proto, gate.VerdictDeny, gate.ReasonTimeout))
		})
	}
}

// A guest that closes or resets before a byte asked for nothing: a close
// line, never a refusal (abandoned, through the guest's FIN as io.EOF and
// its RST as gate.ErrGuestReset).
func TestGonetClosedBeforeAnyByte(t *testing.T) {
	for _, proto := range []string{gate.ProtoTLS, gate.ProtoHTTP} {
		for _, how := range []string{"close", "reset"} {
			t.Run(proto+" "+how, func(t *testing.T) {
				w, g := gatedWeb(t, nil)
				port := uint16(443)
				if proto == gate.ProtoHTTP {
					port = 80
				}
				conn, ep := g.dialEP(t, ap(pubB, port))
				time.Sleep(100 * time.Millisecond) // let the gate start reading
				if how == "reset" {
					ep.Abort()
				} else {
					_ = conn.Close()
				}
				r := w.sink.wait(t, "the close line", func(r gate.Record) bool { return r.Event == gate.EventClose && r.Protocol == proto })
				if r.Reason != gate.ReasonClosed || r.Shed != "alpha" {
					t.Errorf("close line %+v", r)
				}
				for _, r := range w.sink.all() {
					if r.Event == gate.EventDecision {
						t.Errorf("a decision line for a connection that sent nothing: %+v", r)
					}
				}
			})
		}
	}
}

// A 403 reaches the guest whole though it is still sending: the gate
// half-closes and drains through gonet's CloseWrite.
func TestGonetRefusalIsDrainedNotReset(t *testing.T) {
	w, g := gatedWeb(t, nil)
	c := g.mustDial(t, ap(pubA, 80))
	go func() {
		_, _ = io.WriteString(c, "POST / HTTP/1.1\r\nHost: other.example.test\r\nContent-Length: 200000\r\n\r\n")
		_, _ = c.Write(make([]byte, 200000))
	}()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read the refusal: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "other.example.test") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// After the 403 the connection ends cleanly (EOF), not with a reset.
	if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
		t.Fatalf("after the 403: %q, %v; want a clean close", rest, err)
	}
	w.sink.wait(t, "refused", isDecision(gate.ProtoHTTP, gate.VerdictDeny, gate.ReasonNotInRules))
}

// A TLS refusal after the guest's handshake is a reset (gate: Reset, the
// endpoint's Abort).
func TestGonetRefusalIsReset(t *testing.T) {
	w, g := gatedWeb(t, nil)
	c := tls.Client(g.mustDial(t, ap(pubA, 443)), &tls.Config{ServerName: "other.example.test", InsecureSkipVerify: true}) //nolint:gosec // test upstream
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); !isReset(err) {
		t.Fatalf("handshake: %v, want a reset", err)
	}
	w.sink.wait(t, "refused", isDecision(gate.ProtoTLS, gate.VerdictDeny, gate.ReasonNotInRules))
}

// The idle cut over gonet's deadlines: an active stream is never cut, an
// idle one is.
func TestGonetActiveStreamNotCutIdleOneIs(t *testing.T) {
	const idleCut = 300 * time.Millisecond
	_, g := gatedWeb(t, func(c *gate.Config) { c.Limits.StreamIdleTimeout = idleCut })
	c := tls.Client(g.mustDial(t, ap(pubA, 443)), &tls.Config{ServerName: "api.example.test", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // test upstream
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	end := time.Now().Add(time.Second)
	events := 0
	for time.Now().Before(end) {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream cut after %d events: %v", events, err)
		}
		if strings.HasPrefix(line, "data:") {
			events++
		}
	}
	if events < 10 {
		t.Fatalf("only %d events", events)
	}
	_ = c.Close()

	idle := tls.Client(g.mustDial(t, ap(pubA, 443)), &tls.Config{ServerName: "api.example.test", InsecureSkipVerify: true}) //nolint:gosec // test upstream
	_ = idle.SetDeadline(time.Now().Add(5 * time.Second))
	if err := idle.Handshake(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatal("the idle connection read data")
	}
	// Cut at the idle timeout: not at once (a reset after the handshake)
	// and not long after.
	if el := time.Since(start); el < idleCut/2 || el > 3*time.Second {
		t.Fatalf("the idle connection lasted %v, want about the idle cut %v", el, idleCut)
	}
}
