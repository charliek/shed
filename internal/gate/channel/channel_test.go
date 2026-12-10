//go:build linux

package channel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
)

type backend struct {
	mu    sync.Mutex
	gen   uint64
	sheds map[netip.Addr]gate.ShedState
}

func (b *backend) SetState(g uint64, sheds map[netip.Addr]gate.ShedState) (gate.SetStateResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if g <= b.gen {
		return gate.SetStateResult{}, fmt.Errorf("%w: %d", gate.ErrStaleGeneration, g)
	}
	b.gen, b.sheds = g, sheds
	res := gate.SetStateResult{Generation: g, Sheds: map[netip.Addr]gate.ShedResult{}}
	for a := range sheds {
		res.Sheds[a] = gate.ShedResult{State: gate.ShedLoaded}
	}
	return res, nil
}

func (b *backend) Status() map[netip.Addr]gate.ShedStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[netip.Addr]gate.ShedStatus{}
	for a, s := range b.sheds {
		out[a] = gate.ShedStatus{Identity: s.Identity, State: gate.ShedLoaded}
	}
	return out
}

func (b *backend) Generation() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gen
}

// serve starts the gate side on a fresh socket; peer, when set, replaces
// the kernel's answer.
func serve(t *testing.T, cfg ServeConfig) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gch")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Backend == nil {
		cfg.Backend = &backend{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(ctx, ln, cfg)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return path
}

func dial(t *testing.T, path string) *Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestPeerIsReported(t *testing.T) {
	path := serve(t, ServeConfig{Build: "b1", Instance: "tok", AllowUID: uint32(os.Getuid())})
	c := dial(t, path)
	if p := c.Peer(); p.PID != os.Getpid() || p.UID != uint32(os.Getuid()) {
		t.Errorf("peer = %+v", p)
	}
	h, err := c.Hello(context.Background())
	if err != nil || h.Build != "b1" || h.Instance != "tok" || h.Protocol != control.ProtocolVersion {
		t.Errorf("hello = %+v, %v", h, err)
	}
}

func TestAWrongPeerUserIsRefusedUnanswered(t *testing.T) {
	path := serve(t, ServeConfig{Instance: "tok", AllowUID: uint32(os.Getuid()) + 1})
	c := dial(t, path)
	_, err := c.Hello(context.Background())
	if !errors.Is(err, ErrConnDead) {
		t.Fatalf("hello from a wrong user = %v, want the connection ended", err)
	}
}

func TestAnUnreadablePeerIsRefused(t *testing.T) {
	cfg := ServeConfig{Instance: "tok", AllowUID: uint32(os.Getuid())}
	cfg.peerCred = func(net.Conn) (Peer, error) { return Peer{}, ErrPeerCredentials }
	path := serve(t, cfg)
	c := dial(t, path)
	if _, err := c.Hello(context.Background()); !errors.Is(err, ErrConnDead) {
		t.Fatalf("hello = %v", err)
	}
}

// raw sends lines and returns the answers.
func raw(t *testing.T, path string, lines ...string) []string {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	var out []string
	for _, l := range lines {
		if _, err := c.Write([]byte(l + "\n")); err != nil {
			out = append(out, "EOF")
			break
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		ans, err := r.ReadString('\n')
		if err != nil {
			out = append(out, "EOF")
			break
		}
		out = append(out, strings.TrimSpace(ans))
	}
	return out
}

func TestVersionMismatchAndHelloFirst(t *testing.T) {
	path := serve(t, ServeConfig{Instance: "tok", Build: "b", AllowUID: uint32(os.Getuid())})
	got := raw(t, path, fmt.Sprintf(`{"id":1,"call":"hello","params":{"protocol":%d}}`, control.ProtocolVersion+1), `{"id":2,"call":"status"}`)
	if !strings.Contains(got[0], `"code":"unsupported_version"`) || got[1] != "EOF" {
		t.Errorf("another protocol: %v", got)
	}
	got = raw(t, path, `{"id":1,"call":"status"}`)
	if !strings.Contains(got[0], `"code":"bad_request"`) || !strings.Contains(got[0], "hello first") {
		t.Errorf("status before hello: %v", got)
	}
	got = raw(t, path, fmt.Sprintf(`{"id":1,"call":"hello","params":{"protocol":%d}}`, control.ProtocolVersion), `{"id":2,"call":"reload"}`, `{"id":3,"call":"status"}`)
	if !strings.Contains(got[1], `"code":"unknown_call"`) || !strings.Contains(got[2], `"generation":0`) {
		t.Errorf("unknown call: %v", got)
	}
	got = raw(t, path, fmt.Sprintf(`{"id":1,"call":"hello","params":{"protocol":%d},"extra":1}`, control.ProtocolVersion))
	if !strings.Contains(got[0], `"code":"bad_request"`) {
		t.Errorf("unknown member: %v", got)
	}
}

// A gate that answers and closes at once (a hello in a protocol it does
// not speak): its answer is the call's answer even when the caller waits
// only after the connection has ended. The select's choice between the two
// is random, so it is asked many times.
func TestAnAnswerBeforeTheCloseIsTheAnswer(t *testing.T) {
	path := serve(t, ServeConfig{Instance: "tok", AllowUID: uint32(os.Getuid())})
	for i := range 64 {
		c := dial(t, path)
		c.callMu.Lock()
		id := c.newID()
		req, err := control.NewRequest(id, control.CallHello, control.HelloParams{Protocol: LegacyProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		data, err := control.Encode(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeRaw(c.c, data); err != nil {
			t.Fatal(err)
		}
		<-c.Dead() // answered, then closed: the caller is late for both
		resp, err := c.await(context.Background(), id)
		c.callMu.Unlock()
		if err != nil {
			t.Fatalf("attempt %d: await = %v, want the gate's answer", i, err)
		}
		if resp.Error == nil || resp.Error.Code != control.CodeUnsupportedVersion {
			t.Fatalf("attempt %d: answer = %+v, want unsupported_version", i, resp)
		}
	}
}

func TestSetStateRoundTripAndStale(t *testing.T) {
	be := &backend{}
	path := serve(t, ServeConfig{Backend: be, Instance: "tok", AllowUID: uint32(os.Getuid())})
	c := dial(t, path)
	ctx := context.Background()
	if _, err := c.Hello(ctx); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("172.30.0.5")
	ident := gate.ShedIdentity{Name: "alpha", CreatedAt: time.Date(2026, 12, 3, 1, 2, 3, 0, time.UTC)}
	send := func(gen uint64) (*control.SetStateResult, error) {
		return c.SetState(ctx, func(id uint64) ([]byte, *control.SetStateParams, error) {
			p := &control.SetStateParams{Generation: gen, Sheds: map[netip.Addr]gate.ShedState{
				a: {Identity: ident, Policy: json.RawMessage(`{"version":1,"mode":"gated","audit":false,"allow":[]}`)},
			}}
			msg, err := control.EncodeSetState(id, p)
			return msg, p, err
		})
	}
	res, err := send(4)
	if err != nil || res.Generation != 4 || res.Sheds[a].State != gate.ShedLoaded {
		t.Fatalf("set_state = %+v, %v", res, err)
	}
	_, err = send(4)
	var cerr *control.Error
	if !errors.As(err, &cerr) || cerr.Code != control.CodeStaleGeneration {
		t.Fatalf("an equal generation = %v, want stale_generation", err)
	}
	// The gate's own refusal leaves the connection usable.
	st, err := c.Status(ctx)
	if err != nil || st.Generation != 4 || st.Sheds[a].Identity.Name != "alpha" {
		t.Fatalf("status = %+v, %v", st, err)
	}
}

func TestAnAnswerThatDoesNotMatchEndsTheConnection(t *testing.T) {
	dir, err := os.MkdirTemp("", "gch")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// A gate that answers set_state for the wrong generation.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := control.NewReader(c)
		for {
			msg, err := r.Next()
			if err != nil {
				return
			}
			req, _ := control.DecodeRequest(msg)
			var resp *control.Response
			if req.Call == control.CallSetState {
				resp, _ = control.NewResult(req.ID, gate.SetStateResult{Generation: 1, Sheds: map[netip.Addr]gate.ShedResult{}})
			} else {
				resp, _ = control.NewResult(req.ID, control.HelloResult{Protocol: control.ProtocolVersion})
			}
			data, _ := control.Encode(resp)
			_, _ = c.Write(data)
		}
	}()
	c := dial(t, path)
	ctx := context.Background()
	_, err = c.SetState(ctx, func(id uint64) ([]byte, *control.SetStateParams, error) {
		p := &control.SetStateParams{Generation: 9, Sheds: map[netip.Addr]gate.ShedState{}}
		msg, err := control.EncodeSetState(id, p)
		return msg, p, err
	})
	if !errors.Is(err, ErrConnDead) {
		t.Fatalf("SetState = %v, want the connection ended", err)
	}
	select {
	case <-c.Dead():
	default:
		t.Error("not dead")
	}
}

func TestAnUnansweredCallEndsTheConnection(t *testing.T) {
	dir, err := os.MkdirTemp("", "gch")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			held <- c // reads nothing, answers nothing
		}
	}()
	c := dial(t, path)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Hello(ctx); !errors.Is(err, ErrConnDead) {
		t.Fatalf("hello = %v", err)
	}
	if c.Err() == nil {
		t.Error("the connection is not ended")
	}
	(<-held).Close()
}
