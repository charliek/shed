//go:build gatetest

package gate

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// Plan 045 C5: in a gatetest build a name mapped to an address and a port
// is dialled at that port, whatever port the guest asked for (a fake
// upstream on a high port of the server's host, as an ordinary user); a
// name mapped to an address alone keeps the port asked for. Both dials
// skip the guard (loopback here, which the guard refuses).
func TestGateTestMappedPortIsDialled(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	env, err := gatetest.Env(&gatetest.Settings{Hosts: map[string]string{
		"c5-mapped.example.test": "127.0.0.1:" + strconv.Itoa(port),
		"c5-plain.example.test":  "127.0.0.1",
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(gatetest.EnvVar, env[0][len(gatetest.EnvVar)+1:])
	if err := gatetest.LoadEnv(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		t.Setenv(gatetest.EnvVar, `{}`)
		_ = gatetest.LoadEnv()
	})
	g, err := New(Config{ListenIP: loopback, Upstreams: []string{"127.0.0.1:53"}, HostAddrs: (&addrSource{}).read})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	c, ap, reason := g.dialName(context.Background(), "c5-mapped.example.test", 443)
	if c == nil || reason != "" {
		t.Fatalf("dialName(mapped) = %v %v %q", c, ap, reason)
	}
	_ = c.Close()
	if int(ap.Port()) != port || ap.Addr() != loopback {
		t.Fatalf("dialled %v, want 127.0.0.1:%d (the mapped port, not 443)", ap, port)
	}

	c, ap, reason = g.dialName(context.Background(), "c5-plain.example.test", port)
	if c == nil || reason != "" {
		t.Fatalf("dialName(plain) = %v %v %q", c, ap, reason)
	}
	_ = c.Close()
	if int(ap.Port()) != port {
		t.Fatalf("dialled %v, want the port asked for (%d)", ap, port)
	}
}
