package vznet

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
)

// P7: the NIC's peer is the registered vfkit, learned from its hello.

// nicWorld is a stack on a bound, unconnected socket in a socket
// directory, as the holder binds it.
func nicWorld(t *testing.T, vfkitPID int) (*world, string, string) {
	t.Helper()
	w, dir, nic := nicWorldUnread(t, vfkitPID)
	if err := w.st.Start(); err != nil {
		t.Fatal(err)
	}
	return w, dir, nic
}

// nicWorldUnread is nicWorld with a state applied but nothing read yet:
// datagrams sent now queue in the socket, in order, until Start.
func nicWorldUnread(t *testing.T, vfkitPID int) (*world, string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vzn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	nic := filepath.Join(dir, "nic.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: nic, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, dns: newFakeDNS(t), hosts: &hostAddrs{}, icmp: newICMPNet(), sink: &memSink{},
		targets: map[netip.AddrPort]string{}, hold: map[netip.AddrPort]chan struct{}{}}
	st, err := New(Config{Conn: conn, SocketDir: dir, VfkitPID: vfkitPID, GuestMAC: guestMAC, ICMP: w.icmp.open,
		gateConfig: func(c *gate.Config) { c.HostAddrs = w.hosts.read; c.DialContext = w.dial }})
	if err != nil {
		t.Fatal(err)
	}
	w.st = st
	t.Cleanup(st.Stop)
	w.apply(w.state(ModeNone))
	return w, dir, nic
}

// sender is a datagram socket bound at path, connected to the NIC.
func sender(t *testing.T, path, nic string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"}, &net.UnixAddr{Name: nic, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func vfkitName(pid int) string { return fmt.Sprintf("vfkit-%x-%x.sock", pid, 0xbeef) }

// discoverAnswered sends a DISCOVER from c and reports whether an OFFER
// came back to c.
func discoverAnswered(t *testing.T, c *net.UnixConn) bool {
	t.Helper()
	if _, err := c.Write(dhcpFrame(dhcpMsg(dhcpDiscover, 0x41, nil))); err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, peer: c}
	_, ok := w.recvDHCP(500 * time.Millisecond)
	return ok
}

func TestP7RightPeer(t *testing.T) {
	const pid = 0x1a2b
	for _, known := range []string{"before the hello", "after the hello"} {
		t.Run(known, func(t *testing.T) {
			at := pid
			if known == "after the hello" {
				at = 0
			}
			w, dir, nic := nicWorld(t, at)
			v := sender(t, filepath.Join(dir, vfkitName(pid)), nic)
			if _, err := v.Write([]byte(vfkitHello)); err != nil {
				t.Fatal(err)
			}
			if at == 0 {
				time.Sleep(100 * time.Millisecond)
				if _, ok := w.st.Link.Peer(); ok {
					t.Fatal("a peer before vfkit's pid was known")
				}
				w.st.SetVfkitPID(pid)
			}
			if !eventually(2*time.Second, func() bool { _, ok := w.st.Link.Peer(); return ok }) {
				t.Fatal("no peer")
			}
			if !discoverAnswered(t, v) {
				t.Fatal("frames from vfkit were not served")
			}
		})
	}
}

func TestP7WrongFirstBytesAndWrongPeers(t *testing.T) {
	const pid = 0x1a2b
	w, dir, nic := nicWorld(t, pid)
	other, err := os.MkdirTemp("", "vzo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	cases := map[string]struct {
		path string
		msg  string
	}{
		"a frame first":       {filepath.Join(dir, vfkitName(pid)), string(dhcpFrame(dhcpMsg(dhcpDiscover, 1, nil)))},
		"VFKT and more":       {filepath.Join(dir, fmt.Sprintf("vfkit-%x-%x.sock", pid, 0xabc)), "VFKTX"},
		"vfkt":                {filepath.Join(dir, "vfkit-1a2b-1.sock"), "vfkt"},
		"another directory":   {filepath.Join(other, vfkitName(pid)), vfkitHello},
		"another pid":         {filepath.Join(dir, vfkitName(pid+1)), vfkitHello},
		"not a vfkit name":    {filepath.Join(dir, "ctl2.sock"), vfkitHello},
		"no pid in the name":  {filepath.Join(dir, "vfkit-zz-1.sock"), vfkitHello},
		"a name without rand": {filepath.Join(dir, "vfkit-1a2b.sock"), vfkitHello},
	}
	for name, c := range cases {
		s := sender(t, c.path, nic)
		if _, err := s.Write([]byte(c.msg)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// An unbound sender too.
	anon, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: nic, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer anon.Close()
	_, _ = anon.Write([]byte(vfkitHello))
	time.Sleep(200 * time.Millisecond)
	if p, ok := w.st.Link.Peer(); ok {
		t.Fatalf("peer %q learned from a wrong hello", p)
	}
	if n := w.st.Link.Stats.PeerDropped.Load(); n < uint64(len(cases))+1 {
		t.Fatalf("%d dropped, want %d", n, len(cases)+1)
	}
	// The right one still works after all that.
	v := sender(t, filepath.Join(dir, fmt.Sprintf("vfkit-%x-cafe.sock", pid)), nic)
	_, _ = v.Write([]byte(vfkitHello))
	if !eventually(2*time.Second, func() bool { _, ok := w.st.Link.Peer(); return ok }) {
		t.Fatal("no peer")
	}
	if !discoverAnswered(t, v) {
		t.Fatal("not served")
	}
}

// Once the peer is set, a stranger's datagram (one queued before the
// connect included) is dropped. The stack starts reading only once both
// are queued, so vfkit's hello connects the socket before the stranger's
// DISCOVER is read: it meets the connected socket's filter, not the
// pre-hello one.
func TestP7StrangerAfterThePeer(t *testing.T) {
	const pid = 0x77
	w, dir, nic := nicWorldUnread(t, pid)
	v := sender(t, filepath.Join(dir, vfkitName(pid)), nic)
	stranger := sender(t, filepath.Join(dir, "x.sock"), nic)
	if _, err := v.Write([]byte(vfkitHello)); err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.Write(dhcpFrame(dhcpMsg(dhcpDiscover, 0x51, nil))); err != nil {
		t.Fatal(err)
	}
	if err := w.st.Start(); err != nil {
		t.Fatal(err)
	}
	if !eventually(2*time.Second, func() bool { _, ok := w.st.Link.Peer(); return ok }) {
		t.Fatal("no peer")
	}
	// The hello (counted as it is taken) and the stranger's frame, read
	// after the connect.
	if !eventually(2*time.Second, func() bool { return w.st.Link.Stats.PeerDropped.Load() == 2 }) {
		t.Fatalf("%d datagrams dropped, want the hello and the stranger's", w.st.Link.Stats.PeerDropped.Load())
	}
	if (&world{t: t, peer: v}).recvDHCPOK(300 * time.Millisecond) {
		t.Fatal("the stranger's queued frame was served")
	}
	if !discoverAnswered(t, v) {
		t.Fatal("vfkit not served")
	}
}

func (w *world) recvDHCPOK(d time.Duration) bool { _, ok := w.recvDHCP(d); return ok }

func TestVfkitPIDFromPath(t *testing.T) {
	dir := "/s/n/0123456789abcdef"
	for _, c := range []struct {
		name, path string
		want       int
	}{
		{"pid and rand", dir + "/vfkit-1a2b-beef.sock", 0x1a2b},
		{"rand zero", dir + "/vfkit-1-0.sock", 1},
		{"pid zero", dir + "/vfkit-0-1.sock", 0},
		{"another directory by dots", dir + "/../x/vfkit-1-1.sock", 0},
		{"another directory", "/elsewhere/vfkit-1-1.sock", 0},
		{"suffix after sock", dir + "/vfkit-1-1.sockx", 0},
		{"no pid", dir + "/vfkit--1.sock", 0},
		{"pid too large", dir + "/vfkit-ffffffffffff-1.sock", 0},
		{"empty", "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := vfkitPIDFromPath(dir, c.path)
			if got != c.want || ok != (c.want != 0) {
				t.Errorf("%q: %d %v, want %d", c.path, got, ok, c.want)
			}
		})
	}
}
