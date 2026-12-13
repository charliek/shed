package vzstack

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/vznet"
	"github.com/charliek/shed/internal/vznet/helper"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// The real stack behind the helper's Net, over a socketpair standing in for
// vfkit (as internal/vznet's tests do).

var (
	guestMAC = net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}
	alpha    = gate.ShedIdentity{Name: "alpha", CreatedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
)

func socketpair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "nic")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	return conn(fds[0]), conn(fds[1])
}

func newNet(t *testing.T, audit string) (helper.Net, *net.UnixConn) {
	t.Helper()
	nic, guest := socketpair(t)
	n, err := NewNet(helper.NetConfig{NIC: nic, SocketDir: t.TempDir(), GuestMAC: guestMAC, AuditPath: audit, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Stop(); _ = guest.Close() })
	return n, guest
}

func gatedPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse(json.RawMessage(`{"version":2,"mode":"gated","audit":false,"sets":["s"],"allow":[{"host":"allowed.example.test","ports":[443],"sets":[0]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// dnsQuery is a frame from the guest to the gateway's port 53.
func dnsQuery(t *testing.T, name string) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	udp := make([]byte, 8, 8+len(q))
	binary.BigEndian.PutUint16(udp[0:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(q)))
	udp = append(udp, q...)
	ip := make([]byte, 20, 20+len(udp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(udp)))
	ip[8], ip[9] = 64, 17
	src, dst := vznet.GuestIP.As4(), vznet.GatewayIP.As4()
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
	f := make([]byte, 14, 14+len(ip)+len(udp))
	copy(f[0:6], vznet.GatewayMAC)
	copy(f[6:12], guestMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	return append(append(f, ip...), udp...)
}

// A gated shed's child writes its own audit file, the incarnation on every
// line (V17).
func TestGatedWritesItsAuditFileWithTheIncarnation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network-audit.jsonl")
	n, guest := newNet(t, path)
	active, err := n.Apply(&helper.ParsedState{Generation: 1, Mode: helper.ModeGated, Identity: alpha, Gated: gatedPolicy(t)})
	if err != nil || !active {
		t.Fatalf("apply: %v %v", active, err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.Write(dnsQuery(t, "denied.example.test")); err != nil {
		t.Fatal(err)
	}
	var data []byte
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ = os.ReadFile(path)
		if bytes.Contains(data, []byte("denied.example.test")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit line for the query; the file holds %q", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r gate.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if !r.Of(alpha) {
			t.Fatalf("a line without the incarnation: %s", line)
		}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the audit file: %v %v", fi, err)
	}
}

// waitAudit waits for an audit line naming name.
func waitAudit(t *testing.T, path, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, []byte(name)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit line for %s; the file holds %q", name, data)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A state the stack refuses (an older generation) changes nothing: the
// gated policy still in force keeps writing its audit lines.
func TestRefusedStateKeepsTheGatedAudit(t *testing.T) {
	for _, mode := range []string{helper.ModeNone, helper.ModeIsolated} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "network-audit.jsonl")
			n, guest := newNet(t, path)
			if active, err := n.Apply(&helper.ParsedState{Generation: 2, Mode: helper.ModeGated, Identity: alpha, Gated: gatedPolicy(t)}); err != nil || !active {
				t.Fatalf("apply: %v %v", active, err)
			}
			if err := n.Start(); err != nil {
				t.Fatal(err)
			}
			if _, err := n.Apply(&helper.ParsedState{Generation: 1, Mode: mode, Identity: alpha}); err == nil {
				t.Fatalf("an older %s state was applied", mode)
			}
			if _, err := guest.Write(dnsQuery(t, "denied.example.test")); err != nil {
				t.Fatal(err)
			}
			waitAudit(t, path, "denied.example.test")
		})
	}
}

// isolated and none write no audit file.
func TestIsolatedAndNoneWriteNoAuditFile(t *testing.T) {
	for _, mode := range []string{helper.ModeIsolated, helper.ModeNone} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "network-audit.jsonl")
			n, guest := newNet(t, path)
			active, err := n.Apply(&helper.ParsedState{Generation: 1, Mode: mode, Identity: alpha})
			if err != nil || !active {
				t.Fatalf("apply: %v %v", active, err)
			}
			if err := n.Start(); err != nil {
				t.Fatal(err)
			}
			_, _ = guest.Write(dnsQuery(t, "any.example.test"))
			time.Sleep(300 * time.Millisecond)
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%s wrote an audit file: %v", mode, err)
			}
		})
	}
}

// A gated state with no audit path, or an audit file that cannot be
// opened, is not applied: the shed stays closed.
func TestGatedWithoutAnAuditFileStaysClosed(t *testing.T) {
	for name, path := range map[string]func(t *testing.T) string{
		"no audit path":                  func(*testing.T) string { return "" },
		"an audit file that cannot open": func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing", "dir", "audit.jsonl") },
	} {
		t.Run(name, func(t *testing.T) {
			n, _ := newNet(t, path(t))
			active, err := n.Apply(&helper.ParsedState{Generation: 1, Mode: helper.ModeGated, Identity: alpha, Gated: gatedPolicy(t)})
			if err == nil || active {
				t.Fatalf("a gated state: %v %v", active, err)
			}
			if err := n.Start(); err == nil {
				t.Fatal("the stack reads with no state applied")
			}
		})
	}
}

// Generations through the real stack: equal or older refused.
func TestGenerationsThroughTheStack(t *testing.T) {
	n, _ := newNet(t, "")
	if active, err := n.Apply(&helper.ParsedState{Generation: 2, Mode: helper.ModeNone}); err != nil || !active {
		t.Fatalf("apply: %v %v", active, err)
	}
	for name, g := range map[string]uint64{"equal": 2, "older": 1} {
		t.Run(name, func(t *testing.T) {
			if _, err := n.Apply(&helper.ParsedState{Generation: g, Mode: helper.ModeNone}); err == nil {
				t.Fatalf("generation %d after 2 applied", g)
			}
		})
	}
	if active, err := n.Apply(&helper.ParsedState{Generation: 3, Mode: helper.ModeIsolated, Identity: alpha,
		AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}); err != nil || !active {
		t.Fatalf("apply 3: %v %v", active, err)
	}
}

// P10: the admit-all negative control is only in a binary built with its
// tag; this one (and every release) has none, and says so in its build.
func TestNoNegativeControlInThisBuild(t *testing.T) {
	if vznet.NegativeControlBuilt() {
		t.Fatal("the negative control is built into a build without the vznet_negctl tag")
	}
	if strings.Contains(Build(), "negctl") {
		t.Fatalf("build %q", Build())
	}
}

// A gated state whose audit file cannot be opened, after an isolated one:
// the generation reported is the one the stack runs, and it is none's (DNS
// at the gateway REFUSED), not the isolated state going on under it.
func TestFailedGatedApplyAfterIsolatedRunsNone(t *testing.T) {
	n, guest := newNet(t, filepath.Join(t.TempDir(), "missing", "dir", "audit.jsonl"))
	if active, err := n.Apply(&helper.ParsedState{Generation: 1, Mode: helper.ModeIsolated, Identity: alpha}); err != nil || !active {
		t.Fatalf("isolated: %v %v", active, err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	active, err := n.Apply(&helper.ParsedState{Generation: 2, Mode: helper.ModeGated, Identity: alpha, Gated: gatedPolicy(t)})
	if err == nil || active {
		t.Fatalf("a gated state with no audit file: %v %v", active, err)
	}
	if _, gen := n.(*stackNet).st.PolicyActive(); gen != 2 {
		t.Fatalf("the stack runs generation %d, the holder is told 2", gen)
	}
	if _, err := guest.Write(dnsQuery(t, "any.example.test")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_ = guest.SetReadDeadline(deadline)
		k, err := guest.Read(buf)
		if err != nil {
			t.Fatalf("no answer to the query: %v", err)
		}
		if k < 14+20+8 || buf[12] != 0x08 || buf[13] != 0x00 || buf[14+9] != 17 {
			continue // not UDP over IPv4 (DHCP, ARP)
		}
		ihl := int(buf[14]&0x0f) * 4
		m := new(dns.Msg)
		if m.Unpack(buf[14+ihl+8:k]) != nil || !m.Response {
			continue
		}
		if m.Rcode != dns.RcodeRefused {
			t.Fatalf("the gateway answered %s, not none's REFUSED", dns.RcodeToString[m.Rcode])
		}
		return
	}
}
