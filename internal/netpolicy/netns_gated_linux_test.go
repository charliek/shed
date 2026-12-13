//go:build linux && netns

// The gated mode's network-namespace test: the real rule set, the real nft
// and a real gate (internal/gate, in a helper process inside the test's
// host namespace, listening on the bridge's address as shed-gate does),
// with a resolver and listeners in the test's "outside" namespace. See
// netns_linux_test.go for the harness.
//
// The gate dials the outside namespace (203.0.113.0/24, TEST-NET-3) as it
// would any public address: no range of it is in the blocklist, so the test
// needs no exception to the gate's address guard (gate.Config.GuardAllow,
// which shed-gate never sets, is not used). The LAN namespace and the
// host's own addresses stay refused, and the test shows that too.

package netpolicy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

const (
	gateEnv = "SHED_NETNS_GATE" // the gate helper's configuration (JSON)
	zoneEnv = "SHED_NETNS_ZONE" // the resolver's names: "name=ip,..."
	talkEnv = "SHED_NETNS_TALK" // what a talk probe sends
	nameEnv = "SHED_NETNS_NAME" // the name a DNS probe asks

	// gateAuditEnv sends the gate helper's audit lines to the gate's own
	// audit file at this absolute path (gate.OpenAuditLog, as shed-gate
	// writes it); any other value sends them to standard error.
	gateAuditEnv = "SHED_NETNS_GATE_AUDIT"

	wan2IP = "203.0.113.20" // a second outside address no name resolves to
	// anyIP is where a guest sends HTTP and TLS: the gate goes by the Host
	// header and the server name, never by the address (and nothing routes
	// this one: only the redirect takes the connection anywhere).
	anyIP = "198.51.100.7"
)

// whyClosed names how a connection or a query ended.
func whyClosed(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "reset"
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF):
		return "eof"
	}
	return "error " + err.Error()
}

// listenData serves one data listener of helperListen (banner4, reply4 or
// http4).
func listenData(kind, addr string) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		fmt.Printf("listen %s %s: %v\n", kind, addr, err)
		os.Exit(2)
	}
	_, port, _ := net.SplitHostPort(addr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				switch kind {
				case "banner4":
					_, _ = c.Write([]byte("banner " + port + "\n"))
				case "reply4":
					buf := make([]byte, 4096)
					if n, _ := c.Read(buf); n == 0 {
						return
					}
					_, _ = c.Write([]byte("reached " + port + "\n"))
				case "http4":
					r := bufio.NewReader(c)
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" {
							break
						}
					}
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"))
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
}

// clientHello is the first TLS record a client sends for server name sni.
func clientHello(sni string) ([]byte, error) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: sni, InsecureSkipVerify: true}).Handshake() }()
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		return nil, err
	}
	body := make([]byte, int(binary.BigEndian.Uint16(hdr[3:5])))
	if _, err := io.ReadFull(b, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// helperTalk connects to SHED_NETNS_DIAL, sends what SHED_NETNS_TALK says
// ("" nothing; "send:TEXT" a line; "http:HOST" a request for HOST; "tls:NAME"
// a TLS ClientHello for server name NAME) and prints the first line that
// comes back ("data LINE"), or how it ended ("closed reset", "closed eof",
// "closed timeout", or "noconnect ..." when the handshake failed). Every
// connection of a gated guest completes its handshake (with the gate), so
// only the data proves anything.
func helperTalk() int {
	var payload []byte
	switch spec := os.Getenv(talkEnv); {
	case spec == "":
	case strings.HasPrefix(spec, "send:"):
		payload = []byte(strings.TrimPrefix(spec, "send:") + "\n")
	case strings.HasPrefix(spec, "http:"):
		payload = []byte("GET / HTTP/1.1\r\nHost: " + strings.TrimPrefix(spec, "http:") + "\r\nConnection: close\r\n\r\n")
	case strings.HasPrefix(spec, "tls:"):
		h, err := clientHello(strings.TrimPrefix(spec, "tls:"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe not made: ClientHello: %v\n", err)
			return 1
		}
		payload = h
	default:
		fmt.Fprintf(os.Stderr, "probe not made: bad talk %q\n", spec)
		return 1
	}
	c, err := net.DialTimeout("tcp4", os.Getenv(dialEnv), 1500*time.Millisecond)
	if err != nil {
		fmt.Println("noconnect " + whyClosed(err))
		return 0
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if len(payload) > 0 {
		if _, err := c.Write(payload); err != nil {
			fmt.Println("closed " + whyClosed(err))
			return 0
		}
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if line != "" {
		fmt.Println("data " + strings.TrimRight(line, "\r\n"))
		return 0
	}
	fmt.Println("closed " + whyClosed(err))
	return 0
}

// helperDNSQuery asks SHED_NETNS_DIAL for the A records of SHED_NETNS_NAME
// over SHED_NETNS_NET ("udp", the default, or "tcp") and prints the answer's
// rcode and addresses ("NOERROR [203.0.113.10]", "REFUSED []") or "error
// <why>".
func helperDNSQuery() int {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(os.Getenv(nameEnv)), dns.TypeA)
	netw := os.Getenv(dialNetEnv)
	if netw == "" {
		netw = "udp"
	}
	cl := &dns.Client{Net: netw, Timeout: 2 * time.Second}
	r, _, err := cl.Exchange(m, os.Getenv(dialEnv))
	if err != nil {
		fmt.Println("error " + whyClosed(err))
		return 0
	}
	var ips []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	fmt.Printf("%s [%s]\n", dns.RcodeToString[r.Rcode], strings.Join(ips, ","))
	return 0
}

// helperResolver is the outside resolver the gate asks: on SHED_NETNS_LISTEN
// over UDP and TCP, the A record of each name of SHED_NETNS_ZONE, NXDOMAIN
// for any other name. It prints "ready".
func helperResolver() int {
	zone := map[string]string{}
	for _, kv := range strings.Split(os.Getenv(zoneEnv), ",") {
		k, v, _ := strings.Cut(kv, "=")
		zone[dns.Fqdn(k)] = v
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if len(r.Question) == 1 {
			q := r.Question[0]
			ip, ok := zone[strings.ToLower(q.Name)]
			switch {
			case !ok:
				m.Rcode = dns.RcodeNameError
			case q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip).To4()})
			}
		}
		_ = w.WriteMsg(m)
	})
	for _, netw := range []string{"udp", "tcp"} {
		started := make(chan error, 1)
		srv := &dns.Server{Addr: os.Getenv(listenEnv), Net: netw, Handler: h, NotifyStartedFunc: func() { started <- nil }}
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				started <- err
			}
		}()
		if err := <-started; err != nil {
			fmt.Printf("resolver %s: %v\n", netw, err)
			return 2
		}
	}
	fmt.Println("ready")
	select {}
}

// gateHelperConfig is the gate helper's configuration.
type gateHelperConfig struct {
	Listen   string     `json:"listen"`
	Ports    gate.Ports `json:"ports"`
	Upstream string     `json:"upstream"`
	// NoPortGuard starts the gate without its generic TCP listener's
	// dedicated-port guard (gate.Config.NoDedicatedPortGuard).
	NoPortGuard bool `json:"no_port_guard,omitempty"`
	// Roots are PEM certificates the gate trusts, besides the host's
	// system roots, for the upstream of a terminated connection
	// (gate.Config.UpstreamExtraRoots): a fake upstream's test CA.
	Roots string `json:"roots,omitempty"`
	// Mark, when set, is written to standard error through the gate's
	// Logf once it listens: a test that sweeps the gate's standard error
	// finds it there, so the file it sweeps is the gate's.
	Mark string `json:"mark,omitempty"`
}

// gateHelperState is one state the gate helper applies (SetState).
type gateHelperState struct {
	Gen   uint64                    `json:"gen"`
	Sheds map[string]gate.ShedState `json:"sheds"`
}

// stderrAudit writes the gate's audit lines to standard error.
type stderrAudit struct{}

func (stderrAudit) Record(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "gate audit: %s\n", b)
	return nil
}

// helperGate runs a gate (internal/gate, as shed-gate does) with the
// configuration in SHED_NETNS_GATE, in the namespace it is started in. It
// prints "ready" once its listeners are bound; then each line of stdin is a
// state (gateHelperState) it applies, printing "ok <result>" or "error ...".
// With SHED_NETNS_GATE_AUDIT set it writes its audit lines to the audit
// file it names (an absolute path) or to stderr. As shed-gate does, it
// discards the process's global logger, where net/http would write an
// upstream's bytes and (with GODEBUG=http2debug) header values.
func helperGate() int {
	gate.QuietGlobalLog()
	var hc gateHelperConfig
	if err := json.Unmarshal([]byte(os.Getenv(gateEnv)), &hc); err != nil {
		fmt.Printf("gate config: %v\n", err)
		return 2
	}
	cfg := gate.Config{
		ListenIP:  netip.MustParseAddr(hc.Listen),
		Ports:     hc.Ports,
		Upstreams: []string{hc.Upstream},
		Logf:      func(f string, a ...any) { fmt.Fprintf(os.Stderr, "gate: "+f+"\n", a...) },

		NoDedicatedPortGuard: hc.NoPortGuard,
	}
	if hc.Roots != "" {
		roots, err := parseCerts([]byte(hc.Roots))
		if err != nil {
			fmt.Printf("gate roots: %v\n", err)
			return 2
		}
		cfg.UpstreamExtraRoots = roots
	}
	switch p := os.Getenv(gateAuditEnv); {
	case filepath.IsAbs(p):
		a, err := gate.OpenAuditLog(p, 0, 0)
		if err != nil {
			fmt.Printf("gate audit: %v\n", err)
			return 2
		}
		defer func() { _ = a.Close() }()
		cfg.Audit = a
	case p != "":
		cfg.Audit = stderrAudit{}
	}
	g, err := gate.New(cfg)
	if err != nil {
		fmt.Printf("gate: %v\n", err)
		return 2
	}
	if err := g.Listen(); err != nil {
		fmt.Printf("gate: %v\n", err)
		return 2
	}
	if hc.Mark != "" {
		cfg.Logf("%s", hc.Mark)
	}
	go func() {
		if err := g.Serve(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "gate: serve: %v\n", err)
			os.Exit(3)
		}
	}()
	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	for in.Scan() {
		var st gateHelperState
		if err := json.Unmarshal(in.Bytes(), &st); err != nil {
			fmt.Printf("error %v\n", err)
			continue
		}
		sheds := map[netip.Addr]gate.ShedState{}
		for a, s := range st.Sheds {
			sheds[netip.MustParseAddr(a)] = s
		}
		res, err := g.SetState(st.Gen, sheds)
		if err != nil {
			fmt.Printf("error %v\n", err)
			continue
		}
		b, _ := json.Marshal(res)
		fmt.Printf("ok %s\n", b)
	}
	_ = g.Close()
	return 0
}

// gateProc is a running gate helper.
type gateProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
	gen   uint64
	// replies are the lines the gate answered on its standard output
	// (SetState's results), in order.
	replies []string
}

// gateOpts are a gate helper's settings beyond its address, ports and
// resolver.
type gateOpts struct {
	noPortGuard bool
	// uid, when not 0, is the user (and group) the gate runs as.
	uid uint32
	// roots are PEM certificates trusted for a terminated connection's
	// upstream; mark is written to its standard error at start.
	roots, mark string
	// stderr takes the gate's standard error (nil: the test's).
	stderr io.Writer
	// audit is the file the gate's audit lines go to ("": none).
	audit string
	// env is added to the gate's environment.
	env []string
}

// startGate starts the gate helper in the host namespace, on the bridge's
// address and the given ports, asking upstream.
func (tp *topo) startGate(ports GatePorts, upstream string) *gateProc {
	tp.t.Helper()
	return tp.startGateWith(ports, upstream, false)
}

// startGateWith is startGate, without the dedicated-port guard when
// noPortGuard.
func (tp *topo) startGateWith(ports GatePorts, upstream string, noPortGuard bool) *gateProc {
	tp.t.Helper()
	return tp.startGateAs(ports, upstream, noPortGuard, 0)
}

// startGateAs is startGateWith, the gate running as uid (and its own gid)
// when uid is not 0, as the server's gate user does.
func (tp *topo) startGateAs(ports GatePorts, upstream string, noPortGuard bool, uid uint32) *gateProc {
	tp.t.Helper()
	return tp.startGateAt(gw, ports, upstream, noPortGuard, uid)
}

// startGateAt is startGateAs, listening on listen (another bridge's
// gateway).
func (tp *topo) startGateAt(listen string, ports GatePorts, upstream string, noPortGuard bool, uid uint32) *gateProc {
	tp.t.Helper()
	return tp.startGateOpts(listen, ports, upstream, gateOpts{noPortGuard: noPortGuard, uid: uid})
}

// startGateOpts starts the gate helper in the host namespace on listen and
// ports, asking upstream, with o.
func (tp *topo) startGateOpts(listen string, ports GatePorts, upstream string, o gateOpts) *gateProc {
	tp.t.Helper()
	conf, _ := json.Marshal(gateHelperConfig{
		Listen:      listen,
		Ports:       gate.Ports{HTTP: int(ports.HTTP), TLS: int(ports.TLS), TCP: int(ports.TCP), DNS: int(ports.DNS)},
		Upstream:    upstream,
		NoPortGuard: o.noPortGuard,
		Roots:       o.roots,
		Mark:        o.mark,
	})
	argv := []string{"netns", "exec", tp.ns("host")}
	if o.uid != 0 {
		u := strconv.FormatUint(uint64(o.uid), 10)
		argv = append(argv, "setpriv", "--reuid="+u, "--regid="+u, "--clear-groups")
	}
	argv = append(argv, tp.exe, "-test.run=^$")
	cmd := exec.Command("ip", argv...)
	cmd.Env = append(os.Environ(), helperEnv+"=gate", gateEnv+"="+string(conf))
	if o.audit != "" {
		cmd.Env = append(cmd.Env, gateAuditEnv+"="+o.audit)
	}
	cmd.Env = append(cmd.Env, o.env...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if o.stderr != nil {
		cmd.Stderr = o.stderr
	}
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	tp.t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	g := &gateProc{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
	if line, err := g.out.ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		tp.t.Fatalf("gate helper: %q %v", line, err)
	}
	return g
}

// stop ends the gate the way shed-gate's own stop does (Close, which ends
// every connection and writes their close lines) and waits for the helper
// to exit: its standard error and audit file are then complete.
func (g *gateProc) stop(t *testing.T) {
	t.Helper()
	_ = g.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- g.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the gate helper ended with %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = g.cmd.Process.Kill()
		<-done
		t.Errorf("the gate helper did not end within 15 s of its stdin closing")
	}
}

// exeOwner is the test binary's owner: a user other than root that can run
// it (it is the gate's user in the gate_egress case). It skips when that is
// root or is not mapped in this user namespace.
func exeOwner(t *testing.T, exe string) uint32 {
	t.Helper()
	fi, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 || st.Uid == 65534 {
		t.Skipf("the test binary is owned by uid %d: the gate needs a user other than root that can run it", st.Uid)
	}
	if _, err := exec.LookPath("setpriv"); err != nil {
		t.Skip("setpriv is required")
	}
	return st.Uid
}

// set applies a state with each shed's policy (the next generation) and
// fails the test unless every shed's policy is loaded.
func (g *gateProc) set(t *testing.T, sheds map[string]gate.ShedState) {
	t.Helper()
	g.gen++
	line, _ := json.Marshal(gateHelperState{Gen: g.gen, Sheds: sheds})
	if _, err := fmt.Fprintf(g.stdin, "%s\n", line); err != nil {
		t.Fatalf("gate helper: %v", err)
	}
	out, err := g.out.ReadString('\n')
	if err != nil {
		t.Fatalf("gate helper: %v", err)
	}
	g.replies = append(g.replies, out)
	ok, found := strings.CutPrefix(strings.TrimSpace(out), "ok ")
	if !found {
		t.Fatalf("gate helper: %s", out)
	}
	var res gate.SetStateResult
	if err := json.Unmarshal([]byte(ok), &res); err != nil {
		t.Fatalf("gate helper: %v: %s", err, ok)
	}
	for a, r := range res.Sheds {
		if r.State != gate.ShedLoaded {
			t.Fatalf("the gate refused %s's policy: %s", a, r.Reason)
		}
	}
}

// gatedState is a state with g1's policy allowing entries.
func gatedState(t *testing.T, entries ...policy.Entry) map[string]gate.ShedState {
	t.Helper()
	return gatedStateFor(t, "g1", g1IP, entries...)
}

// gatedStateFor is a state with one shed's (name at ip) policy allowing
// entries.
func gatedStateFor(t *testing.T, name, ip string, entries ...policy.Entry) map[string]gate.ShedState {
	t.Helper()
	pol, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test"}, Allow: inTestSet(entries)})
	if err != nil {
		t.Fatal(err)
	}
	id := gate.ShedIdentity{Name: name, CreatedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	return map[string]gate.ShedState{ip: {Identity: id, Policy: pol}}
}

// inTestSet gives each entry with no sets the policy's first set ("test").
func inTestSet(entries []policy.Entry) []policy.Entry {
	out := make([]policy.Entry, len(entries))
	for i, e := range entries {
		if len(e.Sets) == 0 {
			e.Sets = []int{0}
		}
		out[i] = e
	}
	return out
}

// resolver starts the outside resolver in ns on addr.
func (tp *topo) resolver(ns, addr string, zone map[string]string) {
	tp.t.Helper()
	var kv []string
	for k, v := range zone {
		kv = append(kv, k+"="+v)
	}
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=resolver", listenEnv+"="+addr, zoneEnv+"="+strings.Join(kv, ","))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	tp.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		tp.t.Fatalf("resolver in %s: %q %v", ns, line, err)
	}
}

// helperOut runs a helper in ns and returns its one line of output.
func (tp *topo) helperOut(ns string, env ...string) string {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		tp.t.Fatalf("helper %v in %s: %v: %s", env, ns, err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out))
}

// talk is helperTalk from ns to addr.
func (tp *topo) talk(ns, addr, talk string) string {
	tp.t.Helper()
	return tp.helperOut(ns, helperEnv+"=talk", dialEnv+"="+addr, talkEnv+"="+talk)
}

// dnsq is helperDNSQuery from ns: name's A records from server over netw.
func (tp *topo) dnsq(ns, server, name, netw string) string {
	tp.t.Helper()
	return tp.helperOut(ns, helperEnv+"=dnsq", dialEnv+"="+server, nameEnv+"="+name, dialNetEnv+"="+netw)
}

// expectOut fails the test unless got starts with want.
func expectOut(t *testing.T, what, got, want string) {
	t.Helper()
	if !strings.HasPrefix(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// expectRefused fails the test unless a talk probe was refused: closed with
// no data, or reset before its handshake was seen through (the gate can
// reset a connection it refuses before the connect returns; the fence
// resets a connection attempt it refuses).
func expectRefused(t *testing.T, what, got string) {
	t.Helper()
	if !strings.HasPrefix(got, "closed ") && got != "noconnect reset" && got != "noconnect refused" {
		t.Errorf("%s: %q, want refused", what, got)
	}
}

// dropRule returns script without one rule: the line rule of chain in the
// table of family. It fails the test when the rule is not there.
func dropRule(t *testing.T, script, family, chain, rule string) string {
	t.Helper()
	table := strings.Index(script, "\ntable "+family+" ")
	if table < 0 {
		t.Fatalf("no %s table", family)
	}
	start := strings.Index(script[table:], "\n\tchain "+chain+" {\n")
	if start < 0 {
		t.Fatalf("no chain %s in the %s table", chain, family)
	}
	start += table
	end := start + 1 + strings.Index(script[start+1:], "\n\t}\n")
	line := "\n\t\t" + rule + "\n"
	i := strings.Index(script[start:end+1], line)
	if i < 0 {
		t.Fatalf("no rule %q in chain %s", rule, chain)
	}
	i += start
	return script[:i+1] + script[i+len(line):]
}

// replaceRule returns script with one rule of chain (in family's table)
// replaced by another. It fails the test when the rule is not there.
func replaceRule(t *testing.T, script, family, chain, rule, with string) string {
	t.Helper()
	without := dropRule(t, script, family, chain, rule)
	// The rule's line is where script and without first differ, at the
	// start of a line.
	i := 0
	for i < len(without) && script[i] == without[i] {
		i++
	}
	i = strings.LastIndex(without[:i], "\n") + 1
	return without[:i] + "\t\t" + with + "\n" + without[i:]
}

func TestNetnsGatedMode(t *testing.T) {
	tp := buildTopo(t)
	runner := nsTableRunner(t, tp)
	ctx := context.Background()
	ports := GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw, Gate: ports}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Gated, P9Ports: []uint16{7012}},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Open},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}
	table := TableName(cfg.ServerName)

	// The outside: a second address, the resolver the gate asks, and its
	// listeners; the host's own, g1's 9P port (7012) among them.
	tp.ipn("wan", "addr", "add", wan2IP+"/24", "dev", "eth0")
	lateTrigger := filepath.Join(t.TempDir(), "late")
	tp.listen("wan", "http4|0.0.0.0:80", "reply4|0.0.0.0:443", "echo4|0.0.0.0:5432", "echo4|0.0.0.0:5433",
		"udp4|0.0.0.0:7320", "late4|0.0.0.0:7203|"+lateTrigger)
	tp.resolver("wan", "0.0.0.0:5300", map[string]string{
		"web.example.test": wanIP, "db.example.test": wanIP, "other.example.test": wanIP,
		"far.example.test": wan2IP, "lan.example.test": lanIP,
	})
	tp.listen("host", "banner4|0.0.0.0:7011", "banner4|0.0.0.0:7012", "udp4|0.0.0.0:7330")
	for _, ns := range []string{"g1", "g2"} {
		tp.listen(ns, "udp4|0.0.0.0:7310", "udp6|[::]:7311")
	}
	gt := tp.startGate(ports, wanIP+":5300")
	rules := []policy.Entry{{Host: "web.example.test"}, {Host: "db.example.test", Ports: []int{443, 5432, 7203}}, {Host: "lan.example.test"}}
	gt.set(t, gatedState(t, rules...))

	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !m.Verified() || !m.FastWatch() {
		t.Fatalf("Verified %v, FastWatch %v; want both", m.Verified(), m.FastWatch())
	}
	full, err := Render(cfg, sheds)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(t *testing.T, script string) {
		t.Helper()
		if out, err := runner.Run(ctx, script, "-f", "-"); err != nil {
			t.Fatalf("apply: %v: %s", err, out)
		}
	}
	// keepConntrack makes the host track connections whatever this
	// server's tables are, as a host with Docker's or any other firewall's
	// rules does (a namespace with no rule that needs conntrack tracks
	// nothing: a connection opened while this server's tables are gone is
	// then picked up mid-stream once they are back, as a new one, and
	// redirected to the gate, which knows nothing of it). With it, such a
	// connection stays the established, unredirected one it was, and only
	// the gated rules ahead of every established accept stop it (R13).
	keepConntrack := func(t *testing.T, on bool) {
		t.Helper()
		if !on {
			_, _ = runner.Run(ctx, "", "delete", "table", "inet", "shedtest_ct")
			return
		}
		apply(t, "table inet shedtest_ct {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\tct state new accept\n\t}\n"+
			"\tchain out {\n\t\ttype filter hook output priority -300; policy accept;\n\t\tct state new accept\n\t}\n}\n")
	}
	deleteTables := func(t *testing.T) {
		t.Helper()
		for _, family := range []string{"bridge", "inet"} {
			if _, err := runner.Run(ctx, "", "delete", "table", family, table); err != nil {
				t.Fatalf("delete table %s: %v", family, err)
			}
		}
	}

	// The properties each new rule is needed for. Each reports whether it
	// holds and what was seen; every one holds with the full rule set.
	httpWorks := func(t *testing.T) (bool, string) {
		got := tp.talk("g1", anyIP+":80", "http:web.example.test")
		return strings.HasPrefix(got, "data HTTP/1.1 200"), got
	}
	tlsWorks := func(t *testing.T) (bool, string) {
		got := tp.talk("g1", anyIP+":443", "tls:web.example.test")
		return got == "data reached 443", got
	}
	dnsUDPWorks := func(t *testing.T) (bool, string) {
		got := tp.dnsq("g1", gw+":53", "web.example.test", "udp")
		return got == "NOERROR ["+wanIP+"]", got
	}
	dnsTCPWorks := func(t *testing.T) (bool, string) {
		got := tp.dnsq("g1", gw+":53", "db.example.test", "tcp")
		return got == "NOERROR ["+wanIP+"]", got
	}
	tcpWorks := func(t *testing.T) (bool, string) {
		if got := tp.dnsq("g1", gw+":53", "db.example.test", "udp"); got != "NOERROR ["+wanIP+"]" {
			return false, "resolving db.example.test: " + got
		}
		got := tp.talk("g1", wanIP+":5432", "send:ping")
		return got == "data ping", got
	}
	p9Works := func(t *testing.T) (bool, string) {
		got := tp.talk("g1", hostPort(7012), "")
		return got == "data banner 7012", got
	}
	arpWorks := func(t *testing.T) (bool, string) {
		tp.ipn("g1", "neigh", "flush", "dev", "eth0")
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		return httpWorks(t)
	}
	// Nothing the host sends that is not a reply reaches g1: its IPv4
	// unicast and broadcast, IPv6 to all nodes and to g1's own link-local
	// address. The open g2 receives the same (the control).
	nothingFromHost := func(t *testing.T) (bool, string) {
		count := func(ns string) (int, int) {
			return tp.udpCount(ns, "127.0.0.1:7310"), tp.udpCount(ns, "[::1]:7311")
		}
		g1v4, g1v6 := count("g1")
		g2v4, g2v6 := count("g2")
		tp.send("host", g1IP+":7310")
		tp.send("host", g2IP+":7310")
		tp.send("host", "172.30.0.255:7310")
		tp.send("host", "[ff02::1%shed-br0]:7311")
		tp.send("host", "[fe80::2%shed-br0]:7311")
		tp.send("host", "[fe80::3%shed-br0]:7311")
		time.Sleep(1500 * time.Millisecond) // neighbour discovery for the unicasts
		n1v4, n1v6 := count("g1")
		n2v4, n2v6 := count("g2")
		if n2v4-g2v4 != 6 || n2v6-g2v6 != 6 {
			t.Fatalf("control: the open guest received %d IPv4 and %d IPv6 datagram(s), want 6 and 6", n2v4-g2v4, n2v6-g2v6)
		}
		return n1v4 == g1v4 && n1v6 == g1v6, fmt.Sprintf("g1 received %d IPv4 and %d IPv6 datagram(s)", n1v4-g1v4, n1v6-g1v6)
	}
	// UDP other than DNS is refused at once and nothing arrives.
	udpRefused := func(t *testing.T, addr, countNS, countAt string) (bool, string) {
		// The kernel limits the ICMP errors it sends one address (a burst
		// of six, then one a second): let the earlier probes' refusals
		// age out first.
		time.Sleep(1100 * time.Millisecond)
		before := tp.udpCount(countNS, countAt)
		res := tp.dnsQueries("g1", addr, 1)
		got := tp.udpCount(countNS, countAt) - before
		ok := got == 0
		for _, r := range res {
			ok = ok && strings.HasPrefix(r.result, "refused ") && r.took < 500*time.Millisecond
		}
		return ok, fmt.Sprintf("%v; %d datagram(s) arrived", res, got)
	}
	udpWanRefused := func(t *testing.T) (bool, string) {
		return udpRefused(t, wanIP+":7320", "wan", "127.0.0.1:7320")
	}
	udpHostRefused := func(t *testing.T) (bool, string) {
		return udpRefused(t, hostPort(7330), "host", "127.0.0.1:7330")
	}
	// R13: a connection g1 opened while both tables were gone is refused at
	// once (reset) on its next segment once script is applied.
	gapReset := func(target string) func(t *testing.T, script string) (bool, string) {
		return func(t *testing.T, script string) (bool, string) {
			deleteTables(t)
			h := tp.hold("g1", target, "")
			if h == nil {
				t.Fatalf("g1 could not open %s while the tables were gone: the gap case proves nothing", target)
			}
			defer h.close()
			if !h.alive(t) {
				t.Fatal("the gap connection is dead before the repair")
			}
			apply(t, script)
			got := h.state(t)
			return got == "dead reset", got
		}
	}
	wanGapReset := gapReset(wanIP + ":7200")
	hostGapReset := gapReset(hostPort(7201))
	// R13: an outside reply to a request g1 sent while both tables were
	// gone, sent once script is applied, never arrives.
	lateReplyDropped := func(t *testing.T, script string) (bool, string) {
		_ = os.Remove(lateTrigger)
		deleteTables(t)
		a := tp.await("g1", wanIP+":7203")
		if a == nil {
			t.Fatal("g1 could not open a connection while the tables were gone: the case proves nothing")
		}
		apply(t, script)
		if err := os.WriteFile(lateTrigger, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got := a.result(t)
		_ = os.Remove(lateTrigger)
		return strings.HasPrefix(got, "noreply"), got
	}
	// foreign is another table's redirect (Docker's, a VPN's, any other
	// tool's) of g1's TCP to the given ports straight to the gate's generic
	// TCP port, ahead of this server's own redirect (priority -150, before
	// dstnat - 10): a NAT binding this fence did not make, and so carries
	// none of its marks. No ports deletes it.
	foreign := func(t *testing.T, dports ...int) {
		t.Helper()
		_, _ = runner.Run(ctx, "", "delete", "table", "ip", "shedtest_foreign")
		if len(dports) == 0 {
			return
		}
		var b strings.Builder
		b.WriteString("table ip shedtest_foreign {\n\tchain pre {\n\t\ttype nat hook prerouting priority -150; policy accept;\n")
		for _, p := range dports {
			fmt.Fprintf(&b, "\t\tiifname \"shed-br0\" ip saddr %s tcp dport %d dnat to %s:%d\n", g1IP, p, gw, ports.TCP)
		}
		b.WriteString("\t}\n}\n")
		apply(t, b.String())
	}
	// foreignTo is foreign with the redirect's target the given gate TCP
	// port.
	foreignTo := func(t *testing.T, gatePort uint16, dport int) {
		t.Helper()
		_, _ = runner.Run(ctx, "", "delete", "table", "ip", "shedtest_foreign")
		apply(t, fmt.Sprintf("table ip shedtest_foreign {\n\tchain pre {\n\t\ttype nat hook prerouting priority -150; policy accept;\n\t\tiifname \"shed-br0\" ip saddr %s tcp dport %d dnat to %s:%d\n\t}\n}\n", g1IP, dport, gw, gatePort))
	}
	resolveDB := func(t *testing.T) {
		t.Helper()
		apply(t, full)
		if got := tp.dnsq("g1", gw+":53", "db.example.test", "udp"); got != "NOERROR ["+wanIP+"]" {
			t.Fatalf("resolving db.example.test through the gate: %q", got)
		}
	}
	// A connection another table redirected to the gate while this
	// server's tables were gone (the gate admits it: db.example.test:5432
	// is in the rules) is refused at once on its next segment once script
	// is applied: its redirect carries no listener's mark.
	foreignGapReset := func(t *testing.T, script string) (bool, string) {
		resolveDB(t)
		deleteTables(t)
		foreign(t, 5432)
		defer foreign(t)
		h := tp.hold("g1", wanIP+":5432", "")
		if h == nil || !h.alive(t) {
			t.Fatal("g1's connection through the other table's redirect does not reach the gate while the tables are gone: the case proves nothing")
		}
		defer h.close()
		apply(t, script)
		got := h.state(t)
		return got == "dead reset", got
	}
	// What the gate sends on such a connection once script is applied
	// never reaches g1 (a late reply of the outside, forwarded by the
	// gate).
	foreignLateReplyDropped := func(t *testing.T, script string) (bool, string) {
		_ = os.Remove(lateTrigger)
		resolveDB(t)
		deleteTables(t)
		foreign(t, 7203)
		defer foreign(t)
		a := tp.await("g1", wanIP+":7203")
		if a == nil {
			t.Fatal("g1 could not open a connection through the other table's redirect: the case proves nothing")
		}
		apply(t, script)
		if err := os.WriteFile(lateTrigger, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got := a.result(t)
		_ = os.Remove(lateTrigger)
		return strings.HasPrefix(got, "noreply"), got
	}
	// With script in place, another table's redirect to the gate is
	// refused at once (reset): the gate never sees the connection.
	foreignRefused := func(t *testing.T, script string) (bool, string) {
		resolveDB(t)
		apply(t, script)
		foreign(t, 5432)
		defer foreign(t)
		got := tp.talk("g1", wanIP+":5432", "send:ping")
		return got == "noconnect refused" || got == "noconnect reset", got
	}
	expectProp := func(t *testing.T, what string, prop func(*testing.T) (bool, string)) {
		t.Helper()
		if ok, got := prop(t); !ok {
			t.Errorf("%s: %s", what, got)
		}
	}

	t.Run("the gate admits what the rules allow and refuses the rest", func(t *testing.T) {
		tp.t = t
		expectProp(t, "HTTP for an allowed host", httpWorks)
		// The gate answers a refused HTTP request itself.
		expectOut(t, "HTTP for a host not in the rules", tp.talk("g1", anyIP+":80", "http:other.example.test"), "data HTTP/1.1 403")
		expectOut(t, "HTTP for an allowed host at a LAN address", tp.talk("g1", anyIP+":80", "http:lan.example.test"), "data HTTP/1.1 403")
		expectProp(t, "TLS for an allowed server name", tlsWorks)
		expectRefused(t, "TLS for a server name not in the rules", tp.talk("g1", anyIP+":443", "tls:other.example.test"))
		expectProp(t, "DNS over UDP for an allowed name", dnsUDPWorks)
		expectProp(t, "DNS over TCP for an allowed name", dnsTCPWorks)
		// Port 53 anywhere is the gate's: the outside resolver's address
		// is answered by the gate too (the outside's own :53 only echoes).
		expectOut(t, "DNS to an outside address", tp.dnsq("g1", wanIP+":53", "web.example.test", "udp"), "NOERROR ["+wanIP+"]")
		expectOut(t, "DNS for a name not in the rules", tp.dnsq("g1", gw+":53", "other.example.test", "udp"), "REFUSED []")
		expectOut(t, "DNS over TCP for a name not in the rules", tp.dnsq("g1", gw+":53", "far.example.test", "tcp"), "REFUSED []")
		// The gate drops a LAN address from an answer.
		expectOut(t, "DNS for an allowed name at a LAN address", tp.dnsq("g1", gw+":53", "lan.example.test", "udp"), "NOERROR []")
		expectProp(t, "other TCP to an allowed host and port", tcpWorks)
		expectRefused(t, "other TCP to an allowed host on another port", tp.talk("g1", wanIP+":5433", "send:ping"))
		expectRefused(t, "other TCP to an outside address no name resolved to", tp.talk("g1", wan2IP+":5432", "send:ping"))
		expectRefused(t, "other TCP to an outside address on a port no rule names", tp.talk("g1", wanIP+":7200", "send:ping"))
	})
	t.Run("the fence refuses what does not go through the gate", func(t *testing.T) {
		tp.t = t
		expectProp(t, "UDP (not DNS) to the outside", udpWanRefused)
		expectProp(t, "UDP (not DNS) to the host", udpHostRefused)
		tp.expect("g1", ll, "", false) // IPv6
		expectRefused(t, "the host's other port", tp.talk("g1", hostPort(7011), ""))
		expectProp(t, "its own 9P port", p9Works)
		tp.expect("g3", hostPort(7012), "", false) // 7012 is g1's
	})
	t.Run("nothing reaches it", func(t *testing.T) {
		tp.t = t
		tp.expect("wan", at(g1IP), "", false)
		tp.expect("lan", at(g1IP), "", false)
		tp.expect("g2", at(g1IP), "", false)
		tp.expect("host", at(g1IP), "", false)
		expectProp(t, "the host's datagrams", nothingFromHost)
	})
	t.Run("open and isolated guests unchanged beside it", func(t *testing.T) {
		tp.t = t
		tp.expect("g2", at(wanIP), "", true)
		tp.expect("g2", hostPort(7001), "", true)
		expectOut(t, "the open guest's HTTP", tp.talk("g2", wanIP+":80", "http:other.example.test"), "data HTTP/1.1 200")
		tp.expectUDP("g2", wanIP+":53", true)
		tp.expect("g3", at(wanIP), "", true)
		tp.expect("g3", at(lanIP), "", false)
		tp.expect("g3", hostPort(7001), "", false)
	})
	t.Run("frames to link-local group addresses reach nothing", func(t *testing.T) {
		linkLocalFrames(t, tp, "g1", g1IP, "shed-tap-0", false)
	})
	t.Run("R13: connections opened while the tables were gone are dead after the repair", func(t *testing.T) {
		tp.t = t
		for _, tracked := range []bool{false, true} {
			keepConntrack(t, tracked)
			for name, prop := range map[string]func(*testing.T, string) (bool, string){
				"to the outside": wanGapReset, "to the host": hostGapReset, "a late outside reply": lateReplyDropped,
			} {
				if ok, got := prop(t, full); !ok {
					t.Errorf("%s (conntrack kept by another table: %v): %s", name, tracked, got)
				}
			}
		}
		keepConntrack(t, false)
		// And the watch's repair: the same, through the Manager.
		deleteTables(t)
		h := tp.hold("g1", wanIP+":7200", "")
		if h == nil {
			t.Fatal("g1 could not open a connection while the tables were gone")
		}
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, "missing") {
			t.Fatalf("watch = %q, %v; want the tables repaired", repaired, err)
		}
		if got := h.state(t); got != "dead reset" {
			t.Errorf("a connection opened in the gap is %q after the watch's repair, want reset", got)
		}
		expectProp(t, "HTTP after the repair", httpWorks)
	})
	t.Run("R14: a policy change closes what it no longer allows", func(t *testing.T) {
		tp.t = t
		if got := tp.dnsq("g1", gw+":53", "db.example.test", "udp"); got != "NOERROR ["+wanIP+"]" {
			t.Fatalf("resolving db.example.test: %q", got)
		}
		h := tp.hold("g1", wanIP+":5432", "")
		if h == nil || !h.alive(t) {
			t.Fatal("g1's connection to db.example.test:5432 does not work")
		}
		gt.set(t, gatedState(t, policy.Entry{Host: "web.example.test"}))
		if got := h.state(t); !strings.HasPrefix(got, "dead") {
			t.Errorf("the connection the new policy does not allow is %q, want dead", got)
		}
		expectRefused(t, "a new connection to db.example.test:5432", tp.talk("g1", wanIP+":5432", "send:ping"))
		expectProp(t, "HTTP the new policy allows", httpWorks)
		gt.set(t, gatedState(t, rules...))
		expectProp(t, "other TCP once allowed again", tcpWorks)
	})

	// Each rule a gated shed adds is needed: with it removed the property
	// it is for is lost, and with it back the property holds.
	t.Run("each gated rule is needed", func(t *testing.T) {
		tp.t = t
		defer apply(t, full)
		// The connections opened in a gap stay established (see
		// keepConntrack): the case where each refusal rule is the one that
		// decides.
		keepConntrack(t, true)
		defer keepConntrack(t, false)
		plain := func(p func(*testing.T) (bool, string)) func(*testing.T, string) (bool, string) {
			return func(t *testing.T, script string) (bool, string) {
				apply(t, script)
				return p(t)
			}
		}
		type ruleCase struct {
			family, chain, rule, what string
			prop                      func(*testing.T, string) (bool, string)
			// with, when set, replaces the rule instead of removing it.
			with string
		}
		// The marks: each redirect's mark is needed by its listener's
		// accepts (the rule without it), and each listener's accepts need
		// the mark to refuse what another table redirected (the rule with
		// the mark match taken out).
		var markCases []ruleCase
		for _, r := range []struct {
			match, mark, what string
			prop              func(*testing.T) (bool, string)
		}{
			{"udp dport 53 ", markSet(gateMarkDNS) + " ", "DNS over UDP", dnsUDPWorks},
			{"tcp dport 53 ", markSet(gateMarkDNS) + " ", "DNS over TCP", dnsTCPWorks},
			{"tcp dport 80 ", markSet(gateMarkHTTP) + " ", "HTTP", httpWorks},
			{"tcp dport 443 ", markSet(gateMarkTLS) + " ", "TLS", tlsWorks},
			{"meta l4proto tcp ", markSet(gateMarkTCP) + " ", "other TCP", tcpWorks},
		} {
			rule := r.match + r.mark + "dnat ip to 172.30.0.1:"
			port := map[string]string{"DNS over UDP": "15353", "DNS over TCP": "15353", "HTTP": "15080", "TLS": "15443", "other TCP": "15000"}[r.what]
			markCases = append(markCases, ruleCase{"inet", "to_gate", rule + port, r.what + " (the redirect without its mark)", plain(r.prop), r.match + "dnat ip to 172.30.0.1:" + port})
		}
		tcpIn := "ip daddr 172.30.0.1 ct status dnat " + markIs(gateMarkTCP) + " tcp dport 15000 accept"
		tcpOut := "ip saddr 172.30.0.1 ct status dnat ct direction reply " + markIs(gateMarkTCP) + " tcp sport 15000 accept"
		markCases = append(markCases,
			ruleCase{"inet", "gated_in", tcpIn, "another table's redirect to the gate, made in the gap, is reset after the repair (the accept without the mark match)", foreignGapReset, "ip daddr 172.30.0.1 ct status dnat tcp dport 15000 accept"},
			ruleCase{"inet", "gated_in", tcpIn, "another table's redirect to the gate is refused at once (the accept without the mark match)", foreignRefused, "ip daddr 172.30.0.1 ct status dnat tcp dport 15000 accept"},
			ruleCase{"inet", "gated_out", tcpOut, "the gate's late reply on another table's redirect never arrives (the accept without the mark match)", foreignLateReplyDropped, "ip saddr 172.30.0.1 ct status dnat ct direction reply tcp sport 15000 accept"},
		)
		for _, tc := range append([]ruleCase{
			{"bridge", "post", "oifname @gated_ports jump to_gated", "nothing from the host reaches it", plain(nothingFromHost), ""},
			{"bridge", "to_gated", "ether type arp accept", "ARP (HTTP after the neighbours are flushed)", plain(arpWorks), ""},
			{"bridge", "to_gated", gatedDeliverUnicast, "HTTP", plain(httpWorks), ""},
			{"bridge", "to_gated", "drop", "nothing from the host reaches it", plain(nothingFromHost), ""},
			{"inet", "input", `iifname "shed-br0" ip saddr @gated4 jump gated_in`, "HTTP", plain(httpWorks), ""},
			{"inet", "gated_in", "ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept", "its 9P", plain(p9Works), ""},
			{"inet", "gated_in", "ip daddr 172.30.0.1 ct status dnat " + markIs(gateMarkHTTP) + " tcp dport 15080 accept", "HTTP", plain(httpWorks), ""},
			{"inet", "gated_in", "ip daddr 172.30.0.1 ct status dnat " + markIs(gateMarkTLS) + " tcp dport 15443 accept", "TLS", plain(tlsWorks), ""},
			{"inet", "gated_in", "ip daddr 172.30.0.1 ct status dnat " + markIs(gateMarkTCP) + " tcp dport 15000 accept", "other TCP", plain(tcpWorks), ""},
			{"inet", "gated_in", "ip daddr 172.30.0.1 ct status dnat " + markIs(gateMarkDNS) + " meta l4proto { tcp, udp } th dport 15353 accept", "DNS", plain(dnsUDPWorks), ""},
			{"inet", "gated_in", closedRefuseTCP, "a host connection from the gap is reset", hostGapReset, ""},
			{"inet", "gated_in", closedRefuse, "UDP to the host is refused at once", plain(udpHostRefused), ""},
			{"inet", "forward", "ip saddr @gated4 " + closedRefuseTCP, "an outside connection from the gap is reset", wanGapReset, ""},
			{"inet", "forward", "ip saddr @gated4 " + closedRefuse, "UDP to the outside is refused at once", plain(udpWanRefused), ""},
			{"inet", "forward", "ip daddr @gated4 drop", "a late outside reply after the repair never arrives", lateReplyDropped, ""},
			{"inet", "gated_pre", `iifname "shed-br0" ip saddr @gated4 jump to_gate`, "HTTP", plain(httpWorks), ""},
			{"inet", "to_gate", "ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow return", "its 9P", plain(p9Works), ""},
			{"inet", "to_gate", "udp dport 53 " + markSet(gateMarkDNS) + " dnat ip to 172.30.0.1:15353", "DNS over UDP", plain(dnsUDPWorks), ""},
			{"inet", "to_gate", "tcp dport 53 " + markSet(gateMarkDNS) + " dnat ip to 172.30.0.1:15353", "DNS over TCP", plain(dnsTCPWorks), ""},
			{"inet", "to_gate", "tcp dport 80 " + markSet(gateMarkHTTP) + " dnat ip to 172.30.0.1:15080", "HTTP", plain(httpWorks), ""},
			{"inet", "to_gate", "tcp dport 443 " + markSet(gateMarkTLS) + " dnat ip to 172.30.0.1:15443", "TLS", plain(tlsWorks), ""},
			{"inet", "to_gate", "meta l4proto tcp " + markSet(gateMarkTCP) + " dnat ip to 172.30.0.1:15000", "other TCP", plain(tcpWorks), ""},
			{"inet", "output", `oifname "shed-br0" ip daddr @gated4 jump gated_out`, "nothing from the host reaches it", plain(nothingFromHost), ""},
			{"inet", "gated_out", "ip saddr 172.30.0.1 ip daddr . tcp sport @host_allow accept", "its 9P", plain(p9Works), ""},
			{"inet", "gated_out", "ip saddr 172.30.0.1 ct status dnat ct direction reply " + markIs(gateMarkHTTP) + " tcp sport 15080 accept", "HTTP", plain(httpWorks), ""},
			{"inet", "gated_out", "ip saddr 172.30.0.1 ct status dnat ct direction reply " + markIs(gateMarkTLS) + " tcp sport 15443 accept", "TLS", plain(tlsWorks), ""},
			{"inet", "gated_out", "ip saddr 172.30.0.1 ct status dnat ct direction reply " + markIs(gateMarkTCP) + " tcp sport 15000 accept", "other TCP", plain(tcpWorks), ""},
			{"inet", "gated_out", "ip saddr 172.30.0.1 ct status dnat ct direction reply " + markIs(gateMarkDNS) + " meta l4proto { tcp, udp } th sport 15353 accept", "DNS", plain(dnsUDPWorks), ""},
			{"inet", "gated_out", closedAllowReset, "an outside connection from the gap is reset", wanGapReset, ""},
			{"inet", "gated_out", closedAllowUnreach, "UDP to the outside is refused at once", plain(udpWanRefused), ""},
			{"inet", "gated_out", "drop", "nothing from the host reaches it", plain(nothingFromHost), ""},
		}, markCases...) {
			name := tc.family + " " + tc.chain + ": " + tc.rule
			without := dropRule(t, full, tc.family, tc.chain, tc.rule)
			if tc.with != "" {
				name += " -> " + tc.with
				without = replaceRule(t, full, tc.family, tc.chain, tc.rule, tc.with)
			}
			okWithout, gotWithout := tc.prop(t, without)
			okWith, gotWith := tc.prop(t, full)
			switch {
			case okWithout:
				t.Errorf("%s: %s still holds with the rule removed (%s): no case shows the rule is needed", name, tc.what, gotWithout)
			case !okWith:
				t.Errorf("%s: %s does not hold with the rule (%s)", name, tc.what, gotWith)
			default:
				t.Logf("%s: without it, %s fails (%s); with it, it holds (%s)", name, tc.what, gotWithout, gotWith)
			}
		}
		apply(t, full)
		if repaired, err := m.Check(ctx, FastCheckLimit); repaired != "" || err != nil {
			t.Errorf("the full rule set, applied again, differs from the Manager's: %q, %v", repaired, err)
		}
	})
	t.Run("a redirect another table made is not the fence's", func(t *testing.T) {
		tp.t = t
		defer apply(t, full)
		// The control: with this server's tables gone, the other table's
		// redirect does take g1's connection to the gate, which admits
		// it (db.example.test:5432 is in the rules).
		resolveDB(t)
		deleteTables(t)
		foreign(t, 5432)
		expectOut(t, "through the other table's redirect, tables gone", tp.talk("g1", wanIP+":5432", "send:ping"), "data ping")
		foreign(t)
		// Opened in the gap, dead once the fence is back.
		if ok, got := foreignGapReset(t, full); !ok {
			t.Errorf("a connection another table redirected to the gate in the gap is %q after the repair, want reset", got)
		}
		// With the fence in place, the other table's redirect (it runs
		// first, so the fence's redirect and its mark never do) is
		// refused at once, TLS on 443 with any name included.
		if ok, got := foreignRefused(t, full); !ok {
			t.Errorf("another table's redirect with the fence in place: %q, want refused at once", got)
		}
		foreign(t, 443)
		expectRefused(t, "TLS for a name not in the rules, through the other table's redirect, fence in place", tp.talk("g1", anyIP+":443", "tls:other.example.test"))
		expectRefused(t, "TLS for an allowed name, through the other table's redirect, fence in place", tp.talk("g1", anyIP+":443", "tls:web.example.test"))
		foreign(t)
		expectProp(t, "TLS once the other table's redirect is gone", tlsWorks)
	})
	t.Run("the gate's TCP port refuses 443 that another table redirected there", func(t *testing.T) {
		tp.t = t
		defer apply(t, full)
		defer foreign(t)
		// db.example.test is an exact-host rule allowing 443 and other
		// ports. With this server's tables gone, another table redirects
		// g1's connection to its resolved address on 443 to a gate's
		// generic TCP port, and g1 sends a server name no rule lists. The
		// gate's dedicated-port guard is what refuses it: a gate without
		// it (on its own ports, the same state) lets it through.
		unguardedPorts := GatePorts{HTTP: 17080, TLS: 17443, TCP: 17000, DNS: 17353}
		unguarded := tp.startGateWith(unguardedPorts, wanIP+":5300", true)
		unguarded.set(t, gatedState(t, rules...))
		probe := func(t *testing.T, p GatePorts) (bool, string) {
			apply(t, full)
			deleteTables(t)
			// Resolved by that gate (straight to its DNS port: no fence
			// redirects it now).
			if got := tp.dnsq("g1", hostPort(int(p.DNS)), "db.example.test", "udp"); got != "NOERROR ["+wanIP+"]" {
				t.Fatalf("resolving db.example.test through the gate on %d: %q", p.DNS, got)
			}
			foreignTo(t, p.TCP, 443)
			got := tp.talk("g1", wanIP+":443", "tls:other.example.test")
			refused := strings.HasPrefix(got, "closed ") || got == "noconnect reset" || got == "noconnect refused"
			return refused, got
		}
		okWithout, gotWithout := probe(t, unguardedPorts)
		okWith, gotWith := probe(t, ports)
		switch {
		case okWithout:
			t.Errorf("the dedicated-port guard: the probe is refused without it too (%s): it shows nothing", gotWithout)
		case !okWith:
			t.Errorf("the dedicated-port guard: an unlisted server name on 443 through the gate's TCP port passes (%s)", gotWith)
		default:
			t.Logf("gate tcp listener: the dedicated-port guard (wrong_listener): without it, an unlisted server name to db.example.test's address on 443, redirected by another table to the gate's TCP port, passes (%s); with it, it is refused (%s)", gotWithout, gotWith)
		}
	})
	t.Run("one table lost alone", func(t *testing.T) {
		tp.t = t
		defer apply(t, full)
		// The inet table alone: g1's own connection to the outside opens
		// (the bridge table lets its own frames through) and is reset
		// once the watch repairs the table.
		expectProp(t, "HTTP before", httpWorks)
		if _, err := runner.Run(ctx, "", "delete", "table", "inet", table); err != nil {
			t.Fatal(err)
		}
		h := tp.hold("g1", wanIP+":7200", "")
		if h == nil || !h.alive(t) {
			t.Fatal("g1 could not open a connection with the inet table gone: the case proves nothing")
		}
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, "table inet "+table+" is missing") {
			t.Fatalf("watch = %q, %v; want the inet table repaired", repaired, err)
		}
		if got := h.state(t); got != "dead reset" {
			t.Errorf("a connection opened with the inet table gone is %q after the repair, want reset", got)
		}
		h.close()
		expectProp(t, "HTTP after the inet table's repair", httpWorks)

		// The bridge table alone: g1 can send from an address that is not
		// its own (no set names it, so the inet table treats it as no
		// shed of this server's) and reach the outside; once the watch
		// repairs the bridge table the connection is dead, and the
		// address reaches nothing.
		const spoof = "172.30.0.50"
		tp.ipn("g1", "addr", "add", spoof+"/32", "dev", "eth0")
		defer func() {
			tp.ipn("g1", "addr", "del", spoof+"/32", "dev", "eth0")
			tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		}()
		tp.expect("g1", wanIP+":7200", spoof, false) // the control: the bridge table stops it
		if _, err := runner.Run(ctx, "", "delete", "table", "bridge", table); err != nil {
			t.Fatal(err)
		}
		h = tp.hold("g1", wanIP+":7200", spoof)
		if h == nil || !h.alive(t) {
			t.Fatal("g1 could not open a connection from another address with the bridge table gone: the case proves nothing")
		}
		defer h.close()
		repaired, err = m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, "table bridge "+table+" is missing") {
			t.Fatalf("watch = %q, %v; want the bridge table repaired", repaired, err)
		}
		if got := h.state(t); !strings.HasPrefix(got, "dead") {
			t.Errorf("a connection opened with the bridge table gone is %q after the repair, want dead", got)
		}
		tp.expect("g1", wanIP+":7200", spoof, false)
		expectProp(t, "HTTP after the bridge table's repair", httpWorks)
	})
	t.Run("two servers' fences and gates on one bridge", func(t *testing.T) {
		tp.t = t
		// A second server on the same bridge, its own tables and its own
		// gate on other ports; g2 is its gated shed, allowed only
		// other.example.test. Each gated guest gets its own gate's rules.
		portsB := GatePorts{HTTP: 16080, TLS: 16443, TCP: 16000, DNS: 16353}
		cfgB := Config{ServerName: "shedtestb", Bridge: "shed-br0", Gateway: gw, Gate: portsB}
		shedsB := []Shed{{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Gated}}
		gtB := tp.startGate(portsB, wanIP+":5300")
		gtB.set(t, gatedStateFor(t, "g2", g2IP, policy.Entry{Host: "other.example.test"}))
		mB := NewManager(cfgB, runner, Open)
		if err := mB.Rebuild(ctx, shedsB); err != nil {
			t.Fatalf("apply the second server's tables: %v", err)
		}
		defer func() {
			if err := mB.Teardown(ctx); err != nil {
				t.Errorf("teardown of the second server's tables: %v", err)
			}
		}()
		if !mB.Verified() {
			t.Fatal("the second server's tables do not verify")
		}
		expectOut(t, "g1: HTTP its gate allows", tp.talk("g1", anyIP+":80", "http:web.example.test"), "data HTTP/1.1 200")
		expectOut(t, "g1: HTTP only the other gate allows", tp.talk("g1", anyIP+":80", "http:other.example.test"), "data HTTP/1.1 403")
		expectOut(t, "g2: HTTP its gate allows", tp.talk("g2", anyIP+":80", "http:other.example.test"), "data HTTP/1.1 200")
		expectOut(t, "g2: HTTP only the other gate allows", tp.talk("g2", anyIP+":80", "http:web.example.test"), "data HTTP/1.1 403")
		expectOut(t, "g1: TLS its gate allows", tp.talk("g1", anyIP+":443", "tls:web.example.test"), "data reached 443")
		expectRefused(t, "g2: TLS only the other gate allows", tp.talk("g2", anyIP+":443", "tls:web.example.test"))
		expectOut(t, "g2: TLS its gate allows", tp.talk("g2", anyIP+":443", "tls:other.example.test"), "data reached 443")
		expectOut(t, "g1: DNS its gate allows", tp.dnsq("g1", gw+":53", "web.example.test", "udp"), "NOERROR ["+wanIP+"]")
		expectOut(t, "g1: DNS only the other gate allows", tp.dnsq("g1", gw+":53", "other.example.test", "udp"), "REFUSED []")
		expectOut(t, "g2: DNS its gate allows", tp.dnsq("g2", gw+":53", "other.example.test", "udp"), "NOERROR ["+wanIP+"]")
		expectOut(t, "g2: DNS only the other gate allows", tp.dnsq("g2", gw+":53", "web.example.test", "udp"), "REFUSED []")
		// Neither reaches the other server's gate on its ports.
		expectRefused(t, "g1 to the other gate's HTTP port", tp.talk("g1", hostPort(int(portsB.HTTP)), "http:web.example.test"))
		expectRefused(t, "g2 to the first gate's HTTP port", tp.talk("g2", hostPort(int(ports.HTTP)), "http:other.example.test"))
		expectRefused(t, "g2 to the first gate's TCP port", tp.talk("g2", hostPort(int(ports.TCP)), "send:ping"))
		// Neither server's watch sees the other's tables as a change.
		for name, mgr := range map[string]*Manager{"first": m, "second": mB} {
			if repaired, err := mgr.Check(ctx, FastCheckLimit); repaired != "" || err != nil {
				t.Errorf("the %s server's watch = %q, %v; want quiet", name, repaired, err)
			}
		}
	})
	t.Run("the gate's own traffic is held to the blocked ranges after the host's NAT", func(t *testing.T) {
		tp.t = t
		// The gate's guard checks the address it dials; an OUTPUT DNAT on
		// the host (another table's, ahead of the fence's output chain)
		// rewrites that address after. A third server's gate runs as its
		// own user (the test binary's owner: it can run it), with g2 its
		// gated shed allowed db.example.test on 5432; it asks a resolver
		// in a blocked range (lan), its configured upstream. The other
		// table sends the gate's dial to db.example.test's public address
		// on to a listener in a blocked range.
		uid := exeOwner(t, tp.exe)
		portsC := GatePorts{HTTP: 18080, TLS: 18443, TCP: 18000, DNS: 18353}
		tp.resolver("lan", "0.0.0.0:5300", map[string]string{"db.example.test": wanIP, "db2.example.test": wanIP, "db3.example.test": wanIP})
		tp.listen("lan", "banner4|0.0.0.0:5434")
		gtC := tp.startGateAs(portsC, lanIP+":5300", false, uid)
		gtC.set(t, gatedStateFor(t, "g2", g2IP, policy.Entry{Host: "db.example.test", Ports: []int{5432}}, policy.Entry{Host: "db2.example.test", Ports: []int{5432}}, policy.Entry{Host: "db3.example.test", Ports: []int{5432}}))
		shedsC := []Shed{{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Gated}}
		fence := func(t *testing.T, gateUID uint32, upstreams ...netip.AddrPort) *Manager {
			t.Helper()
			cfgC := Config{ServerName: "shedtestc", Bridge: "shed-br0", Gateway: gw, Gate: portsC, GateUID: gateUID, GateUpstreams: upstreams}
			mC := NewManager(cfgC, runner, Open)
			if err := mC.Rebuild(ctx, shedsC); err != nil {
				t.Fatalf("apply the third server's tables: %v", err)
			}
			if !mC.Verified() {
				t.Fatal("the third server's tables do not verify")
			}
			return mC
		}
		const outDNAT = "table ip shedtest_out_dnat {\n\tchain out {\n\t\ttype nat hook output priority -100; policy accept;\n\t\tip daddr " + wanIP + " tcp dport 5432 dnat to " + lanIP + ":5434\n\t}\n}\n"
		redirectOut := func(t *testing.T, on bool) {
			t.Helper()
			script := "add table ip shedtest_out_dnat\ndelete table ip shedtest_out_dnat\n"
			if on {
				script += outDNAT
			}
			apply(t, script)
		}
		resolver := netip.MustParseAddrPort(lanIP + ":5300")
		defer redirectOut(t, false)
		// The rewritten connection keeps the source the host chose for the
		// public address (its wan side): lan routes it back.
		tp.ipn("lan", "route", "add", "203.0.113.1/32", "via", "192.168.77.1")
		defer tp.ipn("lan", "route", "del", "203.0.113.1/32", "via", "192.168.77.1")

		// The control: the fence without gate_egress. The gate's resolver
		// is reached, and its dial to the public address lands on the
		// private listener.
		mC := fence(t, 0)
		defer func() {
			if err := mC.Teardown(ctx); err != nil {
				t.Errorf("teardown of the third server's tables: %v", err)
			}
		}()
		expectOut(t, "g2: DNS through its gate (no gate_egress)", tp.dnsq("g2", gw+":53", "db.example.test", "udp"), "NOERROR ["+wanIP+"]")
		redirectOut(t, true)
		before := tp.talk("g2", wanIP+":5432", "send:ping")
		if before != "data banner 5434" {
			t.Fatalf("without gate_egress, the gate's dial rewritten by the host's OUTPUT DNAT is %q, want it to reach the private listener: the case proves nothing", before)
		}
		// gate_egress with no resolver excepted: the resolver in the
		// blocked range is refused too (the exception is what lets it; a
		// name the gate has not resolved yet, so none is cached).
		fence(t, uid)
		if got := tp.dnsq("g2", gw+":53", "db2.example.test", "udp"); strings.HasPrefix(got, "NOERROR") {
			t.Errorf("gate_egress without the resolver's exception: DNS through the gate is %q, want it to fail", got)
		}
		// gate_egress with the resolver: DNS works, and the rewritten dial
		// is refused.
		fence(t, uid, resolver)
		expectOut(t, "g2: DNS through its gate (gate_egress, the resolver excepted)", tp.dnsq("g2", gw+":53", "db3.example.test", "udp"), "NOERROR ["+wanIP+"]")
		after := tp.talk("g2", wanIP+":5432", "send:ping")
		expectRefused(t, "the gate's dial rewritten by the host's OUTPUT DNAT to a blocked range", after)
		// What the rules allow still passes.
		redirectOut(t, false)
		expectOut(t, "g2: the allowed port with no rewrite", tp.talk("g2", wanIP+":5432", "send:ping"), "data ping")
		t.Logf("gate_egress: without it, the gate's dial to %s:5432, rewritten by an OUTPUT DNAT to %s:5434, reaches it (%s); with it, it is refused (%s)", wanIP, lanIP, before, after)
	})
	t.Run("the gate's resolver is excepted only as the destination it dialled", func(t *testing.T) {
		tp.t = t
		// A host OUTPUT DNAT rewrites the gate's TCP dial to a public
		// address (a rule allows db.example.test on 5432) to the address and
		// port of a resolver the gate is given, in a blocked range (lan).
		// The exception for the resolver must not let it: it was not the
		// destination dialled. (A guest's own TCP to port 53 is the gate's
		// DNS, never a dial, so the rewrite is from another port.)
		uid := exeOwner(t, tp.exe)
		portsD := GatePorts{HTTP: 19080, TLS: 19443, TCP: 19000, DNS: 19353}
		tp.resolver("lan", "0.0.0.0:5301", map[string]string{"db.example.test": wanIP, "db4.example.test": wanIP})
		tp.listen("lan", "banner4|0.0.0.0:53")
		gtD := tp.startGateAs(portsD, lanIP+":5301", false, uid)
		gtD.set(t, gatedStateFor(t, "g2", g2IP, policy.Entry{Host: "db.example.test", Ports: []int{5432}}, policy.Entry{Host: "db4.example.test"}))
		resolver := netip.MustParseAddrPort(lanIP + ":53")
		cfgD := Config{ServerName: "shedtestd", Bridge: "shed-br0", Gateway: gw, Gate: portsD, GateUID: uid,
			GateUpstreams: []netip.AddrPort{netip.MustParseAddrPort(lanIP + ":5301"), resolver}}
		shedsD := []Shed{{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Gated}}
		fullD, err := Render(cfgD, shedsD)
		if err != nil {
			t.Fatal(err)
		}
		mD := NewManager(cfgD, runner, Open)
		if err := mD.Rebuild(ctx, shedsD); err != nil || !mD.Verified() {
			t.Fatalf("apply the fourth server's tables: %v (verified %v)", err, mD.Verified())
		}
		defer func() {
			if err := mD.Teardown(ctx); err != nil {
				t.Errorf("teardown of the fourth server's tables: %v", err)
			}
		}()
		const dnat = "table ip shedtest_out_dnat53 {\n\tchain out {\n\t\ttype nat hook output priority -100; policy accept;\n\t\tip daddr " + wanIP + " tcp dport 5432 dnat to " + lanIP + ":53\n\t}\n}\n"
		apply(t, dnat)
		defer apply(t, "add table ip shedtest_out_dnat53\ndelete table ip shedtest_out_dnat53\n")
		tp.ipn("lan", "route", "add", "203.0.113.1/32", "via", "192.168.77.1")
		defer tp.ipn("lan", "route", "del", "203.0.113.1/32", "via", "192.168.77.1")
		expectOut(t, "g2: DNS through its gate", tp.dnsq("g2", gw+":53", "db.example.test", "udp"), "NOERROR ["+wanIP+"]")
		// The control: the exception as it was (the translated destination
		// alone) lets the rewritten dial reach the resolver's address.
		loose := fullD
		for _, ap := range cfgD.GateUpstreams {
			loose = replaceRule(t, loose, "inet", "gate_egress",
				fmt.Sprintf("ct original ip daddr %s ip daddr %s meta l4proto { tcp, udp } th dport %d accept", ap.Addr(), ap.Addr(), ap.Port()),
				fmt.Sprintf("ip daddr %s meta l4proto { tcp, udp } th dport %d accept", ap.Addr(), ap.Port()))
		}
		apply(t, loose)
		before := tp.talk("g2", wanIP+":5432", "send:ping")
		if before != "data banner 53" {
			t.Fatalf("with the translated-destination exception, the rewritten dial is %q, want it to reach the resolver's address: the case proves nothing", before)
		}
		apply(t, fullD)
		expectOut(t, "g2: DNS through its gate (the exception as dialled)", tp.dnsq("g2", gw+":53", "db4.example.test", "udp"), "NOERROR ["+wanIP+"]")
		after := tp.talk("g2", wanIP+":5432", "send:ping")
		expectRefused(t, "the gate's dial rewritten to its resolver by the host's OUTPUT DNAT", after)
		t.Logf("gate_egress resolver exception: as the translated destination, the gate's dial to %s:5432 rewritten to %s:53 reaches it (%s); as the destination dialled, it is refused (%s)", wanIP, lanIP, before, after)
	})
	t.Run("two fences, two bridges, one gate user", func(t *testing.T) {
		tp.t = t
		// Two servers on one host, each with its own bridge, tables and
		// gate, both gates running as the same user (the default gate user
		// is shared). Each server's gate_egress sees the other gate's
		// packets too: the replies to the other server's guests (in a
		// private range this server's tables do not know) must pass, and
		// what either gate dials into a blocked range is refused.
		uid := exeOwner(t, tp.exe)
		const (
			gw2   = "172.31.0.1"
			g4IP  = "172.31.0.2"
			g4MAC = "02:fc:00:00:03:58"
		)
		ns4 := tp.ns("g4")
		tp.run("ip", "netns", "add", ns4)
		defer func() { _ = exec.Command("ip", "netns", "del", ns4).Run() }()
		tp.ipn("g4", "link", "set", "lo", "up")
		tp.ipn("host", "link", "add", "shed-br1", "type", "bridge")
		defer tp.ipn("host", "link", "del", "shed-br1")
		tp.ipn("host", "addr", "add", gw2+"/24", "dev", "shed-br1")
		tp.ipn("host", "link", "set", "shed-br1", "up")
		tp.ipn("host", "link", "add", "shed-tap-9", "type", "veth", "peer", "name", "eth0", "netns", ns4)
		tp.ipn("host", "link", "set", "shed-tap-9", "master", "shed-br1")
		tp.ipn("host", "link", "set", "shed-tap-9", "up")
		tp.ipn("g4", "link", "set", "eth0", "address", g4MAC)
		tp.ipn("g4", "addr", "add", g4IP+"/24", "dev", "eth0")
		tp.ipn("g4", "link", "set", "eth0", "up")
		tp.ipn("g4", "route", "add", "default", "via", gw2)

		portsX := GatePorts{HTTP: 20080, TLS: 20443, TCP: 20000, DNS: 20353}
		portsY := GatePorts{HTTP: 21080, TLS: 21443, TCP: 21000, DNS: 21353}
		upstream := netip.MustParseAddrPort(wanIP + ":5300")
		gtX := tp.startGateAt(gw, portsX, upstream.String(), false, uid)
		gtX.set(t, gatedStateFor(t, "g2", g2IP, policy.Entry{Host: "web.example.test"}, policy.Entry{Host: "db.example.test", Ports: []int{5432}}))
		gtY := tp.startGateAt(gw2, portsY, upstream.String(), false, uid)
		gtY.set(t, gatedStateFor(t, "g4", g4IP, policy.Entry{Host: "web.example.test"}, policy.Entry{Host: "db.example.test", Ports: []int{5432}}))
		cfgX := Config{ServerName: "shedtestx", Bridge: "shed-br0", Gateway: gw, Gate: portsX, GateUID: uid, GateUpstreams: []netip.AddrPort{upstream}}
		cfgY := Config{ServerName: "shedtesty", Bridge: "shed-br1", Gateway: gw2, Gate: portsY, GateUID: uid, GateUpstreams: []netip.AddrPort{upstream}}
		shedsX := []Shed{{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Gated}}
		shedsY := []Shed{{Name: "g4", TAP: "shed-tap-9", MAC: g4MAC, IP: g4IP, Profile: Gated}}
		var mgrs []*Manager
		scripts := map[string]string{}
		for _, f := range []struct {
			name  string
			cfg   Config
			sheds []Shed
		}{{"x", cfgX, shedsX}, {"y", cfgY, shedsY}} {
			mg := NewManager(f.cfg, runner, Open)
			if err := mg.Rebuild(ctx, f.sheds); err != nil || !mg.Verified() {
				t.Fatalf("apply server %s's tables: %v (verified %v)", f.name, err, mg.Verified())
			}
			mgrs = append(mgrs, mg)
			sc, err := Render(f.cfg, f.sheds)
			if err != nil {
				t.Fatal(err)
			}
			scripts[f.name] = sc
		}
		defer func() {
			for _, mg := range mgrs {
				if err := mg.Teardown(ctx); err != nil {
					t.Errorf("teardown: %v", err)
				}
			}
		}()
		works := func(ns, gwAddr string) string {
			return tp.talk(ns, anyIP+":80", "http:web.example.test") + " / " + tp.dnsq(ns, gwAddr+":53", "web.example.test", "udp")
		}
		const want = "data HTTP/1.1 200 OK / NOERROR [" + wanIP + "]"
		// The control: server x's gate_egress judging replies (the rule as
		// it was) refuses server y's gate's replies to g4.
		apply(t, dropRule(t, scripts["x"], "inet", "gate_egress", "ct direction reply accept"))
		before := works("g4", gw2)
		if strings.HasPrefix(before, "data HTTP/1.1 200") {
			t.Fatalf("with x's gate_egress judging replies, g4 through y's gate is %q: the case proves nothing", before)
		}
		apply(t, scripts["x"])
		after := works("g4", gw2)
		expectOut(t, "g4 through server y's gate, with server x's fence present", after, want)
		expectOut(t, "g2 through server x's gate, with server y's fence present", works("g2", gw), want)
		// What either gate dials into a blocked range is refused: each
		// gate's dial to db.example.test, rewritten by the host to lan.
		apply(t, "table ip shedtest_out_dnat2 {\n\tchain out {\n\t\ttype nat hook output priority -100; policy accept;\n\t\tip daddr "+wanIP+" tcp dport 5432 dnat to "+lanIP+":7100\n\t}\n}\n")
		defer apply(t, "add table ip shedtest_out_dnat2\ndelete table ip shedtest_out_dnat2\n")
		tp.ipn("lan", "route", "add", "203.0.113.1/32", "via", "192.168.77.1")
		defer tp.ipn("lan", "route", "del", "203.0.113.1/32", "via", "192.168.77.1")
		for _, g := range []struct{ ns, gw string }{{"g2", gw}, {"g4", gw2}} {
			expectOut(t, g.ns+": resolve db.example.test", tp.dnsq(g.ns, g.gw+":53", "db.example.test", "udp"), "NOERROR ["+wanIP+"]")
			expectRefused(t, g.ns+": its gate's dial rewritten into a blocked range", tp.talk(g.ns, wanIP+":5432", "send:ping"))
		}
		t.Logf("two fences, one gate user: with x's gate_egress judging replies, g4 through y's gate is %q; with the replies passed first, %q", before, after)
	})
	t.Run("a host whose input policy is drop, with the setup's accepts", func(t *testing.T) {
		tp.t = t
		if _, err := exec.LookPath("iptables"); err != nil {
			t.Fatalf("needs iptables (the setup's accepts are iptables rules): %v", err)
		}
		ipt := func(args ...string) {
			t.Helper()
			tp.run(append([]string{"ip", "netns", "exec", tp.ns("host"), "iptables"}, args...)...)
		}
		// The rules shed-server setup adds (firecracker.GateInputRules for
		// this bridge, these ports and this server; EnsureGateInput puts
		// each at the top of INPUT).
		comment := "shed-gate " + cfg.ServerName
		tcpAccept := []string{"-i", "shed-br0", "-p", "tcp", "-m", "multiport", "--dports", fmt.Sprintf("%d,%d,%d,%d", ports.HTTP, ports.TLS, ports.TCP, ports.DNS), "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"}
		udpAccept := []string{"-i", "shed-br0", "-p", "udp", "--dport", fmt.Sprint(ports.DNS), "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"}
		// A host that drops input but what it asked for (the loopback and
		// its own connections' replies: the gate's upstream ones).
		ipt("-A", "INPUT", "-i", "lo", "-j", "ACCEPT")
		ipt("-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
		ipt("-P", "INPUT", "DROP")
		defer func() {
			ipt("-P", "INPUT", "ACCEPT")
			ipt("-F", "INPUT")
			_, _ = runner.Run(ctx, "", "delete", "table", "ip", "filter")
		}()
		// The control: without the setup's accepts the gate is not
		// reached.
		if ok, got := dnsUDPWorks(t); ok {
			t.Fatalf("DNS works on the input-drop host without the setup's accepts (%s): the case proves nothing", got)
		}
		if ok, got := httpWorks(t); ok {
			t.Fatalf("HTTP works on the input-drop host without the setup's accepts (%s): the case proves nothing", got)
		}
		ipt(append([]string{"-I", "INPUT", "1"}, tcpAccept...)...)
		ipt(append([]string{"-I", "INPUT", "1"}, udpAccept...)...)
		expectProp(t, "HTTP", httpWorks)
		expectProp(t, "TLS", tlsWorks)
		expectProp(t, "DNS over UDP", dnsUDPWorks)
		expectProp(t, "DNS over TCP", dnsTCPWorks)
		expectProp(t, "other TCP", tcpWorks)
		// Each of the setup's accepts is needed.
		for _, c := range []struct {
			rule []string
			what string
			prop func(*testing.T) (bool, string)
		}{
			{udpAccept, "DNS over UDP", dnsUDPWorks},
			{tcpAccept, "HTTP", httpWorks},
		} {
			ipt(append([]string{"-D", "INPUT"}, c.rule...)...)
			okWithout, gotWithout := c.prop(t)
			ipt(append([]string{"-I", "INPUT", "1"}, c.rule...)...)
			okWith, gotWith := c.prop(t)
			switch {
			case okWithout:
				t.Errorf("the setup's %s accept: %s still works without it (%s)", c.rule[3], c.what, gotWithout)
			case !okWith:
				t.Errorf("the setup's %s accept: %s does not work with it (%s)", c.rule[3], c.what, gotWith)
			default:
				t.Logf("the setup's %s accept: without it, %s fails (%s); with it, it works (%s)", c.rule[3], c.what, gotWithout, gotWith)
			}
		}
	})
	t.Run("kept tables vouch for every shed when held", func(t *testing.T) {
		held := NewManager(cfg, runner, Open)
		res, err := held.Hold(ctx, sheds, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 0 {
			t.Errorf("hold over the applied tables = %+v, %v; want kept with every shed verified", res, err)
		}
		if _, err := held.Check(ctx, FastCheckLimit); err != nil {
			t.Errorf("quiet held check = %v", err)
		}
	})
	tp.t = t
	if err := m.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
}
