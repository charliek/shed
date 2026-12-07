//go:build linux

// Command shed-gate is shed's egress gate (plan 043 §3.4, §3.5): the proxy a
// gated Firecracker shed's traffic is redirected to. shed-server starts it
// when the first gated shed starts, as the unprivileged user
// network.gate.user, detached, and drives it over a unix socket (the control
// channel: hello, set_state, status). It keeps running when shed-server
// restarts; the server adopts it again by its record.
//
// It never runs as root and needs no capability: every port it listens on
// is a high one (DNS is redirected to it). It sets no_new_privs on every
// thread and refuses to start unless every thread has it and holds no
// capability (permitted, inheritable, effective or ambient). It must be
// built with CGO_ENABLED=0: the all-threads prctl it relies on is refused in
// a cgo build, and the gate then refuses to run.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/gate/gatetest"
)

// instanceEnv carries the instance token the server gives the gate at start
// (plan 043 R16). It is passed in the environment, which only the gate's own
// user and root can read, not on the command line, which every user can.
const instanceEnv = "SHED_GATE_INSTANCE"

func main() {
	// The gate terminates TLS for sheds: its own lines go through run's
	// logger, and the global logger, where net/http writes an upstream's
	// bytes and (with GODEBUG=http2debug) header values, is discarded (plan
	// 045 P18d). The supervisor starts it with an environment of its own,
	// which carries no GODEBUG.
	gate.QuietGlobalLog()
	os.Exit(run(os.Args[1:], os.Stderr))
}

// options are the command line.
type options struct {
	server     string
	listen     string
	ports      gate.Ports
	control    string
	audit      string
	serverUID  int
	readyFD    int
	resolvConf string
	upstreams  multiFlag
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func parse(args []string, stderr io.Writer) (*options, error) {
	fs := flag.NewFlagSet("shed-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := &options{}
	fs.StringVar(&o.server, "server", "", "the name of the shed-server that started this gate (required)")
	fs.StringVar(&o.listen, "listen", "", "the IPv4 address to listen on: the bridge's gateway (required)")
	fs.IntVar(&o.ports.HTTP, "http", 0, "the HTTP port (required)")
	fs.IntVar(&o.ports.TLS, "tls", 0, "the TLS port (required)")
	fs.IntVar(&o.ports.TCP, "tcp", 0, "the port for other TCP (required)")
	fs.IntVar(&o.ports.DNS, "dns", 0, "the DNS port, UDP and TCP (required)")
	fs.StringVar(&o.control, "control", "", "the control socket's path (required)")
	fs.StringVar(&o.audit, "audit", "", "the audit log's path (required)")
	fs.IntVar(&o.serverUID, "server-uid", -1, "the only user the control channel accepts: the server's (required)")
	fs.IntVar(&o.readyFD, "ready-fd", -1, "a descriptor to write \"ready\" (or the error) to once listening")
	fs.StringVar(&o.resolvConf, "resolv-conf", "", "the file the upstream resolvers come from (default /etc/resolv.conf)")
	fs.Var(&o.upstreams, "upstream", "an upstream resolver host:port (repeatable; default: resolv.conf's)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	switch {
	case o.server == "":
		return nil, errors.New("--server is required")
	case o.listen == "":
		return nil, errors.New("--listen is required")
	case o.control == "" || !filepath.IsAbs(o.control):
		return nil, errors.New("--control must be an absolute path")
	case o.audit == "" || !filepath.IsAbs(o.audit):
		return nil, errors.New("--audit must be an absolute path")
	case o.serverUID < 0:
		return nil, errors.New("--server-uid is required")
	}
	for _, p := range []struct {
		name string
		v    int
	}{{"--http", o.ports.HTTP}, {"--tls", o.ports.TLS}, {"--tcp", o.ports.TCP}, {"--dns", o.ports.DNS}} {
		if p.v < 1 || p.v > 65535 {
			return nil, fmt.Errorf("%s must be a port from 1 to 65535", p.name)
		}
	}
	return o, nil
}

// run is the program; it returns the exit code.
func run(args []string, stderr io.Writer) int {
	logger := log.New(stderr, "shed-gate: ", log.LstdFlags)
	o, err := parse(args, stderr)
	if err != nil {
		logger.Printf("%v", err)
		return 2
	}
	ready := readyWriter(o.readyFD)
	fail := func(format string, args ...any) int {
		msg := fmt.Sprintf(format, args...)
		logger.Print(msg)
		ready.send("error: " + msg)
		return 1
	}
	// It holds gate credentials' values and every gated shed's CA key in
	// memory: no core file, and not dumpable (plan 045 P16).
	if err := gate.RefuseCoreDumps(); err != nil {
		return fail("%v", err)
	}
	// The gatetest build's settings (plan 045 G16): nothing in a release.
	if err := gatetest.LoadEnv(); err != nil {
		return fail("%v", err)
	}
	token := os.Getenv(instanceEnv)
	_ = os.Unsetenv(instanceEnv)
	if token == "" {
		return fail("%s is not set (shed-server starts the gate)", instanceEnv)
	}
	if err := checkUnprivileged(); err != nil {
		return fail("%v", err)
	}
	// No program any thread of this process runs can gain a privilege.
	if err := setNoNewPrivs(); err != nil {
		return fail("%v", err)
	}
	// Then every thread: no_new_privs, and no capability at all.
	if err := checkThreads(taskDir); err != nil {
		return fail("%v", err)
	}
	ip, err := netip.ParseAddr(o.listen)
	if err != nil || !ip.Is4() {
		return fail("--listen %q is not an IPv4 address", o.listen)
	}

	audit, err := gate.OpenAuditLog(o.audit, 0, 0)
	if err != nil {
		return fail("open the audit log: %v", err)
	}
	defer audit.Close()
	g, err := gate.New(gate.Config{
		ListenIP:   ip,
		Ports:      o.ports,
		Upstreams:  o.upstreams,
		ResolvConf: o.resolvConf,
		Audit:      audit,
		Logf:       logger.Printf,
		// Only a gatetest build has any (plan 045 G16).
		UpstreamExtraRoots: gatetest.Roots(),
	})
	if err != nil {
		return fail("%v", err)
	}
	if err := g.Listen(); err != nil {
		_ = g.Close()
		return fail("%v", err)
	}
	ln, err := listenControl(o.control)
	if err != nil {
		_ = g.Close()
		return fail("control socket: %v", err)
	}
	defer func() { _ = os.Remove(o.control) }()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	// Detached from the server (Q2): a hang-up of the terminal or session it
	// was started from means nothing to it.
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)

	errc := make(chan error, 2)
	go func() { errc <- g.Serve(ctx) }()
	go func() {
		errc <- channel.Serve(ctx, ln, channel.ServeConfig{
			Backend:  g,
			Build:    channel.Build(),
			Instance: token,
			AllowUID: uint32(o.serverUID),
			Logf:     logger.Printf,
		})
	}()
	// Again with the listeners and their goroutines running: a thread made
	// since inherited no_new_privs, and none holds a capability.
	if err := checkThreads(taskDir); err != nil {
		cancel()
		_ = g.Close()
		_ = ln.Close()
		return fail("%v", err)
	}
	a := g.Addrs()
	logger.Printf("serving for shed-server %q: http %s, tls %s, tcp %s, dns %s; control %s; build %s; pid %d, uid %d",
		o.server, a.HTTP, a.TLS, a.TCP, a.DNSUDP, o.control, channel.Build(), os.Getpid(), os.Getuid())
	ready.send("ready")

	code := 0
	select {
	case <-ctx.Done():
		logger.Printf("stopping (signal)")
	case err := <-errc:
		if err != nil {
			logger.Printf("stopping: %v", err)
			code = 1
		}
	}
	cancel()
	_ = g.Close()
	_ = ln.Close()
	return code
}

// checkUnprivileged refuses root and group root: the gate never runs
// privileged (plan 043 §3.5). Capabilities are checked per thread
// (checkThreads), after no_new_privs is set.
func checkUnprivileged() error {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("refusing to run as root: shed-server starts the gate as network.gate.user")
	}
	if os.Getgid() == 0 || os.Getegid() == 0 {
		return errors.New("refusing to run with group root: network.gate.user's group must not be root")
	}
	return nil
}

// taskDir lists this process's threads.
const taskDir = "/proc/self/task"

// setNoNewPrivs sets no_new_privs on every thread of the process at once
// (prctl applies to the calling thread alone, and the Go runtime already
// runs several). The runtime refuses the all-threads call in a cgo build.
func setNoNewPrivs() error {
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	switch {
	case errno == syscall.ENOTSUP:
		return errors.New("set no_new_privs on every thread: this shed-gate was built with cgo; build it with CGO_ENABLED=0")
	case errno != 0:
		return fmt.Errorf("set no_new_privs on every thread: %w", errno)
	}
	return nil
}

// capabilitySets are the capability sets a thread's status lists; the gate
// holds none of them.
var capabilitySets = []string{"CapInh", "CapPrm", "CapEff", "CapAmb"}

// checkThreadStatus checks one thread's status file: no_new_privs set, and
// every capability set (inheritable, permitted, effective, ambient) empty.
// A permitted capability alone is refused too: the thread could raise it.
func checkThreadStatus(status string) error {
	fields := map[string]string{}
	for _, line := range strings.Split(status, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	nnp, ok := fields["NoNewPrivs"]
	if !ok {
		return errors.New("no NoNewPrivs line")
	}
	if nnp != "1" {
		return fmt.Errorf("no_new_privs is %s, not 1", nnp)
	}
	for _, set := range capabilitySets {
		v, ok := fields[set]
		if !ok {
			return fmt.Errorf("no %s line", set)
		}
		caps, err := strconv.ParseUint(v, 16, 64)
		if err != nil {
			return fmt.Errorf("%s %q: %w", set, v, err)
		}
		if caps != 0 {
			return fmt.Errorf("refusing to run with capabilities (%s %#x): the gate needs none", set, caps)
		}
	}
	return nil
}

// checkThreads checks every thread under dir (checkThreadStatus). A thread
// that exited meanwhile is skipped; at least one must be read.
func checkThreads(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list the threads: %w", err)
	}
	read := 0
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name(), "status"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			return fmt.Errorf("thread %s: %w", e.Name(), err)
		}
		if err := checkThreadStatus(string(data)); err != nil {
			return fmt.Errorf("thread %s: %w", e.Name(), err)
		}
		read++
	}
	if read == 0 {
		return errors.New("no thread could be read")
	}
	return nil
}

// listenControl listens on the control socket. The socket's directory is
// the gate's own (the server made it, owned by the gate's user); a stale
// socket left by an earlier gate is removed, anything else at the path is
// refused. The socket is the gate user's alone (0600): the server, root,
// connects whatever its mode.
func listenControl(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	old := syscall.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	return ln, nil
}

// ready reports start-up's outcome to the server once, on the descriptor it
// passed, and closes it.
type ready struct{ f *os.File }

func readyWriter(fd int) *ready {
	if fd < 0 {
		return &ready{}
	}
	return &ready{f: os.NewFile(uintptr(fd), "ready")}
}

func (r *ready) send(msg string) {
	if r.f == nil {
		return
	}
	_, _ = r.f.WriteString(strings.ReplaceAll(msg, "\n", " ") + "\n")
	_ = r.f.Close()
	r.f = nil
}
