package helper

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/gatetest"
)

// NetConfig is what the child gives its stack.
type NetConfig struct {
	// NIC is the shed's NIC socket (fd 3), bound by the holder; connected
	// to vfkit once a child learned its peer.
	NIC *net.UnixConn
	// SocketDir is the shed's socket directory (vfkit's socket is there,
	// P7).
	SocketDir string
	// GuestMAC is the guest's MAC (P5).
	GuestMAC net.HardwareAddr
	// VfkitPID is vfkit's pid when the holder knows it (0: not yet).
	VfkitPID int
	// AuditPath is a gated shed's audit file ("": none).
	AuditPath string
	Logf      func(format string, args ...any)
}

// Net is the child's stack (vzstack wraps internal/vznet).
type Net interface {
	// Apply applies a state (generations strictly increase). active is
	// whether forwarding is enabled after it (policy_active); err with
	// active false is a state applied that leaves the shed closed.
	Apply(*ParsedState) (active bool, err error)
	// Start begins reading the NIC socket; called only once a state was
	// applied with forwarding enabled.
	Start() error
	// SetVfkitPID registers vfkit's pid for the NIC peer check (P7).
	SetVfkitPID(pid int)
	// Stop resets every guest connection and closes the stack (A5).
	Stop()
}

// ChildConfig configures RunChild.
type ChildConfig struct {
	// Pipe is the control pipe (fd 4); NIC the NIC socket (fd 3).
	Pipe net.Conn
	NIC  *net.UnixConn
	// NewNet builds the stack.
	NewNet func(NetConfig) (Net, error)
	// Build is this binary's build string, reported to the holder.
	Build string
	Procs Procs
	Logf  func(format string, args ...any)
	// Exit ends the process at once (default os.Exit). It is called from
	// any goroutine: on the pipe's EOF and when the holder exits.
	Exit func(code int)
	// HelloTimeout bounds the wait for the holder's hello (default 5 s).
	HelloTimeout time.Duration
}

// Child exit codes.
const (
	ChildExitOK         = 0
	ChildExitPipe       = 2 // the pipe failed or ended
	ChildExitVersion    = 3 // the holder speaks another pipe protocol
	ChildExitHolderGone = 4 // the holder's process exited
	ChildExitSetup      = 5 // the stack could not be built
)

// RunChild runs the stack child until the holder stops it, the pipe ends or
// the holder exits, and returns the exit code (for paths that return; the
// pipe's EOF and the holder's exit call Exit at once). The child:
//
//   - speaks the holder's pipe protocol or exits (the network stays closed);
//   - watches the holder's process (the watch armed first, then the pid
//     and start time checked again) and exits at once when it goes;
//   - exits at once on the pipe's EOF (exiting closes every upstream
//     connection and relay);
//   - applies each state through its Net and reports it per generation,
//     and starts reading fd 3 only once a state with forwarding enabled
//     is applied;
//   - on stop, resets every guest connection (A5) before it answers and
//     exits.
func RunChild(cfg ChildConfig) int {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	exit := cfg.Exit
	if exit == nil {
		exit = os.Exit
	}
	procs := cfg.Procs
	if procs == nil {
		procs = SystemProcs()
	}
	helloWait := cfg.HelloTimeout
	if helloWait <= 0 {
		helloWait = 5 * time.Second
	}
	p := newPipe(cfg.Pipe)
	_ = cfg.Pipe.SetReadDeadline(time.Now().Add(helloWait))
	hello, err := p.recv()
	_ = cfg.Pipe.SetReadDeadline(time.Time{})
	if err != nil {
		logf("vz-net stack: no hello from the holder: %v", err)
		return ChildExitPipe
	}
	if hello.Type != msgHello || hello.Version != ChildProtocolVersion {
		logf("vz-net stack: the holder speaks pipe protocol %d (%q), this child %d: exiting, the network stays closed",
			hello.Version, hello.Type, ChildProtocolVersion)
		return ChildExitVersion
	}
	if hello.HolderPID <= 0 || hello.HolderStart == 0 || hello.Dir == "" {
		logf("vz-net stack: the holder's hello is incomplete")
		return ChildExitPipe
	}
	exited, stopWatch, err := procs.WatchExit(hello.HolderPID, hello.HolderStart)
	if err != nil {
		logf("vz-net stack: cannot watch the holder (pid %d): %v", hello.HolderPID, err)
		return ChildExitSetup
	}
	defer stopWatch()
	select {
	case <-exited:
		logf("vz-net stack: the holder (pid %d) is gone", hello.HolderPID)
		return ChildExitHolderGone
	default:
	}
	// The workers below end with the run: when RunChild returns they are
	// told so, the pipe is closed and they are joined, so none outlives it.
	runDone := make(chan struct{})
	var workers sync.WaitGroup
	defer func() {
		close(runDone)
		_ = cfg.Pipe.Close()
		workers.Wait()
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		select {
		case <-exited:
			logf("vz-net stack: the holder (pid %d) exited; exiting", hello.HolderPID)
			exit(ChildExitHolderGone)
		case <-runDone:
		}
	}()
	mac, err := net.ParseMAC(hello.GuestMAC)
	if err != nil {
		logf("vz-net stack: guest MAC: %v", err)
		return ChildExitSetup
	}
	n, err := cfg.NewNet(NetConfig{NIC: cfg.NIC, SocketDir: hello.Dir, GuestMAC: mac,
		VfkitPID: hello.VfkitPID, AuditPath: hello.AuditPath, Logf: logf})
	if err != nil {
		logf("vz-net stack: %v", err)
		return ChildExitSetup
	}
	if err := p.send(&pipeMsg{Type: msgHello, Version: ChildProtocolVersion, PID: os.Getpid(), Build: cfg.Build}); err != nil {
		logf("vz-net stack: hello: %v", err)
		return ChildExitPipe
	}

	msgs := make(chan *pipeMsg, 4)
	workers.Add(1)
	go func() {
		defer workers.Done()
		defer close(msgs)
		for {
			m, err := p.recv()
			if err != nil {
				select {
				case <-runDone:
					return // the run is over: its own close
				default:
				}
				if !errors.Is(err, io.EOF) {
					logf("vz-net stack: pipe: %v", err)
				}
				// The holder is gone or broke the pipe: exit at once.
				exit(ChildExitPipe)
				return
			}
			select {
			case msgs <- m:
			case <-runDone:
				return
			}
		}
	}()

	started := false
	for m := range msgs {
		switch m.Type {
		case msgState:
			r := &pipeMsg{Type: msgApplied}
			if m.State == nil {
				r.Error = "a state message with no state"
			} else {
				r.Generation = m.State.Generation
				ps, err := m.State.Parse()
				if err == nil && ps.Credentials != nil && ps.Credentials.Keep {
					// The holder merges "keep" before it stores a state.
					err = errors.New("shed state: credentials \"keep\" reached the stack child")
				}
				if err == nil {
					r.Active, err = n.Apply(ps)
				}
				if cn, ok := n.(interface{ CredentialNames() []string }); ok {
					r.Credentials = cn.CredentialNames()
				}
				if err == nil && r.Active && !started {
					// Only now is fd 3 read: the stack holds the newest
					// state (V5).
					if err = n.Start(); err == nil {
						started = true
					} else {
						r.Active = false
					}
				}
				if err != nil {
					r.Error = err.Error()
				}
			}
			if err := p.send(r); err != nil {
				logf("vz-net stack: applied: %v", err)
				exit(ChildExitPipe)
				return ChildExitPipe
			}
		case msgVfkit:
			n.SetVfkitPID(m.VfkitPID)
		case msgStop:
			n.Stop() // every guest connection reset (A5)
			_ = p.send(&pipeMsg{Type: msgStopped})
			return ChildExitOK
		default:
			logf("vz-net stack: unknown message %q", m.Type)
		}
	}
	return ChildExitPipe
}

// ChildMainOptions are the parts of a child that are not on its fds.
type ChildMainOptions struct {
	NewNet func(NetConfig) (Net, error)
	Build  string
}

// ChildMain is `shed-server vz-net stack`: the NIC socket on fd 3, the pipe
// on fd 4. It returns the exit code.
func ChildMain(opts ChildMainOptions) int {
	// The child terminates TLS: its own lines go through a logger of its
	// own, and the global one (where net/http writes upstream bytes and
	// debug header values) is discarded (plan 045 P18d).
	logger := log.New(os.Stderr, fmt.Sprintf("[vz-net stack %d] ", os.Getpid()), log.LstdFlags)
	gate.QuietGlobalLog()
	log := logger
	// It holds the shed's gate credentials' values and CA key: no core
	// file (plan 045 P16).
	if err := gate.RefuseCoreDumps(); err != nil {
		log.Printf("%v", err)
		return ChildExitSetup
	}
	// The gatetest build's settings (plan 045 G16), from the environment
	// the server gave the holder: nothing in a release.
	if err := gatetest.LoadEnv(); err != nil {
		log.Printf("%v", err)
		return ChildExitSetup
	}
	nicFile := os.NewFile(3, "nic")
	pipeFile := os.NewFile(4, "pipe")
	if nicFile == nil || pipeFile == nil {
		log.Printf("no fd 3 or 4: run by the holder only")
		return ChildExitSetup
	}
	nc, err := net.FileConn(nicFile)
	_ = nicFile.Close()
	if err != nil {
		log.Printf("fd 3: %v", err)
		return ChildExitSetup
	}
	nic, ok := nc.(*net.UnixConn)
	if !ok {
		log.Printf("fd 3 is not a unix socket")
		return ChildExitSetup
	}
	pc, err := net.FileConn(pipeFile)
	_ = pipeFile.Close()
	if err != nil {
		log.Printf("fd 4: %v", err)
		return ChildExitSetup
	}
	return RunChild(ChildConfig{Pipe: pc, NIC: nic, NewNet: opts.NewNet, Build: opts.Build, Logf: logger.Printf})
}
