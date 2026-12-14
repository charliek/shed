//go:build linux
// +build linux

package firecracker

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/hugelgupf/p9/p9"
)

// defaultP9DrainTimeout is Close's backstop for connection handlers that are
// still running after their connections were closed. Closing a connection ends
// the p9 library's read loop, but a request already blocked in a host syscall
// (a read or write on a wedged network filesystem) only returns when that
// syscall does, and the library waits for it before tearing the connection
// down (hugelgupf/p9 connState.stop). A healthy handler exits within
// milliseconds of its connection closing, so this only bounds the wedged case.
const defaultP9DrainTimeout = 5 * time.Second

// P9Server wraps a 9P TCP server for sharing a host directory with a
// Firecracker VM. The guest connects to the server's TCP address (on the
// bridge) and mounts the shared directory using the 9P protocol.
//
// Lifetime contract (#284): the owning Client closes a shed's servers only
// once its VMM is verifiably gone — or at daemon exit, which ends every 9P
// socket anyway (#369). Close therefore never waits for the guest to hang up:
// it force-closes every connection it tracks, then waits for their handlers
// for at most drainTimeout.
type P9Server struct {
	listener  net.Listener
	server    *p9.Server
	hostPath  string // path on host being shared (messages only)
	mountPath string // target path inside guest
	readOnly  bool
	// root is the shared directory's descriptor, which every 9P operation
	// resolves beneath (p9_confined.go). The server owns it: Close closes it
	// once the connection handlers have drained (or at the backstop, when a
	// wedged handler's call keeps the descriptor itself open until it
	// returns). A file's Close never touches it.
	root *os.File
	// openAt is the binding verification an open shed's server was
	// admitted on (Client.p9AdmissionLocked; 0 for any other server): a
	// later loss of the bindings closes it (revokeOpenExports). Guarded by
	// the Client's mu.
	openAt uint64
	// peer is the only address a connection is accepted from: the shed's
	// own guest address. The network rules allow each guarded shed only
	// its own 9P ports, but a port is the kernel's to reuse: after a
	// restart the rules can still name a port this server's listener has
	// since been given for another shed, and an open shed's traffic to the
	// gateway is not filtered at all. Refusing every other peer here keeps
	// a shed's host directory its own whatever the rules say.
	peer net.IP
	// refusedFrom are the peers already logged as refused (each is logged
	// once); guarded by mu.
	refusedFrom map[string]bool

	// serveConn serves one connection until it ends: server.Handle in
	// production, reading the guest's stream through a p9FrameFilter
	// (p9_framefilter.go). A field only so a test can make it panic.
	serveConn func(conn net.Conn)

	// drainTimeout bounds Close's wait for connection handlers after their
	// connections are closed. defaultP9DrainTimeout in production; tests
	// shorten it.
	drainTimeout time.Duration

	// wg counts registered connection handlers. Add happens only in the
	// accept loop, under mu and only while !closed, so once Close has seen
	// the accept loop exit (<-done) no further Add can race its Wait.
	wg sync.WaitGroup
	// done is closed when Start's accept loop exits.
	done chan struct{}

	// mu guards conns, closed and started. It is never held across a wait or
	// a blocking close.
	mu      sync.Mutex
	conns   map[net.Conn]struct{} // live connections, removed by their handler on exit
	closed  bool                  // set once by Close; the accept loop refuses new conns after
	started bool                  // set by Start; Close waits on done only when true

	closeOnce sync.Once
	closeErr  error // shared result of the one real Close, returned to every caller
}

// NewP9Server creates a 9P server that shares hostPath over TCP. The listener
// binds to bridgeIP on a dynamically assigned port and accepts connections
// from peerIP (the shed's guest address) only. The server is created but
// not yet serving; call Start to begin accepting connections.
//
// hostPath is opened with openExportRoot (no symbolic link anywhere in it).
// Every operation is confined to hostPath as it was opened here (see
// p9_confined.go); a read-only server refuses every change with EROFS. When
// targetUID and targetGID are both 0 owners pass through unchanged
// (passthrough); otherwise files the guest creates are given to
// targetUID:targetGID and an owner of 0 is reported as them (remap). It fails
// when the kernel lacks openat2.
func NewP9Server(bridgeIP, peerIP, hostPath, mountPath string, readOnly bool, targetUID, targetGID int) (*P9Server, error) {
	root, err := openExportRoot(hostPath, exportProject)
	if err != nil {
		return nil, err
	}
	return newP9ServerOnRoot(bridgeIP, peerIP, hostPath, mountPath, readOnly, root, targetUID, targetGID)
}

// p9RootOwner is the owner files the guest creates in root are given: the
// directory's own owner, as the most reliable account of who the shed user is
// on the host, however the server was launched. A root-owned directory (and
// a failed fstat) maps to 1000:1000, the shed user, so the guest sees its
// files as its own rather than root's.
func p9RootOwner(root *os.File) (uid, gid int) {
	info, err := root.Stat()
	if err != nil {
		return 1000, 1000
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return 1000, 1000
	}
	return int(st.Uid), int(st.Gid)
}

// newP9ServerOnRoot is NewP9Server on an already opened root, which the server
// then owns (it is closed here on failure).
func newP9ServerOnRoot(bridgeIP, peerIP, hostPath, mountPath string, readOnly bool, root *os.File, targetUID, targetGID int) (*P9Server, error) {
	fail := func(err error) (*P9Server, error) {
		_ = root.Close()
		return nil, err
	}
	if err := requireOpenat2(hostPath); err != nil {
		return fail(err)
	}
	peer := net.ParseIP(peerIP)
	if peer == nil {
		return fail(fmt.Errorf("9P server for %s: the guest address %q is not an IP address", hostPath, peerIP))
	}
	exp, err := newP9Export(hostPath, root, readOnly, targetUID, targetGID)
	if err != nil {
		return fail(err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(bridgeIP, "0"))
	if err != nil {
		return fail(fmt.Errorf("listen on %s: %w", bridgeIP, err))
	}
	srv := p9.NewServer(exp)

	return &P9Server{
		listener:     listener,
		server:       srv,
		hostPath:     hostPath,
		mountPath:    mountPath,
		readOnly:     readOnly,
		root:         root,
		peer:         peer,
		refusedFrom:  make(map[string]bool),
		serveConn:    func(conn net.Conn) { _ = srv.Handle(newP9FrameFilter(conn), conn) },
		drainTimeout: defaultP9DrainTimeout,
		done:         make(chan struct{}),
		conns:        make(map[net.Conn]struct{}),
	}, nil
}

// Start begins accepting 9P connections in the background. Each accepted
// connection is registered (so Close can force it shut) and handled in its
// own goroutine. Start is a no-op on a server that is already started or
// already closed.
func (s *P9Server) Start() {
	s.mu.Lock()
	if s.started || s.closed {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	go s.acceptLoop()
}

// acceptLoop accepts connections until the listener is closed. Registration
// and wg.Add happen together under mu and only while the server is open, so a
// connection accepted after Close has begun is refused here instead of
// escaping Close's snapshot.
func (s *P9Server) acceptLoop() {
	defer close(s.done)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			// Listener was closed; stop accepting.
			return
		}
		if !s.fromPeer(conn) {
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.handle(conn)
	}
}

// fromPeer reports whether conn comes from the shed's own guest address, and
// logs the first refusal of each other source.
func (s *P9Server) fromPeer(conn net.Conn) bool {
	var from net.IP
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		from = a.IP
	}
	if from != nil && from.Equal(s.peer) {
		return true
	}
	src := "unknown"
	if from != nil {
		src = from.String()
	}
	s.mu.Lock()
	first := !s.refusedFrom[src] && len(s.refusedFrom) < maxP9RefusalsLogged
	if first {
		s.refusedFrom[src] = true
	}
	s.mu.Unlock()
	if first {
		log.Printf("Warning: 9P server for %s: refused a connection from %s (it serves %s only)", s.hostPath, src, s.peer)
	}
	return false
}

// maxP9RefusalsLogged bounds the sources one server logs a refusal of (each
// once); refusals from further sources are not logged.
const maxP9RefusalsLogged = 64

// handle serves one connection until it ends, then untracks it. Deferred in
// reverse: recover, close the conn, untrack it under mu, and only then signal
// wg — so a Close that has drained wg sees an empty conns map.
func (s *P9Server) handle(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	defer conn.Close()
	defer func() {
		// hugelgupf/p9 v0.3.0 races its own per-connection WaitGroup on
		// teardown: once the connection's read fails, Handle's deferred
		// connState.stop() Waits on pendingWg (p9/server.go:591) while
		// request goroutines still in flight finish, loop, and Add to it
		// again (server.go:473-474).
		//
		// This recover contains exactly ONE of the resulting panics: the
		// Wait-side "WaitGroup is reused before previous Wait has returned",
		// which stop() raises in THIS goroutine. It cannot contain the
		// Add/Done-side panics ("Add called concurrently with Wait") the
		// library raises in its own request goroutines (`go
		// cs.handleRequests()`, server.go:508) when two or more of them on
		// one connection finish and re-enter while stop() waits: those
		// crash the process. That race is pre-existing — a guest EOF or
		// reset reaches the same stop(), and before #284 the host sockets
		// also errored out via TCP keepalive after the VM died — it is
		// still present in p9 v0.4.1, and it is tracked as a follow-up.
		// Force-closing a connection with a request wedged in a host
		// syscall is one more way to reach it.
		//
		// Recovering here also skips the rest of cs.stop() for this
		// connection — its explicit fid cleanup — so those fids' host files
		// are left to the GC finalizers.
		if r := recover(); r != nil {
			log.Printf("Warning: 9P server for %s: recovered a panic tearing down a connection: %v", s.hostPath, r)
		}
	}()
	// Blocks until the connection is done (the guest hangs up, or Close
	// closes the conn under it).
	s.serveConn(conn)
}

// Addr returns the host:port address the server is listening on. The guest
// uses this address to connect via 9P over TCP.
func (s *P9Server) Addr() string {
	return s.listener.Addr().String()
}

// isClosed reports whether Close has begun or a revocation has taken the
// server (revoke).
func (s *P9Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// revoke marks the server closed before Close runs (revokeOpenExports takes
// it under Client.mu and closes it after): from here Start is a no-op, the
// accept loop registers no further connection, and isClosed is true, so a
// starter that has not yet started it refuses it. Close still does the
// closing.
func (s *P9Server) revoke() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// Close stops the server: it refuses new connections, closes the listener,
// force-closes every live connection, waits for their handlers for at most
// drainTimeout, and closes the shared directory's root. A handler still
// running at the backstop is wedged in a host syscall; Close logs it and
// returns, and that goroutine (with its fids) leaks until the syscall
// returns. Its call holds the root descriptor open until then, so the number
// is never reused under it, and every later operation it tries is EBADF.
//
// Close is idempotent and safe to call concurrently: the work runs once and
// every caller gets the same result. Close before Start only closes the
// listener.
func (s *P9Server) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.close() })
	return s.closeErr
}

func (s *P9Server) close() error {
	// 1. Refuse further registrations and take the first snapshot.
	s.mu.Lock()
	s.closed = true
	started := s.started
	conns := s.snapshotConnsLocked()
	s.mu.Unlock()

	// 2. Stop accepting.
	err := s.listener.Close()
	if !started {
		// Nothing was ever accepted and no accept loop will close done.
		_ = s.root.Close()
		return err
	}

	// 3. Wait for the accept loop to exit. Every wg.Add happens inside it,
	// so after this the wg.Wait below cannot race an Add.
	<-s.done

	// 4. Force every connection shut, outside mu. The second snapshot is
	// belt-and-braces for anything registered between the first one and the
	// accept loop's exit; closing a conn twice is harmless.
	closeConns(conns)
	s.mu.Lock()
	late := s.snapshotConnsLocked()
	s.mu.Unlock()
	closeConns(late)

	// 5. Wait for the handlers, bounded.
	drained := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(drained)
	}()
	timer := time.NewTimer(s.drainTimeout)
	defer timer.Stop()
	select {
	case <-drained:
	case <-timer.C:
		s.mu.Lock()
		stuck := len(s.conns)
		s.mu.Unlock()
		log.Printf("Warning: 9P server for %s: %d connection handler(s) still running %v after close; a request is wedged in a host syscall, and its goroutine and fids leak until that syscall returns",
			s.hostPath, stuck, s.drainTimeout)
	}

	// 6. Release the root: no handler is left to use it, or one is wedged
	// and keeps the descriptor itself until its call returns.
	_ = s.root.Close()
	return err
}

// snapshotConnsLocked copies the live connection set. Caller holds mu.
func (s *P9Server) snapshotConnsLocked() []net.Conn {
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	return conns
}

func closeConns(conns []net.Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
}
