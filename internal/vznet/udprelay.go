package vznet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The UDP relay (isolated only, plan 044 §3.3). One connected host UDP
// socket per flow (the guest's port and the destination), made only after
// the gate's guard allows the destination (DialFor: the blocked ranges,
// allow_cidrs and the host's own addresses, read at the dial), and checked
// again once a second while the flow lasts, by a checker of its own that
// closes the socket even while a send is blocked: a flow whose peer has
// become a host address is closed. A send is bounded by the next check.
// Replies are accepted from the connected peer alone (the kernel's
// filter); no socket listens outward, and a reply is written to the guest
// only under the state its flow was opened in. At most 256 flows and 64
// queued datagrams per flow; a flow idle for 60 s is closed (checked
// before any datagram either way counts as activity, so a flow idle across
// a sleep is never revived), and every flow at a state change and at
// teardown.

const (
	udpMaxFlows = 256
	udpQueueLen = 64
	udpIdle     = 60 * time.Second
	udpRecheck  = time.Second
	udpDialWait = 5 * time.Second
)

type flowKey struct {
	guestPort uint16
	dst       netip.AddrPort
}

// flow is one relayed flow.
type flow struct {
	key  flowKey
	gen  uint64
	q    chan []byte
	last atomic.Int64 // unix nanoseconds of the last datagram either way
	done chan struct{}
	once sync.Once

	mu   sync.Mutex
	conn net.Conn // nil until dialled
}

// touch records activity at now, unless the flow has been idle for idle
// already: then it is expired, and false.
func (f *flow) touch(now time.Time, idle time.Duration) bool {
	n := now.UnixNano()
	for {
		l := f.last.Load()
		if n-l >= int64(idle) {
			return false
		}
		if n <= l || f.last.CompareAndSwap(l, n) {
			return true
		}
	}
}

// idleAt reports whether the flow has been idle for idle at now.
func (f *flow) idleAt(now time.Time, idle time.Duration) bool {
	return now.UnixNano()-f.last.Load() >= int64(idle)
}

// shut ends the flow: its goroutines and its socket.
func (f *flow) shut() {
	f.once.Do(func() {
		close(f.done)
		f.mu.Lock()
		c := f.conn
		f.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	})
}

func (f *flow) closed() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

type udpRelay struct {
	st      *Stack
	idle    time.Duration
	recheck time.Duration
	now     func() time.Time

	mu    sync.Mutex
	flows map[flowKey]*flow
}

func newUDPRelay(st *Stack) *udpRelay {
	return &udpRelay{st: st, idle: udpIdle, recheck: udpRecheck, now: time.Now, flows: map[flowKey]*flow{}}
}

// send relays one datagram from the guest's port to dst, under the state
// current at gen: to the flow's queue, or a new flow (dialled off the
// link's read loop).
func (r *udpRelay) send(gen uint64, guestPort uint16, dst netip.AddrPort, payload []byte) {
	key := flowKey{guestPort: guestPort, dst: dst}
	b := append([]byte(nil), payload...)
	now := r.now()
	r.mu.Lock()
	f := r.flows[key]
	if f != nil && (f.gen != gen || f.closed()) {
		r.mu.Unlock()
		r.st.Counters.UDPDropped.Add(1)
		return
	}
	if f != nil && !f.touch(now, r.idle) {
		// Idle past its timeout (a sleep, say): the old flow ends before
		// this datagram counts, and the datagram opens a new one. Its
		// socket is closed before it leaves the map, so a state change's
		// closeAll never misses a socket still open.
		f.shut()
		delete(r.flows, key)
		f = nil
	}
	isNew := f == nil
	if isNew {
		// A datagram checked under a state a change has since replaced
		// (applying is set before closeAll takes r.mu) opens no flow: one
		// would hold its key against the new state's datagrams until its
		// dial failed. The stack's lock is never held while r.mu is taken.
		if mode, cur, ok := r.st.snapshot(); !ok || cur != gen || mode != ModeIsolated {
			r.mu.Unlock()
			r.st.Counters.UDPDropped.Add(1)
			return
		}
		if len(r.flows) >= udpMaxFlows {
			r.mu.Unlock()
			r.st.Counters.UDPDropped.Add(1)
			return
		}
		f = &flow{key: key, gen: gen, q: make(chan []byte, udpQueueLen), done: make(chan struct{})}
		f.last.Store(now.UnixNano())
		r.flows[key] = f
	}
	select {
	case f.q <- b:
	default:
		r.st.Counters.UDPDropped.Add(1)
	}
	r.mu.Unlock()
	if isNew {
		go r.open(f)
	}
}

// remove shuts f and then forgets it (if it is still the flow at its key):
// while its socket may be open it stays where closeAll finds it (whose
// shut then waits for this one's), so a state change never returns with a
// retiring flow's socket open.
func (r *udpRelay) remove(f *flow) {
	f.shut()
	r.mu.Lock()
	if r.flows[f.key] == f {
		delete(r.flows, f.key)
	}
	r.mu.Unlock()
}

// open dials f's destination through the guard and starts it, if the
// state f was made under still holds once the socket exists.
func (r *udpRelay) open(f *flow) {
	st := r.st
	ctx, cancel := context.WithTimeout(st.ctx, udpDialWait)
	c, err := st.gate.DialFor(ctx, GuestIP, "udp4", f.key.dst)
	cancel()
	if err != nil {
		st.Counters.UDPDropped.Add(1)
		r.remove(f)
		return
	}
	st.mu.RLock()
	ok := st.gen == f.gen && !st.applying && st.mode == ModeIsolated
	if ok {
		f.mu.Lock()
		if f.closed() {
			ok = false
		} else {
			f.conn = c
		}
		f.mu.Unlock()
	}
	st.mu.RUnlock()
	if !ok {
		_ = c.Close()
		r.remove(f)
		return
	}
	st.Counters.UDPFlows.Add(1)
	go r.read(f, c)
	go r.check(f)
	r.write(f, c)
}

// write sends the queued datagrams, each bounded by the next check. A
// send that times out drops its datagram; the checker closes the socket
// (a blocked send then fails) when the flow must end.
func (r *udpRelay) write(f *flow, c net.Conn) {
	defer r.remove(f)
	for {
		select {
		case <-f.done:
			return
		case b := <-f.q:
			if f.closed() {
				return
			}
			if f.idleAt(r.now(), r.idle) {
				// Idle past its timeout (a sleep) before the checker ran:
				// the flow ends and what is queued is discarded.
				r.st.Counters.UDPDropped.Add(1)
				return
			}
			_ = c.SetWriteDeadline(r.now().Add(r.recheck))
			_, err := c.Write(b)
			var ne net.Error
			switch {
			case err == nil:
				r.st.Counters.UDPRelayed.Add(1)
			case errors.Is(err, syscall.ECONNREFUSED):
			case errors.As(err, &ne) && ne.Timeout():
				r.st.Counters.UDPDropped.Add(1)
			default:
				return
			}
		}
	}
}

// check ends the flow, once a second, when it is idle or its peer is no
// longer allowed (it became a host address, say), whatever the writer is
// doing.
func (r *udpRelay) check(f *flow) {
	defer r.remove(f)
	t := time.NewTicker(r.recheck)
	defer t.Stop()
	for {
		select {
		case <-f.done:
			return
		case <-t.C:
			if f.idleAt(r.now(), r.idle) {
				return
			}
			if err := r.st.gate.CheckDestination(GuestIP, f.key.dst.Addr()); err != nil {
				r.st.logf("vznet: udp relay: closed the flow to %s: %v", f.key.dst, err)
				return
			}
		}
	}
}

// read passes the peer's datagrams to the guest, under the state the flow
// was opened in.
func (r *udpRelay) read(f *flow, c net.Conn) {
	defer r.remove(f)
	buf := make([]byte, 64<<10)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if f.closed() {
				return
			}
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue // the peer's port unreachable: the flow stays
			}
			return
		}
		if f.closed() || !f.touch(r.now(), r.idle) {
			return // idle past its timeout: the reply is dropped
		}
		dst := netip.AddrPortFrom(GuestIP, f.key.guestPort)
		r.st.emitFor(f.gen, f.key.dst.Addr(), GuestIP, protoUDP, buildUDP(f.key.dst, dst, buf[:n]))
	}
}

// closeAll ends every flow (a state change, teardown).
func (r *udpRelay) closeAll() {
	r.mu.Lock()
	old := r.flows
	r.flows = map[flowKey]*flow{}
	r.mu.Unlock()
	for _, f := range old {
		f.shut()
	}
}

// count is the number of flows (tests).
func (r *udpRelay) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}

// flowConn is the socket of the flow from guestPort to dst (tests).
func (r *udpRelay) flowConn(guestPort uint16, dst netip.AddrPort) net.Conn {
	r.mu.Lock()
	f := r.flows[flowKey{guestPort: guestPort, dst: dst}]
	r.mu.Unlock()
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conn
}
