package gate

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// activity is the last time either side of a connection pair moved a byte.
type activity struct{ last atomic.Int64 }

func newActivity() *activity {
	a := &activity{}
	a.touch()
	return a
}

func (a *activity) touch()           { a.last.Store(time.Now().UnixNano()) }
func (a *activity) since() time.Time { return time.Unix(0, a.last.Load()) }

// meteredConn counts bytes and enforces timeouts. With a fixed read
// deadline set (the head phase) reads end at it; otherwise a read ends only
// when neither side of the pair has moved a byte for idle, so a one-way
// stream (a download, an event stream) is never cut while it is active.
type meteredConn struct {
	net.Conn
	idle  time.Duration
	act   *activity
	fixed atomic.Int64 // unix nanoseconds; 0: none
	rd    atomic.Int64
	wr    atomic.Int64
}

func newMetered(c net.Conn, idle time.Duration, act *activity) *meteredConn {
	return &meteredConn{Conn: c, idle: idle, act: act}
}

func (c *meteredConn) setFixed(t time.Time) {
	if t.IsZero() {
		c.fixed.Store(0)
		return
	}
	c.fixed.Store(t.UnixNano())
}

func (c *meteredConn) Read(p []byte) (int, error) {
	for {
		fixed := c.fixed.Load()
		switch {
		case fixed != 0:
			_ = c.SetReadDeadline(time.Unix(0, fixed))
		case c.idle > 0:
			_ = c.SetReadDeadline(c.act.since().Add(c.idle))
		default:
			_ = c.SetReadDeadline(time.Time{})
		}
		n, err := c.Conn.Read(p)
		if n > 0 {
			c.rd.Add(int64(n))
			c.act.touch()
		}
		if n == 0 && err != nil && fixed == 0 && c.fixed.Load() == 0 && c.idle > 0 &&
			deadlineError(err) && time.Since(c.act.since()) < c.idle {
			continue // the other side moved: not idle
		}
		return n, err
	}
}

func (c *meteredConn) Write(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.idle))
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.wr.Add(int64(n))
		c.act.touch()
	}
	return n, err
}

// base is the connection under c's meters: what knows how to reset or
// half-close it.
func base(c net.Conn) net.Conn {
	for {
		m, ok := c.(*meteredConn)
		if !ok {
			return c
		}
		c = m.Conn
	}
}

// reset closes c with an RST. On the listener front end the kernel
// completed the guest's handshake before the gate saw the connection, so a
// plain close would look like a server that accepted and then hung up. A
// guest connection resets itself (GuestConn.Reset); a bare TCP connection
// is reset with SO_LINGER 0; anything else is closed.
func reset(c net.Conn) {
	if c == nil {
		return
	}
	switch v := base(c).(type) {
	case interface{ Reset() }:
		v.Reset()
		return
	case *net.TCPConn:
		_ = v.SetLinger(0)
	}
	_ = c.Close()
}

// halfCloser is a connection that can end its writing side alone.
type halfCloser interface{ CloseWrite() error }

func closeWrite(c net.Conn) error {
	if hc, ok := base(c).(halfCloser); ok {
		return hc.CloseWrite()
	}
	return c.Close()
}

// gracefulClose ends c after the gate has written its last bytes (a 403):
// it half-closes, reads what the peer still sends for a short while so the
// close does not turn into an RST that could discard the answer, then
// closes. A connection that cannot half-close is closed at once.
func gracefulClose(c net.Conn) {
	_ = closeWrite(c)
	if b := base(c); isHalfCloser(b) {
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.CopyN(io.Discard, b, 256<<10)
	}
	_ = c.Close()
}

func isHalfCloser(c net.Conn) bool {
	_, ok := c.(halfCloser)
	return ok
}

// pair is a guest connection and the upstream connection the gate opened
// for it; kill ends both, the guest with a reset, and cancels the
// connection's context (its resolution and dial in flight).
type pair struct {
	mu     sync.Mutex
	guest  net.Conn
	up     net.Conn
	cancel func()
	killed bool
}

// setUp attaches the upstream connection, once: false (and up closed) when
// the pair was killed first or already has one.
func (p *pair) setUp(up net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.killed || p.up != nil {
		_ = up.Close()
		return false
	}
	p.up = up
	return true
}

// dead reports whether the pair was killed.
func (p *pair) dead() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

// setGuest attaches the guest's connection of a reservation (its endpoint
// was made after the admission); false when the pair was killed first, and
// then the caller resets c.
func (p *pair) setGuest(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.killed {
		return false
	}
	p.guest = c
	return true
}

func (p *pair) kill() {
	p.mu.Lock()
	p.killed = true
	g, u := p.guest, p.up
	p.mu.Unlock()
	if p.cancel != nil {
		p.cancel()
	}
	reset(g)
	if u != nil {
		_ = u.Close()
	}
}

// writerOnly hides a writer's ReadFrom so copies go through its Write.
type writerOnly struct{ io.Writer }

// splice copies both ways until both directions end, half-closing each side
// as the other finishes. Bytes are passed as they arrive, never held back.
// guestR and upR are the readers to drain (a bufio.Reader holding bytes
// already read, or the connection itself).
func splice(guest net.Conn, guestR io.Reader, up net.Conn, upR io.Reader) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = guest.Close()
			_ = up.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32<<10)
		if _, err := io.CopyBuffer(writerOnly{up}, guestR, buf); err != nil {
			closeBoth()
			return
		}
		_ = closeWrite(up)
	}()
	buf := make([]byte, 32<<10)
	if _, err := io.CopyBuffer(writerOnly{guest}, upR, buf); err != nil {
		closeBoth()
	} else {
		_ = closeWrite(guest)
	}
	<-done
	closeBoth()
}
