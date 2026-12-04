package gate

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
)

// A front end hands the gate a guest's connections (plan 044 V8). There
// are two:
//
//   - The listeners (Listen and Serve): the Firecracker fence redirects a
//     gated shed's traffic to the gate's ports, the kernel completes the
//     guest's handshake, and each accepted *net.TCPConn becomes a GuestConn
//     whose original destination is SO_ORIGINAL_DST (Config.OriginalDst)
//     and whose reset is SO_LINGER 0.
//   - A user-mode stack (the VZ helper): it sees the guest's SYN, asks
//     Admit before it makes the guest's endpoint, and hands the endpoint to
//     the reservation's Serve.
//
// The decisions are the same for both; only how a connection is reached,
// reset and half-closed differs, and that is GuestConn's.

// GuestConn is a guest's TCP connection as a front end gives it to the
// gate.
//
// Its errors follow these rules, which are all the gate reads of them: a
// read deadline that passes gives a net.Error whose Timeout is true; the
// guest's FIN is io.EOF; the guest's reset is an error that matches
// ErrGuestReset (errors.Is). Deadlines (SetReadDeadline, SetWriteDeadline)
// must work: the head timeouts, the idle cut and the refusal drain use
// them.
type GuestConn interface {
	net.Conn
	// OriginalDst is the destination the guest asked for.
	OriginalDst() (netip.AddrPort, error)
	// Reset ends the connection with an RST and closes it.
	Reset()
	// CloseWrite ends the gate's side of the connection with a FIN; the
	// guest can still send.
	CloseWrite() error
}

// ErrGuestReset is matched by a GuestConn's read error when the guest
// reset the connection.
var ErrGuestReset = errors.New("the guest reset the connection")

// deadlineError reports whether err is a deadline the gate set passing: a
// net.Error whose Timeout is true. A timeout the kernel reports (an errno
// such as ETIMEDOUT, when keepalive gives up on a peer) is the connection
// failing, not a deadline, and is not one.
func deadlineError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		return false
	}
	var errno syscall.Errno
	return !errors.As(err, &errno)
}

// tcpGuest is the listener front end's GuestConn: a connection the kernel
// accepted on one of the gate's ports.
type tcpGuest struct {
	*net.TCPConn
	origDst func(*net.TCPConn) (netip.AddrPort, error)
}

func (g *Gate) tcpGuest(c *net.TCPConn) *tcpGuest {
	return &tcpGuest{TCPConn: c, origDst: g.cfg.OriginalDst}
}

// OriginalDst reads the redirected connection's original destination.
func (c *tcpGuest) OriginalDst() (netip.AddrPort, error) { return c.origDst(c.TCPConn) }

// Reset closes with SO_LINGER 0, which sends an RST.
func (c *tcpGuest) Reset() {
	_ = c.SetLinger(0)
	_ = c.Close()
}

// Read is the socket's, with the kernel's ECONNRESET marked as the guest's
// reset (ErrGuestReset); the error still matches ECONNRESET.
func (c *tcpGuest) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	if err != nil && errors.Is(err, syscall.ECONNRESET) {
		err = fmt.Errorf("%w (%w)", err, ErrGuestReset)
	}
	return n, err
}

var _ GuestConn = (*tcpGuest)(nil)
