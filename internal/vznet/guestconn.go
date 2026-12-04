package vznet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/charliek/shed/internal/gate"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/waiter"
)

// guestConn is the stack's gate.GuestConn: the guest's TCP connection as a
// gVisor endpoint. Its reset is the endpoint's Abort (an RST); the guest's
// reset reads as gate.ErrGuestReset; a deadline that passes reads as
// gonet's timeout (a net.Error whose Timeout is true); the guest's FIN is
// io.EOF.
type guestConn struct {
	*gonet.TCPConn
	ep    tcpip.Endpoint
	dst   netip.AddrPort
	abort sync.Once
	close sync.Once
}

func newGuestConn(ep tcpip.Endpoint, wq *waiter.Queue, dst netip.AddrPort) *guestConn {
	return &guestConn{TCPConn: gonet.NewTCPConn(wq, ep), ep: ep, dst: dst}
}

// OriginalDst is the destination the guest's SYN named.
func (c *guestConn) OriginalDst() (netip.AddrPort, error) { return c.dst, nil }

// Reset sends an RST and closes.
func (c *guestConn) Reset() {
	c.abort.Do(c.ep.Abort)
	_ = c.Close()
}

// Close closes the endpoint once.
func (c *guestConn) Close() error {
	c.close.Do(func() { _ = c.TCPConn.Close() })
	return nil
}

// resetText is what gonet's error says when the guest reset the
// connection (gonet carries the tcpip error's text only).
var resetText = (&tcpip.ErrConnectionReset{}).String()

// Read is gonet's, with the guest's reset marked as gate.ErrGuestReset.
func (c *guestConn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	if err != nil && isResetErr(err) {
		err = fmt.Errorf("%w (%w)", err, gate.ErrGuestReset)
	}
	return n, err
}

func isResetErr(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Err != nil && oe.Err.Error() == resetText
}

var _ gate.GuestConn = (*guestConn)(nil)
