//go:build vznet_negctl

package vznet

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// The admit-all negative control (P10). NEVER in a release: it dials
// whatever the guest asks, with no gate, guard or mode.

func init() { negctl = vznetNegativeControlAdmitAll{} }

type vznetNegativeControlAdmitAll struct{}

func (vznetNegativeControlAdmitAll) tcp(st *Stack, r *tcp.ForwarderRequest, dst netip.AddrPort) bool {
	ctx, cancel := context.WithTimeout(st.ctx, 10*time.Second)
	up, err := (&net.Dialer{}).DialContext(ctx, "tcp4", dst.String())
	cancel()
	if err != nil {
		r.Complete(true)
		return true
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		_ = up.Close()
		r.Complete(true)
		return true
	}
	r.Complete(false)
	g := newGuestConn(ep, &wq, dst)
	go func() { _, _ = io.Copy(up, g); _ = up.Close() }()
	_, _ = io.Copy(g, up)
	_ = g.Close()
	return true
}

func (vznetNegativeControlAdmitAll) udp(st *Stack, src, dst netip.AddrPort, payload []byte) bool {
	if dst.Addr() == GatewayIP {
		return false
	}
	b := append([]byte(nil), payload...)
	go func() {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := c.Write(b); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64<<10)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		st.emitUDP(dst, src, buf[:n])
	}()
	return true
}
