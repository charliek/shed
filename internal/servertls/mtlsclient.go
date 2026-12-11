package servertls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ErrClientCertificateNotPresented is the local failure of a connection for a
// client that must present a client certificate (an mtls entry) when the
// pinned server did not ask for one, so none was presented: the connection is
// closed after the handshake and before anything is written on it. Holding a
// certificate is not presenting it, and a request made without one would
// reach whatever answers there as an unauthenticated client (plan 047 U1).
var ErrClientCertificateNotPresented = errors.New("the pinned server did not ask for a client certificate, " +
	"so none was presented; the connection was closed and nothing was sent")

// errPlainHTTPForMTLS refuses a plain-http request on a transport that must
// present a client certificate: a certificate is presented only over pinned
// TLS.
var errPlainHTTPForMTLS = errors.New("a client certificate is presented only over pinned TLS; " +
	"a plain-http request on this connection was refused and nothing was sent")

// MTLSHandshake runs the client half of a TLS handshake on raw with cfg (a
// PinnedClientConfig), and returns the connection only when a client
// certificate took part in it: the server asked for one (GetClientCertificate
// ran on THIS handshake) and a non-empty certificate was given. Otherwise raw
// is closed and the error is ErrClientCertificateNotPresented, or the
// handshake's own error.
//
// The proof is per connection: cfg is cloned and its GetClientCertificate
// wrapped for this handshake only. cfg must hold no ClientSessionCache, so no
// connection resumes a session in which the certificate is not asked for again
// (PinnedClientConfig sets none).
func MTLSHandshake(ctx context.Context, raw net.Conn, cfg *tls.Config, serverName string) (*tls.Conn, error) {
	var presented atomic.Bool
	c := cfg.Clone()
	c.ClientSessionCache = nil
	if c.ServerName == "" {
		c.ServerName = serverName
	}
	inner := cfg.GetClientCertificate
	c.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if inner == nil {
			return &tls.Certificate{}, nil
		}
		cert, err := inner(cri)
		if err == nil && cert != nil && len(cert.Certificate) > 0 {
			presented.Store(true)
		}
		return cert, err
	}
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if !presented.Load() {
		_ = conn.Close()
		return nil, ErrClientCertificateNotPresented
	}
	return conn, nil
}

// PinnedMTLSTransport is PinnedTransport for a client that must present a
// client certificate (certs is its source): every connection it makes is
// checked by MTLSHandshake, so a request is written only on a connection in
// which the certificate took part, and a plain-http request is refused. An
// empty fingerprint returns a nil RoundTripper, as PinnedTransport does (the
// caller refuses a certificate source with no pin before it gets here).
//
// Its connection pool is keyed on the certificate: each request is sent with
// the certificate certs gives for it (the one pinned to its context), on a
// connection that presented exactly that certificate, never on one a previous
// certificate authenticated. So a request made after a renewal never rides a
// connection proven with the certificate it replaced, and a rejection on a
// connection is the rejection of the certificate that request presented.
func PinnedMTLSTransport(fingerprint string, certs ClientCertSource) http.RoundTripper {
	if fingerprint == "" {
		return nil
	}
	return &mtlsTransport{fingerprint: fingerprint, certs: certs}
}

// maxCertPools bounds the certificates mtlsTransport keeps a pool for: the
// one held now and the one before it (a request pinned to it may still be in
// flight when the renewal lands).
const maxCertPools = 2

// mtlsTransport is PinnedMTLSTransport's RoundTripper: one *http.Transport per
// certificate, most recently used last.
type mtlsTransport struct {
	fingerprint string
	certs       ClientCertSource

	mu    sync.Mutex
	pools []certPool
}

type certPool struct {
	cert *tls.Certificate
	t    *http.Transport
}

func (m *mtlsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return refuse(errPlainHTTPForMTLS)
	}
	var cert *tls.Certificate
	if m.certs != nil {
		cert = m.certs(req.Context())
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return refuse(ErrClientCertificateNotPresented) // nothing to present: no connection
	}
	return m.poolFor(cert).RoundTrip(req)
}

// poolFor returns the transport whose connections presented cert, making one
// (and closing the idle connections of every other) when there is none.
func (m *mtlsTransport) poolFor(cert *tls.Certificate) *http.Transport {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, p := range m.pools {
		if p.cert == cert {
			m.pools = append(append(m.pools[:i:i], m.pools[i+1:]...), p)
			return p.t
		}
	}
	t := m.newPool(cert)
	for _, p := range m.pools {
		p.t.CloseIdleConnections()
	}
	m.pools = append(m.pools, certPool{cert: cert, t: t})
	if len(m.pools) > maxCertPools {
		m.pools = m.pools[len(m.pools)-maxCertPools:]
	}
	return t
}

// newPool is the transport for one certificate: every connection presents
// cert, and is used only when it took part in the handshake (MTLSHandshake).
func (m *mtlsTransport) newPool(cert *tls.Certificate) *http.Transport {
	cfg := PinnedClientConfig(m.fingerprint, func(context.Context) *tls.Certificate { return cert })
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		TLSClientConfig: cfg,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			return MTLSHandshake(ctx, raw, cfg, host)
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errPlainHTTPForMTLS
		},
		// A retired pool's connections that were in flight go idle and are
		// closed after this, never reused for another certificate.
		IdleConnTimeout: 90 * time.Second,
	}
}

// CloseIdleConnections closes the idle connections of every pool.
func (m *mtlsTransport) CloseIdleConnections() {
	m.mu.Lock()
	pools := append([]certPool(nil), m.pools...)
	m.mu.Unlock()
	for _, p := range pools {
		p.t.CloseIdleConnections()
	}
}
