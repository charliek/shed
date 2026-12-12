package sdk

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/sdk/authfail"
)

// ErrNoClientCertificate is the local failure of a request made by a
// certificate-backed HostClient (WithClientCertificates) when its provider
// holds no certificate it may present: none, one that cannot be read, or one
// whose leaf has expired. Nothing is sent and no connection is made.
var ErrNoClientCertificate = errors.New("no usable client certificate to present; nothing was sent")

// ErrClientCertificateRefused is the local failure of a request made by a
// certificate-backed HostClient when the certificate its provider holds is one
// the server has refused (an HTTP 401, or a TLS alert naming a certificate
// problem, on a request that presented it). A refused certificate is never
// presented again, whether or not the provider was told (ClientCertInvalidator)
// and whatever it returns: nothing is sent until it holds another. Nothing is
// sent and no connection is made.
var ErrClientCertificateRefused = errors.New("the server refused the client certificate the provider holds; " +
	"it is not presented again, and nothing is sent until the provider holds another")

// ErrClientCertificateNotPresented is the local failure of a connection for a
// certificate-backed HostClient when no client certificate took part in the
// handshake: the pinned server did not ask for one, or the certificate expired
// before it could be presented. The connection is closed after the handshake
// and before anything is written on it. Holding a certificate is not
// presenting it, and a request made without one would reach whatever answers
// there as an unauthenticated client.
var ErrClientCertificateNotPresented = errors.New("no client certificate was presented in the handshake " +
	"(the pinned server did not ask for one, or it expired first); the connection was closed and nothing was sent")

// errPlainHTTPForMTLS refuses a plain-http request on a transport that must
// present a client certificate: a certificate is presented only over pinned
// TLS.
var errPlainHTTPForMTLS = errors.New("a client certificate is presented only over pinned TLS; " +
	"a plain-http request was refused and nothing was sent")

// defaultTLSHandshakeTimeout bounds a certificate-backed connection's TLS
// handshake when the caller's transport sets no TLSHandshakeTimeout (the
// custom dial replaces the one http.Transport would apply): a peer that
// accepts TCP and stalls TLS must not hold a request for ever. A variable so
// tests can shorten it.
var defaultTLSHandshakeTimeout = 10 * time.Second

// usableLeaf returns cert's leaf when cert may be presented at now: it holds a
// leaf that parses and has not expired. Otherwise the error wraps
// ErrNoClientCertificate with the reason.
func usableLeaf(cert *tls.Certificate, now time.Time) (*x509.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%w (the provider holds none)", ErrNoClientCertificate)
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("%w (its leaf cannot be read: %v)", ErrNoClientCertificate, err)
		}
		leaf = parsed
	}
	if !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("%w (it expired at %s)", ErrNoClientCertificate, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return leaf, nil
}

// mtlsHandshake runs the client half of a TLS handshake on raw with cfg, under
// timeout, and returns the connection only when a client certificate took part
// in it: the server asked for one (GetClientCertificate ran on THIS handshake,
// after the server's certificate was verified against the pin) and a usable
// certificate was given. A certificate whose leaf has expired by then (at now)
// is not given. Otherwise raw is closed and the error is
// ErrClientCertificateNotPresented, or the handshake's own error, which is an
// *unpresentedError when no certificate had been given. cfg is cloned with no
// session cache, so no connection resumes a session in which the certificate
// is not asked for again. (The in-tree twin is internal/servertls.MTLSHandshake;
// the sdk is a separate module, and the two hold the same rules.)
func mtlsHandshake(ctx context.Context, raw net.Conn, cfg *tls.Config, serverName string,
	timeout time.Duration, now func() time.Time) (*tls.Conn, error) {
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
		if err != nil {
			return nil, err
		}
		if _, err := usableLeaf(cert, now()); err != nil {
			return &tls.Certificate{}, nil
		}
		presented.Store(true)
		return cert, nil
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		if !presented.Load() {
			return nil, &unpresentedError{err: err}
		}
		return nil, err
	}
	if !presented.Load() {
		_ = conn.Close()
		return nil, ErrClientCertificateNotPresented
	}
	return conn, nil
}

// unpresentedError is a handshake that failed before the client certificate
// was presented: a TLS alert in it (one sent right after the ClientHello, by
// whatever answered before the pin was checked) refuses nothing.
type unpresentedError struct{ err error }

func (e *unpresentedError) Error() string { return e.err.Error() }
func (e *unpresentedError) Unwrap() error { return e.err }

// certificateRefused reports whether a response status or round-trip error is
// the server refusing the certificate the request presented: a 401 (sent only
// on a connection the certificate took part in), or a TLS alert naming a
// certificate problem once it had been presented.
func certificateRefused(status int, err error) bool {
	if status == http.StatusUnauthorized {
		return true
	}
	var early *unpresentedError
	return authfail.IsAuthFailure(0, err) && !errors.As(err, &early)
}

// maxCertPools bounds the certificates certTransport keeps a pool for: the
// one held now and the one before it (a request made with it may still be in
// flight when a renewal lands).
const maxCertPools = 2

// leafKey identifies a certificate by its leaf's DER.
type leafKey [sha256.Size]byte

func keyOf(cert *tls.Certificate) leafKey { return sha256.Sum256(cert.Certificate[0]) }

// certTransport is a certificate-backed HostClient's RoundTripper. Each request
// asks the provider for the certificate and refuses locally when it is not
// usable (usableLeaf) or the server has refused it (ErrClientCertificateRefused).
// Otherwise the request is sent on a connection that presented exactly that
// certificate, from a pool kept per certificate (keyed on the leaf): a request
// made after a renewal never rides a connection the certificate it replaced
// authenticated. Every connection is checked by mtlsHandshake, a certificate
// whose leaf has expired by the handshake is not presented, and a plain-http
// request is refused.
//
// A refusal of the certificate (certificateRefused) is recorded here, for every
// request whatever sent it: the leaf is never presented again, its pool is
// dropped, and the connection that carried the 401 is closed with its body.
type certTransport struct {
	base     *http.Transport // the pinned transport each pool is cloned from
	tlsCfg   *tls.Config     // the pinned TLS settings each pool's handshake uses
	provider ClientCertProvider
	now      func() time.Time

	mu    sync.Mutex
	pools []certPool
	// refused holds each refused leaf with its own NotAfter. An entry is
	// pruned only once that has passed (usableLeaf refuses the leaf from then
	// on anyway), never earlier: there is no count cap, and every entry
	// follows a presentation the server refused, so the set is bounded by
	// time.
	refused map[leafKey]time.Time
}

type certPool struct {
	key leafKey
	t   *http.Transport
}

func (m *certTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return refuse(errPlainHTTPForMTLS)
	}
	cert := m.provider.ClientCertificate()
	leaf, err := usableLeaf(cert, m.now())
	if err != nil {
		return refuse(err)
	}
	key := keyOf(cert)
	pool, err := m.poolFor(key, cert)
	if err != nil {
		return refuse(err)
	}
	resp, err := pool.RoundTrip(req)
	if err != nil {
		if certificateRefused(0, err) {
			m.refuse(key, leaf.NotAfter)
		}
		return nil, err
	}
	if certificateRefused(resp.StatusCode, nil) {
		m.refuse(key, leaf.NotAfter)
		// The pool closed its idle connections, but the one carrying this
		// response is not idle yet (and over HTTP/2 a busy connection does not
		// remember to close later): it is closed when the body is.
		resp.Body = &closeThen{ReadCloser: resp.Body, then: pool.CloseIdleConnections}
	}
	return resp, nil
}

// closeThen is a response body that runs then after it is closed.
type closeThen struct {
	io.ReadCloser
	then func()
}

func (c *closeThen) Close() error {
	err := c.ReadCloser.Close()
	c.then()
	return err
}

// refuse records that the server refused the certificate with this leaf
// (whose NotAfter is notAfter), and drops its pool, closing its idle
// connections. The leaf is remembered until notAfter passes; entries whose
// leaf has expired are pruned here, and no other.
func (m *certTransport) refuse(key leafKey, notAfter time.Time) {
	now := m.now()
	m.mu.Lock()
	if m.refused == nil {
		m.refused = make(map[leafKey]time.Time)
	}
	for k, until := range m.refused {
		if !now.Before(until) {
			delete(m.refused, k)
		}
	}
	m.refused[key] = notAfter
	var dropped *http.Transport
	for i, p := range m.pools {
		if p.key == key {
			dropped = p.t
			m.pools = append(m.pools[:i:i], m.pools[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	if dropped != nil {
		dropped.CloseIdleConnections()
	}
}

// poolFor returns the transport whose connections presented cert, making one
// (and closing the idle connections of every other) when there is none. A
// refused certificate gets none, checked under the same lock as the pools, so
// a refusal recorded by another request is never raced past.
func (m *certTransport) poolFor(key leafKey, cert *tls.Certificate) (*http.Transport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, refused := m.refused[key]; refused {
		return nil, ErrClientCertificateRefused
	}
	for i, p := range m.pools {
		if p.key == key {
			m.pools = append(append(m.pools[:i:i], m.pools[i+1:]...), p)
			return p.t, nil
		}
	}
	t := m.newPool(cert)
	for _, p := range m.pools {
		p.t.CloseIdleConnections()
	}
	m.pools = append(m.pools, certPool{key: key, t: t})
	if len(m.pools) > maxCertPools {
		m.pools = m.pools[len(m.pools)-maxCertPools:]
	}
	return t, nil
}

// newPool is the transport for one certificate: a clone of the pinned base
// whose every connection is offered cert (mtlsHandshake presents it only while
// its leaf is unexpired) and is used only when it took part in the handshake.
// It goes direct: a proxy's CONNECT tunnel would have the transport run its own
// handshake, which this check does not see.
func (m *certTransport) newPool(cert *tls.Certificate) *http.Transport {
	cfg := m.tlsCfg.Clone()
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return cert, nil
	}
	t := m.base.Clone()
	t.Proxy = nil
	t.TLSClientConfig = cfg
	timeout := t.TLSHandshakeTimeout
	if timeout <= 0 {
		timeout = defaultTLSHandshakeTimeout
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		return mtlsHandshake(ctx, raw, cfg, host, timeout, m.now)
	}
	t.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errPlainHTTPForMTLS
	}
	if t.IdleConnTimeout == 0 {
		// A retired pool's connections that were in flight go idle and are
		// closed after this, never reused for another certificate.
		t.IdleConnTimeout = 90 * time.Second
	}
	return t
}

// CloseIdleConnections closes the idle connections of every pool.
func (m *certTransport) CloseIdleConnections() {
	m.mu.Lock()
	pools := append([]certPool(nil), m.pools...)
	m.mu.Unlock()
	for _, p := range pools {
		p.t.CloseIdleConnections()
	}
}
