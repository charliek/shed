package tunnels

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
	"github.com/charliek/shed/internal/vmutil"
)

// ConnectTarget describes how to reach a shed-server's Connect API. Addr is the
// host:port to dial. When TLSPin is set, the connection is wrapped in TLS
// verified against that pinned cert fingerprint; an empty TLSPin is the
// plain-TCP dial of an open server. No Authorization header is ever sent: the
// credential, when there is one, is the client certificate the handshake
// presents.
type ConnectTarget struct {
	Addr   string // host:port to dial
	TLSPin string // "sha256:<hex>"; empty = plain TCP
}

// ConnectClient dials shed VMs via the shed-server Connect API.
type ConnectClient struct {
	target ConnectTarget
	// source, when non-nil, supplies the client certificate and transparently
	// re-mints it (proactively before expiry, reactively on an auth failure)
	// so a long-lived tunnel survives the credential TTL. nil (or an open
	// entry's clienttoken.None) presents nothing: an open server.
	source *clienttoken.Source
}

// NewConnectClient creates a Connect API client for the given target. A non-nil
// source that is not an open entry's must present a client certificate, over
// pinned TLS only: no attempt is dialled without one (plan 047 U1).
func NewConnectClient(target ConnectTarget, source *clienttoken.Source) *ConnectClient {
	return &ConnectClient{target: target, source: source}
}

// clientCertificate returns the client certificate to present at the TLS
// handshake, or nil. It is passed to servertls as a ClientCertSource so the
// certificate is fetched PER HANDSHAKE — a tunnel that outlives a cert rotation
// dials the next connection with the new one, with nothing to rebuild.
//
// ctx is the handshake's context: an attempt pins its captured credential onto
// it, so the certificate presented is the one that attempt recorded rather than
// whatever the Source holds by the time the handshake runs.
//
// It is inert on an unpinned target: mtls is only ever served on the pinned TLS
// listener, and a certificate must not be offered to a peer whose identity has
// not been verified.
func (c *ConnectClient) clientCertificate(ctx context.Context) *tls.Certificate {
	if c.target.TLSPin == "" || c.source == nil {
		return nil
	}
	return c.source.CertificateFor(ctx)
}

// Dial opens a TCP tunnel to a shed VM port via the Connect API. It performs an
// HTTP upgrade handshake and returns the underlying connection (over pinned TLS
// when the target is pinned).
//
// When the client has a refreshing source it re-mints proactively before
// dialing and, once, reactively before re-dialing — so a tunnel outlives the
// credential TTL. The reactive trigger is an AUTH-SHAPED FAILURE, which on this
// path is either a 401 from the Connect route or a TLS-level rejection of the
// client certificate; the latter surfaces as a dial error with no HTTP status
// at all, so the retry cannot be keyed on the status alone.
func (c *ConnectClient) Dial(ctx context.Context, shedName string, port uint16) (net.Conn, error) {
	cred, sentGen, err := c.capture()
	if err != nil {
		return nil, err
	}
	conn, status, err := c.attemptDial(ctx, shedName, port, cred)
	if clienttoken.IsRefusal(err) {
		return nil, err // refused before this attempt dialled: the message stands alone
	}
	// A credential can expire mid-tunnel: re-mint once and re-dial from scratch
	// (the raw upgrade connection can't be reused for a retry).
	if clienttoken.IsAuthFailure(status, err) && c.source != nil && c.source.Refreshable() {
		_, rerr := c.source.Reject(sentGen)
		if clienttoken.IsRefusal(rerr) {
			return nil, rerr // the entry may not be used: no re-dial, and the message stands alone
		}
		if rerr != nil {
			return nil, fmt.Errorf("connect API rejected the tunnel credential and the re-mint failed: %w", rerr)
		}
		// The re-dial passes the same check as the first (capture): an
		// expired or rejected certificate is not presented.
		if cred, sentGen, err = c.capture(); err != nil {
			return nil, err
		}
		conn, status, err = c.attemptDial(ctx, shedName, port, cred)
		if clienttoken.IsRefusal(err) {
			return nil, err
		}
		if rerr := c.rejectRetried(status, err, sentGen); rerr != nil {
			return nil, rerr
		}
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("connect API returned HTTP %d (expected 101)", status)
	}
	return conn, nil
}

// rejectRetried records the server's refusal of the RETRY's certificate
// (generation sentGen) after the one re-mint Dial and Probe allow: it is
// rejected (clienttoken.Source.Reject, which re-mints for the next attempt
// and, when that fails, keeps the refused one from being presented again). No
// third attempt is made, and the retry's outcome stands, unless the re-mint
// ended the source (a refusal, returned). Each attempt dials its own
// connection, so there is no pool to drop.
func (c *ConnectClient) rejectRetried(status int, err error, sentGen uint64) error {
	if !clienttoken.IsAuthFailure(status, err) {
		return nil
	}
	if _, rerr := c.source.Reject(sentGen); clienttoken.IsRefusal(rerr) {
		return rerr
	}
	return nil
}

// capture reads the credential this attempt will transmit and the generation it
// belongs to, in ONE atomic read, after a proactive freshness check
// (clienttoken.Source.Ready). The TLS certificate is then derived from that
// single value, so the generation reported to Refresh after a rejection is
// provably the generation that was sent — see clienttoken.WithPinned for why
// re-reading the Source at the handshake instead is a race.
//
// A client with no source, or an open entry's, captures the zero credential,
// and no certificate is ever offered.
//
// A source that must present a certificate is used over pinned TLS only
// (refused on an unpinned target before anything is minted or dialled), and
// returns the mint's error, dialling nothing, when it has no certificate to
// present (plan 047 U1). A REFUSED source (the entry may not be used, see
// clienttoken.Refusal) returns its refusal. That is not the last check: a
// source shared by several calls (a tunnel daemon's connections) can be
// refused by another call after this one captured, so every attempt checks
// again immediately before it dials (refusedNow, whose contract is per
// attempt: one that already passed that check may complete).
func (c *ConnectClient) capture() (clienttoken.Credential, uint64, error) {
	if c.source == nil {
		return clienttoken.Credential{}, 0, nil
	}
	// The pin is checked first: a certificate source on an unpinned target
	// is refused before Ready can run an enrolment over SSH.
	if !c.source.IsOpen() && c.target.TLSPin == "" {
		return clienttoken.Credential{}, 0, errCertificateUnpinned
	}
	cred, gen, err := c.source.Ready()
	if err != nil {
		return clienttoken.Credential{}, 0, err
	}
	return cred, gen, nil
}

// errCertificateUnpinned refuses a certificate-backed attempt on a target with
// no TLS pin: a client certificate is presented only to a server whose
// identity is pinned, and nothing is sent without it.
var errCertificateUnpinned = errors.New("connect: a client certificate is presented only over pinned TLS, " +
	"and this target has no TLS pin; nothing was dialled")

// beforeAttempt, when set, runs at the start of every dial or probe attempt,
// before its refusal check: the window in which another call sharing the
// source can end it. Test-only; nil in production.
var beforeAttempt func()

// refusedNow is the check every attempt makes immediately before it dials,
// the first attempt and the retry alike: the source's recorded refusal (which
// also ends it once a kept credential is no longer valid), or nil. A refusal
// recorded by another call before this check (after this one captured its
// credential, or after its own re-mint succeeded) stops the attempt before any
// connection, and is returned as it is.
//
// THE CONTRACT IS PER ATTEMPT, and no stronger: an attempt that passed this
// check before the refusal was recorded may complete (its dial, its upgrade,
// a probe's request); no attempt starts after the refusal is recorded.
// Nothing here coordinates admission with a concurrent refusal.
func (c *ConnectClient) refusedNow() error {
	if beforeAttempt != nil {
		beforeAttempt()
	}
	if c.source == nil {
		return nil
	}
	return c.source.Err()
}

// attemptDial performs a single dial + Connect upgrade with cred as its pinned
// credential — the handshake certificate comes from it. On a 101 it returns the established connection and status 101; on any
// other HTTP status it closes the connection and returns (nil, status, nil); a
// transport/handshake/cancellation error returns (nil, 0, err).
func (c *ConnectClient) attemptDial(ctx context.Context, shedName string, port uint16, cred clienttoken.Credential) (net.Conn, int, error) {
	if err := c.refusedNow(); err != nil {
		return nil, 0, err
	}
	// The dial carries the pinned credential so this attempt's handshake presents
	// the certificate it captured; cancellation is unaffected (the pinned context
	// derives from ctx), so the watcher below still uses the caller's ctx.
	conn, err := c.dial(clienttoken.WithPinned(ctx, cred))
	if err != nil {
		return nil, 0, err
	}

	// The upgrade write + http.ReadResponse below don't honor ctx on their own,
	// so a server that accepts the connection but never sends 101 would block
	// forever — wedging Tunnel.Stop(). Close the conn if ctx is cancelled during
	// the handshake.
	stopWatch := closeConnsOnCancel(ctx, conn)
	defer stopWatch()

	// Send the HTTP upgrade request (over TLS when c.dial wrapped the conn).
	path := fmt.Sprintf("/api/sheds/%s/connect/%d", shedName, port)
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: shed-tcp\r\n\r\n", path, c.target.Addr)
	if _, err := conn.Write([]byte(req.String())); err != nil {
		conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr // watcher closed conn on cancel; report cancellation, not a write error
		}
		return nil, 0, fmt.Errorf("send upgrade request: %w", err)
	}

	// Read the response.
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr // watcher closed conn on cancel; report cancellation, not a read error
		}
		return nil, 0, fmt.Errorf("read upgrade response: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		if resp.Body != nil {
			resp.Body.Close()
		}
		conn.Close()
		return nil, resp.StatusCode, nil
	}

	// Stop the cancel-watcher before handing the conn back so it can't close the
	// conn we return; if ctx was cancelled mid-handshake, fail instead of
	// returning a conn the watcher may already have closed.
	stopWatch()
	if ctx.Err() != nil {
		conn.Close()
		return nil, 0, ctx.Err()
	}

	return &vmutil.BufferedConn{Conn: conn, Reader: reader}, http.StatusSwitchingProtocols, nil
}

// Probe verifies the tunnel can authenticate to the Connect API without
// contacting any guest, so a broken tunnel fails loudly at startup instead of
// resetting every connection. It issues a plain GET to the real Connect route
// with port 0: the auth middleware runs first, then handleConnect rejects
// port 0 with 400 INVALID_PORT *before* dialing the guest. So:
//
//   - 400 → authenticated and the Connect route is reachable (regardless of
//     whether any guest port is listening yet)
//   - 401 → the credential is missing/invalid/expired
//   - 403 → the credential is not accepted on the Connect route (e.g. an
//     older shed-server)
//   - anything else / a transport or TLS-pin error → also a failure
//
// The caller bounds the probe with ctx's deadline (there is no internal
// timeout), so a stalled server can't wedge startup.
//
// Like Dial, the probe recovers REACTIVELY from an auth-shaped failure: it
// re-mints once and probes again. Without that it was the one credential path
// with only a proactive refresh, so a certificate the server had already
// stopped accepting — de-authorized or revoked —
// failed startup with a "re-run the command" message describing work the client
// was perfectly able to do itself.
func (c *ConnectClient) Probe(ctx context.Context, shedName string) error {
	cred, sentGen, err := c.capture()
	if err != nil {
		return err
	}
	res := c.attemptProbe(ctx, shedName, cred)
	if clienttoken.IsAuthFailure(res.status, res.reqErr) && c.source != nil && c.source.Refreshable() {
		_, rerr := c.source.Reject(sentGen)
		if clienttoken.IsRefusal(rerr) {
			return rerr
		}
		if rerr != nil {
			return fmt.Errorf("connect probe: shed-server rejected the tunnel credential and the re-mint failed: %w", rerr)
		}
		// The retry passes the same check as the first probe (capture).
		if cred, sentGen, err = c.capture(); err != nil {
			return err
		}
		res = c.attemptProbe(ctx, shedName, cred)
		if rerr := c.rejectRetried(res.status, res.reqErr, sentGen); rerr != nil {
			return rerr
		}
	}
	if res.reqErr != nil {
		// An mtls server's refusal arrives as a TLS alert, not a status — name it
		// as the credential problem it is rather than a generic transport error,
		// so the operator is not sent hunting for a network fault.
		if clienttoken.IsAuthFailure(0, res.reqErr) {
			return fmt.Errorf("connect probe: shed-server rejected the tunnel client certificate: %w", res.reqErr)
		}
		return fmt.Errorf("connect probe to %s: %w", c.target.Addr, res.reqErr)
	}
	return res.verdict
}

// probeResult is one probe attempt's outcome, split so Probe can classify an
// auth-shaped failure (which needs the raw status and the raw transport error)
// separately from the message it finally reports.
type probeResult struct {
	// status is the HTTP status, or 0 when the request produced no response.
	status int
	// reqErr is the RAW transport error, unwrapped, so IsAuthFailure sees the
	// TLS alert exactly as crypto/tls produced it. nil on a completed response.
	reqErr error
	// verdict is this attempt's answer: nil means authenticated and the Connect
	// route is reachable. Meaningful only when reqErr is nil.
	verdict error
}

// attemptProbe issues one probe with cred as its pinned credential.
//
// It builds its own transport per attempt, which is how the retry gets a fresh
// TLS handshake: a pooled connection still carries the handshake identity the
// server just rejected, so reusing one would replay the rejected certificate.
// (The control plane achieves the same thing with CloseIdleConnections on its
// long-lived shared transport; the probe is one-shot, so a fresh transport is
// simpler and equivalent.)
func (c *ConnectClient) attemptProbe(ctx context.Context, shedName string, cred clienttoken.Credential) probeResult {
	if err := c.refusedNow(); err != nil {
		// The verdict, not reqErr: a refusal is returned as it is, never wrapped
		// as a transport failure, and it is no auth failure to retry on.
		return probeResult{verdict: err}
	}
	scheme := "http"
	if c.target.TLSPin != "" {
		scheme = "https"
	}
	// nil ⇒ DefaultTransport (plain HTTP). The client-cert source is always
	// passed, so the probe authenticates identically to a real dial.
	transport := servertls.PinnedTransport(c.target.TLSPin, c.clientCertificate)
	if c.mustPresent() {
		transport = servertls.PinnedMTLSTransport(c.target.TLSPin, c.clientCertificate)
	}
	reqURL := fmt.Sprintf("%s://%s/api/sheds/%s/connect/0", scheme, c.target.Addr, url.PathEscape(shedName))
	req, err := http.NewRequestWithContext(clienttoken.WithPinned(ctx, cred), http.MethodGet, reqURL, nil)
	if err != nil {
		return probeResult{verdict: fmt.Errorf("build connect probe request: %w", err)}
	}

	// No redirect is followed (servertls.RefuseRedirects): a 3xx is an
	// unexpected status below.
	client := &http.Client{Transport: transport, CheckRedirect: servertls.RefuseRedirects}
	if transport != nil {
		// One-shot probe: close our own pinned transport's idle keep-alive conn so
		// it doesn't linger for the (long-lived) daemon worker's lifetime. Guarded
		// so we never touch the shared DefaultTransport used by the plain path.
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{reqErr: err}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusBadRequest:
		// The only 400 handleConnect returns on this route is INVALID_PORT (for
		// port 0), emitted *after* auth passes. Confirm the shed error code so a
		// generic 400 from a proxy, wrong service, or TLS-terminating middlebox
		// doesn't false-pass as "authenticated" (see internal/api/connect.go).
		var apiErr config.APIError
		if json.NewDecoder(resp.Body).Decode(&apiErr) == nil && apiErr.Error.Code == "INVALID_PORT" {
			return probeResult{status: resp.StatusCode} // authenticated, Connect route reachable
		}
		return probeResult{status: resp.StatusCode, verdict: fmt.Errorf(
			"connect probe: unexpected 400 from %s — not the shed Connect API (INVALID_PORT); check the endpoint", c.target.Addr)}
	case http.StatusUnauthorized:
		return probeResult{status: resp.StatusCode, verdict: fmt.Errorf(
			"connect probe: shed-server rejected the tunnel credential (401); it may be missing or expired")}
	case http.StatusForbidden:
		return probeResult{status: resp.StatusCode, verdict: fmt.Errorf(
			"connect probe: the tunnel credential is not accepted on the Connect route (403); the shed-server may be too old — upgrade it")}
	default:
		return probeResult{status: resp.StatusCode, verdict: fmt.Errorf(
			"connect probe: unexpected HTTP %d from the Connect route", resp.StatusCode)}
	}
}

// dial opens the transport to the Connect API: a raw TCP conn (byte-identical
// to the legacy path), or — when the target is pinned — a TLS conn whose server
// cert is verified against the pin. A raw net.Dialer is used rather than
// http.Client because the tunnel is long-lived and must not inherit request
// timeouts.
func (c *ConnectClient) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.target.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to shed-server at %s: %w", c.target.Addr, err)
	}
	if c.target.TLSPin == "" {
		return conn, nil // plain TCP — unchanged
	}
	cfg := servertls.PinnedClientConfig(c.target.TLSPin, c.clientCertificate)
	if c.mustPresent() {
		// The upgrade request is written only on a connection in which the
		// certificate took part (plan 047 U1).
		host, _, herr := net.SplitHostPort(c.target.Addr)
		if herr != nil {
			host = c.target.Addr
		}
		tlsConn, err := servertls.MTLSHandshake(ctx, conn, cfg, host)
		if err != nil {
			return nil, fmt.Errorf("tls handshake with %s: %w", c.target.Addr, err)
		}
		return tlsConn, nil
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("tls handshake with %s: %w", c.target.Addr, err)
	}
	return tlsConn, nil
}

// mustPresent reports whether this client's attempts must present a client
// certificate: it has a source, and not an open entry's.
func (c *ConnectClient) mustPresent() bool {
	return c.source != nil && !c.source.IsOpen()
}
