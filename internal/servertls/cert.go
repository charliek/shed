// Package servertls generates and persists the self-signed TLS certificate the
// shed server presents on its HTTPS listener. Clients pin the certificate by
// the SHA-256 fingerprint of its DER encoding at `shed server add` — the same
// trust model as the SSH host key, with no CA, ACME, or domain required.
package servertls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/charliek/shed/internal/gatepath"
)

// certValidity is the lifetime of a generated certificate. The cert is pinned
// by fingerprint rather than chained to a CA, so a long life simply avoids
// forced churn; operators rotate deliberately (delete the files / change
// tls_names) and re-pin with `shed server update --fingerprint`.
const certValidity = 10 * 365 * 24 * time.Hour

// alwaysDNS / alwaysIP are SANs every generated cert carries so a same-host
// `shed server add` or curl over loopback works even when tls_names is empty.
var (
	alwaysDNS = []string{"localhost"}
	alwaysIP  = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
)

// LoadOrGenerate returns the TLS certificate at certPath/keyPath, generating
// and persisting a fresh self-signed one when the files are absent or their
// SANs no longer cover names (plus the loopback defaults). It returns the
// parsed certificate and the leaf DER bytes for Fingerprint.
//
// A cert whose SANs already cover names is reused as-is, so its pinned
// fingerprint is stable across restarts. Changing tls_names regenerates the
// cert (new fingerprint) so an added name takes effect — clients must re-pin.
func LoadOrGenerate(certPath, keyPath string, names []string) (tls.Certificate, []byte, error) {
	dnsNames, ips := splitSANs(names)
	if cert, der, ok := loadIfCovers(certPath, keyPath, dnsNames, ips); ok {
		return cert, der, nil
	}
	return generate(certPath, keyPath, dnsNames, ips)
}

// Fingerprint returns the pin string clients compare against: "sha256:" plus
// the hex-encoded SHA-256 of the certificate's DER encoding.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ClientCertSource supplies the client certificate a client presents to an
// mtls-mode server. It returns nil when the client currently holds no
// certificate (token mode, an open server, or a not-yet-enrolled client).
//
// It is called by the TLS stack on EVERY handshake, from whichever goroutine is
// dialing, so implementations must be safe for concurrent use. That per-
// handshake call is the whole point: see PinnedClientConfig.
//
// ctx is the HANDSHAKE's context. For an http.Transport dial that is the
// context of the request which triggered the dial, and for a raw tls.Client it
// is whatever the caller passed to HandshakeContext — either way it lets a
// caller pin the exact credential this attempt should transmit, instead of the
// source re-reading a live value that a concurrent refresh may already have
// replaced (see clienttoken.WithPinned). A source that does not care may ignore
// it entirely.
type ClientCertSource func(ctx context.Context) *tls.Certificate

// PinnedClientConfig returns a tls.Config that verifies the server's
// self-signed cert by the pinned fingerprint ("sha256:<hex>") instead of a CA
// chain — the shared trust primitive for every in-repo client (the CLI control
// plane and the Connect tunnel). InsecureSkipVerify disables the default
// chain/hostname check because the self-signed cert is its own anchor;
// VerifyPeerCertificate re-imposes trust by comparing the pin, so a mismatched
// (or absent) cert fails the handshake.
//
// certs supplies the client certificate presented to an mtls-mode server; pass
// nil for a client that will never present one.
//
// GetClientCertificate is installed UNCONDITIONALLY — even when certs is nil,
// and even when the client currently holds no certificate. That is the single
// design decision this whole client-side mtls path rests on:
//
//   - The TLS stack consults the callback on every handshake, so a re-minted
//     certificate is picked up with no transport rebuild. Certificates are
//     short-lived (auth.token_ttl), so rotation is routine, not exceptional.
//   - A server that flips between token and mtls mode therefore needs no new
//     transport either. The client's *http.Transport (and its connection pool,
//     and every http.Client sharing it) is built once, at construction, from
//     config that may already be out of date — and stays correct.
//   - When there is nothing to present the callback returns an EMPTY
//     tls.Certificate rather than an error. An error aborts the handshake
//     client-side; an empty certificate lets the exchange reach the server so it
//     can answer with its own certificate_required alert, which is exactly the
//     signal the reactive re-enrollment path classifies (see
//     internal/clienttoken.IsAuthFailure). Failing client-side would turn a
//     recoverable "I need to enroll" into an opaque dial error.
func PinnedClientConfig(fingerprint string, certs ClientCertSource) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // not insecure: VerifyPeerCertificate pins the cert
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("server presented no TLS certificate")
			}
			if got := Fingerprint(rawCerts[0]); got != fingerprint {
				return fmt.Errorf("TLS cert fingerprint mismatch: server presented %s, pinned %s", got, fingerprint)
			}
			return nil
		},
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if certs != nil {
				if cert := certs(handshakeContext(cri)); cert != nil {
					return cert, nil
				}
			}
			return &tls.Certificate{}, nil
		},
	}
}

// handshakeContext returns the context crypto/tls is running this handshake
// under, never nil. A hand-constructed CertificateRequestInfo (a test, or a TLS
// stack that does not populate it) carries no context, and a source that reads
// a pinned value from it simply finds none and falls back.
func handshakeContext(cri *tls.CertificateRequestInfo) context.Context {
	if cri != nil {
		if ctx := cri.Context(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

// PinnedTransport returns an *http.Transport (as http.RoundTripper) whose TLS
// config pins the server's self-signed cert by fingerprint, or a genuinely-nil
// http.RoundTripper when fingerprint is empty (so an http.Client falls back to
// DefaultTransport for the plain-HTTP path). It is the shared constructor for
// pinned HTTP clients — the CLI control plane and the Connect tunnel/probe — so
// they all verify identically. The nil return is untyped on purpose: returning
// a typed (*http.Transport)(nil) would make a non-nil http.RoundTripper wrapping
// a nil pointer, which http.Client would use instead of DefaultTransport.
//
// certs wires client-certificate authentication (see PinnedClientConfig); nil
// for a client that will never present one. An empty fingerprint still returns
// a nil RoundTripper even when certs is non-nil: without a pin there is no
// https endpoint to authenticate to, and mtls is only ever served over the
// pinned TLS listener. Presenting a certificate on an unpinned connection would
// be sending a credential to an unverified peer.
func PinnedTransport(fingerprint string, certs ClientCertSource) http.RoundTripper {
	if fingerprint == "" {
		return nil
	}
	return &http.Transport{TLSClientConfig: PinnedClientConfig(fingerprint, certs)}
}

// RefuseRedirects is the CheckRedirect of every HTTP client that talks to a
// shed-server's API (the CLI's API client, the Connect tunnel's probe, the
// roost provider's inventory): it follows no redirect.
//
// shed-server's API answers no request with a redirect, so a 3xx comes from
// something else at that endpoint, and following it would carry the request's
// credential wherever it points: Go keeps an Authorization header across a
// redirect to the same host on another port, and a transport with a TLS
// config still speaks plain http, so a pinned endpoint could hand a bearer
// token on to an unpinned plaintext URL. http.ErrUseLastResponse makes the
// 3xx the answer: the client reports it as the non-success status it is, and
// nothing is sent to its Location.
func RefuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// loadIfCovers loads the persisted cert+key and returns it only when it parses
// and its SANs cover every requested DNS name and IP. Any failure (missing
// files, parse error, stale SANs) returns ok=false so the caller regenerates.
func loadIfCovers(certPath, keyPath string, dnsNames []string, ips []net.IP) (tls.Certificate, []byte, bool) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, nil, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || !covers(leaf, dnsNames, ips) {
		return tls.Certificate{}, nil, false
	}
	return cert, cert.Certificate[0], true
}

// covers reports whether leaf's SANs include every requested DNS name and IP.
func covers(leaf *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	haveDNS := make(map[string]bool, len(leaf.DNSNames))
	for _, d := range leaf.DNSNames {
		haveDNS[d] = true
	}
	for _, d := range dnsNames {
		if !haveDNS[d] {
			return false
		}
	}
	haveIP := make(map[string]bool, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		haveIP[ip.String()] = true
	}
	for _, ip := range ips {
		if !haveIP[ip.String()] {
			return false
		}
	}
	return true
}

// splitSANs merges the loopback defaults with names and classifies each as an
// IP or DNS SAN, deduped. DNS names are sorted and IPs kept in encounter order
// (loopback first) so the generated cert is deterministic for a given input.
func splitSANs(names []string) ([]string, []net.IP) {
	dnsSeen := make(map[string]bool)
	var dns []string
	addDNS := func(d string) {
		if d != "" && !dnsSeen[d] {
			dnsSeen[d] = true
			dns = append(dns, d)
		}
	}
	ipSeen := make(map[string]bool)
	var ips []net.IP
	addIP := func(ip net.IP) {
		if k := ip.String(); !ipSeen[k] {
			ipSeen[k] = true
			ips = append(ips, ip)
		}
	}

	for _, d := range alwaysDNS {
		addDNS(d)
	}
	for _, ip := range alwaysIP {
		addIP(ip)
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			addIP(ip)
		} else {
			addDNS(n)
		}
	}
	sort.Strings(dns)
	return dns, ips
}

// generate creates a self-signed ECDSA P-256 cert with the given SANs, persists
// the cert (0644) and key (0600), and returns the parsed pair + leaf DER.
func generate(certPath, keyPath string, dnsNames []string, ips []net.IP) (tls.Certificate, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("generate key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "shed-server"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("create certificate: %w", err)
	}
	if err := persist(certPath, keyPath, der, priv); err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, der, nil
}

// persist writes the cert and key PEM files, creating the parent directory.
func persist(certPath, keyPath string, der []byte, priv *ecdsa.PrivateKey) error {
	if dir := filepath.Dir(certPath); dir != "" && dir != "." {
		if err := gatepath.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create cert dir: %w", err)
		}
	}
	if err := os.WriteFile(certPath, encodeCertPEM(der), 0644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	keyPEM, err := encodeECKeyPEM(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return nil
}

// encodeCertPEM wraps a DER certificate in a PEM CERTIFICATE block. Shared by
// both the server leaf (above) and the internal CA (ca.go).
func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// encodeECKeyPEM marshals an EC private key to a SEC 1 PEM block.
func encodeECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal EC private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}
