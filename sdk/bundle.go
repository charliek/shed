package sdk

import (
	"encoding/json"
	"fmt"
	"time"
)

// AuthModeMTLS is the one credential shape a bootstrap returns: a client
// certificate the server's internal CA issued for the CSR the client sent. It
// mirrors the server's config.AuthModeMTLS; it is duplicated here because the
// sdk is a separate module and cannot import internal/.
//
// A bundle in any other mode (absent, a shed-server older than 0.10.0's
// "token", anything else) is refused by sdk/bootstrap as a version mismatch.
const AuthModeMTLS = "mtls"

// Bundle is the result of an SSH bootstrap exchange: a freshly issued client
// certificate plus the metadata a client needs to reach the HTTP API. The
// exchange itself lives in the sdk/bootstrap sub-package (it shells out to the
// system ssh client); this type is kept here in the root package as the shared
// wire type both that helper and HTTP clients return.
//
// The json tags MUST stay in sync with the server's bootstrapBundle in
// internal/sshd/bootstrap.go. The server returns a port (not a URL) because it
// can't reliably know its own external hostname: the caller builds the base
// URL from the host it dialed plus HTTPSPort, pinned via TLSCertFingerprint.
//
//	{auth_mode:"mtls", https_port, tls_cert_fingerprint, client_cert,
//	 scope, cert_serial, expires_at}
//
// sdk/bootstrap returns a Bundle only after it has checked that shape: the
// mode is mtls, a certificate, an https port and a pin are present, and no
// bearer token or token id came with it.
type Bundle struct {
	// AuthMode names the credential shape: AuthModeMTLS in every bundle
	// sdk/bootstrap returns.
	AuthMode           string `json:"auth_mode"`
	HTTPPort           int    `json:"http_port,omitempty"`
	HTTPSPort          int    `json:"https_port"`
	TLSCertFingerprint string `json:"tls_cert_fingerprint"`
	// ClientCert is the PEM-encoded leaf the server's internal CA issued for the
	// CSR this client submitted.
	ClientCert string `json:"client_cert,omitempty"`
	Scope      string `json:"scope"`
	// CertSerial is the issued certificate's serial in lower-case hex. Opaque to
	// the client — it exists for logs and revocation bookkeeping.
	CertSerial string    `json:"cert_serial,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// String renders the bundle WITHOUT its certificate, so a stray %v or %+v in
// a log line prints a short, useful line. The certificate is public by nature
// but is elided: it is long, and its serial identifies it.
//
// Bundle deliberately has NO redacting MarshalJSON, unlike Credential: it is
// the wire type, so a marshaler that dropped the certificate would break the
// very exchange it describes. Log the enclosing Credential (which redacts
// through every channel) or Bundle.String().
func (b Bundle) String() string {
	return fmt.Sprintf("sdk.Bundle{auth_mode:%s scope:%s https_port:%d http_port:%d pin:%s client_cert=<redacted> serial=%s expires_at:%s}",
		b.AuthMode, b.Scope, b.HTTPSPort, b.HTTPPort, b.TLSCertFingerprint, b.CertSerial, b.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString renders the bundle redacted under %#v.
//
// String covers %v, %+v, and %s, but %#v asks for the Go-syntax representation
// and bypasses Stringer entirely, printing every field including the
// certificate. A GoStringer is the only way to close that channel — and it is
// the right one to close here, because %#v is a debugging verb whose output is
// never parsed, unlike the JSON encoding this type must keep producing
// verbatim.
func (b Bundle) GoString() string { return b.String() }

// Credential is a bootstrap result paired with the locally-generated private
// key that matches the bundle's client certificate: what a client stores.
//
// The key is generated in-process by sdk/bootstrap and never leaves it except
// to the caller's credential store — the CSR carries only the public half over
// the SSH channel.
type Credential struct {
	Bundle Bundle
	// KeyPEM is the PEM-encoded EC private key matching Bundle.ClientCert.
	//
	// `json:"-"` because this key must never leave the process except into the
	// caller's credential store. Credential is a purely local type — it is
	// never decoded from the server (that is Bundle) and never encoded onto the
	// wire — so excluding the field costs nothing and removes it from every
	// accidental serialization: a debug dump, an error payload, a
	// slog.JSONHandler attribute.
	KeyPEM []byte `json:"-"`
}

// String renders the credential without its secret material.
func (c Credential) String() string {
	return "sdk.Credential{" + c.Bundle.String() + " key=<redacted>}"
}

// GoString renders the credential redacted under %#v.
//
// String already covers %v, %+v, and %s, but %#v asks for the Go-syntax
// representation and bypasses Stringer entirely, printing every field of every
// nested struct — the private key included. A GoStringer is the only way to
// close that channel.
func (c Credential) GoString() string { return c.String() }

// MarshalJSON renders the credential redacted.
//
// String and GoString cover the fmt verbs, but a structured logger
// (slog.JSONHandler) and anything that json-encodes a value reach for
// encoding/json instead.
//
// A redacting marshaler is safe here in a way it would not be on Bundle:
// Credential is never decoded from anything, so there is no round trip to
// break. The metadata is preserved so a log line stays useful — what mode, what
// scope, which certificate, when it expires — and the certificate and the key
// are replaced.
func (c Credential) MarshalJSON() ([]byte, error) {
	const redacted = "<redacted>"
	out := struct {
		AuthMode           string    `json:"auth_mode"`
		Scope              string    `json:"scope"`
		HTTPPort           int       `json:"http_port,omitempty"`
		HTTPSPort          int       `json:"https_port,omitempty"`
		TLSCertFingerprint string    `json:"tls_cert_fingerprint,omitempty"`
		CertSerial         string    `json:"cert_serial,omitempty"`
		ExpiresAt          time.Time `json:"expires_at"`
		ClientCert         string    `json:"client_cert,omitempty"`
		KeyPEM             string    `json:"key,omitempty"`
	}{
		AuthMode:           c.Bundle.AuthMode,
		Scope:              c.Bundle.Scope,
		HTTPPort:           c.Bundle.HTTPPort,
		HTTPSPort:          c.Bundle.HTTPSPort,
		TLSCertFingerprint: c.Bundle.TLSCertFingerprint,
		CertSerial:         c.Bundle.CertSerial,
		ExpiresAt:          c.Bundle.ExpiresAt,
	}
	if c.Bundle.ClientCert != "" {
		out.ClientCert = redacted
	}
	if len(c.KeyPEM) > 0 {
		out.KeyPEM = redacted
	}
	return json.Marshal(out)
}
