package sdk

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestMTLSBundleDecodes pins the mtls wire shape emitted by
// internal/sshd/bootstrap.go's mintClientCert.
func TestMTLSBundleDecodes(t *testing.T) {
	const wire = `{"auth_mode":"mtls","https_port":8443,"tls_cert_fingerprint":"sha256:abc",` +
		`"client_cert":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",` +
		`"scope":"control","cert_serial":"1a2b3c","expires_at":"2030-01-02T03:04:05Z"}`

	var b Bundle
	if err := json.Unmarshal([]byte(wire), &b); err != nil {
		t.Fatalf("mtls bundle must decode: %v", err)
	}
	if b.AuthMode != AuthModeMTLS {
		t.Errorf("AuthMode = %q, want mtls", b.AuthMode)
	}
	if !strings.Contains(b.ClientCert, "BEGIN CERTIFICATE") {
		t.Errorf("client_cert not decoded: %q", b.ClientCert)
	}
	if b.CertSerial != "1a2b3c" || b.Scope != "control" || b.HTTPSPort != 8443 || b.ExpiresAt.IsZero() {
		t.Errorf("mtls fields lost: %+v", b)
	}
}

// TestBundleStringRedactsTheCertificate: a Bundle reaching a log line through
// %v must not print the certificate body, but must still name its serial.
func TestBundleStringRedactsTheCertificate(t *testing.T) {
	t.Run("bundle", func(t *testing.T) {
		b := Bundle{AuthMode: AuthModeMTLS, ClientCert: "-----BEGIN CERTIFICATE-----SECRETISH", CertSerial: "1a2b", Scope: "control"}
		s := b.String()
		if strings.Contains(s, "SECRETISH") {
			t.Errorf("String() leaked the certificate body: %s", s)
		}
		for _, want := range []string{"1a2b", "control", "mtls"} {
			if !strings.Contains(s, want) {
				t.Errorf("String() should name %q for diagnosis: %s", want, s)
			}
		}
	})
	t.Run("credential wraps the bundle and hides the key", func(t *testing.T) {
		c := Credential{
			Bundle: Bundle{AuthMode: AuthModeMTLS, ClientCert: "CERTBODY"},
			KeyPEM: []byte("-----BEGIN EC PRIVATE KEY-----PRIVATEBITS"),
		}
		s := c.String()
		if strings.Contains(s, "PRIVATEBITS") || strings.Contains(s, "CERTBODY") {
			t.Errorf("Credential.String() leaked key material: %s", s)
		}
	})
}
