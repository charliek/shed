package sdk

import (
	"encoding/json"
	"testing"
)

func TestBundleJSONTagsMatchServer(t *testing.T) {
	// Guards the cross-module contract: the wire tags the server emits
	// (internal/sshd/bootstrap.go's bootstrapBundle) must decode here.
	const serverJSON = `{"auth_mode":"mtls","https_port":443,"tls_cert_fingerprint":"sha256:f",` +
		`"client_cert":"CERT","scope":"credentials","cert_serial":"0a","expires_at":"2030-01-02T03:04:05Z"}`
	var b Bundle
	if err := json.Unmarshal([]byte(serverJSON), &b); err != nil {
		t.Fatal(err)
	}
	if b.AuthMode != AuthModeMTLS || b.HTTPSPort != 443 || b.TLSCertFingerprint != "sha256:f" ||
		b.ClientCert != "CERT" || b.Scope != "credentials" || b.CertSerial != "0a" || b.ExpiresAt.IsZero() {
		t.Errorf("decoded bundle mismatch: %+v", b)
	}
}
