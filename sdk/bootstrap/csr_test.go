package bootstrap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/sdk"
)

// TestNewClientKeyPairProducesAServerAcceptableCSR asserts the exact shape
// internal/servertls.validateClientCSR demands: standard base64, one
// well-formed CertificationRequest with no trailing bytes, a valid
// self-signature, an ECDSA P-256 key, and ECDSA-SHA256.
func TestNewClientKeyPairProducesAServerAcceptableCSR(t *testing.T) {
	kp, err := newClientKeyPair()
	if err != nil {
		t.Fatalf("newClientKeyPair: %v", err)
	}

	// (a) STANDARD base64, strict — the server decodes with
	// base64.StdEncoding.Strict() and rejects the URL-safe alphabet outright.
	der, err := base64.StdEncoding.Strict().DecodeString(kp.csrB64)
	if err != nil {
		t.Fatalf("csr is not strict standard base64: %v", err)
	}
	if strings.ContainsAny(kp.csrB64, "-_") {
		t.Error("csr uses the URL-safe base64 alphabet; the server rejects it")
	}

	// (b) exactly one DER element, nothing trailing.
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	// (c) proof of possession.
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("CSR self-signature does not verify: %v", err)
	}
	// (d) key type.
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("CSR public key is %T, want *ecdsa.PublicKey", csr.PublicKey)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("CSR curve = %v, want P-256", pub.Curve.Params().Name)
	}
	// (e) signature algorithm allowlist.
	if csr.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("CSR signature algorithm = %v, want ECDSAWithSHA256", csr.SignatureAlgorithm)
	}

	// The key PEM must be the private half of that same public key, in the SEC 1
	// form tls.X509KeyPair accepts.
	block, rest := pem.Decode(kp.keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("key PEM is not a single EC PRIVATE KEY block: %q", kp.keyPEM)
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse key PEM: %v", err)
	}
	if !key.PublicKey.Equal(pub) {
		t.Error("the key PEM does not match the CSR's public key")
	}
}

// TestNewClientKeyPairIsFreshEachTime: enrollment must never reuse a key.
func TestNewClientKeyPairIsFreshEachTime(t *testing.T) {
	a, err := newClientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newClientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if a.csrB64 == b.csrB64 {
		t.Error("two enrollments produced the same CSR")
	}
	if a.key.Equal(b.key) {
		t.Error("two enrollments produced the same private key")
	}
}

// issueFor signs a certificate for pub, standing in for the server's CA.
func issueFor(t *testing.T, pub any) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "SHA256:whatever"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestMatchesIssuedCert: the returned certificate must certify the key we
// generated. A mismatch here would otherwise surface much later as an opaque
// "bad certificate" from a server that looks broken.
func TestMatchesIssuedCert(t *testing.T) {
	kp, err := newClientKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("matching pair accepted", func(t *testing.T) {
		if err := kp.matchesIssuedCert(issueFor(t, kp.key.Public())); err != nil {
			t.Errorf("a certificate for our own key must be accepted: %v", err)
		}
	})
	t.Run("certificate for someone else's key rejected", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := kp.matchesIssuedCert(issueFor(t, other.Public())); !errors.Is(err, errCertKeyMismatch) {
			t.Errorf("err = %v, want errCertKeyMismatch", err)
		}
	})
	t.Run("non-PEM rejected", func(t *testing.T) {
		if err := kp.matchesIssuedCert([]byte("not a pem")); !errors.Is(err, errNoCertificatePEM) {
			t.Errorf("err = %v, want errNoCertificatePEM", err)
		}
	})
	t.Run("empty rejected", func(t *testing.T) {
		if err := kp.matchesIssuedCert(nil); !errors.Is(err, errNoCertificatePEM) {
			t.Errorf("err = %v, want errNoCertificatePEM", err)
		}
	})
}

// fakeSSH puts an `ssh` on PATH that prints stdout, as a server's _bootstrap
// channel would, so a test drives RunCredential through the real exchange
// body (run, decodeBundle) without a server.
func fakeSSH(t *testing.T, stdout string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.json")
	if strings.ContainsRune(out, '\'') {
		t.Skipf("temp dir %q cannot be single-quoted", out)
	}
	if err := os.WriteFile(out, []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\ncat '"+out+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestUnusableIssuanceIsTyped: every way an mtls bundle can carry no usable
// client_cert (missing, empty, only whitespace, not PEM, DER that does not
// parse, a certificate for another key) reaches RunCredential's caller as an
// *UnusableCertificateError a caller can recognize, with the text it always
// had, unwrapping to the same error as before. A caller that holds a user to
// its certificates relies on it to refuse the issuance rather than retry it.
func TestUnusableIssuanceIsTyped(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const shape = `"auth_mode":"mtls","https_port":8443,"tls_cert_fingerprint":"sha256:a","scope":"control"`
	bundle := func(cert string) string {
		b, err := json.Marshal(cert)
		if err != nil {
			t.Fatal(err)
		}
		return "{" + shape + `,"client_cert":` + string(b) + "}"
	}
	cases := []struct {
		name   string
		stdout string
		text   string
		is     error // the error it unwraps to, when there is a sentinel
	}{
		{"client_cert is missing", "{" + shape + "}", errNoClientCertificate.Error(), errNoClientCertificate},
		{"client_cert is empty", bundle(""), errNoClientCertificate.Error(), errNoClientCertificate},
		{"client_cert is only whitespace", bundle(" \n\t "), errNoClientCertificate.Error(), errNoClientCertificate},
		{"not PEM", bundle("not a pem"), errNoCertificatePEM.Error(), errNoCertificatePEM},
		{"DER that does not parse", bundle(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01}}))),
			"sdk/bootstrap: parse issued certificate: ", nil},
		{"another key's certificate", bundle(string(issueFor(t, other.Public()))), errCertKeyMismatch.Error(), errCertKeyMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeSSH(t, tc.stdout)
			_, err := RunCredential(context.Background(), Params{
				Host: "127.0.0.1", Port: 2222, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
				Scope: "control", ClientKind: "cli",
			})
			var unusable *UnusableCertificateError
			if !errors.As(err, &unusable) {
				t.Fatalf("err = %#v, want an *UnusableCertificateError", err)
			}
			if !strings.HasPrefix(err.Error(), tc.text) {
				t.Errorf("text = %q, want it to start %q (unchanged)", err, tc.text)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("err = %v does not unwrap to %v", err, tc.is)
			}
		})
	}
}

// TestValidateCSRArg: the CSR rides in ONE argv element that the server splits
// on the first "=" and then base64-decodes. Whitespace would split it into two
// request arguments (the second read as a client kind); a NUL would truncate it
// at exec. Neither can occur in standard base64, so anything outside that
// alphabet must be refused before reaching exec.
func TestValidateCSRArg(t *testing.T) {
	valid, err := newClientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		csr     string
		wantErr bool
	}{
		{"empty (no CSR requested)", "", false},
		{"a real generated CSR", valid.csrB64, false},
		{"padding is allowed", "QUJD==", false},
		{"space splits the argv element", "QUJ D", true},
		{"tab", "QUJ\tD", true},
		{"newline", "QUJ\nD", true},
		{"carriage return", "QUJ\rD", true},
		{"NUL truncates at exec", "QUJ\x00D", true},
		{"URL-safe alphabet is not what the server decodes", "QU-_", true},
		{"a leading dash would look like an ssh option", "-oProxyCommand=x", true},
		{"shell metacharacters", "QUJ;rm -rf /", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCSRArg(tt.csr)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateCSRArg(%q) err = %v, wantErr %v", tt.csr, err, tt.wantErr)
			}
			// Whatever the verdict, the value itself must not be echoed back.
			if err != nil && strings.Contains(err.Error(), tt.csr) {
				t.Errorf("the error echoed the csr value: %v", err)
			}
		})
	}
}

// TestValidateRejectsBadCSRThroughParams proves the CSR check is on the same
// path as every other argv element — i.e. Run/RunCredential cannot bypass it.
func TestValidateRejectsBadCSRThroughParams(t *testing.T) {
	p := Params{Host: "h", Port: 22, KnownHostsPath: "/kh", Scope: "control", CSRBase64: "bad value"}
	if err := validate(p); err == nil {
		t.Error("validate must reject a CSR that is not a single base64 token")
	}
}

// TestSSHArgsCarryCSR pins the request line the server parses:
// "<scope> [<kind>] [csr=<base64>]", with the CSR order-independent after the
// scope and absent entirely when none was generated.
func TestSSHArgsCarryCSR(t *testing.T) {
	base := Params{Host: "h", Port: 2222, KnownHostsPath: "/kh", Scope: "control"}

	t.Run("no csr", func(t *testing.T) {
		args := sshArgs(base)
		for _, a := range args {
			if strings.HasPrefix(a, "csr=") {
				t.Errorf("csr argument present when none was requested: %v", args)
			}
		}
	})

	t.Run("with kind and csr", func(t *testing.T) {
		p := base
		p.ClientKind = "cli"
		p.CSRBase64 = "QUJD"
		args := sshArgs(p)
		// Positional contract: host, then scope, then kind, then csr.
		i := slices.Index(args, "h")
		if i < 0 || len(args) != i+4 {
			t.Fatalf("unexpected tail shape: %v", args)
		}
		if got := args[i+1 : i+4]; !slices.Equal(got, []string{"control", "cli", "csr=QUJD"}) {
			t.Errorf("request line = %v, want [control cli csr=QUJD]", got)
		}
	})

	t.Run("csr without a kind is a valid line", func(t *testing.T) {
		p := base
		p.CSRBase64 = "QUJD"
		args := sshArgs(p)
		i := slices.Index(args, "h")
		if got := args[i+1:]; !slices.Equal(got, []string{"control", "csr=QUJD"}) {
			t.Errorf("request line = %v, want [control csr=QUJD]", got)
		}
	})

	t.Run("the csr is one argv element", func(t *testing.T) {
		kp, err := newClientKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		p := base
		p.CSRBase64 = kp.csrB64
		count := 0
		for _, a := range sshArgs(p) {
			if strings.HasPrefix(a, "csr=") {
				count++
				if strings.ContainsAny(a, " \t\r\n\x00") {
					t.Error("the csr argv element contains whitespace; the server would parse it as two arguments")
				}
			}
		}
		if count != 1 {
			t.Errorf("csr appears %d times, want exactly 1 (the server rejects duplicates)", count)
		}
	})
}

// TestDecodeBundleModes is the decoding table of plan 047 (U4): only an mtls
// bundle with a certificate, an https port and a pin, and no token or token
// id, is used. Every other mode (absent, empty, token, secure, open, an
// unknown one, the wrong case) is a *BundleModeError, decided before the
// credential's shape is looked at, so a bundle in such a mode gets the
// version-mismatch words whatever it carries (sol 7: never the shape's
// "empty token" or "no client certificate"). An mtls bundle with a token or a
// token id beside the certificate (a mixed bundle) is refused the same way.
func TestDecodeBundleModes(t *testing.T) {
	const cert = `"client_cert":"-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"`
	const rest = `"https_port":8443,"tls_cert_fingerprint":"sha256:a","scope":"control","cert_serial":"1a","expires_at":"2030-01-02T03:04:05Z"`
	mtls := `{"auth_mode":"mtls",` + cert + `,` + rest + `}`
	legacy := `{"http_port":8080,"https_port":8443,"tls_cert_fingerprint":"sha256:a","token":"t","scope":"control","token_id":"i","expires_at":"2030-01-02T03:04:05Z"}`

	type want struct {
		mode         string // the BundleModeError's Mode; "-" for none expected
		carriesToken bool
		shown        string // what its text names
	}
	refused := func(mode, shown string) want { return want{mode: mode, shown: shown} }
	mixed := want{mode: "mtls", carriesToken: true, shown: `auth_mode "mtls" with a bearer token`}
	tests := []struct {
		name string
		json string
		want want
	}{
		{"absent, a 0.9.x token bundle", legacy, refused("", "no auth_mode")},
		{"absent, no token", `{` + rest + `}`, refused("", "no auth_mode")},
		{"absent, with a certificate", `{` + cert + `,` + rest + `}`, refused("", "no auth_mode")},
		{"empty", `{"auth_mode":"",` + rest + `}`, refused("", "no auth_mode")},
		{"token, with a token", `{"auth_mode":"token","token":"t",` + rest + `}`, refused("token", `auth_mode "token"`)},
		{"token, no token", `{"auth_mode":"token",` + rest + `}`, refused("token", `auth_mode "token"`)},
		{"token, with a certificate", `{"auth_mode":"token","token":"t",` + cert + `,` + rest + `}`, refused("token", `auth_mode "token"`)},
		{"secure, with a token", `{"auth_mode":"secure","token":"t",` + rest + `}`, refused("secure", `auth_mode "secure"`)},
		{"secure, no token", `{"auth_mode":"secure",` + rest + `}`, refused("secure", `auth_mode "secure"`)},
		{"open", `{"auth_mode":"open",` + rest + `}`, refused("open", `auth_mode "open"`)},
		{"open, no port", `{"auth_mode":"open","scope":"control"}`, refused("open", `auth_mode "open"`)},
		{"unknown", `{"auth_mode":"quantum",` + cert + `,` + rest + `}`, refused("quantum", `auth_mode "quantum"`)},
		{"the wrong case", `{"auth_mode":"MTLS",` + cert + `,` + rest + `}`, refused("MTLS", `auth_mode "MTLS"`)},
		{"mtls with a token", `{"auth_mode":"mtls","token":"t",` + cert + `,` + rest + `}`, mixed},
		{"mtls with a token id", `{"auth_mode":"mtls","token_id":"i",` + cert + `,` + rest + `}`, mixed},
		{"mtls with a token and a token id", `{"auth_mode":"mtls","token":"t","token_id":"i",` + cert + `,` + rest + `}`, mixed},
		{"mtls with a whitespace token", `{"auth_mode":"mtls","token":" ",` + cert + `,` + rest + `}`, mixed},
		{"mtls with a token and no certificate", `{"auth_mode":"mtls","token":"t",` + rest + `}`, mixed},
		// The mode is read before any field is decoded into its type: fields
		// that do not fit an mtls bundle do not hide the refusal.
		{"token, a certificate that is not a string", `{"auth_mode":"token","client_cert":123}`, refused("token", `auth_mode "token"`)},
		{"token, a port that is not a number", `{"auth_mode":"token","token":"t","https_port":"8443"}`, refused("token", `auth_mode "token"`)},
		{"absent, a port that is not a number", `{"https_port":"8443","token":"t"}`, refused("", "no auth_mode")},
		{"null", `{"auth_mode":null,` + rest + `}`, refused("", "no auth_mode")},
		{"not a string", `{"auth_mode":5,` + rest + `}`, refused("5", `auth_mode "5"`)},
		{"a long value that is not a string", `{"auth_mode":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],` + rest + `}`,
			refused(`["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...`, `auth_mode "[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa..."`)},
		// Names are matched without regard to case, as the typed decode does.
		{"an upper-case key, token", `{"AUTH_MODE":"token","client_cert":123}`, refused("token", `auth_mode "token"`)},
		{"an upper-case key, mtls (control)", `{"AUTH_MODE":"mtls",` + cert + `,` + rest + `}`, want{mode: "-"}},
		{"mtls with a token that is not a string", `{"auth_mode":"mtls","token":7,` + cert + `,` + rest + `}`, mixed},
		{"mtls with an upper-case token key", `{"auth_mode":"mtls","TOKEN":"t",` + cert + `,` + rest + `}`, mixed},
		{"mtls (control)", mtls, want{mode: "-"}},
		{"mtls with an empty token and token id (control)", `{"auth_mode":"mtls","token":"","token_id":"",` + cert + `,` + rest + `}`, want{mode: "-"}},
		{"mtls with a null token and token id (control)", `{"auth_mode":"mtls","token":null,"token_id":null,` + cert + `,` + rest + `}`, want{mode: "-"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := decodeBundle([]byte(tt.json), "control")
			if tt.want.mode == "-" {
				if err != nil {
					t.Fatalf("decodeBundle: %v", err)
				}
				if b.AuthMode != sdk.AuthModeMTLS || b.ClientCert == "" || b.HTTPSPort != 8443 || b.CertSerial != "1a" {
					t.Errorf("bundle = %+v", b)
				}
				return
			}
			var bm *BundleModeError
			if !errors.As(err, &bm) {
				t.Fatalf("err = %v (%T), want a *BundleModeError", err, err)
			}
			if bm.Mode != tt.want.mode || bm.CarriesToken != tt.want.carriesToken {
				t.Errorf("refusal = %+v, want mode %q, carries a token %v", bm, tt.want.mode, tt.want.carriesToken)
			}
			wantText := "the server answered the bootstrap with a credential this client does not use (" + tt.want.shown +
				"): the server and client versions do not match; this client enrols client certificates only " +
				"(auth.mode: mtls, shed-server 0.10.0 or later)"
			if err.Error() != wantText {
				t.Errorf("text = %q,\nwant %q", err, wantText)
			}
			if b != (sdk.Bundle{}) {
				t.Errorf("a refused bundle came back: %+v", b)
			}
		})
	}
}

// TestDecodeBundleRefusesAFieldNamedTwice: a bundle that names a field twice,
// in any case (the typed decode would keep whichever came last), is refused as
// malformed before its mode or token is read, and the refusal shows no name
// or value. Negative control: the same bundles with the first of the two
// names removed are decided on what they then say.
func TestDecodeBundleRefusesAFieldNamedTwice(t *testing.T) {
	const rest = `"client_cert":"x","https_port":8443,"tls_cert_fingerprint":"sha256:a","scope":"control"`
	for _, tc := range []struct {
		name, first, second string
		thenMode            string // the BundleModeError's Mode without the first name; "-" decodes
	}{
		{"a token in another case hidden by an empty one", `"TOKEN":"secret-tok",`, `"auth_mode":"mtls","token":"",`, "-"},
		{"a token id in another case hidden by an empty one", `"Token_Id":"secret-id",`, `"auth_mode":"mtls","token_id":"",`, "-"},
		{"the same token twice", `"token":"secret-tok",`, `"auth_mode":"mtls","token":"",`, "-"},
		{"a mode in another case", `"Auth_Mode":"token",`, `"auth_mode":"mtls",`, "-"},
		{"the same mode twice", `"auth_mode":"token",`, `"auth_mode":"mtls",`, "-"},
		{"mtls hidden by a token mode", `"auth_mode":"mtls",`, `"AUTH_MODE":"token",`, "token"},
		{"a Kelvin sign", "\"to\u212aen\":\"secret-tok\",", `"auth_mode":"mtls","token":"",`, "-"},
		{"a mismatched type after the mode", `"auth_mode":"mtls",`, `"Auth_Mode":"token","cert_serial":5,`, "token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeBundle([]byte(`{`+tc.first+tc.second+rest+`}`), "control")
			if !errors.Is(err, errFieldTwice) {
				t.Fatalf("err = %v, want errFieldTwice", err)
			}
			var bm *BundleModeError
			if errors.As(err, &bm) || strings.Contains(err.Error(), "secret") || strings.Contains(strings.ToLower(err.Error()), "token") {
				t.Errorf("err = %q: a mode refusal, or it shows a name or value", err)
			}
			_, err = decodeBundle([]byte(`{`+tc.second+rest+`}`), "control")
			if tc.thenMode == "-" {
				if err != nil {
					t.Fatalf("without the first name: %v (control)", err)
				}
				return
			}
			if !errors.As(err, &bm) || bm.Mode != tc.thenMode {
				t.Fatalf("without the first name: %v, want the mode refusal %q (control)", err, tc.thenMode)
			}
		})
	}
}

// TestDecodeBundleShape: an mtls bundle must carry a certificate, an https
// port from 1 to 65535 and a pin, and echo the requested scope (when it echoes one).
// Negative control: the valid bundle decodes.
func TestDecodeBundleShape(t *testing.T) {
	tests := []struct {
		name, json, wantErr string
	}{
		{"valid (control)", `{"auth_mode":"mtls","https_port":8443,"tls_cert_fingerprint":"sha256:a","client_cert":"x","scope":"control"}`, ""},
		{"no certificate", `{"auth_mode":"mtls","https_port":8443,"tls_cert_fingerprint":"sha256:a","scope":"control"}`, "no client certificate"},
		{"no https port", `{"auth_mode":"mtls","client_cert":"x","tls_cert_fingerprint":"sha256:a","scope":"control"}`, "no HTTPS port"},
		{"a negative https port", `{"auth_mode":"mtls","https_port":-1,"client_cert":"x","tls_cert_fingerprint":"sha256:a","scope":"control"}`, "no HTTPS port"},
		{"an http port and no https port", `{"auth_mode":"mtls","http_port":8080,"client_cert":"x","tls_cert_fingerprint":"sha256:a","scope":"control"}`, "no HTTPS port"},
		{"an https port above 65535", `{"auth_mode":"mtls","https_port":65536,"client_cert":"x","tls_cert_fingerprint":"sha256:a","scope":"control"}`, "HTTPS port out of range (65536)"},
		{"https port 65535 (control)", `{"auth_mode":"mtls","https_port":65535,"client_cert":"x","tls_cert_fingerprint":"sha256:a","scope":"control"}`, ""},
		{"mtls, a certificate that is not a string", `{"auth_mode":"mtls","https_port":8443,"client_cert":123,"tls_cert_fingerprint":"sha256:a","scope":"control"}`, "no valid bootstrap bundle"},
		{"no pin", `{"auth_mode":"mtls","https_port":8443,"client_cert":"x","scope":"control"}`, "without a TLS fingerprint"},
		{"another scope", `{"auth_mode":"mtls","https_port":8443,"tls_cert_fingerprint":"sha256:a","client_cert":"x","scope":"credentials"}`, "scope mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeBundle([]byte(tt.json), "control")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("decodeBundle: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
