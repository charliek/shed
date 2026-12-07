package gatecred

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

// The CA's lifetime (plan 045 G5, P10): three years, and a new one is made
// at start when less than RenewBefore remains.
const (
	CAValidity  = 3 * 365 * 24 * time.Hour
	RenewBefore = 90 * 24 * time.Hour
	// caBackdate covers a guest clock a little behind the host's.
	caBackdate = time.Hour
)

// errCA is every CA failure's error: it never carries key material.
var errCA = errors.New("the shed's gate CA could not be made")

// caMaterial is a shed's CA: its certificate and key, PEM.
type caMaterial struct {
	cert     string
	key      Secret
	notAfter time.Time
}

// newCA makes a CA for one shed (plan 045 G5, P10): ECDSA P-256, a CA with
// MaxPathLen 0 (it signs leaves only), its own subject key id, valid
// CAValidity from now, with no name constraints.
func newCA(now time.Time) (*caMaterial, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errCA
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, errCA
	}
	// RFC 5280 4.2.1.2 method (1): SHA-1 of the subject public key's bits
	// (a key identifier, not a signature).
	point, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, errCA
	}
	ski := sha1.Sum(point.Bytes())
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "shed gate CA"},
		NotBefore:             now.Add(-caBackdate),
		NotAfter:              now.Add(CAValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          ski[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, errCA
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, errCA
	}
	return &caMaterial{
		cert:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		key:      Secret(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})),
		notAfter: tmpl.NotAfter,
	}, nil
}

// parseCABundle reads KeyFileName's content: the certificate certPEM (the
// record's) and its key, written together. Anything else is no CA.
func parseCABundle(certPEM string, bundle []byte) (*caMaterial, bool) {
	want, _ := pem.Decode([]byte(certPEM))
	if want == nil {
		return nil, false
	}
	var keyPEM []byte
	certSeen := false
	for rest := bundle; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			if certSeen || !bytes.Equal(blk.Bytes, want.Bytes) {
				return nil, false
			}
			certSeen = true
		case "EC PRIVATE KEY":
			if keyPEM != nil {
				return nil, false
			}
			keyPEM = pem.EncodeToMemory(blk)
		default:
			return nil, false
		}
	}
	if !certSeen || keyPEM == nil {
		return nil, false
	}
	return parseCA(certPEM, keyPEM)
}

// parseCA reads a stored CA: its certificate a P-256 CA with MaxPathLen
// 0, its key matching. ok is false for anything else (the CA is then
// made again); nothing about the bytes is reported.
func parseCA(certPEM string, keyPEM []byte) (*caMaterial, bool) {
	cblk, _ := pem.Decode([]byte(certPEM))
	if cblk == nil || cblk.Type != "CERTIFICATE" {
		return nil, false
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return nil, false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, false
	}
	kblk, _ := pem.Decode(keyPEM)
	if kblk == nil || kblk.Type != "EC PRIVATE KEY" {
		return nil, false
	}
	key, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil || !key.PublicKey.Equal(pub) {
		return nil, false
	}
	return &caMaterial{cert: certPEM, key: Secret(keyPEM), notAfter: cert.NotAfter}, true
}
