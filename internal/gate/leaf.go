package gate

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Leaf certificates (plan 045 G5, P10, P18d): per shed, signed only by that
// shed's CA, a fresh key for each leaf, the one host name as its only SAN,
// valid 24 hours clamped to the CA's own end, signed again once less than
// an hour remains. A shed keeps at most leafCacheSize, least recently used
// out first; concurrent handshakes for a new name sign once.
const (
	leafValidity  = 24 * time.Hour
	leafRenew     = time.Hour
	leafBackdate  = time.Hour
	leafCacheSize = 256
)

// errNoCA: the shed has no CA, or its CA cannot sign now.
var errNoCA = errors.New("gate: the shed has no usable CA")

// leafCache is one shed incarnation's leaves, for one CA.
type leafCache struct {
	ca  *shedCA
	now func() time.Time
	max int

	group singleflight.Group

	mu    sync.Mutex
	order *list.List               // front: most recently used
	byKey map[string]*list.Element // host -> element holding *leafEntry
	// signed counts the leaves signed (tests).
	signed int
}

type leafEntry struct {
	host string
	cert *tls.Certificate
}

func newLeafCache(ca *shedCA, now func() time.Time) *leafCache {
	if now == nil {
		now = time.Now
	}
	return &leafCache{ca: ca, now: now, max: leafCacheSize, order: list.New(), byKey: map[string]*list.Element{}}
}

// fresh reports whether c is good to serve: more than leafRenew left, or
// already ending with the CA (signing again would give the same end).
func (lc *leafCache) fresh(c *tls.Certificate, now time.Time) bool {
	end := c.Leaf.NotAfter
	if !now.Before(end) {
		return false
	}
	return end.Sub(now) > leafRenew || !end.Before(lc.ca.cert.NotAfter)
}

func (lc *leafCache) cached(host string, now time.Time) *tls.Certificate {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	el := lc.byKey[host]
	if el == nil {
		return nil
	}
	e := el.Value.(*leafEntry)
	if !lc.fresh(e.cert, now) {
		return nil
	}
	lc.order.MoveToFront(el)
	return e.cert
}

func (lc *leafCache) store(host string, c *tls.Certificate) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.signed++
	if el := lc.byKey[host]; el != nil {
		el.Value.(*leafEntry).cert = c
		lc.order.MoveToFront(el)
		return
	}
	lc.byKey[host] = lc.order.PushFront(&leafEntry{host: host, cert: c})
	for lc.order.Len() > lc.max {
		old := lc.order.Back()
		lc.order.Remove(old)
		delete(lc.byKey, old.Value.(*leafEntry).host)
	}
}

// get returns a leaf for host, which the caller has already decided is
// terminated: from the cache, or signed now.
func (lc *leafCache) get(host string) (*tls.Certificate, error) {
	if lc == nil || lc.ca == nil {
		return nil, errNoCA
	}
	if c := lc.cached(host, lc.now()); c != nil {
		return c, nil
	}
	v, err, _ := lc.group.Do(host, func() (any, error) {
		now := lc.now()
		if c := lc.cached(host, now); c != nil {
			return c, nil
		}
		c, err := signLeaf(lc.ca, host, now)
		if err != nil {
			return nil, err
		}
		lc.store(host, c)
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*tls.Certificate), nil
}

// len is how many leaves the cache holds (tests).
func (lc *leafCache) len() int {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.order.Len()
}

// signLeaf signs a leaf for host with ca, on a key made for it alone.
func signLeaf(ca *shedCA, host string, now time.Time) (*tls.Certificate, error) {
	if !ca.usable(now) {
		return nil, errNoCA
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-leafBackdate)
	if notBefore.Before(ca.cert.NotBefore) {
		notBefore = ca.cert.NotBefore
	}
	notAfter := now.Add(leafValidity)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}
