package gate

import (
	"crypto/ecdsa"
	"crypto/x509"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a settable time for the leaf cache.
type clock struct{ ns atomic.Int64 }

func newClock(t time.Time) *clock {
	c := &clock{}
	c.ns.Store(t.UnixNano())
	return c
}
func (c *clock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }
func loadCA(t *testing.T, m CAMaterial) *shedCA {
	t.Helper()
	ca, reason := parseCA(&m)
	if reason != "" {
		t.Fatal(reason)
	}
	return ca
}

// A leaf per host, each on its own key, with the host as its only SAN,
// signed by the shed's CA and valid 24 hours.
func TestLeafPerHost(t *testing.T) {
	caCert, m := newShedCA(t)
	clk := newClock(time.Now())
	lc := newLeafCache(loadCA(t, m), clk.now)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	keys := map[string]bool{}
	for _, h := range []string{"api.example.test", "git.example.test"} {
		c, err := lc.get(h)
		if err != nil {
			t.Fatal(err)
		}
		l := c.Leaf
		if len(l.DNSNames) != 1 || l.DNSNames[0] != h || len(l.IPAddresses) != 0 || l.IsCA {
			t.Fatalf("%s: SAN %v %v", h, l.DNSNames, l.IPAddresses)
		}
		if _, err := l.Verify(x509.VerifyOptions{DNSName: h, Roots: roots, CurrentTime: clk.now()}); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		if d := l.NotAfter.Sub(clk.now()); d < 23*time.Hour || d > 24*time.Hour {
			t.Fatalf("%s: valid %s more", h, d)
		}
		kb, err := c.PrivateKey.(*ecdsa.PrivateKey).Bytes()
		if err != nil {
			t.Fatal(err)
		}
		k := string(kb)
		if keys[k] {
			t.Fatal("two leaves share a key")
		}
		keys[k] = true
	}
	if c, _ := lc.get("api.example.test"); lc.signed != 2 || c == nil {
		t.Fatalf("signed %d, want 2 (the second get cached)", lc.signed)
	}
}

// A leaf ends no later than its CA, and is signed again once under an hour
// remains (unless it already ends with the CA).
func TestLeafClampAndRenew(t *testing.T) {
	start := time.Now()
	_, _, m := makeCA(t, "short CA", start.Add(-time.Hour), start.Add(5*time.Hour))
	clk := newClock(start)
	lc := newLeafCache(loadCA(t, m), clk.now)
	c, err := lc.get("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Leaf.NotAfter.Equal(lc.ca.cert.NotAfter) {
		t.Fatalf("not clamped: %s vs %s", c.Leaf.NotAfter, lc.ca.cert.NotAfter)
	}
	// Ends with the CA: kept to the end, not re-signed each handshake.
	clk.add(4*time.Hour + 30*time.Minute)
	if c2, _ := lc.get("api.example.test"); c2 != c || lc.signed != 1 {
		t.Fatalf("a leaf ending with its CA was signed again (%d)", lc.signed)
	}
	// The CA has ended: no leaf.
	clk.add(time.Hour)
	if _, err := lc.get("api.example.test"); err != errNoCA {
		t.Fatalf("after the CA's end: %v", err)
	}

	_, m2 := newShedCA(t)
	clk = newClock(start)
	lc = newLeafCache(loadCA(t, m2), clk.now)
	c, _ = lc.get("api.example.test")
	clk.add(22 * time.Hour)
	if c2, _ := lc.get("api.example.test"); c2 != c {
		t.Fatal("re-signed with two hours left")
	}
	clk.add(90 * time.Minute)
	c3, err := lc.get("api.example.test")
	if err != nil || c3 == c || lc.signed != 2 {
		t.Fatalf("not re-signed with 30 minutes left: %v, signed %d", err, lc.signed)
	}
	if lc.len() != 1 {
		t.Fatalf("%d leaves for one host", lc.len())
	}
}

// The cache holds at most its bound, least recently used out first.
func TestLeafCacheBound(t *testing.T) {
	_, m := newShedCA(t)
	lc := newLeafCache(loadCA(t, m), nil)
	lc.max = 3
	for _, h := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		if _, err := lc.get(h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lc.get("a.example.test"); err != nil { // a is now the most recent
		t.Fatal(err)
	}
	if _, err := lc.get("d.example.test"); err != nil {
		t.Fatal(err)
	}
	if lc.len() != 3 {
		t.Fatalf("%d leaves, bound 3", lc.len())
	}
	lc.mu.Lock()
	_, hasA := lc.byKey["a.example.test"]
	_, hasB := lc.byKey["b.example.test"]
	lc.mu.Unlock()
	if !hasA || hasB {
		t.Fatalf("evicted the wrong leaf: a %v, b %v", hasA, hasB)
	}
	if leafCacheSize != 256 || newLeafCache(nil, nil).max != 256 {
		t.Fatal("the bound is not 256")
	}
}

// Concurrent handshakes for a new name sign once.
func TestLeafSingleflight(t *testing.T) {
	_, m := newShedCA(t)
	lc := newLeafCache(loadCA(t, m), nil)
	var wg sync.WaitGroup
	got := make([]any, 32)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := lc.get("api.example.test")
			if err != nil {
				t.Error(err)
			}
			got[i] = c
		}(i)
	}
	wg.Wait()
	for _, c := range got {
		if c != got[0] {
			t.Fatal("two leaves for one name")
		}
	}
	if lc.signed != 1 {
		t.Fatalf("signed %d times", lc.signed)
	}
}

// A nil cache, or one with no CA, signs nothing.
func TestLeafWithoutCA(t *testing.T) {
	var lc *leafCache
	if _, err := lc.get("api.example.test"); err != errNoCA {
		t.Fatal(err)
	}
	if _, err := newLeafCache(nil, nil).get("api.example.test"); err != errNoCA {
		t.Fatal(err)
	}
}

// The gate keeps a shed's leaves across a state that keeps its CA, and
// drops them with a new CA or a new incarnation.
func TestLeavesFollowTheCA(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.loadStd()
	if _, err := ce.guestTLS("listener", loopback, "api.example.test", nil, false); err != nil {
		t.Fatal(err)
	}
	leaves := func() *leafCache {
		ce.g.mu.Lock()
		defer ce.g.mu.Unlock()
		return ce.g.sheds[loopback].leaves
	}
	first := leaves()
	if first.len() != 1 {
		t.Fatalf("%d leaves", first.len())
	}
	st.Credentials = &CredentialSet{Keep: true}
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	if leaves() != first {
		t.Fatal("the same CA lost its leaves")
	}
	_, other := newShedCA(t)
	st.CA = &other
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	if l := leaves(); l == first || l.len() != 0 {
		t.Fatal("a new CA kept the old leaves")
	}
	second := leaves()
	st.Identity = ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Hour)}
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	if leaves() == second {
		t.Fatal("a new incarnation kept the leaves")
	}
}
