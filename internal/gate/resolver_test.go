package gate

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestMemoryBoundsPairs: the cap counts (address, name) pairs, so
// thousands of names on one address stop at it; and expired pairs are
// reclaimed when queries keep returning the same address.
func TestMemoryBoundsPairs(t *testing.T) {
	key := alpha.key()
	addr := netip.MustParseAddr("127.0.0.3")
	one := []netip.Addr{addr}
	m := newMemory()
	exp := t0.Add(10 * time.Second)
	for i := 0; i < 3*maxMemoryPerShed; i++ {
		m.remember(key, fmt.Sprintf("n%d.example.test", i), one, exp, t0)
	}
	if n := m.pairs(key); n != maxMemoryPerShed {
		t.Fatalf("%d pairs, want the cap %d", n, maxMemoryPerShed)
	}
	if n := len(m.names(key, addr, t0)); n != maxMemoryPerShed {
		t.Fatalf("%d names", n)
	}
	// A pair already held is refreshed at the cap.
	m.remember(key, "n0.example.test", one, exp.Add(time.Hour), t0)
	if got := m.names(key, addr, exp.Add(time.Second)); !slices.Equal(got, []string{"n0.example.test"}) {
		t.Fatalf("refreshed pair: %v", got)
	}
	// Once they expire, one more name on the same address reclaims them.
	later := t0.Add(20 * time.Second) // before the periodic sweep: the cap sweeps
	m.remember(key, "late.example.test", one, later.Add(time.Minute), later)
	if n := m.pairs(key); n != 2 {
		t.Fatalf("%d pairs after expiry, want 2 (the refreshed one and the new one)", n)
	}
}

// stored counts the pairs memory actually holds for key.
func (m *memory) stored(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	if sm := m.m[key]; sm != nil {
		for _, names := range sm.byAddr {
			n += len(names)
		}
	}
	return n
}

// TestMemoryCapSweepEmptiesTheAddress: the capacity sweep removes every
// pair of the address being remembered (they all expired); the new pair
// still lands where names finds it, and the count matches what is held.
func TestMemoryCapSweepEmptiesTheAddress(t *testing.T) {
	key := alpha.key()
	addr := netip.MustParseAddr("127.0.0.3")
	other := netip.MustParseAddr("127.0.0.4")
	m := newMemory()
	for i := 0; i < maxMemoryPerShed-1; i++ {
		m.remember(key, fmt.Sprintf("n%d.example.test", i), []netip.Addr{addr}, t0.Add(10*time.Second), t0)
	}
	m.remember(key, "keep.example.test", []netip.Addr{other}, t0.Add(time.Hour), t0)
	if n := m.pairs(key); n != maxMemoryPerShed {
		t.Fatalf("%d pairs", n)
	}
	// Before the periodic sweep, at the cap: the capacity sweep empties addr.
	now := t0.Add(20 * time.Second)
	m.remember(key, "new.example.test", []netip.Addr{addr}, now.Add(time.Minute), now)
	if got := m.names(key, addr, now); !slices.Equal(got, []string{"new.example.test"}) {
		t.Fatalf("names %v: the new pair was lost with the swept address", got)
	}
	if got := m.names(key, other, now); !slices.Equal(got, []string{"keep.example.test"}) {
		t.Fatalf("other address: %v", got)
	}
	if p, s := m.pairs(key), m.stored(key); p != 2 || s != 2 {
		t.Fatalf("count %d, held %d, want 2 and 2", p, s)
	}
}

// TestMemorySweepsBelowCap: below the cap, expired pairs are swept out
// periodically, not only when the cap is hit or a new address arrives.
func TestMemorySweepsBelowCap(t *testing.T) {
	key := alpha.key()
	addr := netip.MustParseAddr("127.0.0.3")
	one := []netip.Addr{addr}
	m := newMemory()
	for i := 0; i < 100; i++ {
		m.remember(key, fmt.Sprintf("n%d.example.test", i), one, t0.Add(10*time.Second), t0)
	}
	// Expired, but before the next sweep: held (and never answered).
	m.remember(key, "a.example.test", one, t0.Add(time.Hour), t0.Add(11*time.Second))
	if n := m.pairs(key); n != 101 {
		t.Fatalf("%d pairs", n)
	}
	if got := m.names(key, addr, t0.Add(11*time.Second)); !slices.Equal(got, []string{"a.example.test"}) {
		t.Fatalf("names %v", got)
	}
	// After memorySweepEvery, the next remember sweeps them.
	m.remember(key, "a.example.test", one, t0.Add(time.Hour), t0.Add(memorySweepEvery+time.Second))
	if n := m.pairs(key); n != 1 {
		t.Fatalf("%d pairs after the sweep, want 1", n)
	}
}
