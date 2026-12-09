//go:build gatetest

package gatetest

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
)

// The gatetest build's seam. NEVER in a release: it lets a gate trust
// roots a test made and reach addresses the guard refuses.

func init() { active = &testSeam{} }

type testSeam struct {
	mu sync.RWMutex
	// hosts maps a canonical name to its address and the port dialled
	// for it (0: the one the guest asked for).
	hosts map[string]netip.AddrPort
	pool  []*x509.Certificate
}

func (t *testSeam) lookup(name string) (netip.AddrPort, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ap, ok := t.hosts[strings.ToLower(strings.TrimSuffix(name, "."))]
	return ap, ok
}

func (t *testSeam) host(name string) (netip.Addr, bool) {
	ap, ok := t.lookup(name)
	return ap.Addr(), ok
}

func (t *testSeam) port(name string) uint16 {
	ap, _ := t.lookup(name)
	return ap.Port()
}

func (t *testSeam) upstreams(s *Settings) []netip.AddrPort {
	hosts, _, err := decode(s)
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, ap := range hosts {
		if ap.Port() != 0 && !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return out
}

func (t *testSeam) roots() []*x509.Certificate {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]*x509.Certificate(nil), t.pool...)
}

func (t *testSeam) loadEnv() error {
	v := os.Getenv(EnvVar)
	_ = os.Unsetenv(EnvVar)
	if v == "" {
		return nil
	}
	var s Settings
	if err := json.Unmarshal([]byte(v), &s); err != nil {
		return fmt.Errorf("%s does not decode", EnvVar)
	}
	hosts, pool, err := decode(&s)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.hosts, t.pool = hosts, pool
	t.mu.Unlock()
	return nil
}

func (t *testSeam) env(s *Settings) ([]string, error) {
	if _, _, err := decode(s); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return []string{EnvVar + "=" + string(b)}, nil
}

func (t *testSeam) parse(s *Settings) error {
	_, _, err := decode(s)
	return err
}

// decode checks s: every root a PEM certificate, every host a lower-case
// name mapped to an IPv4 address, or to an IPv4 address and a port (the
// port is 0 for an address alone).
func decode(s *Settings) (map[string]netip.AddrPort, []*x509.Certificate, error) {
	hosts := map[string]netip.AddrPort{}
	for name, addr := range s.Hosts {
		n := strings.ToLower(strings.TrimSuffix(name, "."))
		if n == "" || strings.ContainsAny(n, " /:*") {
			return nil, nil, fmt.Errorf("network.gate.test.hosts: %q is not a host name", name)
		}
		ap, ok := parseTarget(addr)
		if !ok {
			return nil, nil, fmt.Errorf("network.gate.test.hosts.%s: %q is not an IPv4 address, or an IPv4 address and a port", name, addr)
		}
		// Two spellings of one name (case, a trailing dot) are one host:
		// refused unless they agree, so which address wins never depends
		// on map order.
		if prev, dup := hosts[n]; dup && prev != ap {
			return nil, nil, fmt.Errorf("network.gate.test.hosts: %q is given two addresses", n)
		}
		hosts[n] = ap
	}
	var pool []*x509.Certificate
	rest := []byte(s.Roots)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, nil, errors.New("network.gate.test.roots: a PEM block that is not a certificate")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, errors.New("network.gate.test.roots: a certificate does not parse")
		}
		pool = append(pool, c)
	}
	if strings.TrimSpace(s.Roots) != "" && len(pool) == 0 {
		return nil, nil, errors.New("network.gate.test.roots: no PEM certificate")
	}
	return hosts, pool, nil
}

// parseTarget reads `a.b.c.d` (port 0) or `a.b.c.d:port` (port 1-65535).
func parseTarget(v string) (netip.AddrPort, bool) {
	if strings.Contains(v, ":") {
		ap, err := netip.ParseAddrPort(v)
		if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
			return netip.AddrPort{}, false
		}
		return ap, true
	}
	a, err := netip.ParseAddr(v)
	if err != nil || !a.Is4() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, 0), true
}
