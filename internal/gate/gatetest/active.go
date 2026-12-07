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
	"strings"
	"sync"
)

// The gatetest build's seam. NEVER in a release: it lets a gate trust
// roots a test made and reach addresses the guard refuses.

func init() { active = &testSeam{} }

type testSeam struct {
	mu    sync.RWMutex
	hosts map[string]netip.Addr
	pool  []*x509.Certificate
}

func (t *testSeam) host(name string) (netip.Addr, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	a, ok := t.hosts[strings.ToLower(strings.TrimSuffix(name, "."))]
	return a, ok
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
// name mapped to an IPv4 address.
func decode(s *Settings) (map[string]netip.Addr, []*x509.Certificate, error) {
	hosts := map[string]netip.Addr{}
	for name, addr := range s.Hosts {
		n := strings.ToLower(strings.TrimSuffix(name, "."))
		if n == "" || strings.ContainsAny(n, " /:*") {
			return nil, nil, fmt.Errorf("network.gate.test.hosts: %q is not a host name", name)
		}
		a, err := netip.ParseAddr(addr)
		if err != nil || !a.Is4() {
			return nil, nil, fmt.Errorf("network.gate.test.hosts.%s: %q is not an IPv4 address", name, addr)
		}
		// Two spellings of one name (case, a trailing dot) are one host:
		// refused unless they agree, so which address wins never depends
		// on map order.
		if prev, dup := hosts[n]; dup && prev != a {
			return nil, nil, fmt.Errorf("network.gate.test.hosts: %q is given two addresses", n)
		}
		hosts[n] = a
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
