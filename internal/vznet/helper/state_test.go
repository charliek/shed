package helper

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
)

func TestShedStateParse(t *testing.T) {
	id := gate.ShedIdentity{Name: "alpha", CreatedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	pol := json.RawMessage(`{"version":2,"mode":"gated","audit":false,"sets":["web"],"allow":[{"host":"example.test","ports":[443],"sets":[0]}]}`)
	ok := []ShedState{
		{Generation: 1, Mode: ModeNone},
		{Generation: 2, Mode: ModeIsolated, Identity: id, AllowCIDRs: []string{"10.1.0.0/16"}, Upstreams: []string{"192.0.2.53:53"}},
		{Generation: 3, Mode: ModeGated, Identity: id, Policy: pol, Audit: true},
	}
	for _, s := range ok {
		t.Run(s.Mode, func(t *testing.T) {
			p, err := s.Parse()
			if err != nil {
				t.Fatalf("%+v: %v", s, err)
			}
			if p.Generation != s.Generation || p.Mode != s.Mode || (s.Mode == ModeGated) != (p.Gated != nil) {
				t.Fatalf("parsed %+v", p)
			}
		})
	}
	bad := map[string]ShedState{
		"generation 0":          {Mode: ModeNone},
		"open":                  {Generation: 1, Mode: "open"},
		"unknown mode":          {Generation: 1, Mode: "sideways"},
		"isolated, no identity": {Generation: 1, Mode: ModeIsolated},
		"gated, no policy":      {Generation: 1, Mode: ModeGated, Identity: id},
		"none with a policy":    {Generation: 1, Mode: ModeNone, Policy: pol},
		"gated, bad policy":     {Generation: 1, Mode: ModeGated, Identity: id, Policy: json.RawMessage(`{"allow":"x"}`)},
		"allow on gated":        {Generation: 1, Mode: ModeGated, Identity: id, Policy: pol, AllowCIDRs: []string{"10.0.0.0/8"}},
		"an IPv6 range":         {Generation: 1, Mode: ModeIsolated, Identity: id, AllowCIDRs: []string{"fd00::/8"}},
		"a bad upstream":        {Generation: 1, Mode: ModeNone, Upstreams: []string{"resolver.example.test:53"}},
		"too many upstreams":    {Generation: 1, Mode: ModeNone, Upstreams: []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "192.0.2.4:53", "192.0.2.5:53", "192.0.2.6:53", "192.0.2.7:53", "192.0.2.8:53", "192.0.2.9:53"}},
	}
	for name, s := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Parse(); err == nil {
				t.Error("parsed")
			}
		})
	}
}

func TestNonceCache(t *testing.T) {
	c := newNonceCache(2)
	a, b, d := make([]byte, NonceSize), make([]byte, NonceSize), make([]byte, NonceSize)
	a[0], b[0], d[0] = 1, 2, 3
	if !c.add(a) || c.add(a) {
		t.Fatal("a nonce answered twice")
	}
	if !c.add(b) || !c.add(d) {
		t.Fatal("fresh nonces refused")
	}
	if !c.add(a) {
		t.Fatal("the oldest is not forgotten past the bound")
	}
}
