package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// network.gate.test (plan 045 G16): extra upstream roots and fixed host
// addresses for the gate, for the live suites' fake upstreams. Only a binary
// built with the gatetest tag knows the block (gatetest.Built); in every
// other build, every release included, it is an unknown key and the config
// is refused (rejectUnknownNetworkKeys).
//
//	network:
//	  gate:
//	    test:
//	      roots: /path/to/test-ca.pem   # or the PEM itself
//	      hosts:
//	        upstream.example.test: 127.0.0.1
//	      no_substitution: true         # the negative control (plan 045 M12)
//
// no_substitution makes the delivery judge skip the substitution of gate
// values and the leftover check (delivery.SetNoSubstitution): a value an
// answer carries in an item then reaches the guest, which the live suite's
// negative control must find. Read once at start-up.

// gateTestKey is network.gate's test block.
const gateTestKey = "test"

// GateTest is network.gate.test as loaded (nil: none, and always nil in a
// build without the gatetest tag).
func (c *ServerConfig) GateTest() *gatetest.Settings {
	if c == nil {
		return nil
	}
	return c.gateTest
}

// GateTestNoSubstitution is network.gate.test.no_substitution (false
// unless set, and always false in a build without the gatetest tag).
func (c *ServerConfig) GateTestNoSubstitution() bool {
	return c != nil && c.gateTestNoSubstitution
}

// gateTestNode returns network.gate.test's node, or nil.
func gateTestNode(data []byte) (*yaml.Node, error) {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return nil, err
	}
	network, err := mappingOf(raw["network"], "network")
	if err != nil || network == nil {
		return nil, err
	}
	g, err := mappingOf(network["gate"], "network.gate")
	if err != nil || g == nil {
		return nil, err
	}
	n := g[gateTestKey]
	if n == nil || isNullNode(n) {
		return nil, nil
	}
	return n, nil
}

// withoutGateTest returns network's block with gate.test left out, for the
// unknown-key check of a gatetest build (the block is checked on its own,
// loadGateTest). Without the tag nothing is left out: the key is unknown.
func withoutGateTest(block *yaml.Node) (*yaml.Node, error) {
	if !gatetest.Built() {
		return block, nil
	}
	var m map[string]any
	if err := block.Decode(&m); err != nil {
		// The strict decode below reports it.
		return block, nil
	}
	g, ok := m["gate"].(map[string]any)
	if !ok {
		return block, nil
	}
	delete(g, gateTestKey)
	var out yaml.Node
	if err := out.Encode(m); err != nil {
		return nil, err
	}
	return &out, nil
}

// loadGateTest reads network.gate.test into c in a gatetest build. In any
// other build the unknown-key check has refused the block already.
func (c *ServerConfig) loadGateTest(data []byte) error {
	if !gatetest.Built() {
		return nil
	}
	n, err := gateTestNode(data)
	if err != nil || n == nil {
		return err
	}
	var block struct {
		Roots          string            `yaml:"roots"`
		Hosts          map[string]string `yaml:"hosts"`
		NoSubstitution bool              `yaml:"no_substitution"`
	}
	if err := strictDecodeBlock(n, &block); err != nil {
		return fmt.Errorf("network.gate.test: %w", err)
	}
	s := &gatetest.Settings{Hosts: block.Hosts}
	switch roots := strings.TrimSpace(block.Roots); {
	case roots == "":
	case strings.HasPrefix(roots, "-----BEGIN"):
		s.Roots = roots
	default:
		b, err := os.ReadFile(ExpandPath(roots))
		if err != nil {
			return errors.New("network.gate.test.roots: the file cannot be read")
		}
		s.Roots = string(b)
	}
	if err := gatetest.Check(s); err != nil {
		return err
	}
	c.gateTest = s
	c.gateTestNoSubstitution = block.NoSubstitution
	return nil
}
