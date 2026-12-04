//go:build linux

package firecracker

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"

	"github.com/charliek/shed/internal/config"
)

// Commander runs a host command (iptables, useradd); tests replace it.
type Commander func(name string, args ...string) error

// ExecCommander runs the command and returns its output in the error.
func ExecCommander(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// gateInputComment marks a server's input accepts for its gate.
func gateInputComment(server string) string { return "shed-gate " + server }

// GateInputRules are the iptables INPUT rules that accept a server's gated
// sheds' connections to its gate's ports on a host whose input policy is
// drop (plan 043 §3.3): only from the bridge, only to the gate's ports, and
// only connections the fence redirected there (conntrack DNAT). Each is the
// rule's specification, without the chain.
func GateInputRules(bridge string, ports config.GatePorts, server string) [][]string {
	tcp := fmt.Sprintf("%d,%d,%d,%d", ports.HTTP, ports.TLS, ports.TCP, ports.DNS)
	comment := gateInputComment(server)
	return [][]string{
		{"-i", bridge, "-p", "tcp", "-m", "multiport", "--dports", tcp, "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"},
		{"-i", bridge, "-p", "udp", "--dport", strconv.Itoa(ports.DNS), "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"},
	}
}

// EnsureGateInput puts each rule at the top of INPUT unless it is there.
func EnsureGateInput(run Commander, rules [][]string) error {
	for _, r := range rules {
		if run("iptables", append([]string{"-C", "INPUT"}, r...)...) == nil {
			continue
		}
		if err := run("iptables", append([]string{"-I", "INPUT", "1"}, r...)...); err != nil {
			return err
		}
	}
	return nil
}

// RemoveGateInput deletes every copy of each rule from INPUT. A missing rule
// (or a missing iptables) is success.
func RemoveGateInput(run Commander, rules [][]string) error {
	for _, r := range rules {
		for i := 0; i < 16; i++ {
			if run("iptables", append([]string{"-C", "INPUT"}, r...)...) != nil {
				break
			}
			if err := run("iptables", append([]string{"-D", "INPUT"}, r...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// EnsureGateUser makes sure the gate's system user exists, creating it (a
// system user with its own group, no home, no login shell) when it does
// not. A user that resolves to uid or gid 0 is refused: the gate never runs
// as root. It reports whether it created the user.
func EnsureGateUser(run Commander, name string) (created bool, err error) {
	if u, err := user.Lookup(name); err == nil {
		if u.Uid == "0" || u.Gid == "0" {
			return false, fmt.Errorf("the gate user %q is uid %s, gid %s: the gate never runs as root or with group root; set network.gate.user to another user", name, u.Uid, u.Gid)
		}
		return false, nil
	} else {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return false, fmt.Errorf("look up the gate user %q: %w", name, err)
		}
	}
	shell := "/usr/sbin/nologin"
	if _, err := os.Stat(shell); err != nil {
		shell = "/sbin/nologin"
	}
	if err := run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", shell, name); err != nil {
		return false, fmt.Errorf("create the gate user %q: %w", name, err)
	}
	return true, nil
}
