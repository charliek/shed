package vz

// The resolvers a restricted VZ shed's helper asks (plan 044 V11): the
// nameservers macOS reports for its default resolver (`scutil --dns`),
// minus loopback, read every 30 s while a restricted shed exists, or
// network.gate.resolvers when set. Portable: the parse is tested on Linux.

import (
	"bufio"
	"context"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/charliek/shed/internal/vznet/helper"
)

// parseScutilDNS reads `scutil --dns` output: the nameservers of resolver
// #1 of its unscoped section (the header exactly "DNS configuration"; the
// default resolver), IPv4 only, loopback and unspecified addresses
// dropped, as "address:53", each once, in order, at most
// helper.MaxUpstreams of them (the first ones: a helper refuses a state
// with more). Any other section (the
// scoped queries' one, before or after it) is never read, and the read
// stops at the next section header.
func parseScutilDNS(out string) []string {
	var ups []string
	seen := map[string]bool{}
	inDefault, resolver := false, ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "DNS configuration":
			if inDefault {
				return ups // a second unscoped section is not read
			}
			inDefault, resolver = true, ""
			continue
		case strings.HasPrefix(line, "DNS configuration"):
			if inDefault {
				return ups
			}
			continue
		case strings.HasPrefix(line, "resolver #"):
			resolver = strings.TrimPrefix(line, "resolver #")
			continue
		}
		if !inDefault || resolver != "1" || !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !a.Is4() || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		s := netip.AddrPortFrom(a, 53).String()
		if !seen[s] {
			seen[s] = true
			ups = append(ups, s)
			if len(ups) == helper.MaxUpstreams {
				return ups
			}
		}
	}
	return ups
}

// runScutilDNS runs `scutil --dns` under ctx.
func runScutilDNS(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	return string(out), err
}
