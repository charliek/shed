// Package blocklist is the IPv4 ranges a restricted shed may not reach
// through the host: the fence's blocked4 set (internal/netpolicy) and the
// gate's dial guard (internal/gate) refuse the same list. It is its own
// package so the gate needs nothing else of the fence's.
package blocklist

// CIDRs are "this network", RFC 1918, CGNAT (and so the tailnet), loopback,
// link-local (cloud metadata included), IETF protocol assignments,
// benchmarking, and multicast plus the reserved 240/4 (with broadcast).
var CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/3",
}
