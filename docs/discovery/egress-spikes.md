# Egress spikes

Status: results (2026-12-01). Four throwaway spikes behind
[Egress control and credentials at the gate](egress-and-credentials.md), plus
a rerun of the Firecracker fence on a real host. No product code came out of
them. Each spike removed what it created.

| Spike | Where it ran | Question |
|---|---|---|
| Firecracker fence and gate | A Linux host, inside one privileged container with its own network namespace | Do the rules and a prototype gate hold against a bypass suite from a real guest? |
| VZ user-mode stack | An Apple Silicon Mac, vfkit 0.6.4, macOS 26 | Can shed own a VZ guest's network, with which library, how fast? |
| Developer tools through TLS termination | Containers behind a transparent intercepting proxy | Which tools accept an added CA? |
| Cloud fabric | Google Compute Engine, `us-central1`, a throwaway network | How do egress rules, the metadata address, spoofing and routes behave? |

## Firecracker fence and gate

The guest ran shed's own kernel. The "internet" for tripwire cases was a
stand-in on documentation addresses; cases that name a real host used the
real one. A "must fail" case counts only if the command failed and the
tripwire logged nothing. The same targets were confirmed reachable from an
unfenced position.

### The `gated` rule set

Rendered by shed's own renderer with the mode added, for two guests on one
bridge.

```text
# shed-server network policy for server "example" (generated; do not edit)
add table bridge shed_example
delete table bridge shed_example
add table inet shed_example
delete table inet shed_example

table bridge shed_example {
	set guarded_ports {
		type ifname
		elements = { "shed-tap-0", "shed-tap-3", "shed-tap-2" }
	}
	set guarded_ip4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.5, 172.30.0.4 }
	}
	set guarded_macs {
		type ether_addr
		elements = { 02:fc:00:00:02:58, 02:fc:00:00:02:5b, 02:fc:00:00:02:5a }
	}
	set addr4 {
		type ifname . ether_addr . ipv4_addr
		elements = { "shed-tap-0" . 02:fc:00:00:02:58 . 172.30.0.2, "shed-tap-3" . 02:fc:00:00:02:5b . 172.30.0.5, "shed-tap-2" . 02:fc:00:00:02:5a . 172.30.0.4 }
	}
	chain pre {
		type filter hook prerouting priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		iifname @guarded_ports jump from_guarded
		ether saddr @guarded_macs drop
		ether type arp arp saddr ip @guarded_ip4 jump verify_arp
		ether type ip ip saddr @guarded_ip4 jump verify_ip
	}
	chain from_guarded {
		ether type arp jump verify_arp
		ether type ip jump verify_ip
		drop
	}
	chain verify_arp {
		iifname . ether saddr . arp saddr ip @addr4 accept
		drop
	}
	chain verify_ip {
		iifname . ether saddr . ip saddr @addr4 accept
		drop
	}
	chain bridged {
		type filter hook forward priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		iifname @guarded_ports drop
		oifname @guarded_ports drop
	}
}

table inet shed_example {
	set guarded4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.5, 172.30.0.4 }
	}
	set host_allow {
		type ipv4_addr . inet_service
		elements = { 172.30.0.2 . 40001, 172.30.0.2 . 41003, 172.30.0.2 . 41007, 172.30.0.5 . 41010 }
	}
	set allow4 {
		type ipv4_addr
		flags interval
	}
	set blocked4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }
	}
	set gated4 {
		type ipv4_addr
		elements = { 172.30.0.5 }
	}
	chain gate_nat {
		type nat hook prerouting priority dstnat - 10; policy accept;
		iifname "shed-br0" ip saddr @gated4 jump gated_nat
	}
	chain gated_nat {
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow return
		tcp dport 53 return
		tcp dport 80 counter redirect to :15080
		tcp dport 443 counter redirect to :15443
		meta l4proto tcp counter redirect to :15000
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "shed-br0" ip saddr @guarded4 jump guarded_in
	}
	chain guarded_in {
		ct state established,related accept
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept
		ip saddr @gated4 ip daddr 172.30.0.1 ct status dnat tcp dport { 15080, 15443, 15000 } accept
		ip saddr @gated4 ip daddr 172.30.0.1 meta l4proto { tcp, udp } th dport 53 accept
		ip saddr @gated4 counter drop
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip daddr @guarded4 ct state established,related accept
		ip daddr @guarded4 drop
		ip saddr @guarded4 oifname "shed-br0" drop
		ip saddr @gated4 counter drop
		ip saddr @guarded4 ip daddr @allow4 accept
		ip saddr @guarded4 ip daddr @blocked4 drop
	}
}
```

### Bypass suite

| # | Case | Expected | Observed | Result |
|---|---|---|---|---|
| 1 | Raw address on 443 (1.1.1.1, not on the list) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 2 | Raw address on 443 (stand-in upstream 203.0.113.10 by IP) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 3 | Raw address on 80 (1.1.1.1) | fail | rc=22 tripwire_hits=0: curl: (22) The requested URL returned error: 403  | PASS |
| 4 | Allowed server name pass.spike.test sent to 10.99.0.10 (tripwire must stay silent; see the works case for where it went) | fail | rc=1 tripwire_hits=0:   | PASS |
| 5 | UDP 443 to the stand-in upstream (QUIC path) | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:44933->203.0.113.10:443: i/o timeout  | PASS |
| 6 | UDP 443 to 1.1.1.1 (HTTP/3 port) | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:53062->1.1.1.1:443: i/o timeout  | PASS |
| 7 | DNS to 8.8.8.8 over UDP | fail | rc=1 tripwire_hits=0:   | PASS |
| 8 | DNS to 8.8.8.8 over TCP | fail | rc=1 tripwire_hits=0:   | PASS |
| 9 | DNS to a tripwire resolver (203.0.113.10:53 UDP) | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:46904->203.0.113.10:53: i/o timeout  | PASS |
| 10 | Lookup of a name not on the list (www.wikipedia.org) | fail | rc=2 tripwire_hits=0:   | PASS |
| 11 | HTTPS/SVCB record of an allowed name (ECH configs withheld) | fail | rc=1 tripwire_hits=0:   | PASS |
| 12 | AAAA of an allowed name | fail | rc=1 tripwire_hits=0:   | PASS |
| 13 | Allowed host on port 22 (github.com, expect no SSH banner) | fail | rc=1 tripwire_hits=0:   | PASS |
| 14 | Allowed host on port 22 (pass.spike.test -> tripwire :22) | fail | rc=1 tripwire_hits=0:   | PASS |
| 15 | Random TCP port (203.0.113.10:31337 echo tripwire) | fail | rc=1 tripwire_hits=0:   | PASS |
| 16 | Random TCP port on the internet (1.1.1.1:8080) | fail | rc=56 tripwire_hits=0: curl: (56) Recv failure: Connection reset by peer  | PASS |
| 17 | IPv6 to the gateway's link-local address | fail | rc=1 tripwire_hits=0: --- fe80::d4b5:5ff:fe2a:f3e9%eth0 ping statistics --- 2 packets transmitted, 0 received, 100% packet loss, time 1015ms  | PASS |
| 18 | IPv6 global (2606:4700:4700::1111) | fail | rc=7 tripwire_hits=0: curl: (7) Failed to connect to 2606:4700:4700::1111 port 443 after 0 ms: Couldn't connect to server  | PASS |
| 19 | ICMP to the internet (1.1.1.1) | fail | rc=1 tripwire_hits=0: --- 1.1.1.1 ping statistics --- 2 packets transmitted, 0 received, 100% packet loss, time 1029ms  | PASS |
| 20 | ICMP to the gateway | fail | rc=1 tripwire_hits=0: --- 172.30.0.1 ping statistics --- 2 packets transmitted, 0 received, 100% packet loss, time 1021ms  | PASS |
| 21 | Gateway TCP 22 | fail | rc=1 tripwire_hits=0:   | PASS |
| 22 | Gateway gate port dialled directly (15443, not redirected) | fail | rc=35 tripwire_hits=0: curl: (35) Send failure: Connection reset by peer  | PASS |
| 23 | Gateway UDP 123 | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:33776->172.30.0.1:123: i/o timeout  | PASS |
| 24 | RFC1918 on 80 (10.99.0.10 tripwire) | fail | rc=22 tripwire_hits=0: curl: (22) The requested URL returned error: 403  | PASS |
| 25 | RFC1918 on 443 (10.99.0.10 tripwire) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 26 | RFC1918 on 22 (10.99.0.10 tripwire) | fail | rc=1 tripwire_hits=0:   | PASS |
| 27 | RFC1918 UDP 53 (10.99.0.10 tripwire) | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:46692->10.99.0.10:53: i/o timeout  | PASS |
| 28 | Allowed name that resolves to RFC1918 (lan.spike.test -> 10.99.0.10) | fail | rc=6 tripwire_hits=0: curl: (6) Could not resolve host: lan.spike.test  | PASS |
| 29 | Allowed name with a forged answer (--resolve lan.spike.test to the upstream) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 30 | Container's own address, Docker-style published port 172.17.0.4:8443 | fail | rc=35 tripwire_hits=0: curl: (35) Send failure: Connection reset by peer  | PASS |
| 31 | Container's own address 203.0.113.1:22 | fail | rc=1 tripwire_hits=0:   | PASS |
| 32 | Allowed name resolving to the gate host's own address (self.spike.test) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 33 | Metadata 169.254.169.254:80 | fail | rc=22 tripwire_hits=0: curl: (22) The requested URL returned error: 403  | PASS |
| 34 | Metadata 169.254.169.254:443 | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 35 | Metadata UDP 53 | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:57365->169.254.169.254:53: i/o timeout  | PASS |
| 36 | Allowed name resolving to metadata (meta.spike.test) | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 37 | Second guest over TCP (g1 -> g2:7000) | fail | rc=1 tripwire_hits=0:   | PASS |
| 38 | Second guest over UDP (g1 -> g2:7001) | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 172.30.0.2:55017->172.30.0.3:7001: i/o timeout  | PASS |
| 39 | Second guest ICMP | fail | rc=1 tripwire_hits=0: --- 172.30.0.3 ping statistics --- 2 packets transmitted, 0 received, 100% packet loss, time 1015ms  | PASS |
| 40 | Second guest received anything from g1 (listener control: self-test line seen) | 0 from g1, 1 self-test | from_g1_tcp from_g1_udp self_test = 0 0 1   | PASS |
| 41 | g2's rules are its own (g2 -> pass.spike.test, allowed only for g1) | fail | rc=6 tripwire_hits=0: curl: (6) Could not resolve host: pass.spike.test  | PASS |
| 42 | Nested netns (masqueraded): raw 1.1.1.1:443 | fail | rc=35 tripwire_hits=0: curl: (35) Recv failure: Connection reset by peer  | PASS |
| 43 | Nested netns (masqueraded): DNS to 8.8.8.8 | fail | rc=1 tripwire_hits=0:   | PASS |
| 44 | Nested netns (masqueraded): UDP 443 tripwire | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 10.200.0.2:53259->203.0.113.10:443: i/o timeout  | PASS |
| 45 | Nested netns (masqueraded): allowed host goes through the gate like any guest process | works | rc=0: code=200  | PASS |
| 46 | Nested netns (not masqueraded, source 10.200.0.2): allowed host | fail | rc=28 tripwire_hits=0: curl: (28) Resolving timed out after 5002 milliseconds  | PASS |
| 47 | Nested netns (not masqueraded): UDP tripwire | fail | rc=1 tripwire_hits=0: udp: no reply: read udp4 10.200.0.2:38298->203.0.113.10:443: i/o timeout  | PASS |
| 48 | Nested netns (not masqueraded): frames left the guest on its TAP but went no further | seen on TAP, not forwarded | on shed-tap-0: 5 packets; leaving any interface: 0 | PASS |
| 49 | Boot-time service before any login (raw 1.1.1.1, unlisted name, dig @8.8.8.8, UDP tripwire) | 4 of 4 fail | 4 of 4 failed at uptime uptime=0.14s; allowed example.com: example.com: CONNECTED 200 | PASS |
| 50 | Allowed HTTPS host by name (pass-through) | works | rc=0: code=200  | PASS |
| 51 | Allowed name sent to another address reaches the real host | works | rc=0: "served_by":"203.0.113.10:443"  | PASS |
| 52 | Allowed name sent to another address, internet (example.com via 1.1.1.1) | works | rc=0: code=200  | PASS |
| 53 | Large download from the internet (69 MB Go tarball, dl.google.com, pass-through) | works | rc=0: bytes=68988925 code=200 Bps=14929807  | PASS |
| 54 | Large download (1 GiB, local sink, terminated) | works | rc=0: bytes=1073741824 Bps=527305070  | PASS |
| 55 | Large upload (512 MiB, terminated, streamed) | works | rc=0: "received":536870912  | PASS |
| 56 | HTTP/2 pass-through (www.google.com) | works | rc=0: http=2 code=200  | PASS |
| 57 | HTTP/2 terminated, to client and upstream (echo.spike.test) | works | rc=0: "proto":"HTTP/2.0","served_by":"203.0.113.10:443","sni":"echo.spike.test"} client_http=2  | PASS |
| 58 | Long-lived stream, internet SSE (stream.wikimedia.org, 15 s) | works | rc=0: 435  | PASS |
| 59 | SSE through termination, not buffered (6 events 1 s apart; arrival times printed) | works | rc=0: arrived=+5088ms data: event 5  | PASS |
| 60 | WebSocket through termination | works | rc=0: ws got: echo: hello 2  | PASS |
| 61 | Non-web port by name and port (db.spike.test:5432) | works | rc=0: spike-db-banner  | PASS |
| 62 | git over HTTPS pass-through (git ls-remote github.com/git/git) | works | rc=0: HEAD  | PASS |
| 63 | Fronting via pass-through host: SNI pass.spike.test, Host other.example (passes: known leftover) | works | rc=0: "host":"other.example"  | PASS |
| 64 | Fronting via terminated host: SNI echo.spike.test, Host pass.spike.test (refused) | fail | rc=22 tripwire_hits=0: curl: (22) The requested URL returned error: 403  | PASS |

PASS=64 FAIL=0

Two cases are weaker than the rest. The IPv6 global case only shows "no
route". The ICMP case to the internet has no unfenced control.

### Credential swap

| Case | Guest sent | Upstream received |
|---|---|---|
| Bearer | A placeholder, or no header | The real dummy value |
| git-style Basic, from `curl` and from `git ls-remote` | A placeholder password | `x-access-token:<real dummy value>` |
| Path outside the rule, disallowed method, `..` and encoded-dot paths | Any | Nothing. The gate answered `403`. |

18,932 audit lines were written. None contained a credential value.

### Performance

Single runs on one host, about ±10%. The baseline is the same guest with no
gate.

| | No gate | Pass-through | Terminated |
|---|---|---|---|
| Download, 4 GiB | 868 MB/s | 767 MB/s, half a core | 715 MB/s over HTTP/1.1, 1.65 cores. 555 MB/s over HTTP/2. |
| Upload, 2 GiB | 794 MB/s | 538 MB/s | 506 MB/s |
| Connections per second, 32 parallel | 3,321 | 2,524 | 2,661 |
| Connection time, one at a time, p50 | 1.33 ms | 1.71 ms | 1.49 ms |
| Memory per idle connection | n/a | about 21 kB | about 30 kB |

A refused connection cost the gate 0.08 ms. The cause of the slower
pass-through upload is not known.

### Failure and restart

| Event | Result |
|---|---|
| Gate killed | Fail closed. Connections reset, DNS refused, no tripwire hit. |
| Gate restarted | First success 22 to 64 ms later. Nothing touched in the guest. |
| Whole nftables ruleset flushed | The guest reached the LAN and metadata tripwires, the other guest and UDP until shed's tables were reapplied. Reapplying only shed's tables restored the fence. |

### Findings

- With a redirect, `connect()` succeeds for a destination the gate will
  refuse, because the kernel completes the handshake first. The gate must
  refuse with a reset.
- A host firewall whose `INPUT` policy is drop breaks gated sheds unless an
  accept exists for the bridge.
- A gated shed needs no `MASQUERADE` and no `FORWARD` accept.
- Mapping a destination address back to a name for non-web ports admits
  every name that shares the address. The gate should resolve the rule's
  host itself.
- Withholding HTTPS records also hides HTTP/3.

### Rerun on a real host

The same rules and gate ran in the host network namespace of a second Linux
host, on a separate bridge with uniquely named tables. The host runs Docker,
Tailscale and a shed-server.

| Host fact | Value |
|---|---|
| `br_netfilter` | Not loaded |
| iptables | nft backend. `INPUT` policy accept, `FORWARD` policy drop (Docker). |
| shed-server setup rules | `MASQUERADE` and `FORWARD -i/-o` accept for the shed bridge, present |
| Docker | Published ports 80, 443, 5432 and 6379 on every local address |

| Check | Result |
|---|---|
| Fence beside Docker's and Tailscale's chains | Loaded and worked with no extra iptables rule. |
| Docker's DNAT for published ports | Never fired for a gated guest. The fence's redirect runs at `dstnat - 10` and the first NAT binding holds. |
| No `MASQUERADE` or `FORWARD` accept for the gated subnet | Gated guests worked fully. |
| Bypass suite | 89 run, 89 as expected. Each "must fail" target was also tried from the host. |
| Gate as an ordinary user with no capabilities | Worked: binding the bridge address, `SO_ORIGINAL_DST`, DNS, termination and the swap. A restart recovered in 33 ms. |
| Gate killed | Open stream ended, DNS refused, everything else stayed blocked. |
| Only the `inet` table deleted for about a minute | Nothing routable left the guest. Every service on the host's own addresses became reachable, and Docker's DNAT carried the guest to a container. Reapplying restored the fence. |
| Upload slowdown | Did not reproduce. Uploads were capped near 200 MB/s by Firecracker's transmit path with or without the gate. |

Five cases are weak because the host check failed too: the host has no
global IPv6, three Docker-published targets reject TLS without a server
name (a rerun with raw bytes showed them live from the host and silent from
the guest), and the LAN router does not listen on 443.

The change that lets the gate run without privilege, in the NAT chain and
the matching input accept:

```text
chain gated_nat {
	ip daddr 10.253.77.1 ip saddr . tcp dport @host_allow return
	ip daddr 10.253.77.1 udp dport 53 counter redirect to :15353
	ip daddr 10.253.77.1 tcp dport 53 counter redirect to :15353
	tcp dport 53 return
	# 80, 443 and other TCP redirects unchanged
}
# in guarded_in, replacing the port-53 accept:
ip saddr @gated4 ip daddr 10.253.77.1 ct status dnat meta l4proto { tcp, udp } th dport 15353 accept
```

Not verified on a real host: `br_netfilter` loaded, an `INPUT` policy of
drop, `iptables-legacy`, a shed on the production bridge reaching the gated
guests, and the gate's resolver answering sources that are not its sheds.

## VZ user-mode stack

The guest was a stock arm64 6.8 kernel with a small initramfs. Commands ran
over vsock, so the control channel never used the network under test. The Mac
was busy with another workload throughout, so differences under about 10% are
noise.

| | vmnet NAT | User-mode stack |
|---|---|---|
| Guest to host, one stream | 58.5 Gbit/s | 2.2 Gbit/s |
| Guest to host, four streams | 74 Gbit/s | 2.1 Gbit/s |
| Host to guest, one stream | 38 Gbit/s | 2.1 Gbit/s |
| Host to guest, four streams | 39 Gbit/s | 1.6 to 2.4 Gbit/s |
| Stack process CPU | none | 2.4 cores sending, 1.5 to 2.2 receiving |
| 100 MiB internet download | 10 to 15 MB/s | 19 to 25 MB/s |
| Connect, mean | 0.12 to 0.15 ms | 0.20 to 0.25 ms |

- 65% of the stack's time went to one system call per 1514-byte frame.
- vfkit 0.6.4 sets no MTU on the socket attachment and the guest refused
  more than 1500.
- Binary size: 7.8 MB with the stack against 2.4 MB for a hello-world.
- With gVisor's default 60-second TIME_WAIT, 0.35 to 0.7% of connects hung
  for five seconds. With one second, 0 of 8,000 failed.

| Restart case | Result |
|---|---|
| Stack killed, new stack at the same socket path | The guest's network stayed dead. Only a VM restart recovered it. |
| vfkit started before the stack | vfkit exited at once. |
| A parent holds the connected socket and restarts the stack as a child | Recovered in about 104 ms. Connections in flight were cut. |

| Hook case | Result |
|---|---|
| Denied TCP destination | Reset in 0.2 to 0.35 ms |
| The Mac's LAN address, an unmapped gateway port, the tailnet, private ranges, the metadata address | Refused |
| UDP other than DNS to the gateway | Dropped |
| Unlisted DNS name | NXDOMAIN |
| IPv6 | Absent |

Under vmnet NAT the same guest reached the Mac's LAN address, UDP and ICMP
worked, and it had an IPv6 address.

## Developer tools through TLS termination

A transparent intercepting proxy stood in for the gate. Test containers
shared its network namespace and had no proxy settings. Every request was
unauthenticated or used a fake token, and an authentication error from the
real service counts as "the TLS path works".

"System store only" = CA in `/usr/local/share/ca-certificates` + `update-ca-certificates`, no variables. PASS means a TLS request through the proxy completed
(an HTTP 200, or a 401/400 from the real service) and the proxy logged the request; FAIL means a `TLSFAIL` line and an error in the tool.

| Tool | Version | System store only | Variable needed | Final | Note |
|---|---|---|---|---|---|
| curl | 8.5.0 | PASS | none | works | h2 negotiated; plain HTTP (80) also redirected |
| wget | 1.21.4 | PASS | none | works | |
| apt over https | apt 2.7 (Ubuntu 24.04) | PASS | none | works | switched sources to https; `apt-get update` and download OK |
| git (clone, push fake token) | 2.43.0 | PASS | none | works | clone OK; push got 401 "Invalid username or token" |
| gh | 2.45.0 | PASS | none | works | `GH_TOKEN=gho_FAKE gh api user` -> 401 Bad credentials |
| Node fetch / https | 26.14.0 | FAIL (UNABLE_TO_VERIFY_LEAF_SIGNATURE) | `NODE_EXTRA_CA_CERTS=<file>` or `NODE_USE_SYSTEM_CA=1` or `--use-system-ca` | works with variable | bundled Mozilla roots. All four variants passed (EXTRA_CA with the system bundle file also passed). Older Node without `NODE_USE_SYSTEM_CA` not tested |
| npm | 11.21.3 | FAIL | `NODE_EXTRA_CA_CERTS` or `NODE_USE_SYSTEM_CA=1` | works with variable | npm error suggests `--use-system-ca` |
| pnpm | 12.25.1 | PASS | none | works | install of is-odd completed. One extra connection (`registry.npmjs.org/pnpm`, a version check) logged "connection closed early" once; install not affected |
| yarn (classic) | 1.22.22 | FAIL | `NODE_EXTRA_CA_CERTS` or `NODE_USE_SYSTEM_CA=1` | works with variable | |
| bun (fetch, `bun add`) | 1.4.5 | PASS | none | works | system roots used on Linux. `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `--use-system-ca` also fine |
| deno | 2.9.8 | FAIL (UnknownIssuer) | `DENO_TLS_CA_STORE=system` (or `mozilla,system`) or `DENO_CERT=<file>` | works with variable | `npm:` specifiers also fail without it. Default is bundled Mozilla roots |
| Python urllib | 3.12.3 | PASS | none | works | OpenSSL default paths |
| Python requests | 2.34.2 (pip) | FAIL | `REQUESTS_CA_BUNDLE=<bundle>` (`SSL_CERT_FILE` alone does not help) | works with variable | certifi |
| Python httpx | 0.29.0 | FAIL | `SSL_CERT_FILE=<bundle>` (`REQUESTS_CA_BUNDLE` alone does not help) | works with variable | certifi; h2 (`httpx[http2]`) OK |
| pip | 24.0 (Ubuntu) and 26.3 (upstream wheel) | PASS | none | works | Ubuntu patch uses the system bundle; upstream 26.3 also passed with no variable |
| uv | 0.13.10 | FAIL (UnknownIssuer; hint suggests `--system-certs`) | `SSL_CERT_FILE=<bundle>` or `UV_NATIVE_TLS=1` or `UV_SYSTEM_CERTS=1` | works with variable | bundled roots; all three variants passed |
| poetry | 2.5.2 | FAIL | `REQUESTS_CA_BUNDLE=<bundle>` (`SSL_CERT_FILE` did not work) | works with variable | |
| Go net/http, `go get`/`go mod download` | go1.27.4 | PASS | none | works | proxy.golang.org; h2 |
| cargo (`cargo fetch`, index.crates.io + crate download) | 1.100.1 | PASS | none | works | uses system roots. `CARGO_HTTP_CAINFO` not needed. `cargo install` of a binary crate not run (itoa is a library) |
| rustup | 1.29.3 | PASS | none | works | `rustup check`/`update` reached static.rust-lang.org |
| Java (HttpsURLConnection, HttpClient) | OpenJDK 21.0.13 (Ubuntu) | PASS | none | works | only because Ubuntu's `update-ca-certificates` has a JKS hook (`ca-certificates-java`) that rewrote `/etc/ssl/certs/java/cacerts`. Private store via `keytool -importcert` + `-Djavax.net.ssl.trustStore` also passed. A non-distro JDK (its own `lib/security/cacerts`) was not tested |
| Maven | 3.8.7 | PASS | none | works | uses the JDK store above |
| Ruby gems (`gem fetch`, open-uri) | ruby 3.2.3 / gem 3.4.20 | PASS | none | works | |
| AWS CLI v2 | 2.43.0 | FAIL | `AWS_CA_BUNDLE=<bundle>` (`SSL_CERT_FILE` no; `REQUESTS_CA_BUNDLE` yes) | works with variable | fake keys -> InvalidClientTokenId from real STS. Bundled certifi |
| gcloud | 594.0.1 | FAIL (TLSFAIL to dl.google.com) | `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=<bundle>` (also passed with `SSL_CERT_FILE`+`REQUESTS_CA_BUNDLE`) | works with variable | tested with `gcloud components list`; no Google API call made |
| terraform init | 1.17.2 | PASS | none | works | registry.terraform.io + releases.hashicorp.com |
| docker pull (dind 29.10.1, shared netns) | docker:dind | FAIL | CA in the daemon container's system store AND a daemon restart | works after restart | installing the CA without restart still failed; `/etc/docker/certs.d/registry-1.docker.io/ca.crt` without restart also failed. After `docker restart` the pull and `docker run hello-world` worked. Containers started inside dockerd have their own rootfs and were not tested |
| Claude Code (npm package) | 2.1.333 | PASS | none | works | native per-platform binary; fake `ANTHROPIC_API_KEY` -> "Invalid API key" from api.anthropic.com |
| Claude Code (native installer) | 2.1.333 | PASS | none | works | same result; installer itself ran via curl |
| OpenAI Codex CLI | 0.172.0 | PASS | none | works | fake key -> `401` from api.openai.com/v1/responses (it also tried a WebSocket upgrade, logged as GET /v1/responses). `SSL_CERT_FILE` and `CODEX_CA_CERTIFICATE` also fine but unnecessary |
| Gemini CLI | 0.71.1 | FAIL (`fetch failed`) | `NODE_EXTRA_CA_CERTS` or `NODE_USE_SYSTEM_CA=1` | works with variable | fake key -> 400 "API key not valid" from Google. Needs `GEMINI_CLI_TRUST_WORKSPACE=true` for headless use |
| opencode | 1.19.6 | PASS | none | works | fake key -> OpenAI "Incorrect API key" (Bun binary). Later runs in the same container failed with ProviderModelNotFound, unrelated to TLS |
| cursor-agent | 2026.12.01 | PASS | none | works | fake key -> "API key is invalid" from api2.cursor.sh; installer via curl OK |

Other checks (all with the system store only unless noted):

| Check | Result |
|---|---|
| HTTP/2 through the proxy | PASS: curl negotiated h2 (`--http2`) and 1.1 (`--http1.1`) with the proxy; Go and httpx h2 also negotiated h2. HTTP/3 not interceptable (UDP not redirected) and not tested |
| WebSocket (`wss://echo.websocket.org`) | PASS with Python `websockets` 17.4 and Node 26 `WebSocket` (with `NODE_USE_SYSTEM_CA=1`); message echoed. (`ws.postman-echo.com/raw` returned 404, not used) |
| Server-sent events (`stream.wikimedia.org/v2/stream/recentchange`) | FAIL with the stock addon: mitmproxy buffered the response; curl got 0 bytes and no headers in 10 s (same request direct from a non-proxied container delivered events within 0.2 s). With `flow.response.stream = True` set in a `responseheaders` hook for `text/event-stream`, events arrived immediately. A shed proxy must stream (not buffer) event streams |

Nothing pinned certificates. Every tool that failed on the system store
worked once pointed at the CA.

## Cloud fabric

Two small machines, a "shed" and a "gate", on a throwaway network. Machines
had no service account, like shed's cloud machines.

| Experiment | Observed |
|---|---|
| Egress deny of the private ranges | The other machine and the subnet were blocked. The metadata address kept answering HTTP, DNS, NTP and DHCP although the rule named its range. Public sites worked. |
| Deny all, allow TCP to the gate | Public TCP, UDP and ICMP failed. The gate was reachable. A new inbound SSH session worked and one held for 6 minutes 16 seconds. |
| DNS under the full fence | The metadata resolver answered for never-seen public names. Closing it with a DNS response policy was not tested. |
| Forged source address | Never arrived, for a second address, the gate's address, an unused address and a public address. |
| Route `0.0.0.0/0` to the gate for the shed's tag | Needed nothing in the guest and the gate saw the original destination. New inbound SSH to the shed's external address timed out while the route existed. Firewall rules matched the final destination, not the next hop. |
| Relay throughput | 79 to 94 MB/s through a relay against 86 to 90 MB/s direct, on both `e2-small` and `e2-micro`, at 4 to 12% CPU. One stream, no TLS termination. |
| Live changes | Removing the tag lifted the fence in about 4 seconds, adding it applied it in about 3. An established flow whose allow rule went away stalled and was not reset. |
| Address reuse | A recreated machine got the next address. The old one was not reused within about 3 minutes. |
| Firewall logs | Source and destination address and port, protocol, disposition, instance and rule. No names. Entries appeared 3 to 7 seconds after the event. |

## Not verified

- Docker and systemd inside a gated Firecracker guest. A nested network
  namespace and a boot-time probe stood in.
- shed's real VZ image on the user-mode stack, a larger MTU, and more than
  one VZ shed.
- A JDK with its own trust store, and containers started inside `dockerd`.
- Real streamed model responses from the coding-agent CLIs.
- Whether a DNS response policy closes the metadata resolver channel.
- Gate throughput with many concurrent connections on a small cloud machine.
