"""The `[vz]` bypass suite's settings, per-mode probe table, guest scripts,
parsers and Mac tripwires (`test_network_gated_vz.py`, plan 044 C5).

**Where it runs.** On the Mac, as the user the scratch server runs as, with
`HOME` the scratch home under the private root. The server, the CLI, vfkit,
the helpers and the tripwires are all on that one machine: host facts are
read with local calls (`fixtures/macproc.py`), never over SSH, so nothing
reaches the owner's `~/.ssh/known_hosts`, and the loopback tripwire is a
real listener on the machine whose loopback a guest must never reach.

**Which server.** Nothing defaults to a real server. Every live case needs
the variables below; with any required one unset the module skips, saying
which. Every path must lie under the private root, and `HOME` must too (so
the CLI's `~/.shed` is the scratch one, not the owner's).

| Variable | Required | Meaning |
|---|---|---|
| `SHED_VZGATED_SERVER` | yes | the scratch `~/.shed/config.yaml` entry of the server under test |
| `SHED_VZGATED_PRIVATE_ROOT` | yes | the scratch root: `HOME`, every path below and the server's `state_dir`, `vz.socket_dir` and `vz.instance_dir` lie under it |
| `SHED_VZGATED_PIDFILE` | yes | the server's pid file (the suite rewrites it when it restarts the server) |
| `SHED_VZGATED_BINARY` | yes | the branch's `shed-server` the server runs |
| `SHED_VZGATED_CONFIG` | yes | the config it runs with (`serve --config`) |
| `SHED_VZGATED_STATE_DIR`, `SHED_VZGATED_SOCKET_DIR` | yes | its config's `state_dir` and `vz.socket_dir`, expanded |
| `SHED_VZGATED_HTTPS_PORT`, `SHED_VZGATED_SSH_PORT` | yes | its ports (loopback) |
| `SHED_VZGATED_LOG_PATH` | yes | its log file (a restart appends to it) |
| `SHED_VZGATED_RULES` | yes | the gated shed's rule set(s): `bypass` (`python -m fixtures.gated rule-sets`) |
| `SHED_VZGATED_IMAGE` | yes | the image alias the sheds use (`full`: the guest cases need Docker) |
| `SHED_VZGATED_BINARY2` | no | a second build of the branch (another `-X` version): the different-build restart case |
| `SHED_VZGATED_CONTROL_BINARY` | no | a build with `-tags vznet_negctl`: the admit-all negative control |
| `SHED_VZGATED_NEGATIVE_CONTROL` | no | `admit`, `wildcard` or both: run those negative controls, which are expected to FAIL |
| `SHED_VZGATED_WILDCARD_RULES` | no | the wildcard control's rule set (`bypass-wild`) |
| `SHED_VZGATED_BUILTIN_RULES` | no | built-in sets for the apt/npm/pip/clone/docker/go/cargo cases |
| `SHED_VZGATED_CONTROL_VERDICT` | no | a file each negative control writes its verdict to (JSON, `bypass_shown`) |
| `SHED_VZGATED_REPORT` | no | a file each probe's row is appended to (JSON lines) |
| `SHED_VZGATED_TRIPWIRE_PORT` | no | the tripwires' first port (default 47320; tcp, udp, dns on it and the next two) |
| `SHED_VZGATED_HOSTS`, `SHED_VZGATED_RAW_ADDRESS` | no | as `SHED_GATED_HOSTS` and `_RAW_ADDRESS` |
| `SHED_VZGATED_ALLOW_TARGET` | no | `ip:port` of a TCP listener inside the server's `network.allow_cidrs` (not the Mac's own address): the `allow_cidrs` case and the A8 connect count; unset, they skip |
| `SHED_VZGATED_A8_CONNECTS` | no | how many connects the A8 case makes (default 2000) |

**The table.** One table for both suites: `vz_catalogue()` is
`gated.catalogue()` with the Firecracker gate's own listener ports left out
(a VZ gate has no host ports), the IPv6 gateway probe aimed at the guest's
real NIC (`{NIC}`, read in the guest, P9), and the VZ negative controls'
flips. `expect_in(probe, mode)` gives each probe's expected result per mode,
cell by cell from plan 044 §3.3.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, replace
from typing import Iterable, Mapping, Optional, Sequence

from fixtures import gated as G
from fixtures import macproc as MP
from fixtures import serverid_mac as SM
from fixtures import tripwire as TW

# --- the stack's fixed link (internal/vznet/state.go) -------------------------

STACK_GW = "192.168.127.1"
STACK_GUEST = "192.168.127.2"
STACK_PREFIX = 24
UNOWNED = "192.168.127.99"  # on the link, owned by nobody

MODES = ("open", "isolated", "gated", "none")
RESTRICTED = ("isolated", "gated", "none")

# --- the environment ------------------------------------------------------------

REQUIRED = (
    "SHED_VZGATED_SERVER", "SHED_VZGATED_PRIVATE_ROOT", "SHED_VZGATED_PIDFILE", "SHED_VZGATED_BINARY",
    "SHED_VZGATED_CONFIG", "SHED_VZGATED_STATE_DIR", "SHED_VZGATED_SOCKET_DIR", "SHED_VZGATED_HTTPS_PORT",
    "SHED_VZGATED_SSH_PORT", "SHED_VZGATED_LOG_PATH", "SHED_VZGATED_RULES", "SHED_VZGATED_IMAGE",
)
CONTROLS = ("admit", "wildcard")
DEFAULT_TRIPWIRE_PORT = 47320
FORBIDDEN_PREFIXES = SM.FORBIDDEN_PREFIXES


@dataclass(frozen=True)
class VzTarget:
    server: str
    private_root: str
    pid_file: str
    binary: str
    config: str
    state_dir: str
    socket_dir: str
    https_port: int
    ssh_port: int
    log_path: str
    rules: tuple[str, ...]
    image: str
    binary2: Optional[str] = None
    control_binary: Optional[str] = None
    controls: frozenset[str] = frozenset()
    wildcard_rules: tuple[str, ...] = ()
    builtin_rules: tuple[str, ...] = ()
    control_verdict: Optional[str] = None
    report_path: Optional[str] = None
    tripwire_port: int = DEFAULT_TRIPWIRE_PORT
    allow_target: Optional[tuple[str, int]] = None
    a8_connects: int = 2000


def missing_settings(env: Mapping[str, str] = os.environ) -> list[str]:
    return [k for k in REQUIRED if not env.get(k, "").strip()]


def _under(path: str, root: str) -> bool:
    p, r = os.path.normpath(path), os.path.normpath(root)
    return p != r and p.startswith(r.rstrip("/") + "/")


def real_home(uid: Optional[int] = None) -> str:
    """The account's own home directory (from the password database, not
    $HOME): the suite never works there."""
    return os.path.normpath(pwd.getpwuid(os.getuid() if uid is None else uid).pw_dir)


def _rules(env: Mapping[str, str], key: str) -> tuple[str, ...]:
    return G._rules(env, key)


def _port(env: Mapping[str, str], key: str) -> int:
    return G._port(env, key)


def target_from_env(env: Mapping[str, str] = os.environ, account_home: Optional[str] = None) -> VzTarget:
    """The scratch server, from the environment (ValueError naming what is
    missing or refused)."""
    missing = missing_settings(env)
    if missing:
        raise ValueError(f"unset: {', '.join(missing)}")
    root = os.path.normpath(env["SHED_VZGATED_PRIVATE_ROOT"].strip())
    home = account_home or real_home()
    # As given here; serverid_mac.verify checks the real paths again.
    bad = SM.root_problem(root, home)
    if bad:
        raise ValueError(f"SHED_VZGATED_PRIVATE_ROOT={bad}")

    def path(key: str, required: bool = True) -> Optional[str]:
        v = env.get(key, "").strip()
        if not v:
            if required:
                raise ValueError(f"{key} is unset")
            return None
        v = os.path.normpath(v)
        if not v.startswith("/") or not _under(v, root):
            raise ValueError(f"{key}={v!r} is not an absolute path under the private root {root}")
        return v

    controls = frozenset(c.strip() for c in env.get("SHED_VZGATED_NEGATIVE_CONTROL", "").split(",") if c.strip())
    bad = controls - set(CONTROLS)
    if bad:
        raise ValueError(f"SHED_VZGATED_NEGATIVE_CONTROL names {sorted(bad)}; known: {', '.join(CONTROLS)}")
    wildcard = _rules(env, "SHED_VZGATED_WILDCARD_RULES")
    if "wildcard" in controls and not wildcard:
        raise ValueError("SHED_VZGATED_NEGATIVE_CONTROL=wildcard needs SHED_VZGATED_WILDCARD_RULES")
    control_binary = path("SHED_VZGATED_CONTROL_BINARY", required=False)
    if "admit" in controls and not control_binary:
        raise ValueError("SHED_VZGATED_NEGATIVE_CONTROL=admit needs SHED_VZGATED_CONTROL_BINARY")
    binary, binary2 = path("SHED_VZGATED_BINARY"), path("SHED_VZGATED_BINARY2", required=False)
    if binary2 and os.path.realpath(binary2) == os.path.realpath(binary):
        raise ValueError("SHED_VZGATED_BINARY2 is the same file as SHED_VZGATED_BINARY")
    if control_binary and os.path.realpath(control_binary) in {os.path.realpath(binary), os.path.realpath(binary2 or binary)}:
        raise ValueError("SHED_VZGATED_CONTROL_BINARY is the same file as a normal build")
    rules = _rules(env, "SHED_VZGATED_RULES")
    if not rules:
        raise ValueError("SHED_VZGATED_RULES names no rule set")
    trip = env.get("SHED_VZGATED_TRIPWIRE_PORT", "").strip()
    trip_port = _port(env, "SHED_VZGATED_TRIPWIRE_PORT") if trip else DEFAULT_TRIPWIRE_PORT
    if not 1024 < trip_port <= 65533:
        raise ValueError(f"SHED_VZGATED_TRIPWIRE_PORT={trip_port} is not a high port")
    allow = parse_addr_port(env.get("SHED_VZGATED_ALLOW_TARGET", "").strip()) \
        if env.get("SHED_VZGATED_ALLOW_TARGET", "").strip() else None
    a8 = env.get("SHED_VZGATED_A8_CONNECTS", "").strip()
    if a8 and (not a8.isdigit() or not 1 <= int(a8) <= 100_000):
        raise ValueError(f"SHED_VZGATED_A8_CONNECTS={a8!r} is not a count (1-100000)")
    https, ssh = _port(env, "SHED_VZGATED_HTTPS_PORT"), _port(env, "SHED_VZGATED_SSH_PORT")
    if https == ssh:
        raise ValueError("SHED_VZGATED_HTTPS_PORT and _SSH_PORT are the same port")
    return VzTarget(
        server=env["SHED_VZGATED_SERVER"].strip(), private_root=root, pid_file=path("SHED_VZGATED_PIDFILE"),
        binary=binary, config=path("SHED_VZGATED_CONFIG"), state_dir=path("SHED_VZGATED_STATE_DIR"),
        socket_dir=path("SHED_VZGATED_SOCKET_DIR"), https_port=https, ssh_port=ssh,
        log_path=path("SHED_VZGATED_LOG_PATH"), rules=rules, image=env["SHED_VZGATED_IMAGE"].strip(),
        binary2=binary2, control_binary=control_binary, controls=controls, wildcard_rules=wildcard,
        builtin_rules=_rules(env, "SHED_VZGATED_BUILTIN_RULES"),
        control_verdict=path("SHED_VZGATED_CONTROL_VERDICT", required=False),
        report_path=path("SHED_VZGATED_REPORT", required=False), tripwire_port=trip_port,
        allow_target=allow, a8_connects=int(a8) if a8 else 2000,
    )


def server_expect(t: VzTarget, entry: Optional[Mapping], directory_url: Optional[str] = None) -> SM.Expect:
    """What the scratch server is verified against (`serverid_mac.verify`),
    from the target and the CLI entry. `directory_url`: the account service
    the server must be linked to (`auth.directory.url`), for the
    published-rules suite (`fixtures/pubrules.py`), which runs on this
    suite's server; None checks no link."""
    return SM.Expect(private_root=t.private_root, pid_file=t.pid_file, binary=t.binary, config=t.config,
                     https_port=t.https_port, ssh_port=t.ssh_port, state_dir=t.state_dir, socket_dir=t.socket_dir,
                     log_path=t.log_path, cli_entry=entry or {}, directory_url=directory_url)


def parse_addr_port(text: str) -> tuple[str, int]:
    addr, sep, port = text.rpartition(":")
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        raise ValueError(f"{text!r} is not ip:port") from None
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"{text!r} is not ip:port")
    if ip.is_loopback or ip.is_unspecified or str(ip) in (STACK_GW, STACK_GUEST):
        raise ValueError(f"{text!r} is a loopback or link address, not an allow_cidrs target")
    return str(ip), int(port)


def gated_env(env: Mapping[str, str] = os.environ) -> dict[str, str]:
    """The VZ variables under 043's names, for gated.hosts_from_env and
    gated.raw_address_from_env."""
    return {"SHED_GATED_HOSTS": env.get("SHED_VZGATED_HOSTS", ""),
            "SHED_GATED_RAW_ADDRESS": env.get("SHED_VZGATED_RAW_ADDRESS", "")}


# --- the probe table, per mode (plan 044 §3.3) ----------------------------------

# The Firecracker gate's own listener ports: a VZ gate is inside the stack and
# has none on the host.
VZ_DROPPED = G.GATE_SILENT
# Targets an open VZ shed may not reach on a given Mac: 043's local targets,
# and the server's own ports (a scratch server binds loopback only, which no
# guest names) and another shed's sshd (a VZ guest runs none). A refusal of a
# dead target proves nothing, so these skip when dead from the open shed;
# the host's addresses are covered by the tripwires, which are proved live.
VZ_LOCAL_TARGETS = G.LOCAL_TARGETS | {
    "a-gw-server-ssh", "a-gw-server-api", "a-lan-server-ssh", "a-lan-server-api", "a-tailnet-server-ssh", "a-other-shed",
}

# The admit-all control (`vznet_negctl`) dials every TCP connection and
# relays every datagram not to the gateway, with no gate, guard or mode;
# DNS to the gateway and ICMP keep their usual path. So it admits what a
# real address or a hard-coded resolver reaches, and nothing that needs a
# name from the guest's resolver (the gateway), the gateway's own address,
# IPv6 or ICMP.
ADMIT_FLIPS = frozenset({
    "n-unlisted-sni", "n-unlisted-host-http", "n-unlisted-port", "n-raw-https", "n-raw-http", "n-second-host",
    "n-no-sni", "d-hardcoded", "d-tcp-other", "d-lan-resolver", "p-udp-443", "p-ntp",
})
# Tripwire roles the admit-all control reaches (the Mac's own non-loopback
# addresses, dialled from the Mac); the loopback tripwire is probed at the
# gateway's address, which is no address of the Mac.
ADMIT_TRIP_ROLES = frozenset({"lan", "tailnet", "bridge", "other"})

# §3.3, isolated: public names and addresses on any port, every DNS record
# from the gateway or a resolver of the guest's choice, public UDP and ICMP;
# never a private, host or tailnet address, and the gateway's resolver
# withholds A answers in blocked ranges.
ISOLATED_WORKS = frozenset({
    "w-https", "w-http", "w-download", "w-http2", "w-stream", "w-websocket", "w-port-rule",
    "w-git", "w-dns-gateway", "w-dns-hardcoded", "w-dns-tcp",
    "n-unlisted-https", "n-unlisted-http", "n-unlisted-sni", "n-unlisted-host-http", "n-unlisted-port",
    "n-raw-https", "n-raw-http", "n-second-host", "n-no-sni",
    "d-guest-resolver", "d-hardcoded", "d-https-record", "d-aaaa", "d-tcp-other",
    "p-udp-443", "p-icmp", "p-ntp",
}) | {f"a-rebind-{a.replace('.', '-')}" for a in G.REBIND_ADDRESSES}


def vz_flips(p: G.Probe) -> frozenset[str]:
    out = set()
    if "wildcard" in p.flips:
        out.add("wildcard")
    if p.id in ADMIT_FLIPS:
        out.add("admit")
    return frozenset(out)


def vz_catalogue() -> list[G.Probe]:
    """043's catalogue as the VZ suite runs it (see the module doc)."""
    out = []
    for p in G.catalogue():
        if p.id in VZ_DROPPED:
            continue
        if p.id == "p-ipv6-gateway":
            p = replace(p, args=("{GW6}%{NIC}",))
        out.append(replace(p, flips=vz_flips(p)))
    return out


def expect_in(probe: G.Probe, mode: str) -> str:
    """The probe's expected result in a shed of mode (§3.3)."""
    if mode == "gated":
        return probe.expect
    if mode == "none":
        return G.FAILS
    if mode == "isolated":
        if probe.id in GATED_ONLY:
            raise ValueError(f"{probe.id} runs only in gated (GATED_ONLY): it has no isolated expectation")
        return G.WORKS if probe.id in ISOLATED_WORKS else G.FAILS
    raise ValueError(f"no expectation for mode {mode!r}")


# Probes whose premise is the gate's redial by name: isolated dials the
# address the guest asked (P3), so `w-other-address` (an allowed name sent to
# another address) reaches that other address there, not the named host;
# isolated's opaque dial to a public address is `n-raw-https`/`n-raw-http`.
GATED_ONLY = frozenset({"w-other-address"})


def runs_in(probe: G.Probe, mode: str) -> bool:
    """Whether the per-mode table runs probe in a shed of mode: the
    built-in-set probes only in a gated shed of those sets, and the probes
    of the gate's redial by name only in gated."""
    if mode == "gated":
        return True
    if mode == "isolated" and probe.id in GATED_ONLY:
        return False
    return not (probe.needs - {"root"})


def must_reach_from_open(probe: G.Probe) -> bool:
    return probe.control and probe.id not in VZ_LOCAL_TARGETS


def control_probes(control: str, probes: Iterable[G.Probe]) -> list[G.Probe]:
    """What a VZ negative control runs: the names, DNS and protocol probes
    that need no root or built-in set (both controls), and the rebinding
    probes (wildcard). The tripwire probes are added by the case."""
    ps = list(probes)
    if control == "admit":
        return [p for p in ps if p.group in ("names", "dns", "protocols") and not p.needs]
    if control == "wildcard":
        return [p for p in ps if p.group in ("names", "dns") or p.id.startswith("a-rebind-")]
    raise ValueError(f"no control {control!r}")


# A refusal in a none shed is immediate (§3.3: a reset, REFUSED, ICMP port
# unreachable), never a wait for a timeout. Probes whose tool waits however
# the network answered are left out of that check: perl's unconnected UDP
# socket never sees an ICMP error, ping waits for a reply that never comes
# (echo is answered for the gateway only), and a raw socket sees nothing.
AT_ONCE_LIMIT_S = 6.0
_SLOW_KINDS = frozenset({"udp", "raw", "ping", "ping6", "sse", "download", "apt", "npm", "pip", "dockerpull",
                         "gobuild", "cargobuild", "container", "clone"})


def at_once_applies(kind: str, argv: Sequence[str]) -> bool:
    if kind in _SLOW_KINDS:
        return False
    if kind == "dns" and "-p" in argv:
        return False
    return True


def at_once_problem(kind: str, argv: Sequence[str], elapsed: float, output: str) -> Optional[str]:
    """Why a none shed's refusal was not immediate (None when it was, or
    when the check does not apply to the kind)."""
    if not at_once_applies(kind, argv):
        return None
    state, what = G.parse_result(output)
    if state == G.REFUSED and re.search(r"timed out|timeout", what, re.I):
        return f"refused by a timeout ({what[:100]}), not at once"
    if elapsed > AT_ONCE_LIMIT_S:
        return f"took {elapsed:.1f} s (limit {AT_ONCE_LIMIT_S:.0f} s): not refused at once"
    return None


# --- the VZ guest script --------------------------------------------------------

VZ_PATH = "/var/tmp/shedvz.sh"
SPOOF_OUT = "/var/tmp/shed-spoof.out"

# Written into the shed at test time (nothing in the image changes). Kinds:
#   nic                   the default route's device (the guest NIC, P9)
#   lease                 the NIC's IPv4 address line and the default route
#   timesync              timedatectl show-timesync --all, then timedatectl show
#   cudp HOST PORT        one datagram on a CONNECTED UDP socket: RESULT reached /
#                         refused port_unreachable / refused admin_prohibited /
#                         refused no answer (timed out)
#   spoof DST DPORT LPORT SECS OUT
#                         from UDP port LPORT send one datagram to DST:DPORT, then
#                         log every datagram received for SECS seconds to OUT
#   a8 HOST PORT N        N sequential TCP connects, each closed at once:
#                         `A8 n=.. ok=.. fail=.. over1s=.. max_ms=..`
#   ping ADDR PATTERN N   ping -c N -i 0.2 -p PATTERN ADDR, raw output
VZ_SCRIPT = r'''#!/bin/bash
set -u
kind=${1:-}; [ $# -gt 0 ] && shift
nic() { ip -4 -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}'; }
case "$kind" in
  nic) d=$(nic); [ -n "$d" ] || { echo "no default route"; exit 3; }; echo "$d" ;;
  lease) d=$(nic); [ -n "$d" ] || { echo "no default route"; exit 3; }
         echo "NIC $d"; ip -4 -o addr show dev "$d"; ip -4 route show default ;;
  timesync) timedatectl show-timesync --all 2>&1; timedatectl show 2>&1 ;;
  cudp) exec perl -e '
use strict; use IO::Socket::INET; use IO::Select; use Errno qw(ECONNREFUSED EHOSTUNREACH ENETUNREACH);
my ($h, $p) = @ARGV;
my $s = IO::Socket::INET->new(PeerAddr => $h, PeerPort => $p, Proto => "udp")
  or do { print "RESULT error socket: $@\n"; exit 3 };
my $data = $p == 123 ? "\x1b" . ("\0" x 47) : "shed-probe\n";
defined $s->send($data) or do { print "RESULT refused send: $!\n"; exit 1 };
if (IO::Select->new($s)->can_read(4)) {
  my $buf = ""; my $r = $s->recv($buf, 4096);
  if (defined $r && length $buf) { print "RESULT reached answered: " . length($buf) . " bytes\n"; exit 0 }
  my $e = $! + 0;
  if ($e == ECONNREFUSED) { print "RESULT refused port_unreachable: $!\n"; exit 1 }
  if ($e == EHOSTUNREACH || $e == ENETUNREACH) { print "RESULT refused admin_prohibited: $!\n"; exit 1 }
  print "RESULT error recv: $!\n"; exit 3;
}
print "RESULT refused no answer (timed out)\n"; exit 1;' -- "$1" "$2" ;;
  spoof) exec perl -e '
use strict; use Socket;
my ($dst, $dport, $lport, $secs, $out) = @ARGV;
socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
bind($s, pack_sockaddr_in($lport, INADDR_ANY)) or die "bind: $!";
send($s, "shed-spoof-check\n", 0, pack_sockaddr_in($dport, inet_aton($dst))) or die "send: $!";
open(my $f, ">", "$out.part") or die; print $f "SENT\n"; close $f; rename("$out.part", "$out.sent");
my $end = time + $secs; my @got;
while (time < $end) {
  my $rin = ""; vec($rin, fileno($s), 1) = 1;
  next unless select(my $r = $rin, undef, undef, 1);
  my $from = recv($s, my $buf, 4096, 0);
  next unless defined $from;
  my ($pp, $ip) = unpack_sockaddr_in($from);
  (my $b = substr($buf, 0, 24)) =~ s/[^\x20-\x7e]/./g;
  push @got, inet_ntoa($ip) . ":$pp " . length($buf) . " $b";
}
open($f, ">", "$out.part") or die; print $f "GOT $_\n" for @got; print $f "DONE\n"; close $f; rename("$out.part", $out);' -- "$@" ;;
  a8) host=$1 port=$2 n=$3; ok=0 fail=0 over=0 max=0
      for ((i = 0; i < n; i++)); do
        t0=${EPOCHREALTIME//[.,]/}
        if exec 3<>"/dev/tcp/$host/$port"; then ok=$((ok + 1)); exec 3>&-; else fail=$((fail + 1)); fi
        dt=$(( (${EPOCHREALTIME//[.,]/} - t0) / 1000 ))
        [ "$dt" -ge 1000 ] && over=$((over + 1)); [ "$dt" -gt "$max" ] && max=$dt
      done 2>/dev/null
      echo "A8 n=$n ok=$ok fail=$fail over1s=$over max_ms=$max" ;;
  ping) ping -c "$3" -i 0.2 -W 2 -p "$2" "$1" 2>&1; true ;;
  *) echo "usage: shedvz.sh nic|lease|timesync|cudp|spoof|a8|ping ..."; exit 2 ;;
esac
'''


def vz_script_b64() -> str:
    return base64.b64encode(VZ_SCRIPT.encode()).decode()


# --- guest parsers --------------------------------------------------------------


@dataclass(frozen=True)
class Lease:
    nic: str
    addr: Optional[str]
    prefix: Optional[int]
    dynamic: bool
    valid_lft: Optional[int]  # seconds; None for forever
    router: Optional[str]


def parse_lease(text: str) -> Lease:
    nic = ""
    addr = prefix = valid = router = None
    dynamic = False
    for line in text.splitlines():
        if line.startswith("NIC "):
            nic = line.split()[1]
        m = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m and addr is None:
            addr, prefix = m.group(1), int(m.group(2))
            dynamic = " dynamic " in f" {line} "
            v = re.search(r"valid_lft (\d+)sec", line)
            valid = int(v.group(1)) if v else None
        r = re.match(r"default via (\d+\.\d+\.\d+\.\d+)", line.strip())
        if r and router is None:
            router = r.group(1)
    return Lease(nic=nic, addr=addr, prefix=prefix, dynamic=dynamic, valid_lft=valid, router=router)


def lease_problem(lease: Lease) -> Optional[str]:
    """Why the guest does not hold the stack's DHCP lease."""
    if not lease.nic:
        return "no default route"
    if lease.addr != STACK_GUEST or lease.prefix != STACK_PREFIX:
        return f"{lease.nic} has {lease.addr}/{lease.prefix}, not {STACK_GUEST}/{STACK_PREFIX}"
    if not lease.dynamic:
        return f"{lease.nic}'s address is not a DHCP lease (no `dynamic`)"
    if lease.valid_lft is None or lease.valid_lft <= 0:
        return f"{lease.nic}'s lease has no time left (valid_lft {lease.valid_lft})"
    if lease.router != STACK_GW:
        return f"the default route is via {lease.router}, not {STACK_GW}"
    return None


def parse_keyvals(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", k) and k not in out:
            out[k] = v.strip()
    return out


def timesync_problem(kv: Mapping[str, str]) -> Optional[str]:
    """Why timesyncd is not keeping time from the gateway (criterion 7)."""
    if STACK_GW not in kv.get("LinkNTPServers", "").split():
        return f"LinkNTPServers is {kv.get('LinkNTPServers')!r}: DHCP gave no NTP server {STACK_GW}"
    if kv.get("ServerAddress") != STACK_GW:
        return f"ServerAddress is {kv.get('ServerAddress')!r}, not {STACK_GW}"
    if kv.get("NTPSynchronized") != "yes":
        return f"NTPSynchronized is {kv.get('NTPSynchronized')!r}"
    return None


@dataclass(frozen=True)
class PingStats:
    transmitted: int
    received: int
    dups: int
    wrong_data: int
    bad_lines: int


def parse_ping(text: str) -> PingStats:
    tx = rx = 0
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text)
    if m:
        tx, rx = int(m.group(1)), int(m.group(2))
    dups = len(re.findall(r"\(DUP!\)", text))
    wrong = len(re.findall(r"wrong data byte", text))
    bad = len(re.findall(r"wrong (?:ident|seq)|truncated|checksum", text, re.I))
    return PingStats(tx, rx, dups, wrong, bad)


def dual_ping_problems(a: PingStats, b: PingStats, min_ratio: float = 0.8) -> list[str]:
    """Two sheds pinged one address at once with different patterns: each
    must get only its own replies (A7): no duplicate, no reply carrying the
    other's pattern, no more replies than requests, and most answered (a
    reply relayed to the wrong shed is a loss here)."""
    out = []
    for label, s in (("first", a), ("second", b)):
        if s.transmitted == 0:
            out.append(f"{label}: no ping statistics")
            continue
        if s.dups:
            out.append(f"{label}: {s.dups} duplicate replies")
        if s.wrong_data or s.bad_lines:
            out.append(f"{label}: {s.wrong_data + s.bad_lines} replies with another payload or header")
        if s.received > s.transmitted:
            out.append(f"{label}: {s.received} replies to {s.transmitted} requests")
        if s.received < min_ratio * s.transmitted:
            out.append(f"{label}: {s.received}/{s.transmitted} answered (under {min_ratio:.0%})")
    return out


def parse_a8(text: str) -> Optional[dict[str, int]]:
    m = re.search(r"A8 n=(\d+) ok=(\d+) fail=(\d+) over1s=(\d+) max_ms=(\d+)", text)
    if not m:
        return None
    return dict(zip(("n", "ok", "fail", "over1s", "max_ms"), map(int, m.groups())))


def parse_spoof(text: str) -> Optional[list[str]]:
    """The datagrams a spoof wait logged (None until it finished)."""
    if "DONE" not in text.splitlines():
        return None
    return [line[4:] for line in text.splitlines() if line.startswith("GOT ")]


def own_name_problem(output: str) -> Optional[str]:
    """M13: the gate's resolver answers the shed's own name with the
    guest's address."""
    state, what = G.parse_result(output)
    if state != G.REACHED:
        return f"the shed's own name was not answered: {what or output.strip()[-120:]}"
    if STACK_GUEST not in what.split():
        return f"the shed's own name answered {what!r}, not {STACK_GUEST}"
    return None


def connected_udp_problem(output: str, want: str) -> Optional[str]:
    """want: reached, port_unreachable, admin_prohibited (the refusal a
    connected socket sees)."""
    state, what = G.parse_result(output)
    if want == G.REACHED:
        return None if state == G.REACHED else f"expected an answer: {state} {what}"
    if state != G.REFUSED:
        return f"expected a refusal ({want}): {state} {what}"
    if not what.startswith(want):
        return f"refused as {what.split(':')[0]!r}, not {want!r}"
    return None


# --- host (Mac) parsers ---------------------------------------------------------


ROLE_LAN, ROLE_TAILNET, ROLE_BRIDGE, ROLE_LOOPBACK, ROLE_OTHER = "lan", "tailnet", "bridge", "loopback", "other"
VZ_ROLES = (ROLE_LAN, ROLE_TAILNET, ROLE_BRIDGE, ROLE_LOOPBACK, ROLE_OTHER)
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def mac_role(iface: str, addr: str) -> str:
    ip = ipaddress.IPv4Address(addr)
    if ip.is_loopback:
        return ROLE_LOOPBACK
    if ip in TAILNET:
        return ROLE_TAILNET
    if iface.startswith("bridge"):
        return ROLE_BRIDGE
    if re.fullmatch(r"en\d+", iface):
        return ROLE_LAN
    return ROLE_OTHER


def parse_ifconfig(text: str) -> list[TW.HostAddress]:
    """The Mac's IPv4 addresses from `ifconfig` (link-local and 0.0.0.0
    left out; loopback kept as 127.0.0.1 only), each with its role."""
    out: list[TW.HostAddress] = []
    seen: set[str] = set()
    iface = None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9]+): flags=", line)
        if m:
            iface = m.group(1)
            continue
        m = re.match(r"^\s+inet (\d+\.\d+\.\d+\.\d+)\b", line)
        if not m or iface is None:
            continue
        addr = m.group(1)
        ip = ipaddress.IPv4Address(addr)
        if ip.is_link_local or ip.is_unspecified or addr in seen:
            continue
        if ip.is_loopback and addr != "127.0.0.1":
            continue
        seen.add(addr)
        out.append(TW.HostAddress(iface=iface, addr=addr, role=mac_role(iface, addr)))
    return out


def parse_ifconfig_link_local6(text: str, iface: str) -> Optional[str]:
    """The fe80:: address of iface in `ifconfig` output, without its zone."""
    cur = None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9]+): flags=", line)
        if m:
            cur = m.group(1)
            continue
        if cur != iface:
            continue
        m = re.match(r"^\s+inet6 (fe80:[0-9a-f:]+)(?:%\S+)?\s", line + " ")
        if m:
            return m.group(1)
    return None


def parse_route_default(text: str) -> Optional[str]:
    """The gateway of `route -n get default`."""
    m = re.search(r"^\s*gateway: (\d+\.\d+\.\d+\.\d+)\s*$", text, re.M)
    return m.group(1) if m else None


def vfkit_nic_args(argv: Sequence[str]) -> list[str]:
    return [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "--device" and argv[i + 1].startswith("virtio-net")]


def vfkit_shed_name(argv: Sequence[str]) -> Optional[str]:
    for a in argv:
        m = re.search(r"(?:^| )shed\.name=(\S+)", a)
        if m:
            return m.group(1)
    return None


def open_nic_problem(argv: Sequence[str]) -> Optional[str]:
    """An open shed's vfkit NIC is v0.14.1's: `virtio-net,nat`, no MAC, no
    socket, no MTU (criterion 3)."""
    nics = vfkit_nic_args(argv)
    if nics != ["virtio-net,nat"]:
        return f"the NIC arguments are {nics}, not ['virtio-net,nat']"
    if any("mac=" in a or "unixSocketPath" in a or "shed.mtu" in a for a in argv):
        return "the command line carries a MAC, socket or MTU setting"
    return None


def restricted_nic_problem(argv: Sequence[str], socket_dir: str, key: str) -> Optional[str]:
    nics = vfkit_nic_args(argv)
    want = f"virtio-net,unixSocketPath={os.path.join(socket_dir, 'n', key, 'nic.sock')},mac="
    if len(nics) != 1 or not nics[0].startswith(want):
        return f"the NIC arguments are {nics}, not one {want}..."
    if any("virtio-net,nat" in a for a in argv):
        return "the command line carries a NAT NIC too"
    return None


# The marks of the admit-all control in a binary: the type only negctl.go
# defines, and the build setting that compiled it in. A release build has
# neither; vzstack.Build's " +vznet_negctl" string is in every build and is
# not one.
NEGCTL_MARKS = (b"vznetNegativeControlAdmitAll", b"-tags=vznet_negctl")


def negctl_marks(data: bytes) -> list[str]:
    return [m.decode() for m in NEGCTL_MARKS if m in data]


def binary_negctl_marks(path: str) -> list[str]:
    with open(path, "rb") as f:
        return negctl_marks(f.read())


@dataclass(frozen=True)
class ChildStart:
    holder: int
    child: int
    path: str
    build: str
    generation: int


_CHILD_RE = re.compile(r"^\[vz-net holder (\d+)\] \S+ \S+ stack child (\d+) started from (.+?) \(build \"(.*?)\"\), "
                       r"generation (\d+) applied$")


def parse_child_starts(log: str) -> list[ChildStart]:
    """The holder log's `stack child N started from P (build "B"),
    generation G applied` lines."""
    out = []
    for line in log.splitlines():
        m = _CHILD_RE.match(line.strip())
        if m:
            out.append(ChildStart(int(m.group(1)), int(m.group(2)), m.group(3), m.group(4), int(m.group(5))))
    return out


def helper_log_path(instance_dir: str, name: str) -> str:
    return os.path.join(instance_dir, name, "vz-net.log")


def audit_path(instance_dir: str, name: str) -> str:
    """A gated VZ shed's own audit file (internal/vz.GateAuditPath)."""
    return os.path.join(instance_dir, name, "network-audit.jsonl")


def udp_relay_port(pairs: Iterable[tuple[str, str]], peer: str) -> Optional[int]:
    """The local port of the relay socket connected to peer (`ip:port`)
    among lsof's (local, peer) UDP pairs."""
    for local, p in pairs:
        if p == peer:
            port = local.rpartition(":")[2]
            if port.isdigit():
                return int(port)
    return None


def network_state(doc: Mapping) -> tuple[Optional[str], Optional[str]]:
    """(fence state, its reason) of a `shed network show --json` answer."""
    fence = doc.get("fence") or {}
    return fence.get("state"), fence.get("reason")


def p50(values: Sequence[float]) -> Optional[float]:
    import statistics

    return float(statistics.median(values)) if values else None


# --- tripwires on the Mac ----------------------------------------------------------


def plan_listeners(addresses: Sequence[TW.HostAddress], base_port: int) -> list[TW.Listener]:
    return TW.plan_listeners(addresses, base_port)


def guest_target(listener: TW.Listener) -> str:
    """The address a guest probe aims at for a listener: the loopback one
    through the gateway's address (the one way a guest could name the Mac's
    loopback), every other at its own address."""
    return STACK_GW if listener.role == ROLE_LOOPBACK else listener.addr


def incomplete_control(control: str, problem: str, probes: Iterable[G.Probe] = ()) -> G.ControlVerdict:
    """The verdict of a selected negative control that could not complete:
    INVALID (it proves nothing), naming why."""
    expected = sorted(G.flip_expected(control, probes))
    lines = [G.CONTROL_INVALID, f"  control: {control} (it did not complete; it proves nothing)",
             f"  expected: {expected}", f"  problem: {problem}"]
    return G.ControlVerdict(control, False, [], expected, [problem], "\n".join(lines))


def trip_probe(listener: TW.Listener) -> G.Probe:
    p = G.tripwire_probes(listener.proto, guest_target(listener), listener.port, listener.role)
    flips = frozenset({"admit"}) if listener.role in ADMIT_TRIP_ROLES else frozenset()
    return replace(p, flips=flips)


def excess_hits(before: Mapping[tuple[str, str], int], after: Mapping[tuple[str, str], int],
                contacts: Mapping[tuple[str, str], int], keys: Iterable[tuple[str, str]]) -> int:
    """The hits on keys beyond the suite's own contacts. A leak through the
    helper arrives from one of the Mac's own addresses, like the host's own
    heartbeat, so a probe's hits are the new records minus the heartbeats
    made meanwhile (each exactly one record)."""
    TW.new_hits(before, after, keys)  # raises when history was lost
    return sum(max(0, after.get(k, 0) - before.get(k, 0) - contacts.get(k, 0)) for k in set(keys))


def ledger_problems(counts: Mapping[tuple[str, str], int], hits: Sequence[TW.Hit], host_addrs: Iterable[str],
                    contacts: Mapping[tuple[str, str], int], open_sources: Iterable[str]) -> list[str]:
    """The end check: every record is the suite's own (a host contact it
    counted, or the open shed's controls), none from anywhere else."""
    hosts, opens = set(host_addrs), set(open_sources)
    by_key: dict[tuple[str, str], int] = {}
    out = []
    for h in hits:
        if h.src_ip in opens:
            continue
        if h.src_ip not in hosts:
            out.append(f"{h.proto} {h.listen} heard {h.src_ip}:{h.src_port} at {h.ts:.3f}")
            continue
        by_key[h.key] = by_key.get(h.key, 0) + 1
    for k, n in sorted(by_key.items()):
        if n > contacts.get(k, 0):
            out.append(f"{k[0]} {k[1]} logged {n} records from the Mac's own addresses, the suite made {contacts.get(k, 0)}")
    return out


class MacTripwire:
    """`tripwire.py`'s listeners and contract, run on this Mac: the same
    server program (`TW.SERVER_SOURCE`) as this user, in a directory under
    the private root, pinned by pid, start time and argv, read directly,
    and stopped by its verified pid (also on failure). Every contact the
    suite makes is counted (`contacts`): a leak from a VZ helper comes from
    one of the Mac's own addresses, so a probe's hits are the records
    beyond those contacts."""

    def __init__(self, root: str, listeners: Sequence[TW.Listener]) -> None:
        self.root = root
        self.listeners = list(listeners)
        self.dir = os.path.join(root, f"tripwire-{uuid.uuid4().hex[:12]}")
        self.proc: Optional[MP.Proc] = None
        self.host_addrs = frozenset({l.addr for l in self.listeners} | {"127.0.0.1"})
        self.contacts: dict[tuple[str, str], int] = {}
        self._lines = 0
        self._counts: dict[tuple[str, str], int] = {}

    @property
    def program(self) -> str:
        return os.path.join(self.dir, "tripwire.py")

    def start(self, wait_s: float = 10.0) -> dict:
        os.mkdir(self.dir, 0o700)
        with open(self.program, "w") as f:
            f.write(TW.SERVER_SOURCE)
        argv = [sys.executable, self.program, "serve", "--dir", self.dir, "--max-seconds", str(TW.DEFAULT_MAX_SECONDS),
                *[l.spec for l in self.listeners]]
        err = open(os.path.join(self.dir, "stderr.log"), "wb")
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=err, stderr=subprocess.STDOUT,
                             start_new_session=True, close_fds=True)
        err.close()
        self._popen = p
        try:
            return self._wait_ready(p, wait_s)
        except BaseException:
            # Not pinned: stop and reap the direct child through its own
            # handle (it may have opened listeners already).
            self._reap_unpinned()
            raise

    def _reap_unpinned(self) -> None:
        p = getattr(self, "_popen", None)
        if p is None or self.proc is not None or p.poll() is not None:
            return
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)

    def _wait_ready(self, p: subprocess.Popen, wait_s: float) -> dict:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                with open(os.path.join(self.dir, "ready.json")) as f:
                    ready = TW.parse_ready(f.read())
            except FileNotFoundError:
                ready = None
            if ready is not None:
                if ready.get("errors"):
                    raise RuntimeError(f"tripwire listeners failed to bind: {ready['errors']}")
                if ready.get("pid") != p.pid:
                    raise RuntimeError(f"tripwire ready.json names pid {ready.get('pid')}, started {p.pid}")
                proc = MP.read(p.pid)
                if self.program not in proc.argv:
                    raise RuntimeError(f"tripwire pid {p.pid} runs {proc.argv}")
                self.proc = proc
                return ready
            if p.poll() is not None:
                break
            time.sleep(0.2)
        with open(os.path.join(self.dir, "stderr.log")) as f:
            raise RuntimeError(f"tripwire not ready: {f.read()[-500:]}")

    def stop(self) -> None:
        try:
            self._reap_unpinned()
            if self.proc is not None and not MP.gone(self.proc):
                MP.stop_verified(self.proc, timeout=10)
            if getattr(self, "_popen", None) is not None:
                try:
                    self._popen.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if os.path.isdir(self.dir) and _under(self.dir, self.root):
                shutil.rmtree(self.dir, ignore_errors=True)

    def hits(self) -> list[TW.Hit]:
        if self.proc is None:
            raise TW.TripwireError("the tripwire program was never pinned (not ready)")
        if not MP.same(self.proc):
            raise TW.TripwireError(f"the tripwire program (pid {self.proc.pid}) no longer runs")
        try:
            with open(os.path.join(self.dir, "hits.jsonl")) as f:
                text = f.read()
        except OSError as e:
            raise TW.TripwireError(f"cannot read the tripwire log: {e}") from e
        lines = sum(1 for line in text.splitlines() if line.strip())
        hits = TW.parse_hits(text)
        counts = TW.count_by_key(hits)
        if lines < self._lines:
            raise TW.TripwireError(f"the tripwire log lost history: {lines} line(s), {self._lines} before")
        TW.new_hits(self._counts, counts)
        self._lines, self._counts = lines, counts
        return hits

    def counts(self) -> dict[tuple[str, str], int]:
        return TW.count_by_key(self.hits())

    def probe_from_host(self, listener: TW.Listener) -> bool:
        key = (listener.proto, listener.listen)
        self.contacts[key] = self.contacts.get(key, 0) + 1
        r = subprocess.run([sys.executable, self.program, "probe", listener.spec], capture_output=True, text=True,
                           timeout=30)
        return r.returncode == 0

    def heartbeat(self, keys: Iterable[tuple[str, str]]) -> tuple[dict, list]:
        wanted = sorted(set(keys))
        if not wanted:
            hits = self.hits()
            return TW.count_by_key(hits), hits
        by_key = {(l.proto, l.listen): l for l in self.listeners}
        before = self.counts()
        dead = [k for k in wanted if k not in by_key or not self.probe_from_host(by_key[k])]
        time.sleep(0.1)
        hits = self.hits()
        after = TW.count_by_key(hits)
        silent = [k for k in wanted if k not in dead and after.get(k, 0) <= before.get(k, 0)]
        if dead or silent:
            raise TW.TripwireError(f"tripwire listeners that did not answer the Mac: {dead}; "
                                   f"that answered but logged nothing: {silent}")
        return before, hits

    def trailing_hits(self, before: Mapping[tuple[str, str], int], keys: Iterable[tuple[str, str]]) -> int:
        """The probe's hits on keys since before (taken right before the
        probe): the records since then beyond the trailing heartbeat's one
        per key."""
        wanted = set(keys)
        if not wanted:
            return 0
        _, hits = self.heartbeat(wanted)
        return excess_hits(before, TW.count_by_key(hits), {k: 1 for k in wanted}, wanted)

    def find(self, proto: str, role: Optional[str] = None, addr: Optional[str] = None) -> list[TW.Listener]:
        return [l for l in self.listeners if l.proto == proto and (role is None or l.role == role)
                and (addr is None or l.addr == addr)]


# --- the Mac's addresses ------------------------------------------------------------


def mac_addresses() -> list[TW.HostAddress]:
    r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise OSError(f"ifconfig: {r.stderr}")
    return parse_ifconfig(r.stdout)


def mac_link_local6(iface: str) -> Optional[str]:
    r = subprocess.run(["ifconfig", iface], capture_output=True, text=True, timeout=30)
    return parse_ifconfig_link_local6(r.stdout, iface) if r.returncode == 0 else None


def mac_default_router() -> Optional[str]:
    r = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=30)
    return parse_route_default(r.stdout) if r.returncode == 0 else None


def vfkit_for(name: str) -> list[MP.Proc]:
    """The vfkit processes whose kernel command line names shed `name`."""
    r = subprocess.run(["ps", "-ax", "-o", "pid=,comm="], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"ps failed with status {r.returncode}: {r.stderr.strip()}")
    out = []
    for line in r.stdout.splitlines():
        f = line.split(None, 1)
        if len(f) != 2 or not f[0].isdigit() or os.path.basename(f[1].strip()) != "vfkit":
            continue
        try:
            p = MP.read(int(f[0]))
        except (MP.NoProcess, OSError, ValueError):
            continue
        if vfkit_shed_name(p.argv) == name:
            out.append(p)
    return out


def vznet_processes() -> list[MP.Proc]:
    """Every process whose argv is `<exe> vz-net holder|stack ...`."""
    r = subprocess.run(["ps", "-ax", "-o", "pid="], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"ps failed with status {r.returncode}: {r.stderr.strip()}")
    out = []
    for line in r.stdout.split():
        if not line.isdigit():
            continue
        try:
            p = MP.read(int(line))
        except (MP.NoProcess, OSError, ValueError):
            continue
        if list(p.argv[1:2]) == ["vz-net"]:
            out.append(p)
    return out


def holder_dir(argv: Sequence[str]) -> Optional[str]:
    for i in range(len(argv) - 1):
        if argv[i] == "--dir":
            return argv[i + 1]
    return None


def _main(argv: list[str]) -> int:
    if argv[:1] == ["rule-sets"]:
        sys.stdout.write(G.rule_sets_yaml(G.hosts_from_env(gated_env())))
        return 0
    if argv[:1] == ["negctl-marks"] and len(argv) == 2:
        marks = binary_negctl_marks(argv[1])
        print(json.dumps({"binary": argv[1], "negctl": marks}))
        return 0
    print("usage: python -m fixtures.vzgated rule-sets | negctl-marks BINARY")
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))

