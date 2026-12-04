"""Tripwire listeners on a Firecracker server's host, for the bypass suite
(`test_network_gated.py`).

A tripwire is a listener on one of the host's own IPv4 addresses, on a high
port, that logs every connection or datagram it receives with its source. A
probe from a gated shed that must fail passes only when it failed AND the
tripwire it aimed at logged nothing (plan 043 §5.3).

On every global IPv4 address the host has (`ip -4 -br addr`, read at run
time: the server's bridge gateway, the LAN, the tailnet, Docker's bridges,
other shed bridges; never written down here) it starts, as the SSH user and
without sudo:

| Listener | Port | Answers |
|---|---|---|
| `tcp` | base | `TRIPWIRE\\n` at once, then `TRIPWIRE echo\\n` to every read, for up to 300 s (a gap probe keeps the connection and writes to it later) |
| `udp` | base + 1 | `TRIPWIRE\\n` to every datagram |
| `dns` | base + 2 | a DNS answer (`A 192.0.2.1` for an A question, an empty answer otherwise): a resolver a probe could use |

Each listener logs one JSON line per connection or datagram to
`<dir>/hits.jsonl` (`ts`, `proto`, `listen` as `addr:port`, `src` as
`ip:port`). The server is one Python program (`SERVER_SOURCE`) shipped over
SSH; the host needs `python3`. It stops by itself after `max_seconds`, so a
run that dies leaves nothing for long. Once it is ready its pid and start
time (field 22 of `/proc/<pid>/stat`) are pinned: every read of the log
checks that the same process still runs, and `stop()` signals it through a
pidfd opened on the pinned process (`STOP_SOURCE`: SIGTERM, a wait on the
pidfd, then SIGKILL through the same pidfd), so a reused pid is never
signalled, then removes the directory.

Before a tripwire is trusted it is proved reachable without the fence: from
the host itself (`probe_command`, the same program in client mode) and from
an open shed (the suite's probe script). A dead target fails the setup: a
silent tripwire behind a dead listener proves nothing.

**The evidence fails closed.** Reading the log fails (`TripwireError`) when
the program is no longer running in its directory or the log cannot be
read, and when the log has lost history (fewer lines, or fewer hits for a
listener, than an earlier read): a leak cannot hide behind a dead listener
or a truncated log. Every refusal the suite relies on is bracketed by
`heartbeat`: each listener it aims at is reached from the host just before
and just after, and each must log that new record. The probe's hits are
read from the snapshot taken after the trailing heartbeat
(`Tripwire.trailing_hits`), whose last line must be the heartbeat's own
record: a hit the probe caused that landed while the heartbeat ran is
counted, and one that landed after it fails the read.

The pure parts (address discovery, the listener plan, command building, log
parsing, the leak check) are unit-tested in `test_fixture_units.py`.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import shlex
import uuid
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Optional, Sequence

# The default first port; tcp, udp and dns take base, base + 1, base + 2.
DEFAULT_BASE_PORT = 47310
# How long a started tripwire lives at most (seconds) when nobody stops it.
DEFAULT_MAX_SECONDS = 4 * 3600
# The remote directory's shape: stop() removes only a directory of this form.
DIR_RE = re.compile(r"/tmp/shed-tripwire-[0-9a-f]{12}")

PROTOS = ("tcp", "udp", "dns")

# Roles of the host's addresses, by interface.
ROLE_GATEWAY = "gateway"        # the server under test's bridge
ROLE_SHED_BRIDGE = "shed_bridge"  # another shed server's bridge (shed-br*)
ROLE_TAILNET = "tailnet"
ROLE_DOCKER = "docker"
ROLE_LAN = "lan"
ROLE_OTHER = "other"            # libvirt, other virtual links
ROLES = (ROLE_GATEWAY, ROLE_LAN, ROLE_TAILNET, ROLE_DOCKER, ROLE_SHED_BRIDGE, ROLE_OTHER)


@dataclass(frozen=True)
class HostAddress:
    iface: str
    addr: str
    role: str


@dataclass(frozen=True)
class Listener:
    proto: str  # tcp, udp or dns
    addr: str
    port: int
    role: str
    iface: str

    @property
    def listen(self) -> str:
        return f"{self.addr}:{self.port}"

    @property
    def spec(self) -> str:
        return f"{self.proto}:{self.addr}:{self.port}"


@dataclass(frozen=True)
class Hit:
    ts: float
    proto: str
    listen: str
    src_ip: str
    src_port: int

    @property
    def key(self) -> tuple[str, str]:
        return (self.proto, self.listen)


def role_of(iface: str, addr: str, bridge: str) -> str:
    """Which role an address plays, from its interface (and, for a tailnet
    address on an unusual interface, its range)."""
    if iface == bridge:
        return ROLE_GATEWAY
    if iface.startswith("shed-br"):
        return ROLE_SHED_BRIDGE
    if iface.startswith("tailscale") or ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10"):
        return ROLE_TAILNET
    if iface.startswith("docker") or iface.startswith("br-"):
        return ROLE_DOCKER
    if iface.startswith(("virbr", "veth", "lxc", "vnet", "tap", "tun", "wg", "zt")):
        return ROLE_OTHER
    return ROLE_LAN


def parse_ip_br_addr(text: str, bridge: str) -> list[HostAddress]:
    """The host's global IPv4 addresses from `ip -4 -br addr` (loopback and
    link-local left out), each with its role. An interface named `x@y`
    (a veth) is `x`."""
    out: list[HostAddress] = []
    seen: set[str] = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        iface = fields[0].split("@", 1)[0]
        for cidr in fields[2:]:
            addr = cidr.split("/", 1)[0]
            try:
                ip = ipaddress.IPv4Address(addr)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or addr in seen:
                continue
            seen.add(addr)
            out.append(HostAddress(iface=iface, addr=addr, role=role_of(iface, addr, bridge)))
    return out


def plan_listeners(addresses: Sequence[HostAddress], base_port: int) -> list[Listener]:
    """The listeners for these addresses: tcp, udp and dns on base, base + 1
    and base + 2 of each."""
    if not 1024 < base_port <= 65533:
        raise ValueError(f"tripwire base port {base_port} is not a high port (1025-65533)")
    out = []
    for a in addresses:
        for i, proto in enumerate(PROTOS):
            out.append(Listener(proto=proto, addr=a.addr, port=base_port + i, role=a.role, iface=a.iface))
    return out


def parse_hits(text: str) -> list[Hit]:
    """The hits in a `hits.jsonl` (a torn last line is skipped)."""
    hits = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            ip, _, port = str(d["src"]).rpartition(":")
            hits.append(Hit(ts=float(d["ts"]), proto=str(d["proto"]), listen=str(d["listen"]), src_ip=ip, src_port=int(port)))
        except (ValueError, KeyError, TypeError):
            continue
    return hits


def count_by_key(hits: Iterable[Hit]) -> dict[tuple[str, str], int]:
    counts: dict[tuple[str, str], int] = {}
    for h in hits:
        counts[h.key] = counts.get(h.key, 0) + 1
    return counts


class TripwireError(RuntimeError):
    """The tripwire's evidence cannot be trusted: its program stopped, its
    log could not be read, or the log lost history."""


def new_hits(before: Mapping[tuple[str, str], int], after: Mapping[tuple[str, str], int],
             keys: Optional[Iterable[tuple[str, str]]] = None) -> dict[tuple[str, str], int]:
    """How many hits each listener (of keys, or any) gained between two
    counts. A listener with fewer hits after than before raises
    TripwireError: the log lost history, so a silence proves nothing."""
    wanted = set(keys) if keys is not None else set(before) | set(after)
    lost = sorted(k for k in wanted if after.get(k, 0) < before.get(k, 0))
    if lost:
        raise TripwireError(f"the tripwire log lost hits of {lost}")
    return {k: after.get(k, 0) - before.get(k, 0) for k in wanted if after.get(k, 0) - before.get(k, 0) > 0}


def foreign_hits(hits: Iterable[Hit], allowed_sources: Iterable[str],
                 windows: Iterable[tuple[str, float, float]] = ()) -> list[Hit]:
    """The hits a fenced shed may have made: every hit whose source is not
    an allowed one (the open shed doing the controls, the host's own
    addresses doing its self-check), unless it falls in a window where a
    source was expected to get through (a deleted table's gap, a negative
    control): `(source ip, from ts, to ts)`."""
    allowed = set(allowed_sources)
    ws = list(windows)
    out = []
    for h in hits:
        if h.src_ip in allowed:
            continue
        if any(src == h.src_ip and lo <= h.ts <= hi for src, lo, hi in ws):
            continue
        out.append(h)
    return out


def remote_dir(token: Optional[str] = None) -> str:
    d = f"/tmp/shed-tripwire-{token or uuid.uuid4().hex[:12]}"
    if not DIR_RE.fullmatch(d):
        raise ValueError(f"tripwire directory {d!r} is not /tmp/shed-tripwire-<12 hex>")
    return d


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def start_command(d: str, listeners: Sequence[Listener], max_seconds: int = DEFAULT_MAX_SECONDS) -> str:
    """The host command that writes the server into d and starts it
    detached (its pid in d/pid)."""
    if not DIR_RE.fullmatch(d):
        raise ValueError(f"tripwire directory {d!r} is not /tmp/shed-tripwire-<12 hex>")
    if not listeners:
        raise ValueError("no listeners")
    specs = " ".join(shlex.quote(l.spec) for l in listeners)
    qd = shlex.quote(d)
    return (
        f"set -e; umask 077; mkdir {qd}; "
        f"echo {_b64(SERVER_SOURCE)} | base64 -d > {qd}/tripwire.py; "
        f"setsid nohup python3 {qd}/tripwire.py serve --dir {qd} --max-seconds {int(max_seconds)} {specs} "
        f"> {qd}/stderr.log 2>&1 < /dev/null & echo $! > {qd}/pid"
    )


def ready_command(d: str) -> str:
    return f"cat {shlex.quote(d)}/ready.json 2>/dev/null || true"


def pin_command(d: str) -> str:
    """The host command printing `PIN <pid> <start>` for the program in d
    (its pid from d/pid, its start time from /proc), only when that pid's
    command line names d's program."""
    if not DIR_RE.fullmatch(d):
        raise ValueError(f"tripwire directory {d!r} is not /tmp/shed-tripwire-<12 hex>")
    return pin_program_command(d, f"{d}/tripwire.py")


def pin_program_command(d: str, program: str) -> str:
    """pin_command for any detached program that recorded its pid in d/pid
    and whose command line names program."""
    qd = shlex.quote(d)
    prog = shlex.quote(program)
    return (
        f"p=$(cat {qd}/pid 2>/dev/null); case \"$p\" in ''|*[!0-9]*) exit 3;; esac; "
        f"tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -qF -- {prog} || exit 3; "
        f"s=$(cat /proc/$p/stat) || exit 3; s=${{s##*) }}; set -- $s; echo \"PIN $p ${{20}}\""
    )


def parse_pin(text: str) -> Optional[tuple[int, int]]:
    m = re.search(r"^PIN (\d+) (\d+)$", text or "", re.M)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _alive_check(d: str, pid: int, start: int) -> str:
    """Shell: exit 3 unless the pinned process (pid, start) runs d's program."""
    if pid <= 1 or start <= 0:
        raise ValueError(f"pin {pid} {start}")
    prog = shlex.quote(f"{d}/tripwire.py")
    return (
        f"{{ s=$(cat /proc/{pid}/stat 2>/dev/null) && s=${{s##*) }} && set -- $s && [ \"${{20}}\" = {start} ] "
        f"&& tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null | grep -qF -- {prog}; }} "
        f"|| {{ echo 'the tripwire program in {d} (pid {pid}, start {start}) is not running' >&2; exit 3; }}"
    )


def hits_command(d: str, pid: int, start: int) -> str:
    """The host command that prints the log, only while the pinned program
    still runs in d (exit 3 when it does not; cat's own failure otherwise)."""
    if not DIR_RE.fullmatch(d):
        raise ValueError(f"tripwire directory {d!r} is not /tmp/shed-tripwire-<12 hex>")
    return f"{_alive_check(d, pid, start)}; cat {shlex.quote(d)}/hits.jsonl"


# Run on the host as the tripwire's own user: `python3 -c ... PID START PROG`.
# Opens a pidfd on PID, then checks its start time and command line (so the
# pidfd is the pinned process), sends SIGTERM through it, waits on it, and
# sends SIGKILL through the same pidfd if it has not gone. Prints GONE,
# ABSENT (not that process: nothing signalled) or STUCK.
STOP_SOURCE = r'''
import os, select, signal, sys
pid, start, prog = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
try:
    fd = os.pidfd_open(pid)
except (ProcessLookupError, OSError):
    print("ABSENT"); sys.exit(0)
try:
    with open("/proc/%d/stat" % pid) as f:
        st = f.read()
    with open("/proc/%d/cmdline" % pid, "rb") as f:
        cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
except OSError:
    print("ABSENT"); sys.exit(0)
if int(st[st.rindex(")") + 2:].split()[19]) != start or prog not in cmd:
    print("ABSENT"); sys.exit(0)
def gone(t):
    p = select.poll(); p.register(fd, select.POLLIN)
    return bool(p.poll(int(t * 1000)))
try:
    signal.pidfd_send_signal(fd, signal.SIGTERM)
except ProcessLookupError:
    print("GONE"); sys.exit(0)
if gone(2):
    print("GONE"); sys.exit(0)
try:
    signal.pidfd_send_signal(fd, signal.SIGKILL)
except ProcessLookupError:
    pass
print("GONE" if gone(5) else "STUCK")
'''


def pidfd_stop_command(pin: tuple[int, int], program: str) -> str:
    """The host command that stops the pinned process (pid, start) running
    program through a pidfd (STOP_SOURCE)."""
    if pin[0] <= 1 or pin[1] <= 0:
        raise ValueError(f"pin {pin}")
    code = "import base64;exec(base64.b64decode(%r))" % base64.b64encode(STOP_SOURCE.encode()).decode()
    return " ".join(shlex.quote(a) for a in ["python3", "-c", code, str(int(pin[0])), str(int(pin[1])), program])


def stop_command(d: str, pin: Optional[tuple[int, int]]) -> str:
    """The host command that stops the pinned program in d through a pidfd
    (STOP_SOURCE) and removes d. With no pin (it never became ready)
    nothing is signalled: d is removed and the program ends at its
    max_seconds."""
    if not DIR_RE.fullmatch(d):
        raise ValueError(f"tripwire directory {d!r} is not /tmp/shed-tripwire-<12 hex>")
    qd = shlex.quote(d)
    if pin is None:
        return f"rm -rf {qd}"
    return pidfd_stop_command(pin, f"{d}/tripwire.py") + f"; rm -rf {qd}"


def heartbeat_last_problem(hits: Sequence["Hit"], keys: Iterable[tuple[str, str]], host_addrs: Iterable[str]) -> Optional[str]:
    """Why the snapshot read after a heartbeat over keys does not end in it:
    the last line read must be a record of one of keys from the host, and
    each key's last record must be the host's."""
    wanted, hosts = set(keys), set(host_addrs)
    if not wanted:
        return None
    if not hits:
        return "the log is empty after the heartbeat"
    last = hits[-1]
    if last.key not in wanted or last.src_ip not in hosts:
        return f"the last record read is not the heartbeat's ({last.key} from {last.src_ip}): a later hit landed"
    per: dict[tuple[str, str], Hit] = {}
    for h in hits:
        per[h.key] = h
    late = sorted(k for k in wanted if k not in per or per[k].src_ip not in hosts)
    if late:
        return f"after the heartbeat, the last record of {late} is not the host's"
    return None


def probe_hits(before: Mapping[tuple[str, str], int], hb_before: Mapping[tuple[str, str], int],
               hits: Sequence["Hit"], keys: Iterable[tuple[str, str]], host_addrs: Iterable[str]) -> int:
    """The hits a probe made on keys: every record after `before` (the
    counts just before the probe) up to `hb_before` (just before the
    trailing heartbeat), and every record from a source other than the host
    after that (one that landed during the heartbeat)."""
    wanted, hosts = set(keys), set(host_addrs)
    new_hits(before, count_by_key(hits), wanted)  # raises when history was lost
    seen: dict[tuple[str, str], int] = {}
    n = 0
    for h in hits:
        if h.key not in wanted:
            continue
        i = seen[h.key] = seen.get(h.key, 0) + 1
        if i <= before.get(h.key, 0):
            continue
        if i <= hb_before.get(h.key, 0) or h.src_ip not in hosts:
            n += 1
    return n


def probe_command(d: str, listener: Listener) -> str:
    """The host command that proves one listener answers, from the host
    itself (the program's client mode); exit 0 when it does."""
    qd = shlex.quote(d)
    return f"python3 {qd}/tripwire.py probe {shlex.quote(listener.spec)}"


def parse_ready(text: str) -> Optional[dict]:
    """ready.json once the server has bound (None before)."""
    try:
        d = json.loads(text)
    except ValueError:
        return None
    return d if isinstance(d, dict) and "bound" in d else None


class Tripwire:
    """The listeners on one host, started and read over `run` (a callable
    that runs a shell command on the host and returns a CompletedProcess;
    `RemoteServer.ssh_run`)."""

    def __init__(self, run: Callable, listeners: Sequence[Listener], d: Optional[str] = None) -> None:
        self.run = run
        self.listeners = list(listeners)
        self.dir = d or remote_dir()
        self.started = False
        self.pin: Optional[tuple[int, int]] = None  # (pid, start) once ready
        # The host's own addresses (a heartbeat's records come from them).
        self.host_addrs = frozenset({l.addr for l in self.listeners} | {"127.0.0.1"})
        # The most the log has held: its line count and each listener's hits.
        self._lines = 0
        self._counts: dict[tuple[str, str], int] = {}

    def start(self, wait_s: float = 10.0) -> dict:
        import time

        r = self.run(start_command(self.dir, self.listeners), timeout=30)
        if r.returncode != 0:
            raise RuntimeError(f"tripwire start failed: {r.stderr.strip()}")
        self.started = True
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            ready = parse_ready(self.run(ready_command(self.dir), timeout=15).stdout)
            if ready is not None:
                if ready.get("errors"):
                    raise RuntimeError(f"tripwire listeners failed to bind: {ready['errors']}")
                pin = parse_pin(self.run(pin_command(self.dir), timeout=15).stdout)
                if pin is None or pin[0] != ready.get("pid"):
                    raise RuntimeError(f"tripwire: cannot pin the program in {self.dir} (ready pid {ready.get('pid')}, pin {pin})")
                self.pin = pin
                return ready
            time.sleep(0.3)
        err = self.run(f"cat {shlex.quote(self.dir)}/stderr.log 2>/dev/null || true", timeout=15).stdout
        raise RuntimeError(f"tripwire not ready after {wait_s:.0f} s: {err.strip()[-500:]}")

    def stop(self) -> None:
        if self.started:
            r = self.run(stop_command(self.dir, self.pin), timeout=30)
            self.started = False
            if self.pin is not None and "STUCK" in (r.stdout or ""):
                raise RuntimeError(f"the tripwire program (pid {self.pin[0]}) did not stop")

    def hits(self) -> list[Hit]:
        """Every hit so far. TripwireError when the program is not running,
        the log cannot be read, or it holds less than an earlier read."""
        if self.pin is None:
            raise TripwireError("the tripwire program was never pinned (not ready)")
        r = self.run(hits_command(self.dir, *self.pin), timeout=30)
        if r.returncode != 0:
            raise TripwireError(f"cannot read the tripwire log (exit {r.returncode}): {r.stderr.strip()[-300:]}")
        lines = sum(1 for line in r.stdout.splitlines() if line.strip())
        hits = parse_hits(r.stdout)
        counts = count_by_key(hits)
        if lines < self._lines:
            raise TripwireError(f"the tripwire log lost history: {lines} line(s), {self._lines} before")
        new_hits(self._counts, counts)  # raises when a listener lost hits
        self._lines, self._counts = lines, counts
        return hits

    def counts(self) -> dict[tuple[str, str], int]:
        return count_by_key(self.hits())

    def probe_from_host(self, listener: Listener) -> bool:
        return self.run(probe_command(self.dir, listener), timeout=30).returncode == 0

    def heartbeat(self, keys: Iterable[tuple[str, str]]) -> tuple[dict, list]:
        """Reach each listener of keys from the host and require the new
        record in the log (TripwireError otherwise): a fresh proof, made
        right next to the probe it brackets, that the listener answers and
        its log records. The snapshot read after it must end in the
        heartbeat's own records (heartbeat_last_problem). Returns (the
        counts just before it, the hits read after it)."""
        wanted = sorted(set(keys))
        if not wanted:
            hits = self.hits()
            return count_by_key(hits), hits
        by_key = {(l.proto, l.listen): l for l in self.listeners}
        before = self.counts()
        dead = []
        for k in wanted:
            if k not in by_key or not self.probe_from_host(by_key[k]):
                dead.append(k)
        hits = self.hits()
        after = count_by_key(hits)
        silent = [k for k in wanted if k not in dead and after.get(k, 0) <= before.get(k, 0)]
        if dead or silent:
            raise TripwireError(f"tripwire listeners that did not answer the host: {dead}; that answered but logged nothing: {silent}")
        last = heartbeat_last_problem(hits, wanted, self.host_addrs)
        if last:
            raise TripwireError(f"tripwire heartbeat: {last}")
        return before, hits

    def trailing_hits(self, before: Mapping[tuple[str, str], int], keys: Iterable[tuple[str, str]]) -> int:
        """The hits on keys since `before` (counts taken right before the
        probe), from the snapshot read after a trailing heartbeat (see
        probe_hits): the verdict's evidence."""
        wanted = set(keys)
        if not wanted:
            return 0
        hb_before, hits = self.heartbeat(wanted)
        return probe_hits(before, hb_before, hits, wanted, self.host_addrs)

    def find(self, proto: str, role: Optional[str] = None, addr: Optional[str] = None) -> list[Listener]:
        return [l for l in self.listeners if l.proto == proto and (role is None or l.role == role)
                and (addr is None or l.addr == addr)]


# The server and its client mode, run on the host with python3 (no
# third-party modules). `serve --dir D [--max-seconds N] proto:addr:port...`
# binds every listener it can, writes D/ready.json ({"pid", "bound",
# "errors"}), and logs to D/hits.jsonl. `probe proto:addr:port` exits 0 when
# that listener answers.
SERVER_SOURCE = r'''
import json, os, selectors, signal, socket, struct, sys, time

def parse_spec(spec):
    proto, addr, port = spec.split(":")
    if proto not in ("tcp", "udp", "dns"):
        raise ValueError("bad proto " + proto)
    return proto, addr, int(port)

def dns_answer(q):
    if len(q) < 12:
        return None
    qid, flags, qdcount = struct.unpack("!HHH", q[:6])
    if qdcount < 1:
        return None
    i = 12
    while i < len(q) and q[i] != 0:
        i += q[i] + 1
    end = i + 5
    if end > len(q):
        return None
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    answer, ancount = b"", 0
    if qtype == 1:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
        ancount = 1
    header = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100), 1, ancount, 0, 0)
    return header + q[12:end] + answer

def dns_query(name):
    q = struct.pack("!HHHHHH", 0x5eed, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", 1, 1)

def serve(d, specs, max_seconds):
    sel = selectors.DefaultSelector()
    log = open(os.path.join(d, "hits.jsonl"), "a", buffering=1)
    bound, errors = [], []
    for spec in specs:
        try:
            proto, addr, port = parse_spec(spec)
            if proto == "tcp":
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((addr, port))
                s.listen(64)
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind((addr, port))
            s.setblocking(False)
            sel.register(s, selectors.EVENT_READ, ("listen", proto, "%s:%d" % (addr, port)))
            bound.append(spec)
        except (OSError, ValueError) as e:
            errors.append({"spec": spec, "error": str(e)})
    tmp = os.path.join(d, "ready.json.tmp")
    with open(tmp, "w") as f:
        json.dump({"pid": os.getpid(), "bound": bound, "errors": errors}, f)
    os.rename(tmp, os.path.join(d, "ready.json"))

    def record(proto, listen, src):
        log.write(json.dumps({"ts": time.time(), "proto": proto, "listen": listen, "src": "%s:%d" % src}) + "\n")

    stop = [False]
    signal.signal(signal.SIGTERM, lambda *a: stop.__setitem__(0, True))
    deadline = time.monotonic() + max_seconds
    conns = {}
    while not stop[0] and time.monotonic() < deadline:
        for key, _ in sel.select(timeout=1.0):
            kind, proto, listen = key.data
            sock = key.fileobj
            try:
                if kind == "listen" and proto == "tcp":
                    c, src = sock.accept()
                    record("tcp", listen, src)
                    c.setblocking(False)
                    try:
                        c.send(b"TRIPWIRE\n")
                    except OSError:
                        pass
                    sel.register(c, selectors.EVENT_READ, ("conn", "tcp", listen))
                    conns[c] = time.monotonic()
                elif kind == "listen":
                    data, src = sock.recvfrom(4096)
                    record(proto, listen, src)
                    reply = dns_answer(data) if proto == "dns" else b"TRIPWIRE\n"
                    if reply:
                        sock.sendto(reply, src)
                else:
                    data = sock.recv(4096)
                    if data:
                        sock.send(b"TRIPWIRE echo\n")
                    else:
                        sel.unregister(sock)
                        conns.pop(sock, None)
                        sock.close()
            except OSError:
                if kind == "conn":
                    try:
                        sel.unregister(sock)
                    except (KeyError, ValueError):
                        pass
                    conns.pop(sock, None)
                    sock.close()
        now = time.monotonic()
        for c, opened in list(conns.items()):
            if now - opened > 300:
                sel.unregister(c)
                conns.pop(c, None)
                c.close()

def probe(spec):
    proto, addr, port = parse_spec(spec)
    try:
        if proto == "tcp":
            s = socket.create_connection((addr, port), timeout=4)
            s.settimeout(4)
            ok = s.recv(64).startswith(b"TRIPWIRE")
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(4)
            s.sendto(dns_query("tripwire.example.test") if proto == "dns" else b"host-check\n", (addr, port))
            data, _ = s.recvfrom(4096)
            ok = (len(data) > 12 and data[:2] == b"\x5e\xed") if proto == "dns" else data.startswith(b"TRIPWIRE")
    except OSError as e:
        print("%s: %s" % (spec, e))
        return 1
    print("%s: %s" % (spec, "answered" if ok else "wrong answer"))
    return 0 if ok else 1

def main(argv):
    if argv[:1] == ["probe"] and len(argv) == 2:
        return probe(argv[1])
    if argv[:1] != ["serve"]:
        print("usage: tripwire.py serve --dir D [--max-seconds N] proto:addr:port... | probe proto:addr:port")
        return 2
    args, d, max_seconds, specs = argv[1:], None, 4 * 3600, []
    while args:
        a = args.pop(0)
        if a == "--dir":
            d = args.pop(0)
        elif a == "--max-seconds":
            max_seconds = int(args.pop(0))
        else:
            specs.append(a)
    if not d or not specs:
        print("serve needs --dir and at least one listener")
        return 2
    serve(d, specs, max_seconds)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
