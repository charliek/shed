"""Process facts on macOS for the `[vz]` bypass suite (plan 044 C5), with no
`sudo`, no `/proc` and no pidfd.

A process is identified the way the server identifies its own helpers
(`internal/vznet/helper/proc_darwin.go`): its pid, its start time in
microseconds since the epoch (`sysctl kern.proc.pid`, `p_starttime`), and its
argv (`sysctl kern.procargs2`, which also carries the executable path the
process was started with and its environment). `lsof` gives its working
directory and executable file. macOS has no pidfd, so a signal is sent only
after the pid's start time and argv are read again and found unchanged
(`signal_verified`): the window between that read and `kill(2)` is a few
microseconds of this process's own code, and a reused pid would also need
the same start time.

The parsers are pure and unit-tested on Linux (`test_vz_fixture_units.py`);
the sysctl calls run only on darwin.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import signal as _signal
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

CTL_KERN = 1
KERN_PROC = 14
KERN_PROC_PID = 1
KERN_PROCARGS2 = 49
# struct extern_proc (sys/proc.h) on darwin/arm64 and amd64, the first member
# of struct kinfo_proc: p_un (16 bytes; p_starttime is a struct timeval of an
# int64 tv_sec and an int32 tv_usec), p_vmspace, p_sigacts, p_flag (int32 at
# 32), p_stat (int8 at 36), p_pid (int32 at 40).
_STARTTIME = 0
_STAT = 36
_PID = 40
_KINFO_MIN = 44
SZOMB = 5
LSOF = "/usr/sbin/lsof"


class NoProcess(LookupError):
    """No live process has this pid."""


@dataclass(frozen=True)
class Proc:
    """A process pinned by pid, start time (µs since the epoch) and argv."""

    pid: int
    start: int
    argv: tuple[str, ...]
    exe: str = ""  # the executable path from kern.procargs2

    def describe(self) -> str:
        return f"pid {self.pid} (start {self.start}, {' '.join(self.argv)[:160]})"


# --- pure parsers -------------------------------------------------------------


def parse_kinfo(buf: bytes) -> tuple[int, int, int]:
    """(pid, start time in µs, p_stat) from a `kern.proc.pid` record."""
    if len(buf) < _KINFO_MIN:
        raise NoProcess("kern.proc.pid: short record (no such process)")
    sec, usec = struct.unpack_from("<qi", buf, _STARTTIME)
    stat = struct.unpack_from("<b", buf, _STAT)[0]
    pid = struct.unpack_from("<i", buf, _PID)[0]
    return pid, sec * 1_000_000 + usec, stat


def parse_procargs2(buf: bytes) -> tuple[str, list[str], dict[str, str]]:
    """(executable path, argv, environment) from `kern.procargs2`: argc (a
    little-endian 32-bit int), the executable path, NUL padding, argc
    NUL-terminated arguments, then the environment's NUL-terminated
    KEY=VALUE strings up to an empty one."""
    if len(buf) < 4:
        raise ValueError("kern.procargs2: short")
    argc = struct.unpack_from("<I", buf, 0)[0]
    rest = buf[4:]
    i = rest.find(b"\0")
    if i < 0:
        raise ValueError("kern.procargs2: no executable path")
    exe = rest[:i].decode("utf-8", "replace")
    j = i
    while j < len(rest) and rest[j] == 0:
        j += 1
    parts = rest[j:].split(b"\0")
    if len(parts) < argc:
        raise ValueError(f"kern.procargs2: {len(parts)} strings, argc {argc}")
    argv = [p.decode("utf-8", "replace") for p in parts[:argc]]
    env: dict[str, str] = {}
    for p in parts[argc:]:
        if not p:
            break
        k, sep, v = p.decode("utf-8", "replace").partition("=")
        if sep and k and k not in env:
            env[k] = v
    return exe, argv, env


def parse_ps_ppid(text: str) -> dict[int, int]:
    """pid -> ppid from `ps -ax -o pid=,ppid=`."""
    out: dict[int, int] = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) == 2 and f[0].isdigit() and f[1].isdigit():
            out[int(f[0])] = int(f[1])
    return out


def parse_lsof_fields(text: str) -> dict[str, list[str]]:
    """fd -> names from `lsof -F fn` output (lines `p<pid>`, `f<fd>`,
    `n<name>`), e.g. {"cwd": [...], "txt": [...]}."""
    out: dict[str, list[str]] = {}
    fd = None
    for line in text.splitlines():
        if line.startswith("f"):
            fd = line[1:]
        elif line.startswith("n") and fd is not None:
            out.setdefault(fd, []).append(line[1:])
    return out


def parse_lsof_pids(text: str) -> set[int]:
    """The pids of `lsof -F p` output."""
    return {int(line[1:]) for line in text.splitlines() if line.startswith("p") and line[1:].isdigit()}


def parse_lsof_udp(text: str) -> list[tuple[str, str]]:
    """(local, peer) of each UDP socket in `lsof -nP -a -p PID -iUDP -F n`
    output: `n127.0.0.1:5000->1.2.3.4:123` or `n*:5000` (peer "")."""
    out = []
    for line in text.splitlines():
        if not line.startswith("n"):
            continue
        local, _, peer = line[1:].partition("->")
        out.append((local, peer))
    return out


def resolve_exec_path(exe: str, cwd: Optional[str]) -> str:
    """An executable path as the process was started with it, made absolute
    against its working directory (a relative path stays relative without
    one)."""
    if os.path.isabs(exe) or not cwd:
        return os.path.normpath(exe)
    return os.path.normpath(os.path.join(cwd, exe))


# --- darwin calls -------------------------------------------------------------


_libc = None


def _sysctl(mib: Sequence[int]) -> bytes:
    global _libc
    if sys.platform != "darwin":
        raise OSError("sysctl process facts are darwin-only")
    if _libc is None:
        _libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    arr = (ctypes.c_int * len(mib))(*mib)
    size = ctypes.c_size_t(0)
    if _libc.sysctl(arr, len(mib), None, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    buf = ctypes.create_string_buffer(size.value)
    if _libc.sysctl(arr, len(mib), buf, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return buf.raw[:size.value]


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def start_time(pid: int) -> int:
    """pid's start time in µs (NoProcess when none runs, or a zombie)."""
    if pid <= 0:
        raise NoProcess(f"pid {pid}")
    try:
        buf = _sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid])
    except OSError as e:
        if not alive(pid):
            raise NoProcess(f"pid {pid}") from e
        raise
    got, start, stat = parse_kinfo(buf)
    if got != pid or stat == SZOMB:
        raise NoProcess(f"pid {pid}")
    return start


def procargs(pid: int) -> tuple[str, list[str], dict[str, str]]:
    try:
        buf = _sysctl([CTL_KERN, KERN_PROCARGS2, pid])
    except OSError as e:
        if not alive(pid):
            raise NoProcess(f"pid {pid}") from e
        raise
    return parse_procargs2(buf)


def read(pid: int) -> Proc:
    """pid pinned now (NoProcess when none runs)."""
    start = start_time(pid)
    exe, argv, _ = procargs(pid)
    if start_time(pid) != start:
        raise NoProcess(f"pid {pid} was replaced while it was read")
    return Proc(pid=pid, start=start, argv=tuple(argv), exe=exe)


def environment(pid: int) -> dict[str, str]:
    return procargs(pid)[2]


def same(p: Proc) -> bool:
    """Whether p's pid still runs with the same start time and argv."""
    try:
        now = read(p.pid)
    except (NoProcess, OSError, ValueError):
        return False
    return now.start == p.start and now.argv == p.argv


def gone(p: Proc) -> bool:
    try:
        return start_time(p.pid) != p.start
    except NoProcess:
        return True


def wait_gone(p: Proc, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if gone(p):
            return True
        time.sleep(0.2)
    return gone(p)


def signal_verified(p: Proc, sig: int) -> None:
    """Send sig to p only if its pid still runs with p's start time and
    argv, read right now; ValueError (nothing sent) otherwise."""
    if not same(p):
        raise ValueError(f"not signalling: {p.describe()} is no longer that process")
    os.kill(p.pid, sig)


def stop_verified(p: Proc, timeout: float = 30.0) -> None:
    """SIGTERM p (verified), wait, then SIGKILL it (verified again) if it
    is still the same process. ValueError when the first signal is
    refused; RuntimeError when it survives both."""
    signal_verified(p, _signal.SIGTERM)
    if wait_gone(p, timeout):
        return
    if same(p):
        os.kill(p.pid, _signal.SIGKILL)
    if not wait_gone(p, 10):
        raise RuntimeError(f"{p.describe()} survives SIGTERM and SIGKILL")


def ppids() -> dict[int, int]:
    r = subprocess.run(["ps", "-ax", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise OSError(f"ps: {r.stderr.strip()}")
    return parse_ps_ppid(r.stdout)


def children(pid: int) -> list[int]:
    return sorted(c for c, pp in ppids().items() if pp == pid)


def lsof_files(pid: int) -> dict[str, list[str]]:
    """The process's cwd and txt (executable and libraries) paths."""
    r = subprocess.run([LSOF, "-nP", "-a", "-p", str(pid), "-d", "cwd,txt", "-F", "fn"],
                       capture_output=True, text=True, timeout=30)
    return parse_lsof_fields(r.stdout)


def executable(pid: int) -> str:
    """The real path of the file pid runs (lsof's first txt entry)."""
    txt = lsof_files(pid).get("txt") or []
    if not txt:
        raise NoProcess(f"lsof shows no executable for pid {pid}")
    return os.path.realpath(txt[0])


def cwd(pid: int) -> Optional[str]:
    c = lsof_files(pid).get("cwd") or []
    return c[0] if c else None


def tcp_listeners(port: int) -> set[int]:
    """The pids listening on TCP port (any address)."""
    r = subprocess.run([LSOF, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-F", "p"],
                       capture_output=True, text=True, timeout=30)
    return parse_lsof_pids(r.stdout)


def udp_sockets(pid: int) -> list[tuple[str, str]]:
    r = subprocess.run([LSOF, "-nP", "-a", "-p", str(pid), "-iUDP", "-F", "n"],
                       capture_output=True, text=True, timeout=30)
    return parse_lsof_udp(r.stdout)


def proc_env_value(env: Mapping[str, str], key: str) -> Optional[str]:
    v = env.get(key)
    return v if v else None
