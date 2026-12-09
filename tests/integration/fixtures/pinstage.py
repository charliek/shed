"""Pinned directories (plan 045 C5): writes that a directory swapped in
after a check cannot redirect.

A directory is **pinned** by an `O_DIRECTORY|O_NOFOLLOW` descriptor opened
from `/` one component at a time (`open_dir`), so the path must be a real
path (no component a link) and the descriptor stays the directory that was
checked whatever is renamed over its path later. Every write then goes
through that descriptor (`dir_fd`): a fresh temporary file created
exclusively (`O_CREAT|O_EXCL|O_NOFOLLOW`, never a name left behind or a
link followed), its bytes written and read back by digest there, then
`os.rename(..., src_dir_fd=, dst_dir_fd=)` over the destination name in the
same directory.

Standard library only, so the same file runs on a server's host as a
program (`python3 -I -c <this file> <command> ...`, `remote_command()`):

- `install <install_dir> <real_install> <build_dir> <file>=<sha256>...`:
  stage each build file into the pinned install directory, each checked
  against its digest before the rename, then rename them all; prints
  `sha256sum`-shaped lines for each source as read and each installed file
  as read back through the descriptor, or `REFUSED <why>` (exit 3, nothing
  renamed).
- `write <directory> <name>`: standard input into `<directory>/<name>`
  (0600), the directory resolved and pinned first; prints `WROTE`.

Used by `fixtures/measure.py` (the Firecracker install, the Mac's verified
copies of the builds, the scripts' `--json` reports) and
`test_gate_credentials.py` (the fake upstream's value files).
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import uuid

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


class Refused(ValueError):
    """A pinned write that was not made (nothing renamed)."""


def _plain_name(name: str) -> str:
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise Refused(f"{name!r} is not a plain file name")
    return name


def open_dir(path: str) -> int:
    """An O_DIRECTORY descriptor of path, opened from / one component at a
    time with O_NOFOLLOW: path must be absolute and normalised, and no
    component of it may be a link. The caller closes it."""
    if not path.startswith("/") or os.path.normpath(path) != path or "\0" in path:
        raise Refused(f"{path!r} is not an absolute, normalised path")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in [p for p in path.split("/") if p]:
            try:
                nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as e:
                raise Refused(f"{path}: component {part!r}: {e.strerror} (a link, or not a directory)") from e
            os.close(fd)
            fd = nfd
    except BaseException:
        os.close(fd)
        raise
    return fd


def same_dir(fd: int, path: str) -> bool:
    """Whether path (followed) is the directory fd pins."""
    try:
        a, b = os.stat(path), os.fstat(fd)
    except OSError:
        return False
    return stat.S_ISDIR(a.st_mode) and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def pin(path: str, real: str = "") -> int:
    """The pinned descriptor of a directory: real (default the real path of
    path) opened component by component, and path must still be that very
    directory (by device and inode)."""
    real = real or os.path.realpath(path)
    fd = open_dir(real)
    if not same_dir(fd, path):
        os.close(fd)
        raise Refused(f"{path} is not the directory {real} (it was swapped, or resolves elsewhere)")
    return fd


def digest_at(dfd: int, name: str) -> str:
    """The sha256 of the regular file name in the pinned directory (never a
    link followed)."""
    fd = os.open(_plain_name(name), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused(f"{name} is not a regular file")
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
        return h.hexdigest()
    finally:
        os.close(fd)


def read_source(path: str) -> tuple[bytes, str]:
    """A source file's bytes and their sha256 (the digest is of these very
    bytes, which are what is staged)."""
    with open(path, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Refused(f"{path} is not a regular file")
        data = f.read()
    return data, hashlib.sha256(data).hexdigest()


def stage(dfd: int, name: str, data: bytes, mode: int, want: str = "") -> tuple[str, str]:
    """data as a fresh temporary file beside name in the pinned directory,
    created exclusively, read back by digest there (equal to want when
    given). Returns (temporary name, digest); the caller renames it with
    commit() or removes it with discard()."""
    _plain_name(name)
    tmp = f".{name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), mode,
                 dir_fd=dfd)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        got = digest_at(dfd, tmp)
        if want and got != want:
            raise Refused(f"{name}: the staged copy is {got}, not {want}")
    except BaseException:
        discard(dfd, tmp)
        raise
    return tmp, got


def commit(dfd: int, tmp: str, name: str) -> str:
    """Rename the staged tmp over name, both in the pinned directory; the
    installed file's digest, read back through the descriptor."""
    os.rename(tmp, _plain_name(name), src_dir_fd=dfd, dst_dir_fd=dfd)
    return digest_at(dfd, name)


def discard(dfd: int, tmp: str) -> None:
    try:
        os.unlink(tmp, dir_fd=dfd)
    except OSError:
        pass


def install(install_dir: str, real_install: str, build_dir: str, wants: dict[str, str]) -> list[str]:
    """Each build file into the pinned install directory (mode 0755): every
    one read, checked against its digest and staged first, then all
    renamed. sha256sum-shaped lines: each source as read, each installed
    file as read back. Refused (nothing renamed) on any mismatch."""
    if os.path.normpath(build_dir) == os.path.normpath(install_dir):
        raise Refused("the build directory is the install directory")
    dfd = pin(install_dir, real_install)
    staged: list[tuple[str, str]] = []
    out: list[str] = []
    try:
        for f, want in wants.items():
            data, got = read_source(os.path.join(build_dir, _plain_name(f)))
            out.append(f"{got}  {build_dir}/{f}")
            if got != want:
                raise Refused(f"{build_dir}/{f} is {got}, not the build measured at the start ({want})")
            tmp, _ = stage(dfd, f, data, 0o755, want)
            staged.append((tmp, f))
        if not same_dir(dfd, install_dir):
            raise Refused(f"{install_dir} was swapped while the builds were staged")
        while staged:
            tmp, f = staged.pop(0)
            out.append(f"{commit(dfd, tmp, f)}  {install_dir}/{f}")
        return out
    finally:
        for tmp, _ in staged:
            discard(dfd, tmp)
        os.close(dfd)


def write(directory: str, name: str, data: bytes, mode: int = 0o600) -> None:
    """data into directory/name (mode), the directory resolved and pinned
    first, through an exclusive temporary file renamed in it."""
    dfd = pin(directory)
    try:
        tmp, _ = stage(dfd, name, data, mode)
        commit(dfd, tmp, name)
    finally:
        os.close(dfd)


def create_exclusive(path: str, mode: int = 0o600):
    """A new file at path, opened for writing: its directory resolved,
    pinned, owned by this user and writable by nobody else, the file
    created exclusively (an existing file or a link is refused)."""
    d, name = os.path.split(os.path.abspath(path))
    dfd = pin(d)
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise Refused(f"the output directory {d} is not this user's own, or others may write to it")
        try:
            fd = os.open(_plain_name(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | getattr(os, "O_CLOEXEC", 0), mode, dir_fd=dfd)
        except FileExistsError as e:
            raise Refused(f"{path} exists: a report is never written over a file") from e
        except OSError as e:
            raise Refused(f"{path}: {e.strerror}") from e
    finally:
        os.close(dfd)
    return os.fdopen(fd, "w", encoding="utf-8")


def remote_command(*args: str, python: str = "python3") -> str:
    """The host command running this file as a program with args."""
    import shlex

    with open(__file__, encoding="utf-8") as f:
        src = f.read()
    return " ".join([shlex.quote(python), "-I", "-c", shlex.quote(src), *(shlex.quote(a) for a in args)])


def main(argv: list[str]) -> int:
    try:
        if len(argv) >= 4 and argv[0] == "install":
            wants = {}
            for a in argv[4:]:
                f, sep, d = a.partition("=")
                if not sep or len(d) != 64:
                    raise Refused(f"{a!r} is not <file>=<sha256>")
                wants[f] = d
            if not wants:
                raise Refused("no file to install")
            print("\n".join(install(argv[1], argv[2], argv[3], wants)))
            return 0
        if len(argv) == 3 and argv[0] == "write":
            write(argv[1], argv[2], sys.stdin.buffer.read())
            print("WROTE")
            return 0
        print("REFUSED usage: install <dir> <real dir> <build dir> <file>=<sha256>... | write <dir> <name>")
        return 2
    except (Refused, OSError) as e:
        print(f"REFUSED {e}")
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
