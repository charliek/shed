r"""The guest search (plan 045 C5): one root program that looks for a value
in a shed in every form and every view it can take, and prints match
counts and paths only, never a value or a context line.

**How it runs.** `exec_argv()` is the whole command line: `sudo -n perl -e
<loader>`, where the loader reads one line of standard input (the program,
hex) and evaluates it. The program then reads the rest of standard input:
its settings and **the needles**, which it keeps in memory only. Neither the
program, a needle nor a file name is ever in an argument (arguments land in
the guest's `/proc/*/cmdline`, which the search itself reads, and in sudo's
log; no grep or other tool is handed a path or a pattern). `payload()`
builds standard input. It needs perl-base alone (essential in Ubuntu, so in
every shed image).

**What it reads.** Every regular file on every mounted file system except
`/proc` and `/sys` (no size cap, links never followed), each **opened and
read once**, in chunks with a tail carried over so nothing is missed at a
boundary; the name of every directory entry; every process's `environ` and
`cmdline`, each read once. The named files (`DEFAULT_CHECKS`: git config,
gh's `hosts.yml`, the env files, Docker's config) are reported on their own
from the walk's one read of each: a named file the walk did not read is a
`SEARCH-ERROR` (the walk went wrong). An lstat, open, read, directory or
listing failure (a `readdir` of a directory or of `/proc` cut short) is an
error, counted and listed (`UNREAD`), unless it is the entry's confirmed
disappearance (ENOENT or ENOTDIR and lstat says it no longer exists; for a
process, ENOENT or ESRCH and it is gone or a zombie, or ESRCH from a kernel
thread, which has no environment): a search with errors is not a result
(`rejection()`). The unit tests inject failures (`payload(faults=)`).

**The views** (plan 045 P-H), each judged in every chunk: the text as is;
percent-decoded once (either case, mixed too; an invalid escape kept); JSON
`\uXXXX` (surrogate pairs too) and `\/` decoded once.

**The forms** (`forms()`): the raw value; its standard and URL-safe base64
at the three alignments (the part of the encoding that is the same whatever
surrounds the value, as `delivery.sentinel_forms`); percent-encoded
(`quote(safe='')` and every byte, upper and lower case); hex (both cases).

**What it prints** (`parse()` reads it): `FILEHIT <labels> <path>`,
`NAMEHIT <label> count=<n>`, `PROCHIT <labels> pid=<pid> what=<environ|
cmdline> comm=<comm>`, `CHECK <labels|-> <path>`, `CHECKABSENT <pattern>`,
`UNREAD <what> errno=<n> <path>` (the first 50), and last `SEARCH-DONE
files=<n> procs=<n> errors=<n>`. A label is `<name>/<form>` (the caller's
names) when the needle is in the literal bytes, and `<name>/<form>@<view>`
(`@pct`, `@json`, `@json+pct`) when it is only in a decoded view; a path, a name or a comm that holds a needle in any view is printed
as `[holds-a-needle]`, and every unprintable byte or space as `?`.
`parse()` drops any line that still holds a needle (`leaked` counts them:
it must be 0) before it reads one, and a result without `SEARCH-DONE` is
not a result.

**The positive controls of the walk and the process scan** (`PLANT_SCRIPT`,
`plant_problems()`): before a live search the caller plants a marker in
the placeholder's format outside every named path, as is and JSON-escaped,
and starts a process holding it in its environment only; the search must
find each where it was planted.
"""

from __future__ import annotations

import base64
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

# Forms shorter than this are left out (a short base64 core would match by
# chance).
MIN_FORM = 12

# The named files every search reports on (globs; `~` is /home/shed).
DEFAULT_CHECKS = (
    "/home/shed/.config/gh/hosts.yml",
    "/home/shed/.config/git/config",
    "/home/shed/.gitconfig",
    "/etc/gitconfig",
    "/home/shed/*/.git/config",
    "/home/shed/.config/environment.d/*.conf",
    "/etc/environment",
    "/etc/environment.d/*.conf",
    "/etc/profile.d/*.sh",
    "/home/shed/.docker/config.json",
    "/root/.docker/config.json",
)

GUEST_ROOTS = ("/",)
GUEST_PRUNE = ("/proc", "/sys")

_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,63}/[A-Za-z0-9_]{1,24}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,63}")

SEARCH_SCRIPT = r'''
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_NONBLOCK O_NOFOLLOW);
no warnings qw(utf8 surrogate nonchar non_unicode);
$| = 1;
umask 077;
our ($ENOENT, $ESRCH, $ENOTDIR) = (2, 3, 20);
our (@roots, @prunes, @checks);
our ($proc, $chunk, $n, %pids, %fault) = ("/proc", 1 << 20, undef);
while (defined(my $line = <STDIN>)) {
    chomp $line;
    if ($line =~ /\ANEEDLES (\d+)\z/) { $n = $1; last }
    elsif ($line =~ /\AROOT (\/.*)\z/s) { push @roots, $1 }
    elsif ($line =~ /\APRUNE (\/.*)\z/s) { push @prunes, $1 }
    elsif ($line =~ /\ACHECK (\/.*)\z/s) { push @checks, $1 }
    elsif ($line =~ /\APROC (\/.*)\z/s) { $proc = $1 }
    elsif ($line =~ /\APID (\d+)\z/) { $pids{$1} = 1 }
    elsif ($line =~ /\ACHUNK (\d+)\z/) { $chunk = $1 }
    elsif ($line =~ /\AFAULT (lstat|opendir|readdir|open|read) (\d+) (\/.*)\z/s) { $fault{"$1\0$3"} = $2 }
    else { print "SEARCH-ERROR an unknown setting line\n"; exit 3 }
}
defined $n or do { print "SEARCH-ERROR no needle count\n"; exit 3 };
@roots or do { print "SEARCH-ERROR no root\n"; exit 3 };
$chunk >= 1024 or do { print "SEARCH-ERROR the chunk is too small\n"; exit 3 };
our (@labels, %lix, @nd, @ndl);
for my $i (1 .. $n) {
    my $l = <STDIN>;
    defined $l or do { print "SEARCH-ERROR read ", $i - 1, " of $n needles\n"; exit 3 };
    chomp $l;
    my ($label, $needle) = split /\t/, $l, 2;
    (defined $needle && length $label && length $needle) or do { print "SEARCH-ERROR an empty needle line\n"; exit 3 };
    unless (exists $lix{$label}) { push @labels, $label; $lix{$label} = $#labels }
    push @nd, $needle;
    push @ndl, $lix{$label};
}
our $maxlen = 0;
for (@nd) { $maxlen = length($_) if length($_) > $maxlen }
# A needle can be up to six times longer in the text than in the view
# that decodes it (\u00XX); the tail carried from chunk to chunk covers
# twice that.
our $over = 12 * $maxlen;
our %u;
our $alt = join '|', map { quotemeta } grep { !$u{$_}++ } sort { length($b) <=> length($a) } @nd;
our $re = qr/$alt/;

# The views (plan 045 P-H): the text as is; percent-decoded once (either
# case, an invalid escape kept); JSON \uXXXX (surrogate pairs too) and \/
# decoded once.
sub pctdec { my $s = $_[0]; $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge; return $s }
sub ju {
    my ($h, $l, $x) = @_;
    my $c;
    if (defined $h) { $c = chr(0x10000 + ((hex($h) - 0xD800) << 10) + (hex($l) - 0xDC00)) }
    elsif (defined $x) { $c = chr(hex($x)) }
    else { return "/" }
    utf8::encode($c);
    return $c;
}
sub jsondec {
    my $s = $_[0];
    $s =~ s{\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\/}{ju($1, $2, $3)}ge;
    return $s;
}
sub views {
    my $b = $_[0];
    my @v = (["", $b]);
    push @v, ["pct", pctdec($b)] if index($b, "%") >= 0;
    push @v, ["json", jsondec($b)] if index($b, "\\") >= 0;
    return @v;
}
# mark: the label indexes of every needle in any view of the text, each
# with the views it was found in ("" is the literal bytes).
sub mark {
    my ($got, $text) = @_;
    for my $v (views($text)) {
        my ($vn, $s) = @$v;
        next unless $s =~ $re;
        for my $i (0 .. $#nd) { $got->{$ndl[$i]}{$vn} = 1 if index($s, $nd[$i]) >= 0 }
    }
}
# labels_of: a label found in the literal bytes as is; one found only in a
# decoded view as label@view (label@pct, label@json, label@json+pct).
sub labels_of {
    my $g = $_[0];
    my @out;
    for my $li (sort { $a <=> $b } keys %$g) {
        my $vs = $g->{$li};
        push @out, $vs->{""} ? $labels[$li] : $labels[$li] . "@" . join("+", sort keys %$vs);
    }
    return join ",", @out;
}
sub clean { my $s = $_[0]; $s =~ s/[^\x21-\x7e]/?/g; return $s }
sub safe {
    my %g;
    mark(\%g, $_[0]);
    return %g ? "[holds-a-needle]" : clean($_[0]);
}
our ($nfiles, $nprocs, $nerr, $shown) = (0, 0, 0, 0);
sub err {
    my ($what, $errno, $path) = @_;
    $nerr++;
    print "UNREAD $what errno=$errno ", safe($path), "\n" if $shown++ < 50;
}
# gone: the path is confirmed gone (written away while it was searched).
sub gone {
    my @s = lstat($_[0]);
    return 0 if @s;
    my $e = 0 + $!;
    return $e == $ENOENT || $e == $ENOTDIR;
}
# vanished: an error that is the path's confirmed disappearance (ENOENT or
# ENOTDIR, and the path is gone now); every other error is counted.
sub vanished { my ($e, $p) = @_; return ($e == $ENOENT || $e == $ENOTDIR) && gone($p) }
# inj: a failure the unit tests inject (FAULT <op> <errno> <path>), as the
# errno; 0 for none (a live search sends no FAULT line).
sub inj { my $e = $fault{"$_[0]\0$_[1]"}; return defined $e ? 0 + $e : 0 }
# xlstat, xopendir: lstat and opendir, or the injected failure.
sub xlstat { my $p = $_[0]; if (my $e = inj("lstat", $p)) { $! = $e; return () } return lstat($p) }
sub xopendir { my $p = $_[1]; if (my $e = inj("opendir", $p)) { $! = $e; return 0 } return opendir($_[0], $p) }
# listdir: every entry of an open directory and the error that ended the
# read (0: its end). readdir sets errno only on an error.
sub listdir {
    my ($dh, $p) = @_;
    $! = 0;
    my @ents = readdir $dh;
    my $e = 0 + $!;
    $e = inj("readdir", $p) || $e;
    return ($e, grep { $_ ne "." && $_ ne ".." } @ents);
}
# scan: every view of the whole open file, read once in chunks (the tail
# carried over); the label indexes found, or undef and the errno.
sub scan {
    my ($fh, $p) = @_;
    my (%got, $buf);
    if (defined $p && (my $e = inj("read", $p))) { return (undef, $e) }
    $buf = "";
    while (1) {
        my $r = sysread($fh, $buf, $chunk, length $buf);
        return (undef, 0 + $!) unless defined $r;
        last if $r == 0;
        if (length($buf) >= $chunk + $over) {
            mark(\%got, $buf);
            $buf = substr($buf, -$over);
        }
    }
    mark(\%got, $buf) if length $buf;
    return (\%got, 0);
}
sub canon {
    my $p = $_[0];
    require Cwd;
    my $r = Cwd::abs_path($p);
    return defined $r ? $r : $p;
}
sub globre {
    my $g = $_[0];
    my $r = join "", map { $_ eq "*" ? "[^/]*" : $_ eq "?" ? "[^/]" : quotemeta($_) } split /([*?])/, $g;
    return qr/\A$r\z/s;
}
# expand: the regular files a CHECK pattern names (* and ? in any part).
sub expand {
    my @cur = ("");
    for my $part (grep { length } split m{/}, $_[0]) {
        my @next;
        if ($part =~ /[*?]/) {
            my $pre = globre($part);
            for my $c (@cur) {
                my $dir = $c eq "" ? "/" : $c;
                my $dh;
                if (!xopendir($dh, $dir)) {
                    my $e = 0 + $!;
                    err("glob", $e, $dir) unless vanished($e, $dir);
                    next;
                }
                my ($le, @ents) = listdir($dh, $dir);
                closedir $dh;
                err("readdir", $le, $dir) if $le;
                for my $e (sort @ents) {
                    next if $e =~ /\A\./ && $part !~ /\A\./;
                    push @next, "$c/$e" if $e =~ $pre;
                }
            }
        } else {
            @next = map { "$_/$part" } @cur;
        }
        @cur = @next;
    }
    return grep { -f $_ } @cur;
}

print "SEARCH-BEGIN labels=", scalar(@labels), " needles=$n\n";
our (%want, @named, %checked, %namehits);
for my $c (@checks) {
    my @p = map { [$_, canon($_)] } expand($c);
    $want{$_->[1]} = 1 for @p;
    push @named, [$c, \@p];
}
our %prune = map { (canon($_) => 1) } @prunes;
# The walk: every regular file under the roots, opened once each, links
# never followed; every entry's name.
our @stack = reverse map { canon($_) } @roots;
while (@stack) {
    my $p = pop @stack;
    next if $prune{$p};
    my @st = xlstat($p);
    if (!@st) {
        my $e = 0 + $!;
        err("lstat", $e, $p) unless vanished($e, $p);
        next;
    }
    if (-d _) {
        my $dh;
        if (!xopendir($dh, $p)) { my $e = 0 + $!; err("opendir", $e, $p) unless vanished($e, $p); next }
        my ($le, @ents) = listdir($dh, $p);
        closedir $dh;
        # A listing cut short is an error even though what it read is walked.
        err("readdir", $le, $p) if $le;
        my $base = $p eq "/" ? "" : $p;
        for my $e (@ents) {
            my %g;
            mark(\%g, $e);
            $namehits{$_}++ for keys %g;
            push @stack, "$base/$e";
        }
    } elsif (-f _) {
        $nfiles++;
        my $fh;
        my $ie = inj("open", $p);
        if ($ie || !sysopen($fh, $p, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)) {
            my $e = $ie || 0 + $!;
            err("open", $e, $p) unless vanished($e, $p);
            next;
        }
        my ($got, $e) = scan($fh, $p);
        close $fh;
        if (!$got) { err("read", $e, $p); next }
        my $ls = labels_of($got);
        print "FILEHIT $ls ", safe($p), "\n" if length $ls;
        $checked{$p} = $ls if $want{$p};
    }
}
for my $i (sort { $a <=> $b } keys %namehits) { print "NAMEHIT $labels[$i] count=$namehits{$i}\n" }
# Processes: every one's environment and command line, each read once. A
# process that ended meanwhile (ENOENT or ESRCH, and it is gone or a
# zombie now) is not an error, nor ESRCH from a kernel thread (no user
# memory: some kernels answer ESRCH for its environ); any other failure,
# or the listing of /proc cut short, is.
sub dead {
    my $d = $_[0];
    return 1 if gone($d);
    my $st = "";
    if (open(my $fh, "<", "$d/stat")) { local $/; $st = <$fh> // ""; close $fh } else { return gone($d) }
    return $st =~ /\)\s+([ZX])\s/ ? 1 : 0;
}
# kthread: the process is a kernel thread (PF_KTHREAD in its stat flags, the
# ninth field): it has no user memory, so no environment or command line,
# and some kernels answer ESRCH for its environ.
sub kthread {
    my $d = $_[0];
    my $st = "";
    if (open(my $fh, "<", "$d/stat")) { local $/; $st = <$fh> // ""; close $fh } else { return 0 }
    return 0 unless $st =~ /\)\s+(.*)\z/s;
    my @f = split /\s+/, $1;
    return (@f > 6 && $f[6] =~ /\A\d+\z/ && ($f[6] & 0x00200000)) ? 1 : 0;
}
sub unread_ok {
    my ($d, $e) = @_;
    return (($e == $ENOENT || $e == $ESRCH) && dead($d)) || ($e == $ESRCH && kthread($d));
}
my $pd;
xopendir($pd, $proc) or do { print "SEARCH-ERROR cannot read $proc\n"; exit 3 };
my ($ple, @pents) = listdir($pd, $proc);
closedir $pd;
err("readdir", $ple, $proc) if $ple;
my @pids = grep { /\A\d+\z/ && (!%pids || $pids{$_}) } @pents;
for my $pid (@pids) {
    my $d = "$proc/$pid";
    my @st = xlstat($d);
    if (!@st) {
        my $e = 0 + $!;
        err("lstat", $e, $d) unless ($e == $ENOENT || $e == $ESRCH) && gone($d);
        next;
    }
    $nprocs++;
    for my $what ("environ", "cmdline") {
        my $fh;
        my $ie = inj("open", "$d/$what");
        if ($ie || !open($fh, "<:raw", "$d/$what")) {
            my $e = $ie || 0 + $!;
            err($what, $e, "$d/$what") unless unread_ok($d, $e);
            next;
        }
        my ($got, $e) = scan($fh, "$d/$what");
        close $fh;
        if (!$got) { err($what, $e, "$d/$what") unless unread_ok($d, $e); next }
        my $ls = labels_of($got);
        next unless length $ls;
        my $comm = "?";
        if (open(my $ch, "<", "$d/comm")) { $comm = <$ch> // "?"; chomp $comm; close $ch }
        print "PROCHIT $ls pid=$pid what=$what comm=", safe($comm), "\n";
    }
}
# The named files, from the walk's one read of each: a named file the walk
# did not read means the walk went wrong.
for my $nm (@named) {
    my ($pat, $paths) = @$nm;
    if (!@$paths) { print "CHECKABSENT ", safe($pat), "\n"; next }
    for my $pp (@$paths) {
        my ($f, $rp) = @$pp;
        if (exists $checked{$rp}) {
            my $ls = $checked{$rp};
            print "CHECK ", (length $ls ? $ls : "-"), " ", safe($f), "\n";
        } else {
            print "SEARCH-ERROR the walk did not read the named file ", safe($f), "\n";
        }
    }
}
print "SEARCH-DONE files=$nfiles procs=$nprocs errors=$nerr\n";
exit 0;
'''

# Read the script (hex) from the first line of standard input and run it;
# the rest of standard input is its settings and needles. Perl, because
# every shed image has it (perl-base is essential in Ubuntu) and it reads a
# file once while it judges every view; nothing beyond perl-base is used.
LOADER = 'my $s = <STDIN>; defined $s or exit 3; chomp $s; eval(pack("H*", $s)); die $@ if $@;'


def exec_argv() -> list[str]:
    """The command after `shed exec <name> --`: no needle, no script."""
    return ["sudo", "-n", "perl", "-e", LOADER]


def local_argv() -> list[str]:
    """The same search run here, as this user (the unit tests)."""
    return ["perl", "-e", LOADER]


def forms(value: str) -> list[tuple[str, str]]:
    """(form, needle) for every form of value, each needle once."""
    raw = value.encode()
    out: list[tuple[str, str]] = [("raw", value)]
    for k in range(3):
        for kind, enc in (("b64std", base64.b64encode), ("b64url", base64.urlsafe_b64encode)):
            e = enc(b"\0" * k + raw + b"\0" * 3).decode("ascii")
            first = -(-k // 3)
            end = (k + len(raw)) // 3
            core = e[4 * first:4 * end]
            if len(core) >= MIN_FORM:
                out.append((f"{kind}{k}", core))
    out.append(("pct", urllib.parse.quote(value, safe="")))
    out.append(("pctall", "".join(f"%{b:02X}" for b in raw)))
    out.append(("pctlow", "".join(f"%{b:02x}" for b in raw)))
    out.append(("hex", raw.hex()))
    out.append(("hexup", raw.hex().upper()))
    seen: set[str] = set()
    uniq = []
    for form, needle in out:
        if needle not in seen and len(needle) >= MIN_FORM:
            seen.add(needle)
            uniq.append((form, needle))
    return uniq


def needles(values: Sequence[tuple[str, str]], raw_only: Sequence[tuple[str, str]] = ()) -> list[tuple[str, str]]:
    """(label, needle) for every form of each (name, value) in values, and
    the raw form alone of each in raw_only (the placeholders: the positive
    controls)."""
    out: list[tuple[str, str]] = []
    for name, value in values:
        if not _NAME_RE.fullmatch(name):
            raise ValueError(f"name {name!r}")
        out += [(f"{name}/{form}", n) for form, n in forms(value)]
    for name, value in raw_only:
        if not _NAME_RE.fullmatch(name):
            raise ValueError(f"name {name!r}")
        out.append((f"{name}/raw", value))
    return out


FAULT_OPS = ("lstat", "opendir", "readdir", "open", "read")


def payload(needle_list: Sequence[tuple[str, str]], *, roots: Sequence[str] = GUEST_ROOTS,
            prune: Sequence[str] = GUEST_PRUNE, checks: Sequence[str] = DEFAULT_CHECKS, proc: str = "/proc",
            pids: Sequence[int] = (), chunk: Optional[int] = None,
            faults: Sequence[tuple[str, int, str]] = ()) -> str:
    """Standard input for exec_argv(): the script, the settings, the
    needles. pids limits the process scan to those (the unit tests, which
    cannot read other processes' environments); chunk sets the read size
    (the unit tests' boundary cases); faults are failures the unit tests
    inject, (op, errno, path) with op one of FAULT_OPS (a live search
    sends none)."""
    if not needle_list:
        raise ValueError("no needles")
    for label, needle in needle_list:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError(f"label {label!r}")
        if len(needle) < 8 or any(c in needle for c in "\t\n\r\0"):
            raise ValueError(f"the needle labelled {label} is too short or holds a control character")
    lines = [SEARCH_SCRIPT.encode().hex()]
    for kind, vals in (("ROOT", roots), ("PRUNE", prune), ("CHECK", checks)):
        for v in vals:
            if not v.startswith("/") or any(c in v for c in "\n\r\0"):
                raise ValueError(f"{kind} {v!r}")
            lines.append(f"{kind} {v}")
    if not proc.startswith("/") or any(c in proc for c in "\n\r\0"):
        raise ValueError(f"PROC {proc!r}")
    lines.append(f"PROC {proc}")
    lines += [f"PID {int(p)}" for p in pids]
    for op, errno, path in faults:
        if op not in FAULT_OPS or not path.startswith("/") or any(c in path for c in "\n\r\0"):
            raise ValueError(f"FAULT {op} {path!r}")
        lines.append(f"FAULT {op} {int(errno)} {path}")
    if chunk is not None:
        lines.append(f"CHUNK {int(chunk)}")
    lines.append(f"NEEDLES {len(needle_list)}")
    lines += [f"{label}\t{needle}" for label, needle in needle_list]
    return "\n".join(lines) + "\n"


# --- the result ------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    kind: str            # file, name, proc, check
    labels: tuple[str, ...]
    where: str           # a path, a pid and what, or a count

    def names(self) -> set[str]:
        return {lab.split("/", 1)[0] for lab in self.labels}


@dataclass
class SearchResult:
    done: bool = False
    files: int = 0
    procs: int = 0
    errors: int = 0
    hits: list[Hit] = field(default_factory=list)
    checks: dict[str, tuple[str, ...]] = field(default_factory=dict)  # path -> labels
    absent: list[str] = field(default_factory=list)
    leaked: int = 0
    problems: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)   # the first unread paths (UNREAD lines)

    def found(self, name: str) -> list[Hit]:
        """The hits (walk, names, processes, named files) of any form of name."""
        return [h for h in self.hits if name in h.names()]

    def found_in_check(self, path: str, name: str) -> bool:
        return name in {lab.split("/", 1)[0] for lab in self.checks.get(path, ())}

    def literal_in_check(self, path: str, label: str) -> bool:
        """Whether the named file holds label's needle as literal bytes
        (a label found only in a decoded view is `label@<view>`)."""
        return label in self.checks.get(path, ())

    def summary(self, names: Iterable[str]) -> str:
        """Counts per name and the paths, never a value."""
        parts = [f"files={self.files} procs={self.procs} errors={self.errors} leaked_lines={self.leaked}"]
        for n in names:
            hs = self.found(n)
            parts.append(f"{n}: {len(hs)} hit(s)" + (": " + "; ".join(f"{h.kind} {h.where} [{','.join(h.labels)}]"
                                                                      for h in hs[:20]) if hs else ""))
        return " | ".join(parts)


def rejection(res: "SearchResult", returncode: int = 0) -> list[str]:
    """Why a search is not a result (none: it is): it exited non-zero, did
    not finish, reported a problem, counted an error (an unread file,
    directory, listing or process: the search proves nothing), or printed
    a line holding a needle."""
    out = []
    if returncode != 0:
        out.append(f"exit {returncode}")
    if not res.done:
        out.append("no SEARCH-DONE")
    out += res.problems[:3]
    if res.errors:
        out.append(f"{res.errors} error(s): {res.unread[:5]}")
    if res.leaked:
        out.append(f"{res.leaked} line(s) held a needle")
    return out


def redact(text: str, needle_values: Iterable[str]) -> tuple[str, int]:
    """text with every line that holds a needle replaced; and how many."""
    vals = [v for v in needle_values if v]
    out, n = [], 0
    for line in text.splitlines():
        if any(v in line for v in vals):
            out.append("[redacted: a line held a needle]")
            n += 1
        else:
            out.append(line)
    return "\n".join(out), n


def parse(stdout: str, needle_list: Sequence[tuple[str, str]], stderr: str = "") -> SearchResult:
    """The search's output, after redact(); stderr is only checked for
    needles (the script sends nothing there)."""
    vals = [n for _, n in needle_list]
    text, leaked = redact(stdout, vals)
    _, leaked_err = redact(stderr, vals)
    res = SearchResult(leaked=leaked + leaked_err)
    for line in text.splitlines():
        f = line.split(" ")
        if not f:
            continue
        tag = f[0]
        if tag == "SEARCH-DONE":
            kv = dict(x.split("=", 1) for x in f[1:] if "=" in x)
            try:
                res.files, res.procs, res.errors = int(kv["files"]), int(kv["procs"]), int(kv["errors"])
                res.done = True
            except (KeyError, ValueError):
                res.problems.append("a malformed SEARCH-DONE line")
        elif tag == "SEARCH-ERROR":
            res.problems.append(line)
        elif tag in ("FILEHIT", "CHECK") and len(f) >= 3:
            labels = () if f[1] == "-" else tuple(f[1].split(","))
            path = " ".join(f[2:])
            if tag == "FILEHIT":
                res.hits.append(Hit("file", labels, path))
            else:
                res.checks[path] = labels
                if labels:
                    res.hits.append(Hit("check", labels, path))
        elif tag == "NAMEHIT" and len(f) >= 3:
            res.hits.append(Hit("name", (f[1],), f[2]))
        elif tag == "PROCHIT" and len(f) >= 4:
            labels = () if f[1] == "-" else tuple(f[1].split(","))
            res.hits.append(Hit("proc", labels, " ".join(f[2:])))
        elif tag == "CHECKABSENT":
            res.absent.append(" ".join(f[1:]))
        elif tag == "UNREAD":
            res.unread.append(" ".join(f[1:]))
    if not res.done:
        res.problems.append("the search did not finish (no SEARCH-DONE line)")
    return res


# --- the positive controls of the walk and the process scan ---------------------

# Run in the guest as the shed user, the marker and its JSON-escaped form on
# standard input (never an argument): plants the marker in a file outside
# every named path (as is, and JSON-escaped in another, which only the JSON
# view can match), and starts a process (a copy of bash, so its comm is its
# own) holding it in its environment only. It waits on a sleep that does not
# inherit the marker, and stops it when stopped. Not a copy of sleep: a
# multicall coreutils (uutils, Ubuntu 26.04) refuses to run under another
# name. Prints `PLANT <dir> <pid>`.
PLANT_SCRIPT = r'''
set -eu
IFS= read -r m
IFS= read -r j
d=$(mktemp -d /var/tmp/gcplant.XXXXXXXX)
printf 'planted=%s\n' "$m" > "$d/plant.txt"
printf '{"planted":"%s"}\n' "$j" > "$d/plant.json"
cp /bin/bash "$d/gcplantproc"
GCPLANT="$m" setsid "$d/gcplantproc" -c 'trap "kill \$! 2>/dev/null; exit 0" TERM; env -u GCPLANT sleep 1800 & wait' </dev/null >/dev/null 2>&1 &
echo "PLANT $d $!"
'''

PLANT_LABEL = "plant"


def json_escaped(value: str) -> str:
    """value with every character as a JSON \\u escape."""
    return "".join(f"\\u{ord(c):04x}" for c in value)


def plant_input(marker: str) -> str:
    return marker + "\n" + json_escaped(marker) + "\n"


def parse_plant(stdout: str) -> Optional[tuple[str, int]]:
    """(dir, pid) from PLANT_SCRIPT's output."""
    for line in stdout.splitlines():
        f = line.split()
        if len(f) == 3 and f[0] == "PLANT" and f[1].startswith("/var/tmp/gcplant.") and f[2].isdigit():
            return f[1], int(f[2])
    return None


def cleanup_plant_command(d: str, pid: int) -> str:
    if not d.startswith("/var/tmp/gcplant.") or "/" in d[len("/var/tmp/"):] or not re.fullmatch(r"[A-Za-z0-9./]+", d):
        raise ValueError(f"not a plant directory: {d!r}")
    return f"kill {int(pid)} 2>/dev/null || true; rm -rf -- {shlex.quote(d)}"


def plant_problems(res: "SearchResult", d: str, pid: int, label: str = PLANT_LABEL) -> list[str]:
    """What the search failed to find of the plant: the file walk must have
    found the marker in plant.txt (as is) and plant.json (JSON-escaped:
    the JSON view), and the process scan in the planted process's
    environment (and not in its command line)."""
    problems = []
    files = {h.where for h in res.hits if h.kind == "file" and label in h.names()}
    for name in ("plant.txt", "plant.json"):
        if f"{d}/{name}" not in files:
            problems.append(f"the walk did not find the planted marker in {d}/{name}")
    procs = [h.where for h in res.hits if h.kind == "proc" and label in h.names()]
    if not any(w.startswith(f"pid={pid} what=environ ") for w in procs):
        problems.append(f"the process scan did not find the marker in pid {pid}'s environment ({procs[:5]})")
    if any(w.startswith(f"pid={pid} what=cmdline ") for w in procs):
        problems.append(f"the marker is in pid {pid}'s command line: the plant is not environment-only")
    return problems
