"""Audit what the built-in rule sets must hold (plan 043 §5.4).

Creates one `full`-image gated shed that names only an empty operator rule
set, on a server whose gate runs in audit mode (`network.gate.audit: true`),
so every connection is carried and logged as `would_deny`. Runs the common
activities in it one after another (a clone, apt, npm, pip, a Go build with
modules, a cargo build, a docker pull, and each coding agent started on a
terminal as far as its sign-in), then reads each activity's window of the
gate's audit file on the host (`<state>/gate/audit.jsonl`, by its byte
offsets before and after the activity: the host's file, not the
controller's clock; a rotation inside a window makes that activity
incomplete) and prints, per activity, the hosts and ports the gate would
have refused: the table the built-in sets are written from.

The server needs, in its config:

    network:
      gate: {audit: true}
      rule_sets:
        audit-empty: {allow: []}

(`python -m fixtures.gated rule-sets` prints `audit-empty` with the bypass
suite's sets.) Before anything is created the server is verified as one
process over SSH with the bypass suite's identity inputs
(`fixtures/serverid.py`: the pid from --pidfile, under --private-root, runs
a `shed-server` binary with --config, whose config names --table,
--bridge, --gateway, the ports and state, socket and instance directories
under --private-root, with the gate in audit mode; those ports are that
pid's, and the CLI entry's API and SSH hosts are that host); after that the
`shed` CLI makes and deletes the shed and SSH reads the audit file.

Each coding agent runs on a terminal (`script`), its transcript kept (the
last 16 KiB), until the timeout cuts it: nothing typed, except one Enter
for claude to accept its first screen (the text style) and reach its
sign-in, and codex runs `codex login --device-auth` (its full-screen
interface waits for terminal replies `script` never gives; the device
sign-in prints its page as plain lines, the one-time code redacted from
the transcript). An agent's
host list counts as complete only when its transcript shows the agent's own
sign-in prompt (`MILESTONES`, not a start-up banner; `--milestone
NAME=REGEX` overrides one) AND it was still running there when the timeout
cut it (exit 124): any other exit (not installed, an error after the
prompt, an exit by itself) is recorded as incomplete with its code. The run
exits 1 when any activity's list is incomplete.

    cd tests/integration
    uv run python scripts/audit_builtin_sets.py --server NAME --host SSH_HOST \\
        --config FILE --pidfile FILE --private-root DIR --table shed_NAME \\
        --bridge BRIDGE --gateway ADDR --https-port N --ssh-port N --image full \\
        [--rules audit-empty] [--only clone,apt] [--milestone codex=REGEX] [--json out.json] [--keep]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixtures import gated as G  # noqa: E402
from fixtures import serverid as SID  # noqa: E402

# Each activity: (name, bash run in the shed as the shed user, timeout s).
# An agent runs on a terminal (`script`) with nothing typed (agent()'s keys
# aside), its data in a fresh directory under /tmp (a shed may carry a host mount of the person's
# own under the home directory: opencode then fails with a disk I/O error
# before its sign-in, and codex reads a sign-in that is not this run's), and
# is cut at the timeout: far enough to reach its sign-in. The wrapper prints
# AGENT_EXIT=<code> (124: cut by the timeout, still running; 127: not
# installed) and the transcript's last 16 KiB between markers.
TRANSCRIPT_BYTES = 16384
AGENT = ("d=$(mktemp -d /tmp/a-{name}.XXXXXX) || exit 1; "
         "if ! command -v {bin} >/dev/null 2>&1; then echo AGENT_EXIT=127; echo 'LAUNCH FAILED: {bin} is not installed'; exit 127; fi; "
         "cd /tmp && {feed}{env} timeout {t} script -qfec {cmd} \"$d/transcript\" {stdin} > /dev/null 2>&1; rc=$?; "
         "echo AGENT_EXIT=$rc; echo TRANSCRIPT_BEGIN; tail -c " + str(TRANSCRIPT_BYTES) + " \"$d/transcript\" 2>/dev/null; "
         "echo; echo TRANSCRIPT_END; rm -rf \"$d\"; exit $rc")
AGENT_TIMEOUT = 60
KEY_DELAY = 20


def agent(name: str, cmd: str, env: str = "", keys: str = "", t: int = AGENT_TIMEOUT, delay: int = KEY_DELAY) -> str:
    """The AGENT wrapper for one agent: cmd is the command line `script`
    runs (its first word the program that must be installed). keys (printf
    text, e.g. `\\r` for Enter) is typed once, delay seconds in, and stdin
    then stays open past the timeout t; without keys stdin is /dev/null."""
    words = shlex.split(cmd)
    run = shlex.quote(cmd) if len(words) > 1 else cmd
    if not keys:
        return AGENT.format(name=name, t=t, bin=words[0], cmd=run, env=env, feed="", stdin="< /dev/null")
    feed = f"{{ sleep {delay}; printf {shlex.quote(keys)}; sleep {max(t - delay, 0) + 2}; }} | "
    return AGENT.format(name=name, t=t, bin=words[0], cmd=run, env=env, feed=feed, stdin="")


# What each agent shows at its sign-in, matched case-blind against the
# transcript with terminal escapes removed. Each pattern names the agent's
# sign-in prompt itself (how it asks to be signed in), never a start-up
# banner or a first screen that comes before it (rereview 13: "Welcome to
# Claude" then exit 1 matched). Words may run together (`\s*`): a
# full-screen interface draws spaces as cursor moves, which the escape
# removal deletes (live session 3: "Choosethetextstylethat..."). Confirm
# them against a live run; --milestone NAME=REGEX overrides one.
MILESTONES: dict[str, str] = {
    "claude": r"select\s*login\s*method|log\s*in\s*with\s*(your\s*)?(claude|anthropic)"
              r"|claude\s*account\s*with\s*subscription|anthropic\s*console\s*account",
    "opencode": r"connect\s*a\s*provider|select\s*(a\s*)?provider\s*to\s*(connect|log\s*in)"
                r"|/connect\s*to\s*add\s*an\s*ai\s*provider",
    "codex": r"sign\s*in\s*with\s*chatgpt\s*using\s*device\s*code|enter\s*this\s*one-time\s*code"
             r"|sign\s*in\s*with\s*chatgpt|provide\s*your\s*own\s*api\s*key",
    "cursor-agent": r"press\s*any\s*key\s*to\s*(log|sign)\s*in|(log|sign)\s*in\s*to\s*cursor|cursor-agent\s*login"
                    r"|click\s*this\s*link\s*to\s*(log|sign)\s*in",
}

ACTIVITIES: list[tuple[str, str, int]] = [
    ("clone", "rm -rf /tmp/a-clone && git clone -q --depth 1 https://github.com/octocat/Hello-World /tmp/a-clone", 180),
    ("apt", "sudo -n apt-get update -qq && sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sl", 600),
    ("npm-bun", "rm -rf /tmp/a-npm && mkdir /tmp/a-npm && cd /tmp/a-npm && echo '{}' > package.json && bun add left-pad", 300),
    ("npm-node", "rm -rf /tmp/a-npm2 && mkdir /tmp/a-npm2 && cd /tmp/a-npm2 && mise exec node@22 -- npm install --silent left-pad", 600),
    ("pip", "mise exec python@3.12 -- python -m pip install -q --user six", 600),
    ("go", "rm -rf /tmp/a-go && mkdir /tmp/a-go && cd /tmp/a-go && mise exec go@1.22 -- bash -c "
           "'go mod init example.test/a && printf \"package main\\nimport _ \\\"github.com/google/uuid\\\"\\nfunc main() {}\\n\" > main.go "
           "&& go mod tidy && go build ./...'", 900),
    ("cargo", "rm -rf /tmp/a-cargo && cd /tmp && mise exec rust@stable -- bash -c "
              "'cargo new -q a-cargo && cd a-cargo && cargo add -q itoa && cargo build -q'", 1200),
    ("docker", "sudo -n docker pull -q alpine:3", 600),
    ("claude", agent("claude", "claude", keys="\\r"), 90),
    ("opencode", agent("opencode", "opencode",
                       env='XDG_DATA_HOME="$d/data" XDG_STATE_HOME="$d/state" '
                           'XDG_CACHE_HOME="$d/cache" XDG_CONFIG_HOME="$d/config"'), 90),
    ("codex", agent("codex", "codex login --device-auth", env='CODEX_HOME="$d"'), 90),
    ("cursor-agent", agent("cursor-agent", "cursor-agent"), 90),
]

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\r")


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def parse_agent_output(text: str) -> tuple[Optional[int], str]:
    """(AGENT_EXIT, the transcript with terminal escapes removed) from the
    wrapper's output; (None, "") when the wrapper did not get that far."""
    m = re.search(r"^AGENT_EXIT=(\d+)$", text, re.M)
    code = int(m.group(1)) if m else None
    t = re.search(r"^TRANSCRIPT_BEGIN\n(.*?)\n?TRANSCRIPT_END$", text, re.S | re.M)
    return code, redact(strip_ansi(t.group(1))) if t else ""


# codex's device sign-in prints a one-time code on the line after "Enter
# this one-time code": it is replaced before the transcript is kept.
_ONE_TIME_CODE = re.compile(r"(one-time\s*code[^\n]*\n\s*)(\S+)", re.I)


def redact(transcript: str) -> str:
    return _ONE_TIME_CODE.sub(r"\1<code>", transcript)


def agent_outcome(name: str, code: Optional[int], transcript: str, milestones: dict[str, str]) -> dict:
    """Whether an agent's run counts: complete only when the transcript
    shows its sign-in prompt AND it was still waiting there when the
    timeout cut it (exit 124). Every other exit is abnormal and kept as
    incomplete: not installed, no wrapper output, or an exit of its own
    (an error after the prompt included)."""
    pattern = milestones.get(name)
    m = re.search(pattern, transcript, re.I) if pattern else None
    if code is None:
        launch = "the wrapper did not run"
    elif code == 127:
        launch = "not installed"
    elif code != 124:
        launch = (f"exited {code} by itself after its sign-in prompt" if m
                  else f"exited {code} by itself, without reaching its sign-in prompt")
    elif not m:
        launch = "cut by the timeout without reaching its sign-in prompt"
    else:
        launch = None
    return {"agent_exit": code, "milestone": m.group(0) if m else None, "complete": launch is None,
            "launch_failure": launch, "transcript_tail": transcript[-4000:]}


def shed(server: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["shed", "-s", server, *args], capture_output=True, text=True, timeout=timeout)


def parse_ts(s: str) -> float:
    return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()


def summarize(lines: list[dict]) -> list[dict]:
    """Distinct (protocol, host, port) of the refused or would-be-refused
    lines, with counts and reasons, sorted by host."""
    rows: dict[tuple, dict] = {}
    for l in lines:
        if l.get("event", "decision") != "decision" or l.get("verdict") not in ("would_deny", "deny"):
            continue
        host = l.get("host") or (l.get("address") or "").rsplit(":", 1)[0] or "?"
        key = (l.get("protocol", "?"), host, l.get("port") or 0)
        r = rows.setdefault(key, {"protocol": key[0], "host": key[1], "port": key[2], "count": 0,
                                  "verdicts": set(), "reasons": set(), "qtypes": set()})
        r["count"] += 1
        r["verdicts"].add(l.get("verdict"))
        r["reasons"].add(l.get("reason", ""))
        if l.get("qtype"):
            r["qtypes"].add(l["qtype"])
    out = []
    for r in sorted(rows.values(), key=lambda r: (r["host"], r["port"], r["protocol"])):
        out.append({**r, "verdicts": sorted(r["verdicts"]), "reasons": sorted(r["reasons"]), "qtypes": sorted(r["qtypes"])})
    return out


# The gate's audit file and its byte windows: fixtures.gated (shared with
# the bypass suite, which judges each probe on its own window).
audit_path = G.audit_path
stat_command = G.stat_command
parse_stat = G.parse_stat
window_problem = G.window_problem
slice_command = G.slice_command
parse_window = G.parse_window


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", required=True, help="~/.shed/config.yaml entry of a server with the gate in audit mode")
    ap.add_argument("--host", required=True, help="SSH host of that server (its identity is verified first)")
    SID.add_identity_args(ap)
    ap.add_argument("--image", default="full", help="a full image (Docker, mise, the coding agents)")
    ap.add_argument("--rules", default="audit-empty", help="the empty operator rule set")
    ap.add_argument("--only", default="", help="comma list of activities (default: all): " + ",".join(a[0] for a in ACTIVITIES))
    ap.add_argument("--milestone", action="append", default=[], help="NAME=REGEX: an agent's sign-in milestone")
    ap.add_argument("--json", dest="json_path", help="also write the result here")
    ap.add_argument("--keep", action="store_true", help="keep the shed afterwards")
    args = ap.parse_args(argv)

    only = {s.strip() for s in args.only.split(",") if s.strip()}
    unknown = only - {a[0] for a in ACTIVITIES}
    if unknown:
        ap.error(f"unknown activities {sorted(unknown)}")
    milestones = dict(MILESTONES)
    for item in args.milestone:
        k, sep, v = item.partition("=")
        if not sep or k not in MILESTONES:
            ap.error(f"--milestone {item!r}: NAME=REGEX for one of {sorted(MILESTONES)}")
        re.compile(v)
        milestones[k] = v

    from fixtures.server import RemoteServer

    entry = SID.cli_entry(args.server)
    if entry is None:
        print(f"~/.shed/config.yaml has no entry {args.server!r}", file=sys.stderr)
        return 2
    try:
        src, expect = SID.expect_from_args(args, args.host, entry)
    except ValueError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    srv = RemoteServer(ssh_host=args.host, name=args.server, backend="firecracker")
    try:
        ident = SID.fetch(srv.ssh_run, src, expect)
    except ValueError as e:
        print(f"the server cannot be verified, so nothing is created: {e}", file=sys.stderr)
        return 2
    if not ident.audit:
        print(f"{args.config} does not set network.gate.audit: true", file=sys.stderr)
        return 2
    r = shed(args.server, "--json", "network", "rules")
    if r.returncode != 0:
        print(f"{args.server}: cannot read the network rules: {r.stderr.strip()}", file=sys.stderr)
        return 2
    rules = json.loads(r.stdout)
    if not rules.get("audit"):
        print(f"{args.server}: the gate is not in audit mode (network.gate.audit: true)", file=sys.stderr)
        return 2
    sets = {s["name"]: s for s in rules.get("rule_sets", [])}
    if args.rules not in sets or sets[args.rules].get("allow"):
        print(f"{args.server}: no empty rule set {args.rules!r} (allow: [])", file=sys.stderr)
        return 2

    name = f"audit-builtin-{uuid.uuid4().hex[:6]}"
    r = shed(args.server, "create", name, "--image", args.image, "--network", "gated", "--rules", args.rules, "--no-sync", timeout=600)
    if r.returncode != 0:
        print(f"create {name}: {r.stdout} {r.stderr}", file=sys.stderr)
        return 1
    result = {"server": args.server, "pid": ident.pid, "shed": name, "image": args.image, "activities": []}
    log = audit_path(ident.instance_dir)
    try:
        for act, script, timeout in ACTIVITIES:
            if only and act not in only:
                continue
            time.sleep(3)
            before = parse_stat(srv.ssh_run(stat_command(log)).stdout)
            start = time.time()
            try:
                e = shed(args.server, "exec", name, "--", "bash", "-lc", script, timeout=timeout + 60)
                code, out = e.returncode, e.stdout + e.stderr
            except subprocess.TimeoutExpired:
                code, out = None, "timed out"
            end = time.time()
            time.sleep(3)  # the gate writes what the last connection closed
            after = parse_stat(srv.ssh_run(stat_command(log)).stdout)
            problem = window_problem(before, after)
            lines = []
            if problem is None:
                r = srv.ssh_run(slice_command(log, before[1], after[1]), timeout=120)
                problem = None if r.returncode == 0 else f"reading the audit file: {r.stderr.strip()[-200:]}"
                lines = parse_window(r.stdout, name)
            truncated = problem is not None
            rows = summarize(lines)
            row = {"activity": act, "exit": code, "seconds": round(end - start, 1), "truncated": truncated,
                   "window": problem or f"{log} bytes {before[1]}..{after[1]}", "would_deny": rows}
            if act in MILESTONES:
                agent_code, transcript = parse_agent_output(out)
                row.update(agent_outcome(act, agent_code, transcript, milestones))
                row["complete"] = row["complete"] and not truncated
            else:
                row["output"] = out.strip()[-300:]
                row["complete"] = code == 0 and not truncated
            result["activities"].append(row)
            note = "" if row["complete"] else f" INCOMPLETE ({row.get('launch_failure') or 'no sign-in milestone' if act in MILESTONES else 'failed'})"
            print(f"{act}: exit {code} in {end - start:.0f} s, {len(rows)} host/port(s){f' ({problem})' if truncated else ''}{note}",
                  file=sys.stderr)
    finally:
        if not args.keep:
            shed(args.server, "delete", name, "--force", timeout=300)

    print("| Activity | Exit | Complete | Protocol | Host | Port | Count | Reasons |")
    print("|---|---|---|---|---|---|---|---|")
    for a in result["activities"]:
        done = "yes" if a["complete"] else "NO"
        if not a["would_deny"]:
            print(f"| {a['activity']} | {a['exit']} | {done} | - | (nothing) | - | - | - |")
        for r in a["would_deny"]:
            q = f" ({','.join(r['qtypes'])})" if r["qtypes"] else ""
            print(f"| {a['activity']} | {a['exit']} | {done} | {r['protocol']}{q} | {r['host']} | {r['port'] or '-'} | {r['count']} | {','.join(r['reasons'])} |")
    hosts = sorted({(r["host"], r["port"]) for a in result["activities"] for r in a["would_deny"] if r["protocol"] != "dns"})
    print("\nDistinct hosts and ports (not DNS):")
    for h, p in hosts:
        print(f"  {h}:{p}")
    incomplete = [a["activity"] for a in result["activities"] if not a["complete"]]
    result["incomplete"] = incomplete
    if args.json_path:
        with open(args.json_path, "w") as f:
            json.dump(result, f, indent=2)
    if incomplete:
        print(f"\nINCOMPLETE: {', '.join(incomplete)}: their host lists are not the whole story", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
