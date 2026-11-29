#!/usr/bin/env python3
"""The tests of shed-plugin-1password, against the fake `op` beside this file.

Run them with `python3 tests/test_plugin.py` from the example's folder (or any other):
the exit status is 0 only when every test passed. Nothing is skipped. The crates'
test `crates/shed-provision/tests/onepassword_plugin.rs` runs this file, so CI runs it.

Python 3, standard library only.
"""

import datetime
import importlib.machinery
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(os.path.dirname(HERE), "shed-plugin-1password")
FAKE_OP = os.path.join(HERE, "fake-op")
FIXTURES = os.path.join(HERE, "fixtures")
TOKEN = "ops_FAKE-SENTINEL-TOKEN-0123456789"
# What the fake echoes on stderr with every failure, as a field value would be.
STDERR_SENTINEL = "FIELD-VALUE-SENTINEL-ON-STDERR"
ITEM_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}\Z")
CODES = {
    "missing_input", "unreadable", "signed_out", "passphrase_protected", "conflict",
    "command_failed", "timed_out", "expired",
}


def load_plugin():
    """The plugin as a module (its main() does not run), for the tests that drive its
    `op` runner directly."""
    loader = importlib.machinery.SourceFileLoader("shed_plugin_1password", PLUGIN)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def alive(pid):
    """Whether `pid` is a running process (a zombie is not)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
    return bool(state.strip()) and not state.strip().startswith("Z")


def wait_gone(pid, seconds=5.0):
    stop = time.monotonic() + seconds
    while time.monotonic() < stop:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


def deadline(seconds=60):
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def request(config, repo=None, name="widgets", **extra):
    """A provide request as the app writes it."""
    shed = {"name": name, "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu", "backend": "firecracker"}
    if repo is not None:
        shed["repo"] = {"url": f"git@git.example.test:{repo}.git", "name": repo}
        shed["project_dir"] = "/home/shed/widgets"
    doc = {
        "version": 1,
        "config": config,
        "server": "work",
        "reason": "create",
        "deadline": extra.pop("deadline", deadline()),
        "user": "ada",
        "shed": shed,
    }
    doc.update(extra)
    return doc


class Plugin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "op.log")
        self.token_file = os.path.join(self.tmp.name, "token")
        with open(self.token_file, "w", encoding="utf-8") as f:
            f.write(TOKEN + "\n")
        os.chmod(self.token_file, 0o600)

    def env(self, **changes):
        """The environment the app would give the plugin, with its `env` table: OP_BIN
        names the fake, and the token comes from a file. A value of None removes the
        variable."""
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": self.tmp.name,
            "OP_BIN": FAKE_OP,
            "OP_SERVICE_ACCOUNT_TOKEN_FILE": self.token_file,
            "FAKE_OP_DIR": FIXTURES,
            "FAKE_OP_TOKEN": TOKEN,
            "FAKE_OP_LOG": self.log,
        }
        for key, value in changes.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return env

    def run_plugin(self, verb, body, env=None, timeout=30, cwd=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        done = subprocess.run(
            [PLUGIN, verb], input=data, capture_output=True, env=env or self.env(),
            timeout=timeout, check=False, cwd=cwd or self.tmp.name,
        )
        return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")

    def provide(self, config, repo=None, env=None, cwd=None, **extra):
        """Runs `provide`: it must exit 0 with a version 1 answer, held here to the
        protocol's shape. Returns (items by name, problems by code, stderr). Neither
        the token nor what op printed on stderr is ever in the answer (a problem's
        detail included) or on the plugin's stderr."""
        status, out, err = self.run_plugin("provide", request(config, repo, **extra), env, cwd=cwd)
        self.assertEqual(status, 0, err)
        for secret in (TOKEN, STDERR_SENTINEL):
            self.assertNotIn(secret.encode(), out)
            self.assertNotIn(secret, err)
        self.assertTrue(out.endswith(b"\n"))
        doc = json.loads(out)
        self.assertEqual(set(doc) - {"version", "items", "problems"}, set())
        self.assertEqual(doc["version"], 1)
        items = {}
        for item in doc.get("items", []):
            self.assertRegex(item["name"], ITEM_NAME)
            self.assertNotIn(item["name"], items, "item names are unique")
            self.assertIn(item["kind"], ("env", "file"))
            if item["kind"] == "env":
                self.assertEqual(set(item), {"name", "kind", "variable", "value"})
            else:
                self.assertEqual(set(item), {"name", "kind", "base", "path", "mode", "text"})
                self.assertIn(item["base"], ("home", "project"))
            items[item["name"]] = item
        self.assertLessEqual(len(items), 64)
        problems = {}
        for p in doc.get("problems", []):
            self.assertIn(p["code"], CODES)
            self.assertNotIn(p["code"], problems)
            self.assertLessEqual(len(p.get("detail", "").encode("utf-8")), 1024)
            problems[p["code"]] = p.get("detail", "")
        return items, problems, err

    def op_calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    @staticmethod
    def by_target(items):
        out = {}
        for item in items.values():
            key = item["variable"] if item["kind"] == "env" else f"{item['base']}:{item['path']}"
            out[key] = item
        return out

    # ---- describe -----------------------------------------------------------------

    def test_describe(self):
        status, out, err = self.run_plugin("describe", {"versions": [1]})
        self.assertEqual(status, 0, err)
        d = json.loads(out)
        self.assertEqual((d["version"], d["title"]), (1, "1Password"))
        fields = {f["key"]: f for f in d["fields"]}
        self.assertEqual(list(fields), ["vault", "tag", "per_repo"])
        self.assertEqual((fields["vault"]["kind"], fields["vault"]["required"]), ("text", True))
        self.assertNotIn("default", fields["vault"])
        self.assertEqual((fields["tag"]["kind"], fields["tag"]["default"]), ("text", "shed"))
        self.assertEqual((fields["per_repo"]["kind"], fields["per_repo"]["default"]), ("switch", False))
        for text in [d["title"], d["summary"], d["lands"]]:
            self.assertTrue(0 < len(text.encode("utf-8")) <= 256)
        # describe never runs op.
        self.assertEqual(self.op_calls(), [])
        status, out, _ = self.run_plugin("describe", {"versions": [2]})
        self.assertEqual((status, out), (1, b""))

    # ---- provide ------------------------------------------------------------------

    def test_env_and_file_fields(self):
        items, problems, _ = self.provide({"vault": "Dev"})
        self.assertEqual(problems, {})
        t = self.by_target(items)
        self.assertEqual(set(t), {"NPM_TOKEN", "home:.npmrc"})
        self.assertEqual(t["NPM_TOKEN"]["value"], "npm-SENTINEL-VALUE-1")
        self.assertEqual(t["home:.npmrc"]["mode"], "0600")
        self.assertEqual(
            t["home:.npmrc"]["text"], "//registry.example.test/:_authToken=npm-SENTINEL-VALUE-1\n"
        )
        # No value and no title in an item's name.
        for item in items.values():
            self.assertNotIn("sentinel", item["name"])
            self.assertNotIn("npm-registry", item["name"])
        # One list (the tag; the nested `shed/archive` item is left out, and so is the
        # repository's item), then one get, with the token in op's environment.
        calls = self.op_calls()
        self.assertEqual(
            [c["args"] for c in calls],
            [
                ["item", "list", "--vault=Dev", "--tags=shed", "--format=json"],
                ["item", "get", "q7npmtokenaaaaaaaaaaaaaaaa", "--vault=Dev", "--format=json", "--reveal"],
            ],
        )
        self.assertTrue(all(c["token_ok"] for c in calls))

    def test_an_exact_tag_is_checked_on_the_item_itself(self):
        # A listing with no `tags`: every entry is read, and the item tagged
        # `shed/archive` is left out on its own tags.
        env = self.env(FAKE_OP_LIST_NO_TAGS="1")
        items, problems, _ = self.provide({"vault": "Dev", "per_repo": True}, repo="example/widgets", env=env)
        self.assertEqual(problems, {})
        t = self.by_target(items)
        self.assertEqual(
            set(t),
            {"NPM_TOKEN", "home:.npmrc", "WIDGETS_KEY", "project:.env.local", "home:.config/widgets/config.toml"},
        )
        self.assertNotIn("NESTED_ONLY", t)
        got = [c["args"][2] for c in self.op_calls() if c["args"][1] == "get"]
        self.assertIn("q7nestedtagaaaaaaaaaaaaaaa", got)

    def test_an_item_whose_tags_cannot_be_read_is_left_out(self):
        env = self.env(FAKE_OP_LIST_NO_TAGS="1", FAKE_OP_GET_NO_TAGS="1")
        items, problems, _ = self.provide({"vault": "Dev", "per_repo": True}, repo="example/widgets", env=env)
        self.assertEqual((items, set(problems)), ({}, {"unreadable"}))
        self.assertIn("tags could not be read", problems["unreadable"])

    def test_output_past_its_bound_stops_op(self):
        start = time.monotonic()
        items, problems, _ = self.provide({"vault": "Dev"}, env=self.env(FAKE_OP_FLOOD="1"))
        self.assertEqual((items, set(problems)), ({}, {"command_failed"}))
        self.assertIn("more than this plugin reads", problems["command_failed"])
        self.assertLess(time.monotonic() - start, 20)

    def test_the_answer_is_utf8_whatever_the_locale(self):
        env = self.env(PYTHONIOENCODING="latin-1", LC_ALL="C", LANG="C")
        status, out, err = self.run_plugin("provide", request({"vault": "Unicode"}), env)
        self.assertEqual(status, 0, err)
        doc = json.loads(out.decode("utf-8"))
        values = {i.get("variable") or i["path"]: i.get("value", i.get("text")) for i in doc["items"]}
        self.assertEqual(values, {"CAFE": "café", ".config/naïve/note": "naïve ✓\n"})

    def pids(self, path, count, seconds=10.0):
        """The pids the fake wrote to `path`, once it has written `count`."""
        stop = time.monotonic() + seconds
        while time.monotonic() < stop:
            try:
                with open(path, encoding="utf-8") as f:
                    got = [int(x) for x in f.read().split()]
                if len(got) >= count:
                    return got
            except (OSError, ValueError):
                pass
            time.sleep(0.05)
        self.fail(f"the fake wrote no pid to {path}")

    def start_in_a_group(self, env):
        """The plugin's provide, started as the app starts it: in a process group of
        its own (the group's id is its pid)."""
        proc = subprocess.Popen(
            [PLUGIN, "provide"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, cwd=self.tmp.name, start_new_session=True,
        )
        self.addCleanup(self.kill_group, proc.pid)
        return proc

    @staticmethod
    def body():
        return json.dumps(request({"vault": "Dev"})).encode()

    @staticmethod
    def kill_group(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def test_op_dies_with_the_plugins_group(self):
        # The app ends a run by killing the plugin's process group (its time limit, or
        # its shutdown): op is in that group, and dies with it.
        pid_file = os.path.join(self.tmp.name, "op.pid")
        proc = self.start_in_a_group(self.env(FAKE_OP_SLEEP="30", FAKE_OP_PID_FILE=pid_file))
        proc.stdin.write(self.body())
        proc.stdin.close()
        (op_pid,) = self.pids(pid_file, 1)
        self.assertTrue(alive(op_pid))
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        self.assertTrue(wait_gone(op_pid), "op outlived the plugin's group")

    def test_output_past_its_bound_with_a_descendant_holding_the_pipe(self):
        # op crosses stdout's bound and stays alive, and a process it started keeps
        # the pipe open: the plugin kills op by its pid and answers at once; the app's
        # kill of the group after the plugin exits ends the descendant.
        pid_file = os.path.join(self.tmp.name, "op.pid")
        start = time.monotonic()
        proc = self.start_in_a_group(self.env(FAKE_OP_FLOOD="2", FAKE_OP_PID_FILE=pid_file))
        out, err = proc.communicate(self.body(), timeout=20)
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(proc.returncode, 0, err)
        doc = json.loads(out)
        self.assertEqual([p["code"] for p in doc["problems"]], ["command_failed"])
        self.assertNotIn("items", doc)
        op_pid, child_pid = self.pids(pid_file, 2)
        self.assertTrue(wait_gone(op_pid, 2), "op was not stopped")
        self.kill_group(proc.pid)
        self.assertTrue(wait_gone(child_pid), "op's descendant outlived the group")

    def test_stderr_is_kept_to_its_cap(self):
        plugin = load_plugin()
        op = plugin.Op(FAKE_OP, TOKEN, time.monotonic() + 30)
        op.env.update(self.env(FAKE_OP_STDERR_FLOOD="1", OP_SERVICE_ACCOUNT_TOKEN=TOKEN))
        args = ["item", "list", "--vault=Dev", "--tags=shed", "--format=json"]
        status, out, err, ended = op.run(args, time.monotonic() + 30)
        self.assertEqual((status, out, ended), (1, b"", None))
        self.assertEqual(len(err), plugin.MAX_OP_STDERR_BYTES)
        with self.assertRaises(plugin.Stop) as stop:
            op.json(args, "op item list (the tag)")
        self.assertEqual(stop.exception.code, "command_failed")

    def test_a_spawn_that_returns_past_the_cutoff_is_a_timeout(self):
        # A controlled clock: starting op takes "100 s". The cutoff was fixed before
        # the spawn, so op is killed at once and the call is timed_out.
        plugin = load_plugin()
        clock = types.SimpleNamespace(now=1000.0)
        started = []

        def slow_popen(*args, **kwargs):
            proc = subprocess.Popen(*args, **kwargs)
            started.append(proc)
            clock.now += 100
            return proc

        plugin.time = types.SimpleNamespace(monotonic=lambda: clock.now, time=time.time)
        plugin.subprocess = types.SimpleNamespace(
            Popen=slow_popen, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE,
            TimeoutExpired=subprocess.TimeoutExpired,
        )
        op = plugin.Op(FAKE_OP, TOKEN, clock.now + 5)
        op.env.update(self.env(FAKE_OP_SLEEP="30", OP_SERVICE_ACCOUNT_TOKEN=TOKEN))
        real_start = time.monotonic()
        with self.assertRaises(plugin.Stop) as stop:
            op.json(["item", "list", "--vault=Dev", "--tags=shed", "--format=json"], "op item list (the tag)")
        self.assertEqual(stop.exception.code, "timed_out")
        self.assertLess(time.monotonic() - real_start, 3)
        self.assertIsNotNone(started[0].poll(), "op was not stopped")
        # No time left before the spawn: op is not started.
        clock.now = op.end
        with self.assertRaises(plugin.Stop) as stop:
            op.json(["item", "list"], "op item list (the tag)")
        self.assertEqual((stop.exception.code, len(started)), ("timed_out", 1))

    def test_a_call_never_runs_past_its_cap(self):
        # A deadline far off: the cutoff is MAX_OP_SECONDS from the call's start.
        plugin = load_plugin()
        clock = types.SimpleNamespace(now=50.0)
        seen = []

        class Recording(plugin.Op):
            def run(self, args, cutoff):
                seen.append(cutoff)
                return 0, b"[]", b"", None

        plugin.time = types.SimpleNamespace(monotonic=lambda: clock.now, time=time.time)
        Recording(FAKE_OP, TOKEN, clock.now + 10_000).json(["item", "list"], "x")
        Recording(FAKE_OP, TOKEN, clock.now + 7).json(["item", "list"], "x")
        self.assertEqual(seen, [50.0 + plugin.MAX_OP_SECONDS, 57.0])

    def test_an_unrelated_diagnostic_is_not_signed_out(self):
        # op repeats the vault's name in its error; words like "Authentication" or
        # "403" in it do not make it a sign-in problem.
        items, problems, _ = self.provide({"vault": "Authentication 403 sign in unauthorized"})
        self.assertEqual((items, set(problems)), ({}, {"command_failed"}))

    def test_op_bin_is_resolved_once_to_an_absolute_path(self):
        tests_dir = os.path.dirname(FAKE_OP)
        python_only = os.path.join(self.tmp.name, "pybin")
        os.mkdir(python_only)
        os.symlink(sys.executable, os.path.join(python_only, "python3"))
        # A bare name is looked up on the PATH...
        env = self.env(OP_BIN="fake-op", PATH=tests_dir + os.pathsep + python_only)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((len(items), problems), (2, {}))
        # ...never in the working directory.
        env = self.env(OP_BIN="fake-op", PATH=python_only)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env, cwd=tests_dir)
        self.assertEqual((items, set(problems)), ({}, {"missing_input"}))
        self.assertEqual(self.op_calls(), [{"args": ["item", "list", "--vault=Dev", "--tags=shed", "--format=json"], "token_ok": True}, {"args": ["item", "get", "q7npmtokenaaaaaaaaaaaaaaaa", "--vault=Dev", "--format=json", "--reveal"], "token_ok": True}])
        # A path with a slash is made absolute from the working directory.
        env = self.env(OP_BIN="./fake-op", PATH=python_only)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env, cwd=tests_dir)
        self.assertEqual((len(items), problems), (2, {}))
        # What is checked is what is run: an absolute path, found once.
        plugin = load_plugin()
        cwd = os.getcwd()
        try:
            os.chdir(tests_dir)
            for named, path in [("fake-op", tests_dir + os.pathsep + python_only), ("./fake-op", python_only)]:
                with unittest.mock.patch.dict(os.environ, {"OP_BIN": named, "PATH": path}):
                    self.assertEqual(plugin.find_op(), FAKE_OP, named)
            with unittest.mock.patch.dict(os.environ, {"OP_BIN": "fake-op", "PATH": python_only}):
                with self.assertRaises(plugin.Stop):
                    plugin.find_op()
        finally:
            os.chdir(cwd)

    def test_a_relative_path_entry_is_never_searched(self):
        """A relative (or empty) PATH entry is resolved by the working directory: it is
        skipped, for OP_BIN's bare name and for the default `op` alike, and what is found
        on an absolute entry is an absolute path."""
        tests_dir = os.path.dirname(FAKE_OP)
        here = os.path.dirname(tests_dir)
        python_only = os.path.join(self.tmp.name, "pybin")
        os.mkdir(python_only)
        os.symlink(sys.executable, os.path.join(python_only, "python3"))
        rel = os.path.join(self.tmp.name, "rel")
        os.mkdir(rel)
        os.symlink(FAKE_OP, os.path.join(rel, "op"))
        cases = [
            ({"OP_BIN": "fake-op", "PATH": "tests" + os.pathsep + python_only}, here),
            ({"OP_BIN": "fake-op", "PATH": os.pathsep + python_only}, tests_dir),
            ({"OP_BIN": None, "PATH": "rel" + os.pathsep + python_only}, self.tmp.name),
            ({"OP_BIN": None, "PATH": "." + os.pathsep + python_only}, rel),
        ]
        for changes, cwd in cases:
            env = self.env(**changes)
            items, problems, _ = self.provide({"vault": "Dev"}, env=env, cwd=cwd)
            self.assertEqual((items, set(problems)), ({}, {"missing_input"}), changes)
        self.assertEqual(self.op_calls(), [])
        plugin = load_plugin()
        cwd = os.getcwd()
        try:
            os.chdir(here)
            with unittest.mock.patch.dict(os.environ, {"OP_BIN": "fake-op", "PATH": "tests"}):
                with self.assertRaises(plugin.Stop):
                    plugin.find_op()
            os.chdir(self.tmp.name)
            with unittest.mock.patch.dict(os.environ, {"PATH": "rel"}):
                os.environ.pop("OP_BIN", None)
                with self.assertRaises(plugin.Stop):
                    plugin.find_op()
            # The same program on an absolute entry: found, as an absolute path.
            with unittest.mock.patch.dict(os.environ, {"PATH": "rel" + os.pathsep + rel}):
                os.environ.pop("OP_BIN", None)
                found = plugin.find_op()
                self.assertTrue(os.path.isabs(found), found)
                self.assertEqual(found, os.path.join(rel, "op"))
        finally:
            os.chdir(cwd)

    def test_the_token_from_the_environment(self):
        env = self.env(OP_SERVICE_ACCOUNT_TOKEN=TOKEN, OP_SERVICE_ACCOUNT_TOKEN_FILE=None)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((len(items), problems), (2, {}))

    def test_a_tag_of_its_own(self):
        items, problems, _ = self.provide({"vault": "Dev", "tag": "shed/archive"})
        self.assertEqual(problems, {})
        self.assertEqual(set(self.by_target(items)), {"NESTED_ONLY"})

    def test_per_repo(self):
        items, problems, _ = self.provide({"vault": "Dev", "per_repo": True}, repo="example/widgets")
        self.assertEqual(problems, {})
        t = self.by_target(items)
        self.assertEqual(
            set(t),
            {"NPM_TOKEN", "home:.npmrc", "WIDGETS_KEY", "project:.env.local", "home:.config/widgets/config.toml"},
        )
        self.assertEqual(t["WIDGETS_KEY"]["value"], "widgets-SENTINEL-VALUE-2")
        self.assertNotIn("GADGETS_KEY", t)
        self.assertEqual(
            [c["args"][3] for c in self.op_calls() if c["args"][1] == "list"],
            ["--tags=shed", "--tags=shed:example/widgets"],
        )

    def test_per_repo_off_or_no_repository(self):
        items, _, _ = self.provide({"vault": "Dev", "per_repo": False}, repo="example/widgets")
        self.assertEqual(set(self.by_target(items)), {"NPM_TOKEN", "home:.npmrc"})
        items, problems, _ = self.provide({"vault": "Dev", "per_repo": True})
        self.assertEqual((set(self.by_target(items)), problems), ({"NPM_TOKEN", "home:.npmrc"}, {}))

    def test_per_repo_with_a_name_that_cannot_be_a_tag(self):
        items, problems, _ = self.provide({"vault": "Dev", "per_repo": True}, repo="example/a,b")
        self.assertEqual(set(self.by_target(items)), {"NPM_TOKEN", "home:.npmrc"})
        self.assertEqual(set(problems), {"missing_input"})

    def test_project_path_on_a_vault_wide_item_and_a_field_with_no_value(self):
        items, problems, _ = self.provide({"vault": "Misc"})
        self.assertEqual(set(self.by_target(items)), {"MISC_OK"})
        self.assertEqual(set(problems), {"missing_input"})
        self.assertIn("project:", problems["missing_input"])
        self.assertIn("env:NO_VALUE", problems["missing_input"])

    def test_a_refused_target_is_emitted_for_the_app_to_judge(self):
        # The plugin passes every env: and file: field on; the app's builder leaves
        # out the refused target with a problem and delivers the others (the crates'
        # test onepassword_plugin.rs holds the app's side).
        items, problems, _ = self.provide({"vault": "Refused"})
        self.assertEqual(problems, {})
        self.assertEqual(
            set(self.by_target(items)),
            {"API_TOKEN", "home:.ssh/authorized_keys", "home:.config/tool/token"},
        )

    def test_signed_out(self):
        # A token op refuses.
        env = self.env(FAKE_OP_TOKEN="ops_SOME-OTHER-TOKEN")
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((items, set(problems)), ({}, {"signed_out"}))
        self.assertNotIn(TOKEN, problems["signed_out"])
        # No token at all: op is not run.
        env = self.env(OP_SERVICE_ACCOUNT_TOKEN_FILE=None, OP_SERVICE_ACCOUNT_TOKEN=None)
        os.remove(self.log)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((items, set(problems)), ({}, {"signed_out"}))
        self.assertEqual(self.op_calls(), [])
        # An empty token file.
        with open(self.token_file, "w", encoding="utf-8") as f:
            f.write("\n")
        items, problems, _ = self.provide({"vault": "Dev"})
        self.assertEqual((items, set(problems)), ({}, {"signed_out"}))

    def test_an_unreadable_token_file(self):
        fifo = os.path.join(self.tmp.name, "fifo")
        os.mkfifo(fifo)
        for path in [os.path.join(self.tmp.name, "no-such-file"), self.tmp.name, fifo]:
            start = time.monotonic()
            env = self.env(OP_SERVICE_ACCOUNT_TOKEN_FILE=path)
            items, problems, _ = self.provide({"vault": "Dev"}, env=env)
            self.assertEqual((items, set(problems)), ({}, {"unreadable"}), path)
            # A FIFO with no writer does not hold the run.
            self.assertLess(time.monotonic() - start, 10, path)
        self.assertEqual(self.op_calls(), [])

    def test_op_missing(self):
        env = self.env(OP_BIN=os.path.join(self.tmp.name, "no-op-here"))
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((items, set(problems)), ({}, {"missing_input"}))
        # No OP_BIN, and no op on the PATH (which holds python3 alone).
        bin_dir = os.path.join(self.tmp.name, "bin")
        os.mkdir(bin_dir)
        os.symlink(sys.executable, os.path.join(bin_dir, "python3"))
        env = self.env(OP_BIN=None, PATH=bin_dir)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((items, set(problems)), ({}, {"missing_input"}))
        self.assertIn("PATH", problems["missing_input"])

    def test_op_on_the_path(self):
        bin_dir = os.path.join(self.tmp.name, "bin")
        os.mkdir(bin_dir)
        os.symlink(FAKE_OP, os.path.join(bin_dir, "op"))
        env = self.env(OP_BIN=None, PATH=bin_dir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"))
        items, problems, _ = self.provide({"vault": "Dev"}, env=env)
        self.assertEqual((len(items), problems), (2, {}))

    def test_a_vault_op_does_not_know(self):
        items, problems, _ = self.provide({"vault": "Nope"})
        self.assertEqual((items, set(problems)), ({}, {"command_failed"}))

    def test_settings_it_cannot_use(self):
        for config in [{}, {"vault": " "}, {"vault": "Dev", "tag": "a,b"}, {"vault": "Dev", "per_repo": "yes"}]:
            items, problems, _ = self.provide(config)
            self.assertEqual((items, set(problems)), ({}, {"missing_input"}), config)
        self.assertEqual(self.op_calls(), [])

    def test_the_deadline(self):
        # The plugin keeps the app's 2 s margin and half a second for its answer: op
        # gets what is left, is stopped, and the run ends with timed_out in time.
        start = time.monotonic()
        env = self.env(FAKE_OP_SLEEP="20")
        items, problems, _ = self.provide({"vault": "Dev"}, env=env, deadline=deadline(6))
        self.assertEqual((items, set(problems)), ({}, {"timed_out"}))
        self.assertLess(time.monotonic() - start, 6)
        # A deadline already passed: op is not run (a log of its own for this case).
        log = os.path.join(self.tmp.name, "op-passed.log")
        env = self.env(FAKE_OP_LOG=log)
        items, problems, _ = self.provide({"vault": "Dev"}, env=env, deadline="2020-01-01T00:00:00Z")
        self.assertEqual((items, set(problems)), ({}, {"timed_out"}))
        self.assertFalse(os.path.exists(log))
        # Inside the app's margin: op is not run either.
        items, problems, _ = self.provide({"vault": "Dev"}, env=env, deadline=deadline(2))
        self.assertEqual((items, set(problems)), ({}, {"timed_out"}))
        self.assertFalse(os.path.exists(log))

    def test_a_far_deadline(self):
        # A deadline years away still bounds each op call (at 120 s), and works.
        items, problems, _ = self.provide({"vault": "Dev"}, deadline="2999-01-01T00:00:00Z")
        self.assertEqual((len(items), problems), (2, {}))

    def test_a_check_is_answered_like_a_delivery(self):
        items, problems, _ = self.provide({"vault": "Dev"}, check=True)
        self.assertEqual((len(items), problems), (2, {}))

    def test_requests_outside_version_1_are_refused(self):
        good = request({"vault": "Dev"})
        cases = {
            "not json": b"not json",
            "an array": b"[1]",
            "an unknown member": dict(good, extra=1),
            "version 2": dict(good, version=2),
            "check false": dict(good, check=False),
            "a reason it does not name": dict(good, reason="surprise"),
            "a config number": dict(good, config={"vault": 1}),
            "no shed": {k: v for k, v in good.items() if k != "shed"},
            "a repeated member": b'{"version":1,"version":1}',
            "a null": json.dumps(dict(good, user=None)).encode(),
            "33 config keys": dict(good, config={"vault": "Dev", **{f"k{i}": "x" for i in range(32)}}),
        }
        for what, body in cases.items():
            status, out, err = self.run_plugin("provide", body)
            self.assertEqual((status, out), (1, b""), what)
            self.assertTrue(err.startswith("shed-plugin-1password: "), f"{what}: {err}")
        self.assertEqual(self.op_calls(), [])
        status, _, _ = self.run_plugin("frobnicate", b"{}")
        self.assertEqual(status, 1)

    def test_the_user_and_shed_are_data(self):
        # Words a shell would act on, in the user and the shed's name, never reach op;
        # the repository's name reaches it only inside one --tags= argument.
        marker = os.path.join(self.tmp.name, "pwned")
        items, problems, _ = self.provide(
            {"vault": "Dev", "per_repo": True},
            repo="example/widgets",
            name=f"`touch {marker}`",
            user=f"$(touch {marker})",
        )
        self.assertEqual((len(items), problems), (5, {}))
        self.assertFalse(os.path.exists(marker))
        calls = [c["args"] for c in self.op_calls()]
        self.assertEqual(
            calls[:2],
            [
                ["item", "list", "--vault=Dev", "--tags=shed", "--format=json"],
                ["item", "list", "--vault=Dev", "--tags=shed:example/widgets", "--format=json"],
            ],
        )
        for args in calls:
            self.assertFalse(any(marker in a or "touch" in a for a in args), args)
        # A repository's name that could split --tags or carry shell words is not used.
        os.remove(self.log)
        items, problems, _ = self.provide(
            {"vault": "Dev", "per_repo": True}, repo=f"example/$(touch {marker})"
        )
        self.assertEqual(set(problems), {"missing_input"})
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(
            [c["args"][3] for c in self.op_calls() if c["args"][1] == "list"], ["--tags=shed"]
        )
        # A vault's name is one argument, even one that looks like a flag or a command.
        _, problems, _ = self.provide({"vault": "-x; rm -rf ~"})
        self.assertEqual(set(problems), {"command_failed"})
        self.assertIn("--vault=-x; rm -rf ~", self.op_calls()[-1]["args"])

if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
