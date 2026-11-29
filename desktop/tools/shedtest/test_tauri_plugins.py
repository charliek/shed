"""Credential plugins in the real app (plan 042 §4.4, §6.5; criteria 12, 13, 15).

The example plugin `examples/credential-plugins/hello/shed-plugin-hello` is registered
by hand in the throwaway home's `delivery.toml` (the file `0600`, its directory `0700`,
both the user's own, so plugins are on), its program copied into `~/bin` (`0700`). The
module launches its OWN app against a PRIVATE mock, and every cell drives the
Credentials view through its `ui.*` doors and reads back what it RENDERED
(`credentials.dump`), or reads the answer the app posted to the mock.

* The plugin's row sits under the five, tagged, with its form of three controls (a text
  and a choice showing their defaults, a switch).
* Saving the form writes `[plugins.hello.config]` and leaves `command` alone.
* Enabled, it answers a request the mock pushes with `hello.*` items under its name.
* Check names it before it runs and shows its items without a value; a command edited
  by hand between the note and the run refuses the Check.
* A variant that exits 1 shows the fixed words and the log's path, and its stderr
  sentinel reaches no IPC answer, no answer to the server and no app log line.

Needs `python3` on PATH (the plugin is a Python program); without it the module fails,
never skips.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

import pytest

import ui
from client import ShedError, TauriClient
from mockserver import MockShedServer
from test_tauri_delivery import CONFIG, SERVER, _script, _write
from test_tauri_provisioning import (
    _check, _cred, _edit, _editor, _fill, _press, _press_check, _provider, _shot, _tick, _type,
    _what,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
HELLO = REPO_ROOT / "examples" / "credential-plugins" / "hello" / "shed-plugin-hello"
#: What the failing variant prints on stderr: it belongs in its log and nowhere else.
STDERR_SENTINEL = "STDERR-SENTINEL-B2-0042"
#: What the exit-zero variant puts in its problem's `detail`: for its log alone.
DETAIL_SENTINEL = "DETAIL-SENTINEL-B2-0043"
#: A greeting stored in the config: its value is delivered and never shown.
GREETING = "SENTINEL-GREETING-0042"

SHEDS = [{"name": "widgets", "id": "w1dg3tsw1dg3tsw1dg3tsw1dg3", "status": "running", "backend": "vz",
          "repo": "git@git.example.test:example/widgets.git", "landing_dir": "/home/shed/widgets"}]


@dataclass
class Rig:
    client: TauriClient
    mock: MockShedServer
    home: Path
    settings: Path
    #: The app's stdout and stderr.
    out: Path


def _settings(*, enabled: bool = False, config: dict | None = None, command: str = "~/bin/shed-plugin-hello",
              failing: bool = False, extra: str = "") -> str:
    text = f'[plugins.hello]\nenabled = {"true" if enabled else "false"}\ncommand = ["{command}"]\n'
    if config:
        text += "[plugins.hello.config]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in config.items())
    if failing:
        text += '\n[plugins.hellofail]\nenabled = true\ncommand = ["~/bin/shed-plugin-hellofail"]\n'
        text += '\n[plugins.hellodetail]\nenabled = true\ncommand = ["~/bin/shed-plugin-hellodetail"]\n'
    return text + extra


@pytest.fixture(scope="module")
def rig():
    cfg = ui._SUBPROC["tauri"]
    if not cfg.binary.exists():
        raise RuntimeError(f"tauri binary not found at {cfg.binary}; build it first (make tauri-build).")
    assert shutil.which("python3"), "python3 is required: the example plugin is a Python program"
    mock = MockShedServer()
    mock.set_sheds([dict(s) for s in SHEDS])
    mock.start()
    home = Path(tempfile.mkdtemp(prefix="shed-plug-"))
    proc = None
    try:
        bin_dir = home / "bin"
        bin_dir.mkdir(mode=0o700)
        shutil.copyfile(HELLO, bin_dir / "shed-plugin-hello")
        (bin_dir / "shed-plugin-hello").chmod(0o700)
        # Counts its runs by verb, then is hello.
        _script(bin_dir / "shed-plugin-hello-counted",
                f'echo "$1" >> \'{home / "plugin-runs.log"}\'\nexec \'{bin_dir / "shed-plugin-hello"}\' "$@"')
        # Describes itself as hello does; every provide fails, saying a sentinel on stderr.
        _script(bin_dir / "shed-plugin-hellofail",
                f'if [ "$1" = provide ]; then cat >/dev/null; echo {STDERR_SENTINEL} >&2; exit 1; fi\n'
                f'exec \'{bin_dir / "shed-plugin-hello"}\' "$@"')
        # Describes itself as hello does; every provide exits 0 with one problem whose
        # detail is a sentinel.
        _script(bin_dir / "shed-plugin-hellodetail",
                'if [ "$1" = provide ]; then cat >/dev/null; '
                f'printf \'{{"version":1,"problems":[{{"code":"unreadable","detail":"{DETAIL_SENTINEL}"}}]}}\\n\'; exit 0; fi\n'
                f'exec \'{bin_dir / "shed-plugin-hello"}\' "$@"')
        for p in bin_dir.iterdir():
            p.chmod(0o700)
        shed_dir = home / ".config" / "shed"
        shed_dir.mkdir(parents=True)
        shed_dir.chmod(0o700)
        settings = _write(shed_dir / "delivery.toml", _settings())

        env = ui.subproc_env(cfg, runtime_dir=home, mock_base_url=mock.base_url,
                             config_path=CONFIG, delivery_config=settings)
        sock = home / cfg.sock_rel
        out = home / "plugins-ui.log"
        out_fh = open(out, "wb")
        proc = subprocess.Popen([str(cfg.binary)], env=env, stdout=out_fh, stderr=subprocess.STDOUT)
        ui.await_hermetic("tauri", sock=sock, mock_base_url=mock.base_url, proc=proc, log=out)
        client = TauriClient(sock)
        client.wait_until(lambda: client.call("ui.current_pane")["pane"] is not None,
                          timeout=30, what="the frontend ready")
        client.wait_until(lambda: _stream(client) == "connected", timeout=30,
                          what="the delivery stream connected")
        try:
            yield Rig(client, mock, home, settings, out)
        finally:
            client.close()
            ui.terminate(proc)
            out_fh.close()
    finally:
        mock.stop()
        shutil.rmtree(home, ignore_errors=True)


def _stream(c: TauriClient) -> str | None:
    return next((s["state"] for s in c.call("delivery.status")["servers"] if s["server"] == SERVER), None)


@pytest.fixture
def r(rig):
    """Each cell starts from hello registered and off, and no runs counted."""
    _write(rig.settings, _settings())
    (rig.home / "plugin-runs.log").unlink(missing_ok=True)
    yield rig


def _view(c: TauriClient, plugins: tuple[str, ...] = ("hello",)) -> None:
    """Show the Credentials view afresh and wait for the five and each plugin described.
    It is left first, so what is read back is the new view's own reads, never rows
    drawn from a file a previous step rewrote."""
    c.navigate("sheds")
    c.wait_until(lambda: c.credentials_dump() is None, timeout=15, what="the Credentials view left")
    c.navigate("credentials")

    def ready() -> bool:
        provs = _what(c).get("providers", [])
        # Described, and the settings row drawn from that descriptor (every plugin here
        # is hello, whose form has a greeting): a form opened before then is drawn from
        # the registration as it was undescribed, and is discarded when the row moves.
        return (len(provs) == 5 + len(plugins) and bool(_cred(c).get("doors_ready"))
                and all(_provider(c, p).get("plugin_state") == "ok"
                        and "greeting" in (_provider(c, p).get("config") or {}) for p in plugins))

    c.wait_until(ready, timeout=30, what=f"the Credentials view with {plugins} described")


def _stored(r: Rig) -> dict:
    return tomllib.loads(r.settings.read_text())


def _runs(r: Rig) -> list[str]:
    log = r.home / "plugin-runs.log"
    return log.read_text().split() if log.exists() else []


def _target_check(c: TauriClient) -> None:
    _fill(c, "by", "target")
    _fill(c, "server", SERVER)
    _fill(c, "backend", "vz")
    _fill(c, "repo", "")


def test_the_plugin_row_shows_its_form_with_defaults(r):
    c = r.client
    _view(c)
    row = _provider(c, "hello")
    assert row["plugin"] is True and row["title"] == "Hello", row
    assert row["summary"] == "Delivers a greeting: an example credential plugin.", row
    assert row["state"] == "off" and row["actions"] == ["setup", "reload"], row
    assert row["lands"] == "$HELLO_GREETING and ~/.config/hello/greeting.txt", row
    assert row["log"].endswith("/delivery/plugins/hello.log"), row
    # It sits under the five.
    names = [p["name"] for p in _what(c)["providers"]]
    assert names == ["ssh-key", "github", "api-keys", "envsecrets-login", "files", "hello"], names
    values = _edit(c, "hello", "setup")
    three = {k: values.get(k) for k in ("greeting", "toggle:loud", "punctuation")}
    assert three == {"greeting": "hello", "toggle:loud": False, "punctuation": "!"}, values
    assert values["scope:every"] is True, values
    assert _editor(c)["save"] == "Save and turn on"
    assert "shed-plugin-hello" not in json.dumps(c.credentials_dump()), "the command never shows"
    _shot(c, "plugin-form.png", "credentials-form")
    _press(c, "hello", "cancel")


def test_saving_writes_the_config_table_and_leaves_command_alone(r):
    c = r.client
    _view(c)
    _edit(c, "hello", "setup")
    _type(c, "hello", "greeting", "howdy")
    _type(c, "hello", "punctuation", "?")
    _tick(c, "hello", "toggle:loud", True)
    _press(c, "hello", "save")
    c.wait_until(lambda: _provider(c, "hello").get("state") == "on" and not _provider(c, "hello").get("editing"),
                 timeout=15, what="hello saved and on")
    assert not _provider(c, "hello").get("error"), _provider(c, "hello")
    stored = _stored(r)["plugins"]["hello"]
    assert stored == {"enabled": True, "command": ["~/bin/shed-plugin-hello"],
                      "config": {"greeting": "howdy", "loud": True, "punctuation": "?"}}, stored
    assert r.settings.stat().st_mode & 0o777 == 0o600
    assert _provider(c, "hello")["actions"] == ["edit", "turn_off", "reload"]
    # Turned off, right after the save ended (its request holds nothing back once it
    # ends): only `enabled` changes.
    _press(c, "hello", "turn_off")
    c.wait_until(lambda: _provider(c, "hello").get("state") == "off", timeout=15, what="hello off")
    assert _stored(r)["plugins"]["hello"] == {**stored, "enabled": False}
    # A registered plugin's name is what the doors take; an unregistered one is refused.
    with pytest.raises(ShedError) as e:
        c.call("ui.press_delivery_button", {"provider": "nope", "button": "setup"})
    assert e.value.code == "bad_request"


def test_a_form_drawn_from_another_registration_never_saves(r):
    """The command edited by hand while the form is open: Save is refused, the form is
    discarded with the notice, and nothing is written; and a read of the settings that
    shows the new registration (here, a Check's) discards an open form at once."""
    c = r.client
    _view(c)
    _edit(c, "hello", "setup")
    _type(c, "hello", "greeting", "stale")
    edited = _settings(command="~/bin/shed-plugin-hello-counted")
    _write(r.settings, edited)
    _press(c, "hello", "save")
    c.wait_until(lambda: (_provider(c, "hello").get("notice") or "").startswith("The settings changed"),
                 timeout=15, what="the form discarded")
    assert not _provider(c, "hello").get("editing")
    assert r.settings.read_text() == edited, "nothing was written"
    # Open again on the registration as it is now, then another edit and a read.
    _write(r.settings, _settings())
    _view(c)
    _edit(c, "hello", "setup")
    _write(r.settings, _settings(command="~/bin/shed-plugin-hello-counted"))
    _target_check(c)
    _press_check(c)
    c.wait_until(lambda: not _provider(c, "hello").get("editing"), timeout=15,
                 what="the open form discarded by the read")
    assert (_provider(c, "hello").get("notice") or "").startswith("The settings changed")


def test_an_enabled_plugin_answers_a_request_under_its_name(r):
    c = r.client
    _write(r.settings, _settings(enabled=True, config={"greeting": GREETING}))
    req = r.mock.push_delivery_request(shed="widgets", backend="vz")
    ans = r.mock.await_delivery_answer(req["id"], timeout=30)
    body = ans["body"]
    assert body["problems"] == [], body["problems"]
    items = {i["name"]: i for i in body["items"] if i["provider"] == "hello"}
    assert set(items) == {"hello.greeting", "hello.file"}, body["items"]
    assert (items["hello.greeting"]["kind"], items["hello.greeting"]["variable"],
            items["hello.greeting"]["value"]) == ("env", "HELLO_GREETING", f"{GREETING}, {SERVER}!")
    f = items["hello.file"]
    assert (f["kind"], f["base"], f["path"], f["mode"], f["stage"]) == \
        ("file", "home", ".config/hello/greeting.txt", "0644", 1), f
    # What the app keeps of it carries no value.
    assert GREETING not in json.dumps(c.call("delivery.status"))
    assert GREETING not in json.dumps(c.call("delivery.recent"))


def test_check_lists_the_plugin_and_refuses_a_command_changed_since(r):
    c = r.client
    _write(r.settings, _settings(enabled=True, config={"greeting": GREETING}))
    _view(c)
    _target_check(c)
    c.wait_until(lambda: "the plugin hello" in (_check(c).get("note") or ""), timeout=15,
                 what="Check naming the plugin")
    assert _check(c)["note"].startswith("Check runs the plugin hello on this machine"), _check(c)["note"]
    pv = _press_check(c)
    assert pv["error"] is None, pv
    items = {i["name"]: i for i in pv["items"]}
    assert items["hello.greeting"]["words"] == "Hello: $HELLO_GREETING", items
    assert items["hello.file"]["words"] == "Hello: ~/.config/hello/greeting.txt", items
    # The form shows the stored setting; the delivered value is shown nowhere, and the
    # result holds nothing built from it.
    assert f"{GREETING}, {SERVER}!" not in json.dumps(c.credentials_dump()), "a delivered value is never shown"
    assert GREETING not in pv["rendered"], pv["rendered"]
    # The command edited by hand between the note and the run: nothing runs.
    (r.home / "plugin-runs.log").unlink(missing_ok=True)
    _write(r.settings, _settings(enabled=True, config={"greeting": GREETING},
                                 command="~/bin/shed-plugin-hello-counted"))
    pv = _press_check(c)
    assert pv["error"].startswith("The settings changed since this view read them"), pv
    assert _runs(r) == [], "the refused Check started the new command (describe or provide)"
    # Read again, the next press runs the new command.
    c.wait_until(lambda: (_check(c).get("run") or {}).get("enabled"), timeout=15, what="Check ready")
    pv = _press_check(c)
    assert pv["error"] is None and "hello.greeting" in {i["name"] for i in pv["items"]}, pv
    assert _runs(r) == ["provide"], "the run, and no describe started by the reads around it"
    # A plugin added under a new name behind the note: refused, and neither verb of it
    # runs; the view draws it with no form (Reload would read it) and describes nothing.
    (r.home / "plugin-runs.log").unlink(missing_ok=True)
    counted = _settings(enabled=True, config={"greeting": GREETING}, command="~/bin/shed-plugin-hello-counted")
    _write(r.settings, counted + '\n[plugins.newcomer]\nenabled = true\ncommand = ["~/bin/shed-plugin-hello-counted"]\n')
    pv = _press_check(c)
    assert pv["error"].startswith("The settings changed since this view read them"), pv
    c.wait_until(lambda: _provider(c, "newcomer").get("plugin_note") is not None, timeout=15,
                 what="the new plugin drawn from the Check's read")
    assert "registered since this view was read" in _provider(c, "newcomer")["plugin_note"]
    assert _provider(c, "newcomer")["actions"] == ["turn_off", "reload"]
    assert _runs(r) == [], "the refused Check started the new plugin (describe or provide)"
    # The next press runs both as the note now says; still no describe.
    assert "the plugin newcomer" in _check(c)["note"], _check(c)["note"]
    pv = _press_check(c)
    # Both run (they deliver the same variable and file, so the builder leaves both
    # out as a conflict, as between any two providers).
    assert pv["error"] is None, pv
    assert any("(conflict)" in p for p in pv["problems"]), pv["problems"]
    assert _runs(r) == ["provide", "provide"], _runs(r)
    # A preview with nothing to give a plugin runs none and lists each as not run, with
    # or without a server; a target needs one.
    for params in ({"server": SERVER}, {}):
        pv = c.call("delivery.preview", params)
        assert pv["not_run"] == [{"provider": p, "why": "Pick a server to check a plugin."}
                                 for p in ("hello", "newcomer")], pv
    with pytest.raises(ShedError) as e:
        c.call("delivery.preview", {"backend": "vz"})
    assert e.value.code == "bad_request"


def test_a_refused_shed_check_reads_the_rows_again(r):
    """A plugin added by hand behind a shed Check's note: the Check is refused, the note
    shows the new plan, and the What rows are read again too (without describing it), so
    the new plugin's row is there at once."""
    c = r.client
    _write(r.settings, _settings(enabled=True, config={"greeting": GREETING}))
    _view(c)
    _fill(c, "by", "shed")
    _fill(c, "shed", f"{SERVER}/widgets")
    c.wait_until(lambda: (_check(c).get("note") or "").startswith("Check runs the plugin hello"),
                 timeout=20, what="the shed's note naming hello")
    _write(r.settings, _settings(enabled=True, config={"greeting": GREETING},
                                 command="~/bin/shed-plugin-hello-counted")
           + '\n[plugins.newcomer]\nenabled = true\ncommand = ["~/bin/shed-plugin-hello-counted"]\n')
    pv = _press_check(c)
    assert pv["error"].startswith("The settings changed since this view read them"), pv
    c.wait_until(lambda: "the plugin newcomer" in (_check(c).get("note") or ""), timeout=15,
                 what="the new plan in the note")
    c.wait_until(lambda: any(p["name"] == "newcomer" for p in _what(c).get("providers", [])),
                 timeout=15, what="the new plugin's row, read with the refusal")
    assert _runs(r) == [], "the refused Check, or the reads around it, ran a plugin"


def test_a_plugin_named_constructor_is_an_ordinary_plugin(r):
    c = r.client
    _write(r.settings, _settings(extra='\n[plugins.constructor]\nenabled = false\ncommand = ["~/bin/shed-plugin-hello"]\n'))
    _view(c, ("constructor", "hello"))
    row = _provider(c, "constructor")
    assert row["plugin"] is True and row["actions"] == ["setup", "reload"], row
    assert row["busy"] is False and row["error"] is None and row["notice"] is None, row
    _edit(c, "constructor", "setup")
    assert _editor(c)["provider"] == "constructor"
    _press(c, "constructor", "cancel")


def test_a_failing_plugin_shows_fixed_words_and_its_log_and_never_its_stderr(r):
    c = r.client
    _write(r.settings, _settings(failing=True))
    _view(c, ("hello", "hellodetail", "hellofail"))
    log = _provider(c, "hellofail")["log"]
    detail_log = _provider(c, "hellodetail")["log"]
    _target_check(c)
    c.wait_until(lambda: "the plugin hellofail" in (_check(c).get("note") or ""), timeout=15,
                 what="Check naming the failing plugin")
    pv = _press_check(c)
    assert pv["error"] is None, pv
    assert any("The plugin hellofail exited with status 1; details are in the plugin's log on this machine."
               in p for p in pv["problems"]), pv["problems"]
    assert pv["logs"] == [f"The plugin hellofail's log on this machine: {log}"], pv["logs"]
    _shot(c, "plugin-check-failed.png", "credentials-check")
    # A delivery: the same problem, in the app's words.
    req = r.mock.push_delivery_request(shed="widgets", backend="vz")
    ans = r.mock.await_delivery_answer(req["id"], timeout=30)
    probs = [p for p in ans["body"]["problems"] if p["provider"] == "hellofail"]
    assert [p["code"] for p in probs] == ["command_failed"], ans["body"]["problems"]
    # The exit-zero variant's problem: its code, in the app's words; its detail is not.
    probs = [p for p in ans["body"]["problems"] if p["provider"] == "hellodetail"]
    assert [p["code"] for p in probs] == ["unreadable"], ans["body"]["problems"]
    assert probs[0]["message"].startswith("The plugin hellodetail reported: "), probs
    assert DETAIL_SENTINEL in Path(detail_log).read_text()
    # The sentinel is in the plugin's log on this machine, and nowhere else.
    assert STDERR_SENTINEL in Path(log).read_text()
    assert Path(log).stat().st_mode & 0o777 == 0o600
    assert Path(log).parent.stat().st_mode & 0o777 == 0o700
    seen = {
        "the answer": json.dumps(ans),
        "credentials.dump": json.dumps(c.credentials_dump()),
        "delivery.status": json.dumps(c.call("delivery.status")),
        "delivery.recent": json.dumps(c.call("delivery.recent")),
        "delivery.settings": json.dumps(c.call("delivery.settings")),
        "delivery.describe": json.dumps(c.call("delivery.describe")),
        "delivery.preview": json.dumps(c.call("delivery.preview", {"server": SERVER, "backend": "vz"})),
        "the app's output": r.out.read_text(errors="replace"),
    }
    app_log = ui.app_log_path(r.home)
    if app_log.exists():
        seen["the app's log"] = app_log.read_text(errors="replace")
    for where, text in seen.items():
        assert STDERR_SENTINEL not in text, where
        assert DETAIL_SENTINEL not in text, where
