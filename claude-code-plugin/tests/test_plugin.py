"""
test_plugin.py - what the plugin adds to the copied guard and hook: how the hook finds the plugin's own guard (guard.json), the
session's counts that the hook writes, the plugin's commands (scripts/session.py), the guard that the plugin runs (depsguard/serve.py),
the one rule in which the plugin's guard differs from the repository's (an npm version range or tag), and the files that Claude
Code reads (the plugin's manifest, its hooks, its skill, the marketplace).

Nothing here touches the network except the loopback interface.  The guard is started for real, in its own process, with the
Python that runs the tests standing in for the plugin's own environment.

    python -m pytest -q tests/test_plugin.py
"""
import ast
import asyncio
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

import hook
import session
from depsguard import auditlog, guard, lookalike
from depsguard.guard import DepsDevOsvIntel, Guard
from test_hook import answer, event, main_of, served, verdict
from test_live_fixes import MAL, make_world

ROOT = Path(__file__).resolve().parent.parent                       # claude-code-plugin/
PLUGIN = ROOT / "plugin"
SERVE = PLUGIN / "depsguard" / "serve.py"
SESSION = PLUGIN / "scripts" / "session.py"


def write_guard_file(data: Path, **info) -> None:
    data.mkdir(parents=True, exist_ok=True)
    (data / hook.GUARD_FILE).write_text(json.dumps(info))


def lines(data: Path, sid="s-1") -> list:
    path = data / "sessions" / f"{sid}.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def plugin_env(data: Path, **more) -> dict:
    return {"CLAUDE_PLUGIN_DATA": str(data), **more}


# ---- where the hook finds the guard -------------------------------------------------------------------------------------------

def test_the_address_comes_from_nlip_guard_url_then_from_the_plugins_guard_file_then_from_the_default(tmp_path):
    write_guard_file(tmp_path, state="running", url="http://127.0.0.1:41234")
    assert hook.guard_address({"NLIP_GUARD_URL": " http://127.0.0.1:9 ", "CLAUDE_PLUGIN_DATA": str(tmp_path)}) == "http://127.0.0.1:9"
    assert hook.guard_address(plugin_env(tmp_path)) == "http://127.0.0.1:41234"
    assert hook.guard_address({}) == hook.DEFAULT_URL == "http://127.0.0.1:8765"
    assert hook.settings(plugin_env(tmp_path))["url"] == "http://127.0.0.1:41234/nlip/"


@pytest.mark.parametrize("info, said", [
    (None, "the plugin's guard has not been started; it starts when a Claude Code session starts"),
    ({"state": "installing"}, "the plugin's guard is still starting; on its first start it installs its Python packages first"),
    ({"state": "starting"}, "the plugin's guard is still starting"),
    ({"state": "failed", "why": "x"}, "the plugin's guard could not start; /nlip-depsguard:stats shows why"),
    ({"state": "stopped", "url": "http://127.0.0.1:41234"}, "the plugin's guard is not running"),
    ({"state": "running"}, "the plugin's guard is not running"),
    ({"state": "running", "url": "http://10.0.0.5:8765"}, "names an address that is not on this machine"),
    ({"state": "running", "url": "http://[::1"}, "names an address that is not on this machine"),
    ("not json", "the plugin's guard file (guard.json) cannot be read"),
    ([1, 2], "the plugin's guard is not running"),
])
def test_without_a_running_guard_of_its_own_the_hook_says_why_and_holds_back_installs_only(tmp_path, info, said):
    if info is not None:
        tmp_path.joinpath(hook.GUARD_FILE).write_text(info if isinstance(info, str) else json.dumps(info))
    with pytest.raises(hook.Unavailable, match=re.escape(said)):
        hook.plugin_guard(str(tmp_path))
    out = hook.decide(event("pip install requests"), env=plugin_env(tmp_path))
    assert out.code == 2 and said in out.err and out.err.endswith(hook.PLUGIN_HINT.strip())
    passed = hook.decide(event("ls -la"), env=plugin_env(tmp_path))
    assert passed.code == 0 and said in passed.out["systemMessage"] and "does not look like an install" in passed.out["systemMessage"]


def test_the_hint_about_the_plugins_guard_is_given_only_when_the_plugins_own_guard_was_asked(tmp_path):
    down = hook.Unavailable("connection refused: is the guard running?")
    ask = lambda *a: (_ for _ in ()).throw(down)
    write_guard_file(tmp_path, state="running", url="http://127.0.0.1:9")
    assert hook.decide(event("pip install x"), ask=ask, env=plugin_env(tmp_path)).err.endswith(hook.PLUGIN_HINT.strip())
    named = hook.decide(event("pip install x"), ask=ask, env=plugin_env(tmp_path, NLIP_GUARD_URL="http://127.0.0.1:9"))
    assert named.code == 2 and hook.PLUGIN_HINT.strip() not in named.err, "a guard that NLIP_GUARD_URL names is not the plugin's to start"
    assert hook.PLUGIN_HINT.strip() not in hook.decide(event("pip install x"), ask=ask, env={}).err


# ---- the session's counts ----------------------------------------------------------------------------------------------------

def noted(ev, reply, env=None):
    note = {}
    out = hook.decide(ev, ask=(lambda *a: (_ for _ in ()).throw(reply)) if isinstance(reply, BaseException) else (lambda *a: reply),
                      env=env or {}, note=note)
    return out, note


@pytest.mark.parametrize("ev, reply, kind", [
    (event("ls"), answer(applicable=False), "no-install"),
    (event("pip install clean==1.0"), answer(verdict("allow", name="clean", version="1.0")), "allowed"),
    (event("pip install x"), answer(verdict("warn", name="x", reasons=["closure may be incomplete"])), "asked"),
    (event("pip install x", permission_mode="bypassPermissions"), answer(verdict("warn", name="x", reasons=["r"])), "refused-warning"),
    (event("pip install bad==1.0"), answer(verdict("block", name="bad", version="1.0", reasons=["known malicious package"])), "blocked"),
    (event("pip install x"), hook.Unavailable("connection refused: is the guard running?"), "unchecked-refused"),
    (event("ls"), hook.Unavailable("connection refused: is the guard running?"), "unchecked-passed"),
    (event("pip install x"), hook.TooLarge("the command is larger than the guard reads"), "unchecked-asked"),
    (event("pip install x", permission_mode="dontAsk"), hook.TooLarge("the command is larger than the guard reads"), "unchecked-refused"),
    (event("ls"), hook.TooLarge("the command is larger than the guard reads"), "unchecked-passed"),
    ({**event("x"), "tool_input": {"command": 5}}, None, "unreadable"),
    ("not an event", None, "unreadable"),
])
def test_each_outcome_has_its_kind_in_the_counts(ev, reply, kind):
    out, note = noted(ev, reply)
    assert note["kind"] == kind and kind in hook.KINDS, (note, out)


def test_a_call_that_is_not_a_shell_command_is_not_counted():
    for ev in ({**event("x"), "tool_name": "Read"}, {**event("x"), "tool_name": "Monitor", "tool_input": {"ws": {"url": "wss://x"}}}):
        out, note = noted(ev, None)
        assert out == hook.NOTHING and note == {}


def test_the_hook_adds_one_line_per_shell_command_with_the_packages_and_never_the_command(tmp_path):
    data = tmp_path / "data"
    env = plugin_env(data, NLIP_GUARD_URL="http://127.0.0.1:9")
    look = {"of": "requests", "rank": 3, "kind": "transposition"}
    blocked = answer(verdict("block", name="reqeusts", version=None, reasons=["not found in registry: pypi:reqeusts"]) | {"lookalike": look})
    secret = "pip install reqeusts --index-url https://user:hunter2@example.org/simple"
    for ev, reply in ((event(secret), blocked), (event("ls"), answer(applicable=False)),
                      (event("pip install clean==1.0"), answer(verdict("allow", name="clean", version="1.0")))):
        hook.post, saved = (lambda *a, r=reply: r), hook.post
        try:
            main_of(ev, env)
        finally:
            hook.post = saved
    got = lines(data)
    assert [x["kind"] for x in got] == ["blocked", "no-install", "allowed"]
    assert got[0]["packages"] == [{"package": "pypi:reqeusts", "decision": "block", "reason": "not found in registry: pypi:reqeusts",
                                   "looks_like": "requests"}]
    assert got[2]["packages"] == [{"package": "pypi:clean==1.0", "decision": "allow"}], "an allowed package keeps no reason"
    assert all(x["v"] == hook.STATS_VERSION and x["tool"] == "Bash" and isinstance(x["time"], int) for x in got)
    raw = (data / "sessions" / "s-1.jsonl").read_text()
    assert "hunter2" not in raw and "index-url" not in raw, "no command text is kept"
    assert all(set(x) <= {"v", "time", "tool", "kind", "packages", "more_packages"} for x in got)
    assert stat.S_IMODE((data / "sessions" / "s-1.jsonl").stat().st_mode) == 0o600
    assert stat.S_IMODE((data / "sessions").stat().st_mode) == 0o700


def test_a_long_list_of_packages_is_cut_and_says_how_many_more(tmp_path):
    many = [verdict("allow", name=f"p{i}", version="1.0") for i in range(hook.SHOWN_VERDICTS + 3)]
    line = hook.stats_line(event("pip install x"), {"kind": "allowed", "verdicts": many})
    assert len(line["packages"]) == hook.SHOWN_VERDICTS and line["more_packages"] == 3


def test_counts_are_off_when_asked_and_without_a_folder_or_a_session_id(tmp_path):
    ev = event("ls")
    assert hook.session_file(plugin_env(tmp_path, NLIP_GUARD_STATS=" OFF "), ev) is None
    assert hook.session_file({}, ev) is None, "no data folder, no XDG_STATE_HOME, no HOME"
    assert hook.session_file(plugin_env(tmp_path), {**ev, "session_id": None}) is None
    assert hook.session_file(plugin_env(tmp_path), {**ev, "session_id": ".."}) is None
    assert hook.session_file({"XDG_STATE_HOME": "/x"}, ev) == "/x/nlip-depsguard/sessions/s-1.jsonl"
    assert hook.session_file({"HOME": "/h"}, ev) == "/h/.local/state/nlip-depsguard/sessions/s-1.jsonl"


def test_a_session_id_cannot_name_a_file_outside_the_sessions_folder(tmp_path):
    for sid in ("../../../etc/passwd", "a/b", "/abs", "..\\x", "a\x00b", "x" * 500):
        path = Path(hook.session_file(plugin_env(tmp_path), {"session_id": sid}))
        assert path.parent == tmp_path / "sessions" and len(path.name) <= 128 + len(".jsonl"), sid


def test_a_count_that_cannot_be_written_never_changes_what_claude_code_is_told(tmp_path):
    blocker = tmp_path / "a-file"
    blocker.write_text("")                                           # the data folder is a file: no folder can be made in it
    reply = answer(verdict("block", name="bad", version="1.0", reasons=["known malicious package"]))
    hook.post, saved = (lambda *a: reply), hook.post
    try:
        with_counts = main_of(event("pip install bad==1.0"), plugin_env(blocker, NLIP_GUARD_URL="http://127.0.0.1:9"))
        without = main_of(event("pip install bad==1.0"), {"NLIP_GUARD_URL": "http://127.0.0.1:9"})
    finally:
        hook.post = saved
    assert with_counts == without and with_counts[0] == 2


def test_a_failure_inside_the_hook_is_counted_as_one(tmp_path, monkeypatch):
    monkeypatch.setattr(hook, "decide", lambda *a, **k: 1 / 0)
    code, out, err = main_of(event("pip install x"), plugin_env(tmp_path))
    assert code == 2 and [x["kind"] for x in lines(tmp_path)] == ["failed"]


def test_a_credential_that_a_verdict_quotes_is_never_kept_in_the_counts(tmp_path):
    """The guard names an install from another index by the option and its URL, so the package and the reason quote the URL, and
    a URL can hold a user name and password.  The counts keep neither, also where a reason is cut short, and stats shows neither."""
    command = "pip install --index-url https://user:hunter2@example.org/simple clean"
    source = next(r for r in guard.requests_from_text(command) if r.unvettable)
    assert "hunter2" in source.name and "hunter2" in source.unvettable, "as the guard's reader names the index"
    cut = "y" * 180 + "https://user:hunter2@example.org/simple"         # cut at 200 characters, inside the password
    token = "pypi-" + "A" * 40
    reply = answer(verdict("block", name=source.name, version=None, reasons=[source.unvettable]),
                   verdict("block", name="other", version=None, reasons=[cut]),
                   verdict("warn", name="third", version=None, reasons=[f"token {token}, https://h.example/s?api_key=abc123&x=1"]))
    data = tmp_path / "data"
    hook.post, saved = (lambda *a: reply), hook.post
    try:
        main_of(event(command), plugin_env(data, NLIP_GUARD_URL="http://127.0.0.1:9"))
    finally:
        hook.post = saved
    raw = (data / "sessions" / "s-1.jsonl").read_text()
    for secret in ("hunt", token, "abc123"):
        assert secret not in raw, secret
    assert lines(data)[0]["packages"][0] == {"package": "pypi:--index-url https://***@example.org/simple", "decision": "block",
                                             "reason": "alternate package source: --index-url https://***@example.org/simple"}
    assert "hunter2" not in session.stats(data, None, False)


def test_the_counts_take_credentials_out_with_the_patterns_of_the_audit_log():
    for name in ("_AUTH_HEADER", "_BEARER", "_USERINFO", "_SECRET_PARAM", "_TOKEN_FORMS"):
        assert getattr(hook, name).pattern == getattr(auditlog, name).pattern, name
    text = "Authorization: Bearer abcdefghij0123456789 https://u:p@h.example/x?token=t ghp_" + "B" * 24
    assert hook.redacted({"r": [text, 5, None]}) == {"r": [auditlog.redact(text), 5, None]}


# ---- the line after each response, and /nlip-depsguard:stats ------------------------------------------------------------------

def add(data: Path, *kinds_and_packages, sid="s-1"):
    folder = data / "sessions"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / f"{sid}.jsonl", "a") as f:
        for kind, packages in kinds_and_packages:
            f.write(json.dumps({"v": 1, "time": 1, "tool": "Bash", "kind": kind, "packages": packages}) + "\n")


BLOCKED = [{"package": "pypi:reqeusts", "decision": "block", "reason": "not found in registry", "looks_like": "requests"}]
ALLOWED = [{"package": "pypi:clean==1.0", "decision": "allow"}]
ASKED = [{"package": "pypi:x", "decision": "warn", "reason": "closure may be incomplete"}]


def test_after_each_response_one_line_says_what_was_checked_since_the_last_one(tmp_path):
    add(tmp_path, ("no-install", []), ("allowed", ALLOWED), ("blocked", BLOCKED))
    said = session.after_response(tmp_path, {"session_id": "s-1"})
    assert said == ("nlip-depsguard, this response: 2 install commands checked (1 allowed, 1 blocked: pypi:reqeusts).  "
                    "This session: 2 checked, 1 blocked.  /nlip-depsguard:stats for more.")
    assert session.after_response(tmp_path, {"session_id": "s-1"}) is None, "nothing new, nothing said"
    add(tmp_path, ("no-install", []), ("no-install", []))
    assert session.after_response(tmp_path, {"session_id": "s-1"}) is None, "commands with no install in them are not reported"
    add(tmp_path, ("asked", ASKED), ("unchecked-refused", []), ("unreadable", []))
    assert session.after_response(tmp_path, {"session_id": "s-1"}) == (
        "nlip-depsguard, this response: 1 install command checked (1 asked you); 1 command not checked: the guard could not be asked; "
        "1 tool call the hook could not read.  This session: 3 checked, 1 blocked.  /nlip-depsguard:stats for more.")
    assert session.after_response(tmp_path, {"session_id": "other"}) is None and session.after_response(tmp_path, {}) is None


def test_a_line_that_is_still_being_written_is_read_after_the_next_response(tmp_path):
    add(tmp_path, ("allowed", ALLOWED))
    with open(tmp_path / "sessions" / "s-1.jsonl", "a") as f:
        f.write('{"v": 1, "time": 1, "tool": "Bash", "kind": "blocked", "packages": [')      # half a line
    assert "1 allowed" in session.after_response(tmp_path, {"session_id": "s-1"})
    with open(tmp_path / "sessions" / "s-1.jsonl", "a") as f:
        f.write(json.dumps(BLOCKED)[1:] + "}\n")                    # the rest of the line
    assert "1 blocked: pypi:reqeusts" in session.after_response(tmp_path, {"session_id": "s-1"})


def test_a_file_of_counts_that_was_cut_short_is_read_again_from_its_start(tmp_path):
    add(tmp_path, ("allowed", ALLOWED), ("allowed", ALLOWED))
    session.after_response(tmp_path, {"session_id": "s-1"})
    (tmp_path / "sessions" / "s-1.jsonl").write_text("")
    add(tmp_path, ("blocked", BLOCKED))
    assert "1 blocked" in session.after_response(tmp_path, {"session_id": "s-1"})


def test_the_stats_of_a_session_count_each_kind_and_list_what_was_blocked_and_asked_about(tmp_path):
    add(tmp_path, ("no-install", []), ("allowed", ALLOWED), ("blocked", BLOCKED), ("blocked", BLOCKED), ("asked", ASKED),
        ("refused-warning", ASKED), ("unchecked-passed", []), ("unchecked-refused", []), ("failed", []), sid="abc")
    add(tmp_path, ("allowed", ALLOWED), sid="older")
    os.utime(tmp_path / "sessions" / "older.jsonl", (1, 1))
    text = session.stats(tmp_path, None, False)                      # the latest session
    assert text.startswith("nlip-depsguard, session abc:")
    rows = {m.group(1): int(m.group(2)) for m in re.finditer(r"^ +(\S.*?) {2,}(\d+)(?: {3}\(.*\))?$", text, re.M)}
    assert rows == {"shell commands checked by the hook": 9, "install commands the guard checked": 5, "allowed": 1, "asked you": 1,
                    "refused: a warning, nobody to ask": 1, "blocked": 2, "commands not checked (no guard)": 2,
                    "tool calls the hook could not read": 1}, rows
    assert "(5 packages named)" in text and "(1 install refused)" in text
    assert text.count("pypi:reqeusts: not found in registry (looks like requests)") == 1, "a package blocked twice is listed once"
    assert "Asked about:\n    pypi:x: closure may be incomplete" in text
    assert "All sessions: 2 sessions, 6 install commands checked, 2 blocked." in text and f"Data folder: {tmp_path}" in text
    as_json = json.loads(session.stats(tmp_path, "abc", True))
    assert as_json["this_session"]["blocked"] == 2 and as_json["all_sessions"]["sessions"] == 2 and as_json["session"] == "abc"
    assert "No shell command has been checked in this session yet." in session.stats(tmp_path, "no-such-session", False)
    assert "No shell command has been checked" in session.stats(tmp_path / "empty", None, False)


def test_a_line_the_counts_cannot_read_is_left_out():
    raw = b'{"kind": "allowed", "packages": []}\nnot json\n{"kind": "nonsense", "packages": []}\n{"kind": "blocked"}\n[1]\n'
    assert [x["kind"] for x in session.lines_of(raw)] == ["allowed"]


# ---- the plugin's commands: start, stop, host ----------------------------------------------------------------------------------

@pytest.fixture
def data(tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    return folder


def test_start_starts_the_guard_when_nothing_runs_it_and_says_that_installs_wait(data, monkeypatch):
    spawned = []
    monkeypatch.setattr(session, "spawn_host", spawned.append)
    assert session.start(data) == ("nlip-depsguard is installing its guard: on its first start it installs the guard's Python packages "
                                   "from PyPI.  Installs are refused until the guard answers.")
    assert spawned == [data]


def test_start_leaves_a_guard_that_answers_alone_and_says_it_is_on(data, monkeypatch):
    lock = session.take_lock(data)                                   # as the running guard holds it
    try:
        session.write_state(data, state="running", version=session.version(), root=str(session.ROOT), pid=os.getpid(), backend="depsdev",
                            url="http://127.0.0.1:9")
        monkeypatch.setattr(session, "check", lambda d: (True, "http://127.0.0.1:9"))
        monkeypatch.setattr(session, "spawn_host", lambda d: pytest.fail("a running guard is not started again"))
        assert session.start(data) == ("nlip-depsguard is on: it checks each install against live advisory data from deps.dev and OSV.  "
                                       "/nlip-depsguard:stats shows what it checked.")
        monkeypatch.setattr(session, "check", lambda d: (False, "no answer within 3 s"))
        assert session.start(data).startswith("nlip-depsguard: its guard does not answer (no answer within 3 s).  Installs are refused")
        session.write_state(data, state="installing", pid=os.getpid())
        assert session.start(data).startswith("nlip-depsguard is installing its guard")
    finally:
        os.close(lock)


def test_start_replaces_the_guard_of_another_version_of_the_plugin(data, monkeypatch):
    lock = session.take_lock(data)
    session.write_state(data, state="running", version="0.0.1", root="/old/root", pid=12345, url="http://127.0.0.1:9")
    stopped, spawned = [], []

    def stop_it(d, state):
        stopped.append(state["version"])
        os.close(lock)                                               # the old guard lets go of the lock as it ends
        return True
    monkeypatch.setattr(session, "stop_guard", stop_it)
    monkeypatch.setattr(session, "spawn_host", spawned.append)
    assert session.start(data).startswith("nlip-depsguard is installing its guard") and stopped == ["0.0.1"] and spawned == [data]


def test_start_with_nlip_guard_url_asks_that_guard_and_starts_none(data, monkeypatch):
    monkeypatch.setenv("NLIP_GUARD_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(session, "spawn_host", lambda d: pytest.fail("the guard named by NLIP_GUARD_URL is not the plugin's to start"))
    assert session.start(data) == ("nlip-depsguard: the guard at NLIP_GUARD_URL does not answer (connection refused: is the guard running?).  "
                                   "Installs are refused until it does.")


def test_a_process_id_that_is_not_the_plugins_guard_is_never_stopped(data):
    assert not session.is_our_guard(os.getpid()), "the test runner is not the guard"
    lock = session.take_lock(data)
    try:
        assert session.stop_guard(data, {"pid": os.getpid()}) is False
        for pid in (None, "12", True, 0, 1, -5):
            assert session.stop_guard(data, {"pid": pid}) is False, pid
    finally:
        os.close(lock)
    assert session.stop(data) == "nlip-depsguard: the guard is not running."


def test_only_one_process_installs_or_runs_the_guard(data, monkeypatch):
    lock = session.take_lock(data)
    try:
        assert session.take_lock(data) is None and session.hosted(data)
        monkeypatch.setattr(session, "ensure_venv", lambda *a: pytest.fail("a second host does nothing"))
        assert session.host(data) == 0
    finally:
        os.close(lock)
    assert not session.hosted(data), "the system lets go of the lock when its holder closes it or ends"


def test_a_failed_install_leaves_the_state_failed_with_why(data, monkeypatch):
    monkeypatch.setattr(session, "ensure_venv", lambda *a: (_ for _ in ()).throw(subprocess.CalledProcessError(1, ["pip", "install"])))
    assert session.host(data) == 1
    state = session.read_state(data)
    assert state["state"] == "failed" and state["why"].startswith("installing the guard's packages failed (Command '['pip', 'install']'")
    assert hook.decide(event("pip install x"), env=plugin_env(data)).code == 2
    assert "could not start: installing the guard's packages failed" in session.stats(data, None, False)


@pytest.mark.parametrize("uv", [True, False])
def test_the_guards_packages_are_installed_once_from_the_pinned_files(data, monkeypatch, uv):
    ran = []

    def run(cmd):
        ran.append([str(x) for x in cmd])
        if cmd[1:3] == ["venv", "--quiet"] or cmd[1:3] == ["-m", "venv"]:
            session.venv_python(data).parent.mkdir(parents=True)
            session.venv_python(data).write_text("")
    monkeypatch.setattr(session, "run", run)
    monkeypatch.setattr(session.shutil, "which", lambda name: "/bin/uv" if uv and name == "uv" else ("/bin/python3.12" if name == "python3.12" else None))
    assert session.ensure_venv(data, "9.9.9") == session.venv_python(data)
    req, con, python = str(PLUGIN / "requirements.txt"), str(PLUGIN / "constraints.txt"), str(session.venv_python(data))
    if uv:
        assert ran == [["/bin/uv", "venv", "--quiet", "--python", ">=3.10,<3.14", str(data / "venv")],
                       ["/bin/uv", "pip", "install", "--quiet", "--python", python, "-r", req, "-c", con]]
    else:
        assert ran == [["/bin/python3.12", "-m", "venv", str(data / "venv")],
                       [python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", req, "-c", con]]
    assert session.read_state(data)["state"] == "installing" and session.venv_ready(data)
    ran.clear()
    assert session.ensure_venv(data, "9.9.9") == session.venv_python(data) and ran == [], "installed once"
    (data / "venv" / session.READY).write_text("an older hash\n")
    session.ensure_venv(data, "9.9.9")
    assert len(ran) == 2, "a change to requirements.txt or constraints.txt installs them again"


def test_without_uv_and_without_python_3_10_to_3_13_the_install_says_what_to_do(monkeypatch):
    monkeypatch.setattr(session.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="no Python 3.10 to 3.13 was found and uv is not installed"):
        session.base_python((3, 9))
    assert session.base_python((3, 13)) == sys.executable and session.base_python((3, 10)) == sys.executable
    with pytest.raises(RuntimeError):
        session.base_python((3, 14))


def alive(pid: int) -> bool:
    """Whether a process runs.  A zombie, which has ended but has not been waited for, does not."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def test_stop_while_the_packages_install_ends_the_installer_before_the_lock_goes(data, tmp_path):
    """`session.py stop` during the first install: the host ends the installer and what it started, waits for the installer, and only
    then lets go of the lock.  An installer left running would write into the venv/ that the next host deletes and makes again."""
    folder = tmp_path / "bin"
    folder.mkdir()
    pids = {name: tmp_path / f"{name}.pid" for name in ("installer", "child")}
    fake_uv = folder / "uv"
    fake_uv.write_text(f'#!/bin/sh\necho $$ > "{pids["installer"]}"\nsleep 300 &\necho $! > "{pids["child"]}.tmp"\n'
                       f'mv "{pids["child"]}.tmp" "{pids["child"]}"\nwait\n')
    fake_uv.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NLIP_")}
    env["PATH"] = f"{folder}{os.pathsep}{env.get('PATH', '')}"
    with open(tmp_path / "host.log", "ab") as log:
        proc = subprocess.Popen([sys.executable, "-I", str(SESSION), "host", "--data", str(data)], stdin=subprocess.DEVNULL,
                                stdout=log, stderr=log, env=env)
    try:
        wait_for(lambda: pids["child"].exists() or proc.poll() is not None, what="the installer")
        installer, child = int(pids["installer"].read_text()), int(pids["child"].read_text())
        assert session.read_state(data)["state"] == "installing" and session.hosted(data) and alive(installer)
        assert session.stop(data).startswith("nlip-depsguard: the guard is stopped.")
        assert not alive(installer), "the host waited for the installer before it let go of the lock"
        wait_for(lambda: not alive(child), seconds=10, what="what the installer started")
        assert proc.wait(timeout=30) == 0 and not session.hosted(data) and session.read_state(data)["state"] == "stopped"
    finally:
        for path in pids.values():                                   # a failed run leaves them: end them, and nothing else
            try:
                pid = int(path.read_text())
                if alive(pid) and ("sleep 300" in session.command_line(pid) or str(fake_uv) in session.command_line(pid)):
                    os.kill(pid, signal.SIGKILL)
            except (OSError, ValueError):
                pass
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_the_hook_commands_never_fail_and_say_at_most_one_line(tmp_path):
    def call(*args, stdin=b"", **env):
        clean = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_PLUGIN_DATA", "XDG_STATE_HOME", "HOME", "NLIP_GUARD_URL")}
        return subprocess.run([sys.executable, "-I", str(SESSION), *args], input=stdin, capture_output=True, env={**clean, **env}, timeout=60)
    done = call("after-response", stdin=b"garbage", CLAUDE_PLUGIN_DATA=str(tmp_path))
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")
    done = call("start", stdin=b"{}")
    assert done.returncode == 0 and json.loads(done.stdout)["systemMessage"].startswith("nlip-depsguard: start failed (RuntimeError: no data folder")
    assert call("stats").returncode == 2 and call("nonsense").returncode == 2


# ---- the guard that the plugin runs ------------------------------------------------------------------------------------------

def wait_for(test, seconds=60, what="the guard"):
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return
        time.sleep(0.1)
    raise AssertionError(f"{what}: gave up after {seconds} s")


def guard_process(data: Path, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith("NLIP_")}
    log = open(data.parent / "guard.log", "ab")
    return subprocess.Popen([sys.executable, "-I", str(SERVE)], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                            env={**base, "DEPSGUARD_DATA": str(data), "DEPSGUARD_VERSION": "0.1.0", **env})


def test_the_plugins_guard_answers_on_this_machine_says_where_and_stops_when_the_plugin_is_removed(data):
    proc = guard_process(data)
    try:
        wait_for(lambda: session.read_state(data).get("state") == "running" or proc.poll() is not None)
        state = session.read_state(data)
        assert state["state"] == "running" and state["pid"] == proc.pid and state["backend"] == "depsdev" and state["version"] == "0.1.0"
        assert re.fullmatch(r"http://127\.0\.0\.1:\d+", state["url"]) and state["root"] == str(PLUGIN)
        assert stat.S_IMODE((data / hook.GUARD_FILE).stat().st_mode) == 0o600
        ok, url = session.check(data)
        assert ok and url == state["url"], url
        env = plugin_env(data, NLIP_GUARD_STATS="on")
        assert main_of(event("ls"), env) == (0, None, ""), "asked through guard.json, the guard reads no install in ls"
        assert [x["kind"] for x in lines(data)] == ["no-install"]
        assert (data / "audit.jsonl").exists(), "the guard keeps its audit log in the data folder"
        with socket.create_connection(("127.0.0.1", int(state["url"].rsplit(":", 1)[1])), timeout=5):
            pass
        shutil.rmtree(data)                                          # Claude Code deletes the data folder with the plugin
        assert proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_the_plugins_guard_stops_when_another_one_takes_over_and_writes_stopped_when_told_to_stop(data):
    proc = guard_process(data)
    try:
        wait_for(lambda: session.read_state(data).get("state") == "running" or proc.poll() is not None)
        session.write_state(data, state="starting", pid=proc.pid + 100000)       # what a newer host writes before it runs its guard
        assert proc.wait(timeout=30) == 0 and session.read_state(data)["state"] == "starting", "it leaves the newer one's state alone"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    proc = guard_process(data)
    try:
        wait_for(lambda: session.read_state(data).get("pid") == proc.pid and session.read_state(data).get("state") == "running")
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=30) == 0 and session.read_state(data)["state"] == "stopped"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_a_setting_that_cannot_work_leaves_the_state_failed_with_why(data):
    proc = guard_process(data, NLIP_GUARD_BACKEND="snapshot")
    assert proc.wait(timeout=60) != 0
    state = session.read_state(data)
    assert state["state"] == "failed" and "NLIP_GUARD_BACKEND is 'snapshot'" in state["why"], state
    assert hook.decide(event("pip install x"), env=plugin_env(data)).code == 2


def test_a_guard_that_cannot_write_that_it_runs_stops_rather_than_run_unwatched(tmp_path):
    """The plugin was removed while its guard started: the data folder is gone before the guard can write "running".  The guard
    stops, as it does when the folder goes later."""
    data = tmp_path / "removed"                                      # never made: deleted before the guard answered
    proc = guard_process(data, NLIP_GUARD_AUDIT="")
    try:
        assert proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert not data.exists()


def test_start_host_and_stop_run_the_guard_end_to_end_with_packages_already_installed(data):
    """session.py start, as the SessionStart hook runs it, with an environment whose packages are those of the Python that runs the
    tests: start spawns the host, the host becomes the guard, the next start finds it on, and stop ends it."""
    venv_python = session.venv_python(data)
    venv_python.parent.mkdir(parents=True)
    venv_python.symlink_to(sys.executable)
    (data / "venv" / session.READY).write_text(session.wanted() + "\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("NLIP_")}

    def run(*args):
        done = subprocess.run([sys.executable, "-I", str(SESSION), *args, "--data", str(data)], input=b"{}", capture_output=True,
                              env=env, timeout=60)
        return done.returncode, done.stdout.decode()
    try:
        code, out = run("start")
        assert code == 0 and json.loads(out)["systemMessage"].startswith("nlip-depsguard is starting its guard.")
        wait_for(lambda: session.read_state(data).get("state") == "running" or session.read_state(data).get("state") == "failed")
        assert session.read_state(data)["state"] == "running", (data.parent / "data" / "guard.log").read_text()
        code, out = run("start")
        assert json.loads(out)["systemMessage"].startswith("nlip-depsguard is on: it checks each install against live advisory data")
        code, out = run("stats")
        assert "The guard: running at http://127.0.0.1:" in out and "with live advisory data from deps.dev and OSV" in out
        assert f'  To stop it: python3 -I "{SESSION}" stop --data "{data}"' in out
        code, out = run("stop")
        assert out.startswith("nlip-depsguard: the guard is stopped.") and session.read_state(data)["state"] == "stopped"
        assert not session.hosted(data)
    finally:
        state = session.read_state(data)
        if session.hosted(data) and isinstance(state.get("pid"), int):
            os.kill(state["pid"], signal.SIGKILL)


# ---- the plugin's default backend, through the hook ------------------------------------------------------------------------------

def test_with_live_advisory_data_the_hook_allows_a_clean_package_and_blocks_a_missing_one_and_known_malware(monkeypatch, tmp_path):
    """The real service with its default backend (deps.dev and OSV), on recorded-shape answers of both (test_live_fixes.make_world),
    asked by the hook as the plugin runs it; the counts record each decision."""
    world = make_world(name_pages={"gone-evil": [[MAL]]})
    with served(monkeypatch, env={"NLIP_GUARD_BACKEND": "depsdev"}, registry=world) as url:
        env = plugin_env(tmp_path, NLIP_GUARD_URL=url, NLIP_GUARD_STATS="on")
        code, out, err = main_of(event("pip install app==1.0"), env)
        assert code == 0 and out == {"systemMessage": "nlip-depsguard: allowed pypi:app==1.0 (3 packages checked)"}, (out, err)
        code, out, err = main_of(event("pip install no-such-name==1.0"), env)
        assert code == 2 and "BLOCK pypi:no-such-name" in err and "not found in registry" in err, err
        code, out, err = main_of(event("pip install gone-evil==0.1"), env)
        assert code == 2 and "malware feed also lists this name (MAL-2026-1)" in err, err
    assert [x["kind"] for x in lines(tmp_path)] == ["allowed", "blocked", "blocked"]


# ---- the plugin's own rule: an npm version range or tag ------------------------------------------------------------------------

def npm_world(releases: dict, malicious=()):
    """deps.dev and OSV for npm packages.  releases maps a name to (its default release, all its releases); a (name, release) in
    `malicious` has a malware record in OSV.  A name not in releases is not on the registry."""
    prefix = "/v3/systems/NPM/packages/"

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "api.deps.dev" and path.startswith(prefix):
            name, _, rest = path[len(prefix):].partition("/versions/")
            if name not in releases:
                return httpx.Response(404, json={"error": "not found"})
            default, known = releases[name]
            if not rest:
                return httpx.Response(200, json={"versions": [{"versionKey": {"system": "NPM", "name": name, "version": v},
                                                               "isDefault": v == default} for v in known]})
            vk = {"system": "NPM", "name": name, "version": rest.rsplit(":", 1)[0]}
            return httpx.Response(200, json={"nodes": [{"versionKey": vk, "relation": "SELF"}], "edges": []})
        if host == "api.osv.dev" and path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "MAL-2026-" + q["package"]["name"]}]}
                                                         if (q["package"]["name"], q["version"]) in malicious else {} for q in queries]})
        if host == "api.osv.dev" and path.startswith("/v1/vulns/MAL-2026-"):
            name = path[len("/v1/vulns/MAL-2026-"):]
            return httpx.Response(200, json={"id": "MAL-2026-" + name, "summary": f"Malicious code in {name} (npm)", "aliases": [],
                                             "affected": []})
        if host == "api.osv.dev" and path == "/v1/query":
            return httpx.Response(200, json={})
        return httpx.Response(500, json={"error": "unexpected " + host + path})
    return handler


@pytest.mark.parametrize("command, name, version, spec", [
    ("npm install lodash@^3.0.0", "lodash", None, "^3.0.0"),
    ("npm install lodash@~3.10.0", "lodash", None, "~3.10.0"),
    ('npm install "lodash@>=3 <4"', "lodash", None, ">=3 <4"),
    ("npm install lodash@3.x", "lodash", None, "3.x"),
    ("yarn add lodash@next", "lodash", None, "next"),
    ("pnpm add @types/node@^20", "@types/node", None, "^20"),
    ("npm install lodash@3.10.1", "lodash", "3.10.1", ""),
    ("npm install lodash@v3.10.1", "lodash", "3.10.1", ""),
    ("npm install lodash@latest", "lodash", None, ""),
    ("npm install lodash", "lodash", None, ""),
])
def test_the_reader_keeps_an_npm_version_range_or_tag_for_the_guard(command, name, version, spec):
    (req,) = guard.requests_from_text(command)
    assert (req.ecosystem, req.name, req.version, req.specifier) == ("npm", name, version, spec)


def test_the_guard_answers_at_least_warn_for_an_npm_range_or_tag_and_keeps_every_other_answer():
    """npm installs the newest release that a range allows, or the release that a tag names, and the guard does not work that
    out: it vets the default release.  So an allow becomes a warn.  A block stays a block, a name that is not on the registry is
    still not found, and the answers to a bare name, @latest and an exact version do not change, also from the cache."""
    world = npm_world({"lodash": ("4.17.21", ["3.10.1", "4.17.21"]), "evil": ("1.0.0", ["1.0.0"])}, malicious={("evil", "1.0.0")})

    async def vet_all(commands):
        async with httpx.AsyncClient(transport=httpx.MockTransport(world)) as client:
            one = Guard(DepsDevOsvIntel(client))
            return [await one.vet(guard.requests_from_text(c)[0]) for c in commands]
    ranged, bare, latest, exact, tagged, evil, missing = asyncio.run(vet_all([
        "npm install lodash@^3.0.0", "npm install lodash", "npm install lodash@latest", "npm install lodash@4.17.21",
        "npm install lodash@next", "npm install evil@^1.0.0", "npm install no-such-name@^1.0.0"]))
    assert ranged["decision"] == "warn" and ranged["reasons"] == [
        "the guard does not resolve npm version ranges or tags: for '^3.0.0' it vetted 4.17.21, the default release, which may "
        "not be the release that npm installs"]
    for v in (bare, latest, exact):
        assert v["decision"] == "allow" and v["reasons"] == [] and v["request"]["version_resolved"] == "4.17.21", v["reasons"]
    assert bare["cache"] == "hit", "the cache holds the answer without the rule"
    assert tagged["decision"] == "warn" and "for 'next' it vetted 4.17.21" in tagged["reasons"][-1]
    assert evil["decision"] == "block" and evil["reasons"][0].startswith("malicious-package advisory: MAL-2026-evil")
    assert evil["reasons"][-1].startswith("the guard does not resolve npm version ranges or tags: for '^1.0.0' it vetted 1.0.0")
    assert missing["decision"] == "block" and len(missing["reasons"]) == 1 and missing["reasons"][0].startswith("not found in registry")


def test_through_the_hook_an_npm_range_needs_the_persons_decision_and_a_bare_name_runs(monkeypatch, tmp_path):
    with served(monkeypatch, env={"NLIP_GUARD_BACKEND": "depsdev"}, registry=npm_world({"lodash": ("4.17.21", ["3.10.1", "4.17.21"])})) as url:
        env = plugin_env(tmp_path, NLIP_GUARD_URL=url, NLIP_GUARD_STATS="on")
        code, out, err = main_of(event("npm install lodash@^3.0.0"), env)
        asked = out["hookSpecificOutput"]
        assert code == 0 and asked["permissionDecision"] == "ask", (out, err)
        assert "WARN npm:lodash==4.17.21: the guard does not resolve npm version ranges or tags: for '^3.0.0' it vetted 4.17.21" \
            in asked["permissionDecisionReason"], asked
        code, out, err = main_of(event("npm install lodash"), env)
        assert code == 0 and out["systemMessage"].startswith("nlip-depsguard: allowed npm:lodash==4.17.21"), (out, err)
    assert [x["kind"] for x in lines(tmp_path)] == ["asked", "allowed"]


# ---- the files that Claude Code reads ----------------------------------------------------------------------------------------

def test_the_manifest_names_the_plugin_and_its_version():
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())
    assert manifest["name"] == "nlip-depsguard" and re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"]) and manifest["license"] == "MIT"
    assert session.version() == manifest["version"]
    assert not manifest["name"].startswith(("claude-", "anthropic-", "anthropics-", "cc-plugin-")), "a name that Claude Code reserves"


def test_the_marketplace_at_the_top_of_the_repository_lists_this_plugin():
    market = json.loads((ROOT.parent / ".claude-plugin" / "marketplace.json").read_text())
    assert market["name"] == "nlip-depsguard" and market["owner"]["name"] and market["description"]
    [entry] = market["plugins"]
    assert entry["name"] == "nlip-depsguard" and (ROOT.parent / entry["source"]).resolve() == PLUGIN and entry["source"].startswith("./")


def test_the_hooks_start_the_guard_ask_it_and_report_after_each_response_and_never_block_a_session():
    hooks = json.loads((PLUGIN / "hooks" / "hooks.json").read_text())["hooks"]
    assert set(hooks) == {"SessionStart", "PreToolUse", "Stop"}
    [start] = hooks["SessionStart"]
    assert "matcher" not in start, "every way a session starts: startup, resume, clear, compact"
    [h] = start["hooks"]
    assert h["command"] == 'python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/session.py" start' and 2 * session.CHECK_WAIT + session.STOP_WAIT < h["timeout"]
    assert "async" not in h, "an async hook's message is not shown to the person"
    [stop] = hooks["Stop"]
    [h] = stop["hooks"]
    assert h["command"] == 'python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/session.py" after-response' and "onFailure" not in h


def test_the_stats_skill_runs_only_when_the_person_asks_and_its_command_is_allowed_by_its_own_rule():
    text = (PLUGIN / "skills" / "stats" / "SKILL.md").read_text()
    front, body = re.fullmatch(r"---\n(.*?)\n---\n(.*)", text, re.S).groups()
    fields = dict(line.split(": ", 1) for line in front.splitlines())
    assert fields["name"] == "stats" and fields["disable-model-invocation"] == "true"
    [command] = re.findall(r"^!`(.*)`$", body, re.M)
    rule = re.fullmatch(r"Bash\((.*) \*\)", fields["allowed-tools"]).group(1)
    assert command.startswith(rule + " "), "a command that its rule does not allow stops the skill"
    assert command == ('python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/session.py" stats --data "${CLAUDE_PLUGIN_DATA}" '
                       '--session "${CLAUDE_SESSION_ID}"')


def test_the_plugin_holds_only_what_claude_code_installs():
    held = sorted(p.relative_to(PLUGIN).as_posix() for p in PLUGIN.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store")
    assert held == [".claude-plugin/plugin.json", "constraints.txt", "data/popular_pypi.json.gz", "depsguard/__init__.py",
                    "depsguard/access.py", "depsguard/auditlog.py", "depsguard/guard.py", "depsguard/guard_server.py", "depsguard/lookalike.py",
                    "depsguard/sbom.py", "depsguard/serve.py", "hooks/hooks.json", "requirements.txt", "scripts/hook.py", "scripts/session.py",
                    "skills/stats/SKILL.md"], held


def test_the_list_of_popular_names_is_intact_and_is_the_one_its_source_names():
    pop = lookalike.PopularNames.load()                              # data/, as the guard loads it: a changed list does not load
    info = pop.info()
    assert info["count"] == lookalike.KEEP and info["source"] == lookalike.SOURCE["repo"] and info["commit"] == lookalike.SOURCE["commit"]


def test_the_plugins_commands_need_nothing_but_python_3_8():
    for path in (SESSION, PLUGIN / "scripts" / "hook.py"):
        source = path.read_text()
        ast.parse(source, feature_version=(3, 8))
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split(".")[0])
        assert imported <= set(sys.stdlib_module_names), imported - set(sys.stdlib_module_names)
        assert source.startswith("#!/usr/bin/env python3\n")
        for node in ast.walk(ast.parse(source)):                      # before 3.12, no backslash or opening quote inside an f-string's braces
            if isinstance(node, ast.JoinedStr):
                whole = ast.get_source_segment(source, node)
                quote = whole.lstrip("fFrRbBuU")[:1]
                for part in node.values:
                    if isinstance(part, ast.FormattedValue):
                        expression = ast.get_source_segment(source, part.value)
                        assert "\\" not in expression and quote not in expression, f"{path.name} line {node.lineno}: {expression}"


def test_the_guard_imports_only_the_standard_library_and_what_requirements_txt_installs():
    allowed = set(sys.stdlib_module_names) | {"httpx", "packaging", "nlip_sdk", "nlip_server", "uvicorn", "depsguard"}
    for path in sorted((PLUGIN / "depsguard").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 else []
            assert {n.split(".")[0] for n in names} <= allowed, (path.name, names)
    required = {re.split(r"[=<>]", line)[0].strip().replace("-", "_") for line in (PLUGIN / "requirements.txt").read_text().splitlines() if line.strip()}
    assert required == {"nlip_sdk", "nlip_server", "httpx", "uvicorn", "packaging"}
