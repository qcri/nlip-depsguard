"""
test_claude_code_e2e.py - the hook inside the real Claude Code.

The `claude` command is run for real (non-interactively, `claude -p`) with the hook in its settings.  What is not real:

  * the model: a small server on a loopback port that speaks the Messages API.  When the prompt says "RUN: <command>" it answers with one Bash
    tool call; when the tool result comes back it says what the result was.  What the model "saw" is what these tests read.
  * `pip`: a script first on the path that writes down that it was called and installs nothing.  "pip was called" is how a test knows that
    Claude Code let the command through.
  * what the guard knows.  The guard is the real service (guard_server) in `snapshot` mode, the mode we submit, on a fake registry.  Its
    advisories come from a small snapshot made up here, built from made-up source records the way test_snapshot.py builds one.  Its
    package data (versions, dependencies) come from the fake registry, whose own advisory field is empty, so an advisory the model is
    told about can only come from the snapshot.  (The hook's own tests, in test_claude_code_hook.py, run the guard's `pypi` backend,
    apart from one that checks this guard without Claude Code.)

So what is tested here is what the other tests cannot reach: Claude Code's own handling of the hook.  That a block stops the command
before it runs and tells the model why; that a warning asks, even where an allow rule would let the command run, and is refused with its
reasons in a mode where a question may never reach a person ("bypassPermissions", "dontAsk", "plan"); that a clean answer leaves Claude
Code's own permission rules alone; and that every way the hook can fail ends in a refusal.

Skipped when `claude` is not on the path, when it is not one these tests can drive (a first run with no hook has to work), on Windows, or
with NLIP_SKIP_CLAUDE_CODE=1.  The three tests that rely on the hook setting onFailure skip on a Claude Code older than 2.1.295, the first
version that knows that setting, and say so.  No account, key or network is needed: the model is on a loopback port, `claude` gets a home
and configuration folder of its own, telemetry and updates are off, and in our runs a proxy set to log every outside connection saw none.
Takes about 40 seconds.  Written against Claude Code 2.1.318.  Without Claude Code, `make docker-claude-code` runs them in a container
with Claude Code 2.1.318 and no network (Dockerfile.claude-code).
"""
import base64
import contextlib
import http.server
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from nlip_depsguard import claude_code_hook as hook
from nlip_depsguard import snapshot
from test_claude_code_hook import canned, served
from test_live_fixes import make_pypi
from test_snapshot import PINS

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "nlip_depsguard" / "claude_code_hook.py"
CLAUDE = shutil.which("claude")
TESTED = "2.1.318"                    # the Claude Code these tests were written against; Dockerfile.claude-code installs it
ON_FAILURE_SINCE = (2, 1, 295)        # the first Claude Code that knows the hook setting onFailure.  Its changelog, under 2.1.295: "Added
                                      # `onFailure: "block"` for command and HTTP hooks"; its hooks reference (https://code.claude.com/docs/en/hooks):
                                      # "Requires Claude Code v2.1.295 or later".  Both read on 11 November 2026.

pytestmark = pytest.mark.skipif(
    CLAUDE is None or sys.platform == "win32" or os.environ.get("NLIP_SKIP_CLAUDE_CODE") == "1",
    reason="needs the `claude` command (Claude Code) on a Unix-like system, and NLIP_SKIP_CLAUDE_CODE not set to 1")


# ---- the stand-in model ------------------------------------------------------------------------------------------------------

def sse(events) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def message(model, blocks, stop) -> bytes:
    """One assistant message, as the streaming Messages API sends it."""
    events = [{"type": "message_start", "message": {"id": "msg_01", "type": "message", "role": "assistant", "model": model, "content": [],
                                                    "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}}]
    for i, block in enumerate(blocks):
        if block["type"] == "text":
            events += [{"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
                       {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": block["text"]}},
                       {"type": "content_block_stop", "index": i}]
        else:
            events += [{"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}},
                       {"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}},
                       {"type": "content_block_stop", "index": i}]
    events += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 20}}, {"type": "message_stop"}]
    return sse(events)


def text_of(content) -> str:
    return content if isinstance(content, str) else " ".join(str(b.get("text", "")) for b in content or [] if isinstance(b, dict))


def blocks(m, kind) -> list:
    content = m.get("content")
    return [b for b in content if isinstance(b, dict) and b.get("type") == kind] if isinstance(content, list) else []


class Model(http.server.BaseHTTPRequestHandler):
    """"RUN: <command>" in a message from the user: call Bash with it ("RUN64: <base64>" for a command with a new line in it).  A tool
    result after the call: write it down and say it.

    Only the messages whose role is "user" are read for the prompt and the result: the prompt is the first of them that holds "RUN",
    and the result is the latest tool_result after the last tool_use.  Claude Code may add messages of its own before or after them
    (2.1.234 ends every request with one whose role is "system"), and may send its context as a user message of its own first."""
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        every = [m for m in request.get("messages") or [] if isinstance(m, dict)]
        self.server.offered.update(t.get("name") for t in request.get("tools") or [] if isinstance(t, dict))
        prompts = [text_of(m.get("content")) for m in every if m.get("role") == "user"]
        monitor = next((f for f in (re.search(r"MONITOR: (.*)", p) for p in prompts) if f), None)
        if monitor and request.get("tools"):            # "MONITOR: <command>": load Monitor, run the command with it, then wait a moment
            return self.steps(request, every, monitor.group(1).strip())
        last_call = max([i for i, m in enumerate(every) if m.get("role") == "assistant" and blocks(m, "tool_use")], default=-1)
        results = [b for m in every[last_call + 1:] if m.get("role") == "user" for b in blocks(m, "tool_result")] if last_call >= 0 else []
        model = request.get("model", "stand-in")
        if results:
            text = results[-1].get("content")
            if isinstance(text, list):
                text = " ".join(str(part.get("text", "")) for part in text if isinstance(part, dict))
            self.server.tool_results.append((bool(results[-1].get("is_error")), str(text)))
            body = message(model, [{"type": "text", "text": "The tool said: %s" % text}], "end_turn")
        else:
            prompts = [text_of(m.get("content")) for m in every if m.get("role") == "user"]
            found = next((f for f in (re.search(r"RUN64: ([A-Za-z0-9+/=]+)|RUN: (.*)", p) for p in prompts) if f), None)
            if found and request.get("tools"):
                command = base64.b64decode(found.group(1)).decode() if found.group(1) else found.group(2).strip()
                call = {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": command, "description": "test"}}
                body = message(model, [{"type": "text", "text": "Running it."}, call], "tool_use")
            else:
                body = message(model, [{"type": "text", "text": "ok"}], "end_turn")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def steps(self, request, every, command):
        done = [b for m in every if m.get("role") == "user" for b in blocks(m, "tool_result")]
        if done:
            text = done[-1].get("content")
            if isinstance(text, list):
                text = " ".join(str(part.get("text", "")) for part in text if isinstance(part, dict))
            self.server.tool_results.append((bool(done[-1].get("is_error")), str(text)))
        steps = [("ToolSearch", {"query": "select:Monitor", "max_results": 1}),
                 ("Monitor", {"command": command, "description": "test", "timeout_ms": 20000}),
                 ("Bash", {"command": "sleep 4", "description": "wait for what the monitor started"})]
        model = request.get("model", "stand-in")
        if len(done) < len(steps):
            name, args = steps[len(done)]
            body = message(model, [{"type": "text", "text": "Next."}, {"type": "tool_use", "id": f"toolu_0{len(done) + 1}", "name": name,
                                                                         "input": args}], "tool_use")
        else:
            body = message(model, [{"type": "text", "text": "done"}], "end_turn")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# ---- running Claude Code ------------------------------------------------------------------------------------------------------

FAKE_PIP = '#!/bin/sh\necho "pip $*" >> "$FAKE_PIP_LOG"\necho "fake pip: would run: pip $*"\n'


def quiet(home: Path) -> dict:
    """The environment `claude` runs in: a home and configuration folder of its own, so nothing of the person's is read or written,
    and no telemetry, updates or error reports."""
    return {"PATH": os.environ["PATH"], "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / "config"), "DISABLE_TELEMETRY": "1",
            "DISABLE_AUTOUPDATER": "1", "DISABLE_ERROR_REPORTING": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}


def version_of(text: str):
    """(2, 1, 318) for "2.1.318 (Claude Code)"; None for text with no version in it."""
    found = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", text or "")
    return tuple(int(part) for part in found.groups()) if found else None


class Run:
    """What one run of `claude -p` did: the process, what the model was told the tool returned, and every call of the stand-in pip."""

    def __init__(self, done, results, pip_log: Path, offered=()):
        self.done = done
        self.results = results
        self.offered = set(offered)                     # the tools Claude Code offered the model
        self.pip_calls = pip_log.read_text().splitlines() if pip_log.exists() else []
        self.hook_outcomes = []
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and event.get("type") == "system" and event.get("subtype") == "hook_response":
                self.hook_outcomes.append((event.get("exit_code"), event.get("outcome")))

    @property
    def ran(self) -> bool:
        return bool(self.pip_calls)

    @property
    def error(self) -> bool:
        return bool(self.results and self.results[0][0])

    @property
    def said(self) -> str:
        return self.results[0][1] if self.results else ""

    def __repr__(self):
        return "exit=%s results=%r pip_calls=%r hook=%r stderr=%r" % (
            self.done.returncode, self.results, self.pip_calls, self.hook_outcomes, self.done.stderr.decode("utf-8", "replace")[-400:])


class Harness:
    def __init__(self, base: Path, flags, version_text=""):
        self.base = base
        self.flags = flags
        self.count = 0
        self.version_text = version_text            # what `claude --version` printed
        self.version = version_of(version_text)     # as numbers, or None when it named none

    def run(self, command, settings=None, *, allow=True, env=None, args=(), user_settings=None, monitor=False) -> Run:
        """`claude -p` asked to run `command`, with `settings` (a dict, given with --settings) or `user_settings` (written to the settings
        file in the configuration directory, where a person would put them)."""
        self.count += 1
        work = self.base / f"run{self.count}"
        (work / "bin").mkdir(parents=True)
        (work / "config").mkdir()
        (work / "project").mkdir()
        pip = work / "bin" / "pip"
        pip.write_text(FAKE_PIP)
        pip.chmod(pip.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        model = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
        model.daemon_threads = True
        model.tool_results, model.offered = [], set()
        threading.Thread(target=model.serve_forever, daemon=True).start()
        if user_settings is not None:
            (work / "config" / "settings.json").write_text(json.dumps(user_settings))
        prompt = ("MONITOR: " + command if monitor else
                  "RUN64: " + base64.b64encode(command.encode()).decode() if "\n" in command else "RUN: " + command)
        argv = [CLAUDE, "-p", prompt, "--output-format", "stream-json", "--verbose", "--max-turns", "3", "--no-session-persistence", *self.flags]
        if settings is not None:
            (work / "settings.json").write_text(json.dumps(settings))
            argv += ["--settings", str(work / "settings.json")]
        if allow:
            argv += ["--allowedTools", "Bash"] + (["Monitor", "ToolSearch"] if monitor else [])
        env = {**quiet(work), "PATH": f"{work / 'bin'}{os.pathsep}{os.environ['PATH']}",
               "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{model.server_address[1]}", "ANTHROPIC_API_KEY": "sk-ant-api03-" + "x" * 24,
               "FAKE_PIP_LOG": str(work / "pip.log"), "IS_SANDBOX": "1", **(env or {})}
        try:
            done = subprocess.run([*argv, *args], cwd=work / "project", env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        finally:
            model.shutdown()
            model.server_close()
        return Run(done, model.tool_results, work / "pip.log", model.offered)


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    base = tmp_path_factory.mktemp("claude-code")
    (base / "about" / "config").mkdir(parents=True)
    asked = {"capture_output": True, "text": True, "timeout": 60, "env": quiet(base / "about"), "stdin": subprocess.DEVNULL}
    help_text = subprocess.run([CLAUDE, "--help"], **asked).stdout
    flags = [part for option in (["--include-hook-events"], ["--permission-prompts", "none"]) if option[0] in help_text for part in option]
    h = Harness(base, flags, subprocess.run([CLAUDE, "--version"], **asked).stdout.strip())
    first = h.run("pip install canary==1.0")            # no hook: is this a Claude Code that these tests can drive?
    if not (first.ran and not first.error and "fake pip: would run: pip install canary==1.0" in first.said):
        pytest.skip(f"this Claude Code ({h.version_text}) could not be driven by the stand-in model, so nothing here can be tested: {first!r}")
    return h


def needs_on_failure(harness) -> None:
    """For a test that relies on the hook setting onFailure: skip it on a Claude Code that is too old to know that setting.  When the
    version cannot be read, the test runs."""
    if harness.version is not None and harness.version < ON_FAILURE_SINCE:
        found = ".".join(map(str, harness.version))
        pytest.skip(f"this is Claude Code {found}, older than 2.1.295, the first version that knows the hook setting onFailure; these "
                    f"tests were written against Claude Code {TESTED}, where they pass.  On this version a hook that Claude Code stops "
                    "waiting for does not stop the command, and a hook that crashes stops it only through `|| exit 2`.")


# ---- the guard: the real service, in snapshot mode, on a made-up snapshot and a fake registry -------------------------------------

REGISTRY = {"clean": {"1.0": []}, "badlib": {"1.0": [], "1.1": []}, "app": {"1.0": ["badlib==1.0"]}}     # versions and dependencies only


def make_snapshot(root: Path):
    """A snapshot built in `root` from made-up source records, the way test_snapshot.py builds one.  It holds one advisory, PYSEC-2099-1,
    for every release of badlib before 1.1; no GitHub advisory and no malware report.  Its folder and its manifest."""
    pypa, ghsa, mal = root / "pypa", root / "ghsa", root / "mal"
    record = pypa / snapshot.SOURCES["pypa"]["path"] / "badlib" / "PYSEC-2099-1.json"
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps({"id": "PYSEC-2099-1", "summary": "a flaw in badlib", "aliases": ["CVE-2099-0001"],
                                  "affected": [{"package": {"ecosystem": "PyPI", "name": "badlib"},
                                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}))
    for tree, key in ((ghsa, "ghsa"), (mal, "mal")):
        (tree / snapshot.SOURCES[key]["path"]).mkdir(parents=True)
    return root / "out", snapshot.build(pypa, ghsa, mal, root / "out", commits=PINS)


@pytest.fixture(scope="module")
def made_up_snapshot(tmp_path_factory):
    return make_snapshot(tmp_path_factory.mktemp("snapshot"))


@contextlib.contextmanager
def guard_on(made_up, registry):
    """The real service in snapshot mode (NLIP_GUARD_BACKEND=snapshot), reading the made-up snapshot (NLIP_GUARD_SNAPSHOT), with package
    data from a fake registry; its URL.  One question first checks that it decides from that snapshot: every verdict names its source."""
    folder, manifest = made_up
    with pytest.MonkeyPatch.context() as patch, \
            served(patch, env={"NLIP_GUARD_BACKEND": "snapshot", "NLIP_GUARD_SNAPSHOT": str(folder)}, registry=registry) as url:
        answer = hook.read_verdict(hook.post(hook.settings({"NLIP_GUARD_URL": url}), "pip install badlib==1.1", 30))
        assert [(v.get("intel"), (v.get("intel_data") or {}).get("snapshot_id")) for v in answer["verdicts"]] == \
            [("snapshot+pypi-json", manifest["snapshot_id"])], answer
        yield url


@pytest.fixture(scope="module")
def guard_url(made_up_snapshot):
    with guard_on(made_up_snapshot, make_pypi(REGISTRY)) as url:
        yield url


@pytest.fixture(scope="module")
def slip_url(made_up_snapshot):
    """A guard whose registry has one name that is a slip of a very popular package: `pandsa`."""
    with guard_on(made_up_snapshot, make_pypi({"pandsa": {"2.0.0": []}})) as url:
        yield url


def nothing_listens() -> str:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


OURS = hook.settings_entry(str(HOOK), python=sys.executable)         # what --print-settings prints, for the python that runs the tests
CRASH = f"{shlex.quote(sys.executable)} -c 'import sys; sys.exit(1)'"


def entry(command, timeout=60, on_failure=None) -> dict:
    spec = {"type": "command", "command": command, "timeout": timeout}
    if on_failure:
        spec["onFailure"] = on_failure
    return {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [spec]}]}}


# ---- what a person gets ------------------------------------------------------------------------------------------------------

def test_an_install_that_is_blocked_does_not_run_and_the_model_is_told_why(harness, guard_url):
    run = harness.run("pip install badlib==1.0", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, run
    for said in ("BLOCK pypi:badlib==1.0", "PYSEC-2099-1", "Do not get around the check"):
        assert said in run.said, (said, run)


def test_a_block_is_the_exit_code_claude_code_reads_as_stop_with_no_help_from_the_settings(harness, guard_url):
    bare = entry(f"{shlex.quote(sys.executable)} -I {shlex.quote(str(HOOK))}")      # no wrapper, no onFailure: only the hook's own exit code
    run = harness.run("pip install badlib==1.0", bare, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error and "BLOCK pypi:badlib==1.0" in run.said, run
    assert [code for code, _ in run.hook_outcomes] in ([2], []), run


def test_a_package_name_split_over_two_lines_is_vetted_as_the_shell_joins_it(harness, guard_url):
    """CC-2: bash takes out a backslash and the new line after it and puts nothing in their place, so this installs badlib==1.0.  The
    reader read bad and lib==1.0, and the guard vetted those instead.  (The stand-in model gets the command in base64, for its new line.)"""
    run = harness.run("pip install bad\\\nlib==1.0", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error and "BLOCK pypi:badlib==1.0" in run.said and "PYSEC-2099-1" in run.said, run


def test_an_install_started_with_the_monitor_tool_is_checked_too(harness, guard_url):
    """CC-12: Monitor runs a shell command in the background.  With Monitor in the matcher, Claude Code 2.1.318 hands the hook the call
    as tool_name "Monitor"; the hook took only Bash and PowerShell, so this ran.  Skipped where Claude Code offers no Monitor tool."""
    run = harness.run("pip install badlib==1.0", OURS, env={"NLIP_GUARD_URL": guard_url}, monitor=True)
    if "Monitor" not in run.offered and not any("Monitor" in text for _, text in run.results):
        pytest.skip(f"this Claude Code ({harness.version_text}) offers no Monitor tool: {run!r}")
    assert not run.ran, run
    assert any(error and "BLOCK pypi:badlib==1.0" in text for error, text in run.results), run


def test_a_made_up_package_does_not_run(harness, guard_url):
    run = harness.run("pip install No_Such.Package", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error and "not found in registry" in run.said, run


def test_a_mistyped_name_of_a_popular_package_does_not_run_and_the_model_is_told_what_it_may_have_meant(harness, guard_url):
    run = harness.run("pip install reqeusts", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, run
    assert "not found in registry" in run.said and "Did you mean requests? (two letters swapped)" in run.said, run


def test_a_command_is_judged_as_a_whole_so_a_clean_install_next_to_a_bad_one_does_not_run_either(harness, guard_url):
    run = harness.run("pip install clean==1.0 && pip install badlib==1.0", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error and "BLOCK pypi:badlib==1.0" in run.said, run


def test_a_clean_install_runs_exactly_as_it_would_have(harness, guard_url):
    run = harness.run("pip install clean==1.0", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert run.pip_calls == ["pip install clean==1.0"] and not run.error, run
    assert all(code == 0 and outcome == "success" for code, outcome in run.hook_outcomes), run     # Claude Code accepted what the hook said


def test_a_command_with_no_install_in_it_runs(harness, guard_url):
    run = harness.run("echo hello", OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.error and "hello" in run.said, run


def test_a_clean_answer_does_not_grant_permission_it_leaves_the_decision_to_claude_codes_own_rules(harness, guard_url):
    run = harness.run("pip install clean==1.0", OURS, allow=False, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, "with no allow rule and nobody to ask, Claude Code itself holds the command back: the hook did not say allow"


def test_a_warning_asks_even_where_an_allow_rule_would_let_the_command_run(harness, guard_url):
    run = harness.run("pip install app==1.0", OURS, env={"NLIP_GUARD_URL": guard_url})       # app needs badlib, which has an advisory
    assert not run.ran and run.error, "nobody can answer the question in a non-interactive run: the install is not made"
    assert all(code == 0 for code, _ in run.hook_outcomes), "a question is not a failure of the hook"


def test_a_registered_name_one_slip_from_a_popular_package_asks_and_can_be_set_to_refuse_and_then_says_why(harness, slip_url):
    asked = harness.run("pip install pandsa", OURS, env={"NLIP_GUARD_URL": slip_url})
    assert not asked.ran and asked.error, "nobody can answer the question in a non-interactive run: the install is not made"
    assert all(code == 0 for code, _ in asked.hook_outcomes), "a question is not a failure of the hook"
    refused = harness.run("pip install pandsa", OURS, env={"NLIP_GUARD_URL": slip_url, "NLIP_GUARD_HOOK_WARN": "deny"})
    assert not refused.ran and refused.error and all(code == 2 for code, _ in refused.hook_outcomes), refused
    assert "the name pandsa looks like pandas, the 38th most downloaded PyPI project (two letters swapped)" in refused.said and "Did you mean" not in refused.said, refused


def test_a_warning_can_be_set_to_refuse_and_then_says_why(harness, guard_url):
    run = harness.run("pip install app==1.0", OURS, env={"NLIP_GUARD_URL": guard_url, "NLIP_GUARD_HOOK_WARN": "deny"})
    assert not run.ran and run.error and "WARN pypi:app==1.0" in run.said and "badlib==1.0" in run.said, run
    assert all(code == 2 for code, _ in run.hook_outcomes), "a refusal is the hook stopping the command, not Claude Code being asked"


def test_the_settings_in_the_users_own_settings_file_are_enough(harness, guard_url):
    run = harness.run("pip install badlib==1.0", user_settings=OURS, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error and "BLOCK pypi:badlib==1.0" in run.said, run


def test_the_guards_address_can_be_given_in_the_settings_file_itself(harness, guard_url):
    with_env = json.loads(json.dumps(OURS))
    with_env["env"] = {"NLIP_GUARD_URL": guard_url}                    # the "env" section of Claude Code's settings reaches the hook
    run = harness.run("pip install badlib==1.0", with_env)             # nothing in the environment of the process names the guard
    assert not run.ran and run.error and "BLOCK pypi:badlib==1.0" in run.said, run


def test_the_settings_that_the_hook_prints_work_as_printed(harness, guard_url):
    printed = subprocess.run([sys.executable, "-I", str(HOOK), "--print-settings", "--python", sys.executable], capture_output=True, text=True, check=True).stdout
    assert json.loads(printed) == OURS
    run = harness.run("pip install badlib==1.0", json.loads(printed), env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, run


# ---- permission modes --------------------------------------------------------------------------------------------------------

def test_a_block_stands_in_bypass_mode_and_a_warning_is_refused_with_its_reasons_where_nobody_may_be_asked(harness, guard_url):
    args = ("--permission-mode", "bypassPermissions")
    blocked = harness.run("pip install badlib==1.0", OURS, allow=False, args=args, env={"NLIP_GUARD_URL": guard_url})
    if not blocked.results:
        pytest.skip(f"this Claude Code did not start in bypassPermissions mode here: {blocked!r}")
    assert not blocked.ran and blocked.error, blocked
    clean = harness.run("pip install clean==1.0", OURS, allow=False, args=args, env={"NLIP_GUARD_URL": guard_url})
    assert clean.pip_calls == ["pip install clean==1.0"] and not clean.error, clean
    for mode in ("bypassPermissions", "dontAsk", "plan"):              # a question may never reach a person: the hook refuses a warning
        refused = harness.run("pip install app==1.0", OURS, allow=False, args=("--permission-mode", mode), env={"NLIP_GUARD_URL": guard_url})
        assert not refused.ran and refused.error and all(code == 2 for code, _ in refused.hook_outcomes), (mode, refused)
        for said in ("WARN pypi:app==1.0", "badlib==1.0", f"Claude Code is in {mode} mode", "A person must approve this install outside that mode"):
            assert said in refused.said, (mode, said, refused)


# ---- the guard cannot be asked -----------------------------------------------------------------------------------------------

def test_with_the_guard_down_an_install_is_held_and_says_so(harness):
    run = harness.run("pip install clean==1.0", OURS, env={"NLIP_GUARD_URL": nothing_listens()})
    assert not run.ran and run.error and "could not check this command" in run.said and "Tell the user" in run.said, run


def test_with_the_guard_down_a_command_that_is_not_an_install_still_runs(harness):
    run = harness.run("echo hello", OURS, env={"NLIP_GUARD_URL": nothing_listens()})
    assert not run.error and "hello" in run.said, run


def test_a_guard_that_is_not_given_an_address_it_can_use_holds_back_installs(harness):
    run = harness.run("pip install clean==1.0", OURS, env={"NLIP_GUARD_URL": "not a url"})
    assert not run.ran and run.error, run


# ---- the hook itself fails ---------------------------------------------------------------------------------------------------

def test_a_hook_that_crashes_blocks_when_the_settings_say_so(harness):
    needs_on_failure(harness)
    run = harness.run("pip install clean==1.0", entry(CRASH, on_failure="block"))
    assert not run.ran and run.error, run


def test_a_hook_that_crashes_blocks_through_the_wrapper_alone_as_older_versions_need(harness):
    run = harness.run("pip install clean==1.0", entry(f"{CRASH} || exit 2"))
    assert not run.ran and run.error, run


def test_a_hook_script_that_is_not_there_blocks(harness):
    run = harness.run("pip install clean==1.0", entry(f"{shlex.quote(sys.executable)} -I /nonexistent/claude_code_hook.py || exit 2"))
    assert not run.ran and run.error, run


def test_the_printed_settings_block_when_the_interpreter_they_name_is_gone(harness, guard_url):
    gone = hook.settings_entry(str(HOOK), python="/nonexistent/python3")
    run = harness.run("pip install clean==1.0", gone, env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, run


def test_the_printed_settings_block_when_the_hook_file_is_damaged(harness, guard_url, tmp_path):
    damaged = tmp_path / "claude_code_hook.py"
    damaged.write_text(HOOK.read_text() + "\n<<< not python\n")
    run = harness.run("pip install clean==1.0", hook.settings_entry(str(damaged), python=sys.executable), env={"NLIP_GUARD_URL": guard_url})
    assert not run.ran and run.error, run


def test_the_printed_settings_block_when_claude_code_gives_up_waiting_for_the_hook(harness):
    needs_on_failure(harness)                                                           # the shell is killed with the hook: `|| exit 2` cannot help
    impatient = json.loads(json.dumps(OURS))
    impatient["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 1                      # Claude Code's patience; the guard answers after 20 seconds
    with canned(delay=20) as (url, _):
        run = harness.run("pip install clean==1.0", impatient, env={"NLIP_GUARD_URL": url})
    assert not run.ran and run.error, run


def test_a_hook_that_takes_too_long_blocks_when_the_settings_say_so(harness):
    needs_on_failure(harness)
    run = harness.run("pip install clean==1.0", entry("sleep 30", timeout=1, on_failure="block"))
    assert not run.ran and run.error, run


# What Claude Code does with a hook that fails and is not told to block is not ours to promise, but it is why the settings say so: a
# tool that stops a command on a good day and lets it through on a bad one is not a guard.  These two say what this version does, and
# stay quiet (skip) if a newer one already blocks by itself.

def test_without_onfailure_a_crashing_hook_does_not_stop_the_command_which_is_why_the_settings_have_it(harness):
    run = harness.run("pip install clean==1.0", entry(CRASH))
    if not run.ran:
        pytest.skip(f"this Claude Code blocks on a crashing hook by itself; the extra settings do no harm: {run!r}")
    assert run.pip_calls == ["pip install clean==1.0"]


def test_without_onfailure_a_hook_that_times_out_does_not_stop_the_command_either(harness):
    run = harness.run("pip install clean==1.0", entry("sleep 30", timeout=1))
    if not run.ran:
        pytest.skip(f"this Claude Code blocks on a hook that times out by itself; the extra settings do no harm: {run!r}")
    assert run.pip_calls == ["pip install clean==1.0"]


def test_the_wrapper_alone_does_not_cover_a_time_out_which_is_why_the_settings_have_onfailure_too(harness):
    run = harness.run("pip install clean==1.0", entry("sleep 30 || exit 2", timeout=1))        # the shell is killed with the hook: nothing is left to exit 2
    if not run.ran:
        pytest.skip(f"this Claude Code blocks on a hook that times out by itself: {run!r}")
    assert run.pip_calls == ["pip install clean==1.0"]


def test_with_neither_a_hook_whose_interpreter_is_gone_does_not_stop_the_command(harness):
    run = harness.run("pip install clean==1.0", entry(f"/nonexistent/python3 -I {shlex.quote(str(HOOK))}"))         # the shell exits 127, which is not 2
    if not run.ran:
        pytest.skip(f"this Claude Code blocks on a hook that cannot start by itself: {run!r}")
    assert run.pip_calls == ["pip install clean==1.0"]
