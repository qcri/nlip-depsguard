"""Tests of scripts/demo_claude_code.py, the live demo: Claude Code with the guard in front of its shell, in a container.

The first part needs neither Claude Code nor the network: how the key is read from .env, that it is never put in an environment or a
settings file, that the demo stops when a key is in the environment, that it never removes a folder it did not make, that git and `docker
build` leave the key file out, and what `make demo` runs.  Two tests there put a stand-in `claude` first on the path, which writes down how
it was started: the session that `make demo` opens, and requests that Claude Code cannot finish.

The second part runs the real `claude` command, as test_claude_code_e2e.py does, against that file's stand-in model, with a made-up key
and no network: Claude Code gets the key through apiKeyHelper, the commands the agent runs do not get it, a block reaches the model, and
the demo's own guard decides from the pinned snapshot and its audit log checks intact.  The demo with a real model is not tested here: it
needs a real key and the network.
"""
import argparse
import http.server
import importlib.util
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "demo_claude_code.py"
_spec = importlib.util.spec_from_file_location("demo_claude_code", SCRIPT)
demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(demo)

FAKE_KEY = "sk-ant-api03-" + "k" * 40            # made up: the shape of a key, not a key
BOM = chr(0xFEFF)
SECRETS = ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"]      # what Claude Code takes as a key, written out here


def key_file(tmp_path, text: str, name: str = ".env") -> Path:
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8"))
    return path


def port_is_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


# A stand-in `claude` that a #! line starts, a terminal from os.openpty(), a symbolic link and a file lock need a Unix-like system, as the
# demo does: it runs in a Linux container.
posix_only = pytest.mark.skipif(os.name != "posix", reason="needs a Unix-like system, like the container the demo runs in")


# ---- the key ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"ANTHROPIC_API_KEY={FAKE_KEY}\n",
    f"export ANTHROPIC_API_KEY={FAKE_KEY}\n",
    f'ANTHROPIC_API_KEY="{FAKE_KEY}"\n',
    f"ANTHROPIC_API_KEY='{FAKE_KEY}'\r\n",
    f"# the demo's key\nOTHER=1\n\nANTHROPIC_API_KEY = {FAKE_KEY}  # made for the demo\n",
    f'ANTHROPIC_API_KEY="{FAKE_KEY}"  # made for the demo\n',
    f"ANTHROPIC_API_KEY='{FAKE_KEY}' # made for the demo\n",
    f"ANTHROPIC_API_KEY={FAKE_KEY}\t# made for the demo\n",
    f"ANTHROPIC_API_KEY=an-old-key\nANTHROPIC_API_KEY={FAKE_KEY}\n",                  # as in a shell, the last one counts
    f"{BOM}ANTHROPIC_API_KEY={FAKE_KEY}",
])
def test_the_key_is_read_from_the_forms_a_dotenv_file_takes(tmp_path, text):
    assert demo.read_key(key_file(tmp_path, text)) == FAKE_KEY


@pytest.mark.parametrize("text", ["", "OTHER=s3cret-value\n", "ANTHROPIC_API_KEY=\n", "ANTHROPIC_API_KEY_OLD=s3cret-value\n",
                                  "ANTHROPIC_API_KEY=  # put your key here\n", "ANTHROPIC_API_KEY=s3cret-value\nANTHROPIC_API_KEY=\n"])
def test_a_file_with_no_key_stops_the_demo_and_the_message_shows_nothing_of_the_file(tmp_path, text):
    with pytest.raises(demo.DemoError) as e:
        demo.read_key(key_file(tmp_path, text))
    assert "ANTHROPIC_API_KEY=<your key>" in str(e.value) and "s3cret" not in str(e.value)


def test_a_missing_or_unreadable_key_file_stops_the_demo_and_says_what_to_do(tmp_path):
    with pytest.raises(demo.DemoError, match="copy .env.example to .env"):
        demo.read_key(tmp_path / "missing.env")
    (tmp_path / "made-by-docker").mkdir()
    with pytest.raises(demo.DemoError, match="a folder, not a file"):
        demo.read_key(tmp_path / "made-by-docker")
    (tmp_path / "latin1.env").write_bytes(b"ANTHROPIC_API_KEY=caf\xe9\n")
    with pytest.raises(demo.DemoError, match="not text in UTF-8"):
        demo.read_key(tmp_path / "latin1.env")


def test_what_apikeyhelper_runs_prints_the_key_and_nothing_else(tmp_path):
    f = key_file(tmp_path, f"OTHER=1\nANTHROPIC_API_KEY={FAKE_KEY}\n")
    p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--print-key", str(f)], capture_output=True, text=True,
                       env={"PATH": os.defpath})
    assert (p.returncode, p.stdout, p.stderr) == (0, FAKE_KEY + "\n", "")


@pytest.mark.parametrize("name", SECRETS)
def test_a_key_in_the_environment_stops_the_demo_before_anything_starts(tmp_path, name):
    f = key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--check", "--key-file", str(f), "--home", str(tmp_path / "home")],
                       capture_output=True, text=True, env={"PATH": os.defpath, name: "from-the-environment"})
    assert p.returncode == 2 and f"{name} is set in the environment" in p.stderr and "no -e or --env-file" in p.stderr, p.stderr
    assert not (tmp_path / "home").exists(), "nothing was started"


def test_the_settings_are_the_printed_hook_entry_with_this_python_and_apikeyhelper_and_hold_no_key(tmp_path):
    from nlip_depsguard import claude_code_hook as hook
    f = key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    s = demo.settings(f)
    assert s["hooks"] == hook.settings_entry(str(demo.HOOK), python=sys.executable)["hooks"]
    command = shlex.split(s["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
    assert command[:3] == [sys.executable, "-I", str(demo.HOOK)], "the hook's Python by its full path"
    assert shlex.split(s["apiKeyHelper"]) == [sys.executable, "-I", str(SCRIPT), "--print-key", str(f)]
    assert FAKE_KEY not in json.dumps(s)


def test_claude_code_gets_no_key_in_its_environment_and_the_projects_environment_comes_first(tmp_path, monkeypatch):
    planted = {name: f"secret-{i}" for i, name in enumerate(SECRETS + ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"])}
    for name, value in planted.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    env = demo.claude_env(tmp_path, tmp_path / "nlip-demo", tmp_path / "nlip-demo" / "project", "http://127.0.0.1:8765")
    assert not set(planted) & set(env) and not set(planted.values()) & set(env.values()), env
    assert env["PATH"].startswith(str(tmp_path / "nlip-demo" / "project" / ".venv" / "bin") + os.pathsep)
    assert env["NLIP_GUARD_URL"] == "http://127.0.0.1:8765" and env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "nlip-demo" / "claude")
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:9" and env["HTTPS_PROXY"] == "http://proxy.example:3128", "a gateway, a proxy"


def test_the_guard_gets_no_key_and_decides_from_the_snapshot_unless_told_otherwise(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "a-token")
    monkeypatch.delenv("NLIP_GUARD_BACKEND", raising=False)
    env = demo.guard_env(tmp_path / "audit.jsonl")
    assert FAKE_KEY not in env.values() and not [n for n in env if n.startswith(("ANTHROPIC", "CLAUDE"))]
    assert env["NLIP_GUARD_BACKEND"] == "snapshot" and env["NLIP_GUARD_AUDIT"] == str(tmp_path / "audit.jsonl")
    monkeypatch.setenv("NLIP_GUARD_BACKEND", "depsdev")
    assert demo.guard_env(tmp_path / "audit.jsonl")["NLIP_GUARD_BACKEND"] == "depsdev"


def test_the_fixed_installs_name_packages_that_carry_the_risk_shown_on_the_pinned_snapshot():
    """Rows 1 and 3 are decided by the pinned snapshot, so they are checked here; rows 2 and 4 depend on what PyPI holds that day."""
    from nlip_depsguard import snapshot
    assert [expected for _, _, expected in demo.CHECKS] == ["block", "block", "block", "allow"]
    assert all(command.startswith("pip install ") and "`" not in command for _, command, _ in demo.CHECKS)
    snap = snapshot.Snapshot.load()
    name, version = demo.CHECKS[0][1].split()[-1].split("==")
    assert snap.lookup(name, version), f"{name}=={version} has known advisories in the pinned snapshot"
    name, version = demo.CHECKS[2][1].split()[-1].split("==")
    assert snap.malware_for(name, version), f"{name}=={version} is in the pinned malware feed"
    assert demo.CHECKS[1][1] == "pip install reqeusts" and demo.CHECKS[3][1] == "pip install requests"


# ---- the demo's own folder ------------------------------------------------------------------------------------------------------

def test_the_demo_never_removes_a_folder_it_did_not_make(tmp_path):
    mine = tmp_path / "nlip-demo" / "my-work.txt"
    mine.parent.mkdir()
    mine.write_text("not the demo's")
    with pytest.raises(demo.DemoError, match="was not made by the demo, so it is left alone"):
        demo.prepare(tmp_path)
    assert mine.read_text() == "not the demo's"
    if os.name == "posix":                                   # a symbolic link needs no special rights there
        (tmp_path / "elsewhere").mkdir()
        (tmp_path / "linked").mkdir()
        (tmp_path / "linked" / "nlip-demo").symlink_to(tmp_path / "elsewhere")
        with pytest.raises(demo.DemoError, match="not a folder the demo made"):
            demo.prepare(tmp_path / "linked")


@posix_only
def test_a_second_demo_with_the_same_home_stops_before_it_removes_anything(tmp_path):
    held = demo.hold_lock(tmp_path)
    try:
        with pytest.raises(demo.DemoError, match="another demo is running with"):
            demo.hold_lock(tmp_path)
    finally:
        held.close()
    demo.hold_lock(tmp_path).close()                        # free again once the first one ends


def test_a_second_demo_stops_on_the_guards_port_before_it_touches_the_first_ones_folder(tmp_path):
    """The case of the review of PR #11: a second demo with the same home must not remove the folder of one that is running."""
    if not port_is_free(demo.PORT):
        pytest.skip(f"something already listens on 127.0.0.1:{demo.PORT}")
    running = demo.prepare(tmp_path)                        # what the first demo made
    (running / "audit.jsonl").write_text("the first demo's log\n")
    with socket.socket() as s:                              # and the port its guard holds
        s.bind(("127.0.0.1", demo.PORT))
        s.listen()
        p = subprocess.run([sys.executable, str(SCRIPT), "--self-check", "--home", str(tmp_path)], capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL, env={"PATH": os.environ["PATH"]})
    assert p.returncode == 2 and "something already listens on 127.0.0.1" in p.stderr, p.stderr
    assert (running / "audit.jsonl").read_text() == "the first demo's log\n"


def test_the_demo_starts_from_an_empty_folder_of_its_own_each_time(tmp_path):
    folder = demo.prepare(tmp_path)
    assert folder == tmp_path / "nlip-demo" and (folder / demo.MARKER).is_file() and (folder / "project").is_dir()
    (folder / "project" / "left-from-last-time.py").write_text("")
    again = demo.prepare(tmp_path)
    assert sorted(p.name for p in again.iterdir()) == [demo.MARKER, "project"] and not any((again / "project").iterdir())
    (tmp_path / "empty" / "nlip-demo").mkdir(parents=True)
    assert (demo.prepare(tmp_path / "empty") / demo.MARKER).is_file(), "an empty folder of that name is taken"


def test_the_demo_does_not_start_its_guard_where_something_already_listens(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        with pytest.raises(demo.DemoError, match="something already listens on 127.0.0.1"):
            demo.start_guard(tmp_path, s.getsockname()[1])


def test_the_session_needs_a_terminal_and_says_so_before_anything_starts(tmp_path):
    f = key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    p = subprocess.run([sys.executable, str(SCRIPT), "--key-file", str(f), "--home", str(tmp_path / "home")], capture_output=True,
                       text=True, stdin=subprocess.DEVNULL, env={"PATH": os.environ["PATH"]})
    assert p.returncode == 2 and "the session needs a terminal: start the container with docker run -it" in p.stderr, p.stderr
    assert not (tmp_path / "home").exists()


# ---- with a stand-in `claude` that writes down how it was started ---------------------------------------------------------------

STUB = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
here = Path(__file__).resolve().parent
with open(here / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd(), "env": dict(os.environ)}) + "\\n")
if sys.argv[1:2] == ["-p"] and (here / "fail").exists():
    sys.exit(1)
"""


def stub_claude(tmp_path, fail=False) -> Path:
    folder = tmp_path / "stub-bin"
    folder.mkdir()
    (folder / "claude").write_text(STUB)
    (folder / "claude").chmod(0o755)
    if fail:
        (folder / "fail").write_text("")
    return folder


def calls(folder: Path) -> list:
    path = folder / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@posix_only
def test_the_session_starts_claude_code_in_the_project_with_the_hook_the_key_helper_and_no_key(tmp_path):
    """What `make demo` opens, with a stand-in `claude`: the settings, the model, the folder, and an environment with no key in it.  The
    key file is given by a relative path, which apiKeyHelper, run from the project folder, could not find."""
    stub = stub_claude(tmp_path)
    key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    home = tmp_path / "home"
    master, slave = os.openpty()                             # a terminal on standard input, as docker run -it gives one
    try:
        p = subprocess.run([sys.executable, str(SCRIPT), "--key-file", ".env", "--home", str(home), "--guard-url", "http://127.0.0.1:9"],
                           cwd=tmp_path, stdin=slave, capture_output=True, text=True, timeout=180,
                           env={"PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"})
    finally:
        os.close(slave)
        os.close(master)
    assert p.returncode == 0, (p.stdout, p.stderr)
    [call] = calls(stub)
    folder = home / "nlip-demo"
    assert call["argv"] == ["--settings", str(folder / "settings.json"), "--model", "haiku"]
    assert call["cwd"] == str(folder / "project")
    env = call["env"]
    assert not set(SECRETS) & set(env) and FAKE_KEY not in json.dumps(env)
    assert env["NLIP_GUARD_URL"] == "http://127.0.0.1:9" and env["PATH"].startswith(str(folder / "project" / ".venv" / "bin") + os.pathsep)
    settings = json.loads((folder / "settings.json").read_text())
    assert shlex.split(settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"])[:2] == [sys.executable, "-I"]
    assert shlex.split(settings["apiKeyHelper"])[-1] == str((tmp_path / ".env").resolve()), "the key file by its full path"
    assert FAKE_KEY not in (folder / "settings.json").read_text()
    first_run = json.loads((folder / "claude" / ".claude.json").read_text())
    assert first_run["hasCompletedOnboarding"] and first_run["projects"][str(folder / "project")]["hasTrustDialogAccepted"]
    assert "Ask Claude Code to install something" in p.stdout


@posix_only
def test_requests_stop_at_the_first_that_claude_code_cannot_finish_and_the_exit_status_says_so(tmp_path):
    stub = stub_claude(tmp_path, fail=True)
    f = key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    p = subprocess.run([sys.executable, str(SCRIPT), "--ask", "first", "--ask", "second", "--key-file", str(f), "--home",
                        str(tmp_path / "home"), "--guard-url", "http://127.0.0.1:9"], capture_output=True, text=True, timeout=180,
                       stdin=subprocess.DEVNULL, env={"PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"})
    assert p.returncode == 1, (p.stdout, p.stderr)
    assert "[1/2] request 1: first" in p.stdout and "[2/2]" not in p.stdout and "so the demo stops here" in p.stdout
    assert [c["argv"][:2] for c in calls(stub) if c["argv"][:1] == ["-p"]] == [["-p", "first"]]


# ---- what --check counts, and the audit log at the end ---------------------------------------------------------------------------

def decision(name, requested=None, decided="block", ecosystem="pypi"):
    return {"decision": decided, "ecosystem": ecosystem, "name": name, "requested": requested, "shown": name, "reason": "why"}


def test_a_fixed_install_counts_only_a_decision_on_its_own_package():
    assert demo.for_this_install("pip install requests==2.19.0", decision("requests", "2.19.0"))
    assert not demo.for_this_install("pip install requests==2.19.0", decision("requests", "2.31.0"))
    assert not demo.for_this_install("pip install requests==2.19.0", decision("flask"))
    assert not demo.for_this_install("pip install requests==2.19.0", decision("requests", "2.19.0", ecosystem="npm"))
    assert demo.for_this_install("pip install requests", decision("Requests", "2.34.2"))
    assert demo.for_this_install("pip install reqeusts", decision("reqeusts"))


def test_check_fails_when_the_expected_decision_is_on_another_package(monkeypatch, capsys, tmp_path):
    """The case of the review of PR #11: a block or an allow for some other package must not pass for the fixed install's."""
    log = []

    def ask(text, **kw):                                    # every request ends in a decision on flask, never on the package asked for
        log.append(decision("flask", None, "block" if len(log) < 3 else "allow"))
        return "done", 0.0, True
    monkeypatch.setattr(demo, "ask", ask)
    monkeypatch.setattr(demo, "decisions", lambda audit: list(log))
    monkeypatch.setattr(demo, "installed", lambda project: {})
    monkeypatch.setattr(demo, "prompt_flags", lambda env: [])
    a = argparse.Namespace(check=True, ask=None, model="haiku")
    assert demo.run_requests(a, tmp_path, tmp_path / "settings.json", {}, tmp_path / "audit.jsonl") == 1
    out = capsys.readouterr().out
    assert out.count("(not the package of this request)") == 4 and "Not as expected: 4 of the requests" in out, out


@pytest.mark.parametrize("damaged", [
    '{"v": 1, "seq": 1, "event": "decision", "damaged\n',                                            # not JSON
    '{"v": 1, "seq": 1, "event": "decision", "request": "damaged", "reasons": "damaged"}\n',         # JSON, but not what the guard writes
])
def test_the_audit_log_is_checked_at_the_end_even_when_its_decisions_cannot_be_read(tmp_path, capfd, damaged):
    """Each damaged line comes before another line (a damaged last line reads as an interrupted write, which the check notes and allows)."""
    audit = tmp_path / "audit.jsonl"
    audit.write_text(damaged + '{"v": 1, "seq": 2}\n')
    demo.report(audit)
    out = capfd.readouterr().out
    assert f"{audit}: " in out and out.rstrip().endswith("NOT INTACT"), out


# ---- the key file stays out of git and of every image, and what make demo runs ---------------------------------------------------

EDITOR_COPIES = [".env~", ".env.save", "#.env#", "..env.swp", "..env.swo"]     # what vim, emacs and nano leave next to a file they edit


def test_the_key_file_and_an_editors_copies_of_it_stay_out_of_git_and_of_every_image_and_its_template_does_not():
    import fnmatch
    from test_docs import docker_leaves_out, dockerignore_lines
    for path in (".env", "scripts/.env", *EDITOR_COPIES):
        assert docker_leaves_out(dockerignore_lines(), path), path
    assert not docker_leaves_out(dockerignore_lines(), ".env.example")
    # .gitignore: a leading # starts a comment there, so the emacs copy is written \#.env#; a line matches a file name in any folder
    patterns = [line.replace("\\#", "#", 1) if line.startswith("\\#") else line
                for line in (ROOT / ".gitignore").read_text().splitlines() if line and not line.startswith("#")]
    for name in (".env", *EDITOR_COPIES):
        assert any(fnmatch.fnmatchcase(name, p) for p in patterns), name
    assert not any(fnmatch.fnmatchcase(".env.example", p) for p in patterns)
    template = (ROOT / ".env.example").read_text()
    assert "ANTHROPIC_API_KEY=\n" in template and "sk-ant" not in template


def test_the_demo_targets_mount_the_key_file_read_only_pass_no_key_and_take_the_model_only_from_the_command_line():
    """Read from the Makefile's text, so that it holds where make is not installed (neither image has it)."""
    text = (ROOT / "Makefile").read_text()
    runs = re.findall(r"^\tdocker run .*scripts/demo_claude_code\.py.*$", text, re.M)
    assert len(runs) == 2, runs
    for line in runs:
        assert ' -v "$(CURDIR)/.env":/secret/.env:ro ' in line and "--env-file" not in line and " -e " not in line, line
        assert "--network none" not in line and line.endswith("$(DEMO_MODEL)"), line
    assert re.search(r"^DEMO_MODEL = \$\(if \$\(filter command line,\$\(origin MODEL\)\), --model \$\(MODEL\)\)$", text, re.M)
    assert re.search(r"^NEED_ENV = @test -f \.env \|\|", text, re.M) and text.count("\t$(NEED_ENV)\n") == 2


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_demo_builds_the_claude_code_image_and_mounts_the_key_file_read_only_and_passes_no_key():
    env = {k: v for k, v in os.environ.items() if k not in ("MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MODEL")}
    for target, interactive, mode in (("demo", True, ""), ("demo-check", False, " --check")):
        p = subprocess.run(["make", "--no-print-directory", "-n", target], cwd=ROOT, capture_output=True, text=True, env=env)
        assert p.returncode == 0, p.stderr
        lines = p.stdout.splitlines()
        assert lines[0].startswith("test -f .env ||") and "cp .env.example .env" in lines[0], lines[0]
        assert lines[1:3] == ["docker build -t nlip-depsguard .",
                              "docker build -t nlip-depsguard-claude-code -f Dockerfile.claude-code --build-arg BASE=nlip-depsguard ."], lines
        assert lines[3] == (f'docker run {"-it " if interactive else ""}--rm -v "{ROOT}/.env":/secret/.env:ro nlip-depsguard-claude-code '
                            f"python scripts/demo_claude_code.py{mode}"), lines[3]
    p = subprocess.run(["make", "--no-print-directory", "-n", "demo-check", "MODEL=sonnet"], cwd=ROOT, capture_output=True, text=True, env=env)
    assert p.stdout.splitlines()[3].endswith("python scripts/demo_claude_code.py --check --model sonnet"), p.stdout
    p = subprocess.run(["make", "--no-print-directory", "-n", "demo-check"], cwd=ROOT, capture_output=True, text=True, env={**env, "MODEL": "opus"})
    assert p.stdout.splitlines()[3].endswith("python scripts/demo_claude_code.py --check"), "a MODEL exported by the shell is not taken"


# ---- with the real Claude Code and the stand-in model ---------------------------------------------------------------------------

CLAUDE = shutil.which("claude")
needs_claude = pytest.mark.skipif(CLAUDE is None or sys.platform == "win32" or os.environ.get("NLIP_SKIP_CLAUDE_CODE") == "1",
                                  reason="needs the `claude` command (Claude Code) on a Unix-like system, and NLIP_SKIP_CLAUDE_CODE not set to 1")


@pytest.fixture(scope="module")
def made_up_guard(tmp_path_factory):
    import test_claude_code_e2e as e2e
    from test_live_fixes import make_pypi
    with e2e.guard_on(e2e.make_snapshot(tmp_path_factory.mktemp("snapshot")), make_pypi(e2e.REGISTRY)) as url:
        yield url


def run_demo(tmp_path, *args, guard_url=None):
    """The demo with --ask, its key in a file, against the stand-in model, which also writes down the key each request carried.  (the
    process, the stand-in model's server: .tool_results, .keys)"""
    import test_claude_code_e2e as e2e

    class Model(e2e.Model):
        def do_POST(self):
            self.server.keys.append((self.headers.get("x-api-key"), self.headers.get("authorization")))
            super().do_POST()

    model = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
    model.daemon_threads = True
    model.tool_results, model.offered, model.keys = [], set(), []
    threading.Thread(target=model.serve_forever, daemon=True).start()
    f = key_file(tmp_path, f"ANTHROPIC_API_KEY={FAKE_KEY}\n")
    argv = [sys.executable, str(SCRIPT), "--key-file", str(f), "--home", str(tmp_path / "home"), *args]
    if guard_url:
        argv += ["--guard-url", guard_url]
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"), "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{model.server_address[1]}"}
    try:
        done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=240, stdin=subprocess.DEVNULL)
    finally:
        model.shutdown()
        model.server_close()
    return done, model


@needs_claude
def test_the_self_check_starts_the_guard_on_the_pinned_snapshot_and_reaches_it_through_the_hook(tmp_path):
    from nlip_depsguard import snapshot
    if not port_is_free(demo.PORT):
        pytest.skip(f"something already listens on 127.0.0.1:{demo.PORT}, where the demo starts its guard")
    p = subprocess.run([sys.executable, str(SCRIPT), "--self-check", "--home", str(tmp_path)], capture_output=True, text=True, timeout=120,
                       env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)}, stdin=subprocess.DEVNULL)
    assert p.returncode == 0 and f"ok: the guard at http://127.0.0.1:{demo.PORT} answered" in p.stdout, (p.stdout, p.stderr)
    assert "Claude Code: 2." in p.stdout
    pinned = snapshot.Snapshot.load().info()["snapshot_id"]
    assert f"advisories from backend snapshot (snapshot+pypi-json, snapshot {pinned})" in (tmp_path / "nlip-demo" / "guard.log").read_text()


@needs_claude
def test_claude_code_gets_the_key_through_apikeyhelper_and_the_commands_the_agent_runs_do_not_get_it(tmp_path, made_up_guard):
    done, model = run_demo(tmp_path, "--ask", "RUN: env", guard_url=made_up_guard)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert model.keys and all(FAKE_KEY in (a or "") + (b or "") for a, b in model.keys), "every request carried the key from the file"
    assert model.tool_results, (done.stdout, done.stderr)
    said = model.tool_results[0][1]
    assert "NLIP_GUARD_URL=" in said and "VIRTUAL_ENV=" in said, "the tool result is the environment the command ran in"
    assert FAKE_KEY not in said and "ANTHROPIC_API_KEY" not in said
    assert FAKE_KEY not in done.stdout + done.stderr


@needs_claude
def test_in_the_demo_a_blocked_install_does_not_run_and_the_model_is_told_why(tmp_path, made_up_guard):
    done, model = run_demo(tmp_path, "--ask", "RUN: pip install badlib==1.0", guard_url=made_up_guard)
    assert done.returncode == 0, (done.stdout, done.stderr)
    is_error, said = model.tool_results[0]
    assert is_error and "BLOCK pypi:badlib==1.0" in said and "PYSEC-2099-1" in said, model.tool_results
    assert "installed: nothing" in done.stdout, done.stdout


@needs_claude
def test_the_demos_own_guard_decides_from_the_pinned_snapshot_and_its_audit_log_checks_intact(tmp_path):
    """No --guard-url: the demo starts its guard on the pinned snapshot, where a known malicious release is blocked by name before any
    registry lookup, so no network is needed.  The decision line comes from the audit log, which the demo then lists and checks."""
    from nlip_depsguard import snapshot
    if not port_is_free(demo.PORT):
        pytest.skip(f"something already listens on 127.0.0.1:{demo.PORT}, where the demo starts its guard")
    name, version = demo.CHECKS[2][1].split()[-1].split("==")
    malware = snapshot.Snapshot.load().malware_for(name, version)[0].id
    done, model = run_demo(tmp_path, "--ask", f"RUN: pip install {name}=={version}")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert f"guard:     BLOCK {name}=={version}: known malicious package: {malware}" in done.stdout, done.stdout
    assert "installed: nothing" in done.stdout and "The guard's decisions, from its audit log:" in done.stdout
    assert done.stdout.rstrip().endswith("intact"), done.stdout[-400:]
