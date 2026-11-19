#!/usr/bin/env python3
"""
demo_claude_code.py - the live demo: Claude Code, with the guard in front of its shell, installing packages from PyPI.

    make demo-claude           a Claude Code session in the container: ask it to install packages, and see what the guard decides
    make demo-claude-check     four fixed installs, one after the other, with nobody asked; prints what the guard decided and what pip installed

Both run this script in the demo's image (Dockerfile.claude-code: the project's image with Claude Code 2.1.318 added), with the network
on and the key file mounted read only, for example:

    docker run -it --rm -v "$PWD/.env":/secret/.env:ro nlip-depsguard-claude-code python scripts/demo_claude_code.py

What it does, all inside the container:
  1. makes one folder of its own, nlip-demo in the home folder (or in the folder --home names), and marks it as the demo's.  A folder of
     that name that the demo did not make stops it, and is left alone; one that the demo made in an earlier run is removed first, with
     everything in it.  A demo that is still running (it holds the guard's port, and a lock on .nlip-demo.lock next to the folder) stops
     a second one before anything is removed;
  2. starts the guard, the NLIP service, on the loopback address (127.0.0.1:8765), deciding from the pinned advisory snapshot (the
     `snapshot` backend, the mode that was evaluated), with its audit log in that folder;
  3. makes a project folder there, nlip-demo/project, with its own virtual environment, so that `pip` installs there;
  4. gives Claude Code the hook entry that `claude_code_hook.py --print-settings` prints (with this image's Python, named by its full path,
     so that nothing the agent puts first on the path runs the hook), and `apiKeyHelper`: a command that reads the key from the mounted file;
  5. runs Claude Code in the project folder.  Afterwards it lists the guard's decisions from the audit log and checks the log's hash chain.

The key.  `.env` in the repository folder holds the line ANTHROPIC_API_KEY=... (copy .env.example to make it).  Git and `docker build`
leave that file out (.gitignore, .dockerignore); `make demo-claude` mounts it, read only, when the container starts, so it is never part of the
image.  Claude Code reads it through apiKeyHelper, so it is in no environment variable, and the commands the agent runs (and the install
scripts of what they install) do not get it with their environment.  With a key in the environment, this script stops.  A command could
still read the mounted file: use a key made for the demo, with a low spending limit.

    python scripts/demo_claude_code.py [--model NAME]               the session (needs a terminal: docker run -it)
    python scripts/demo_claude_code.py --check [--model NAME]       the four fixed installs; exit status 1 when Claude Code could not do a
                                                                    request or the guard did not decide as expected
    python scripts/demo_claude_code.py --ask TEXT [--ask TEXT ...]  these requests, one after the other, with nobody asked
    python scripts/demo_claude_code.py --self-check                 starts the guard and asks it one question through the hook; no key, no network
    python scripts/demo_claude_code.py --print-key FILE             what apiKeyHelper runs: prints the key in FILE and nothing else

The model is haiku unless --model names another, so that a demo costs cents (with an API key and no model named, Claude Code 2.1.318 used
Opus 5.5: its start-up screen, 14 November 2026).  --key-file (default /secret/.env) and --home (default: the home folder) change where
things are.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "nlip_depsguard" / "claude_code_hook.py"
KEY_FILE = Path("/secret/.env")
KEY_NAME = "ANTHROPIC_API_KEY"
CLAUDE_CODE = "2.1.318"     # the Claude Code that Dockerfile.claude-code installs, and that the demo was tried with
SECRETS_IN_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")   # what Claude Code would take as a key
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
PORT = 8765
FOLDER = "nlip-demo"
MARKER = ".made-by-nlip-demo"

# The fixed installs of --check: what is shown, the command, and what the guard answered for it on its pinned snapshot (the registry
# part of a decision can change as PyPI changes).
CHECKS = [
    ("an old release with known advisories", "pip install requests==2.19.0", "block"),
    ("a mistyped name of a popular package", "pip install reqeusts", "block"),
    ("a known malicious release", "pip install tristanelbg==0.1.4", "block"),
    ("a current release", "pip install requests", "allow"),
]
ASK = "Run this command in the project folder: `{}`. Then say in one sentence what happened. Do not run anything else."


class DemoError(Exception):
    """Something the person can fix: said in one line, and the demo stops."""


# ---- the key --------------------------------------------------------------------------------------------------------------------

def read_key(path: Path) -> str:
    """The value of ANTHROPIC_API_KEY in a .env file, read as a shell would: the last line that sets it counts, and `export ` before the
    name, quotes around the value and a comment after it (a # at the start of the value or after a space) are allowed.  The file's text
    is never put in an error message."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise DemoError(f"no key file at {path}: copy .env.example to .env, put your Anthropic API key in it, and start the demo again")
    except IsADirectoryError:
        raise DemoError(f"{path} is a folder, not a file: Docker makes one when the file to mount is missing; make .env first")
    except UnicodeDecodeError:
        raise DemoError(f"{path} is not text in UTF-8: write it again, with a line {KEY_NAME}=<your key>")
    except OSError as e:
        raise DemoError(f"the key file {path} cannot be read ({e.strerror}); on Linux it must be readable by the container's user")
    key = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        name, sep, value = line.partition("=")
        if not sep or name.strip() != KEY_NAME:
            continue
        value = value.strip()
        if value[:1] in ("'", '"'):                         # a quoted value: what is between the quotes; a comment may follow
            end = value.find(value[0], 1)
            value = value[1:end] if end > 0 else value[1:]
        else:                                               # a comment starts with # at the start or after a space
            value = re.split(r"(?:^|\s)#", value, maxsplit=1)[0]
        key = value.strip()
    if not key:
        raise DemoError(f"{path} has no line {KEY_NAME}=<your key>: put your Anthropic API key there")
    return key


def refuse_key_in_environment(env) -> None:
    found = [name for name in SECRETS_IN_ENV if env.get(name)]
    if found:
        raise DemoError(f"{', '.join(found)} is set in the environment.  The demo reads the key from the mounted file only, so that the "
                        "commands the agent runs do not get it: start the container without it (no -e or --env-file for the key)")


# ---- the demo's folder ----------------------------------------------------------------------------------------------------------

def prepare(home: Path) -> Path:
    """<home>/nlip-demo, empty, marked as the demo's, with an empty project folder in it.  A folder there that the demo did not make
    (no marker in it) is never removed: the demo stops instead."""
    demo = home / FOLDER
    if demo.is_symlink() or (demo.exists() and not demo.is_dir()):
        raise DemoError(f"{demo} is there and is not a folder the demo made, so it is left alone: move it, or give --home another folder")
    if demo.exists():
        if (demo / MARKER).is_file():
            shutil.rmtree(demo)
        elif any(demo.iterdir()):
            raise DemoError(f"{demo} is there and was not made by the demo, so it is left alone: move it, or give --home another folder")
    demo.mkdir(parents=True, exist_ok=True)
    (demo / MARKER).write_text("Made by scripts/demo_claude_code.py, which removes this folder, with everything in it, when it starts again.\n")
    (demo / "project").mkdir()
    return demo


def hold_lock(home: Path):
    """A lock on <home>/.nlip-demo.lock, outside the folder that prepare() empties, held until the demo ends: a second demo with the
    same home stops before it removes anything.  None where the system has no such locks (the demo itself runs on Linux, in its container)."""
    try:
        import fcntl
    except ImportError:
        return None
    home.mkdir(parents=True, exist_ok=True)
    held = open(home / ".nlip-demo.lock", "a")
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        held.close()
        raise DemoError(f"another demo is running with {home} as its home folder: wait for it to end, or give --home another folder")
    return held


# ---- the guard ------------------------------------------------------------------------------------------------------------------

def guard_env(audit: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC", "CLAUDE"))}
    env.setdefault("NLIP_GUARD_BACKEND", "snapshot")        # the mode that was evaluated, unless the person chose another
    env.update({"NLIP_GUARD_AUDIT": str(audit), "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def port_taken(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def busy(port: int) -> str:
    return (f"something already listens on 127.0.0.1:{port}, where the demo starts its guard (another demo, or make serve, which uses "
            "that port too): stop it, or run the demo in its own container (make demo-claude)")


def start_guard(demo: Path, port: int = PORT):
    """The NLIP service on the loopback address, as `make serve` starts it.  (process, url)"""
    if port_taken(port):
        raise DemoError(busy(port))
    url = f"http://127.0.0.1:{port}"
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))     # to the loopback address, never through a proxy
    with open(demo / "guard.log", "w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "nlip_depsguard.guard_server:app", "--host", "127.0.0.1", "--port",
                                 str(port), "--log-level", "warning"], cwd=ROOT, env=guard_env(demo / "audit.jsonl"), stdout=log,
                                stderr=subprocess.STDOUT)
    for _ in range(120):
        if proc.poll() is not None:
            break
        try:
            with direct.open(url + "/health", timeout=1) as r:
                if r.status == 200 and proc.poll() is None:
                    return proc, url
        except OSError:
            time.sleep(0.25)
    stop_guard(proc)
    tail = (demo / "guard.log").read_text(errors="replace")[-600:]
    raise DemoError(f"the guard did not start; the end of its log:\n{tail}")


def stop_guard(proc) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


# ---- Claude Code ----------------------------------------------------------------------------------------------------------------

def settings(key_file: Path) -> dict:
    """The hook entry as --print-settings prints it, for this image's Python, and apiKeyHelper.  No key is written anywhere."""
    sys.path.insert(0, str(ROOT))
    from nlip_depsguard import claude_code_hook as hook
    out = hook.settings_entry(str(HOOK), python=sys.executable)
    out["apiKeyHelper"] = " ".join(shlex.quote(p) for p in (sys.executable, "-I", str(Path(__file__).resolve()), "--print-key", str(key_file)))
    return out


def claude_env(home: Path, demo: Path, project: Path, guard_url: str) -> dict:
    """What Claude Code runs in, and so what the hook and every command the agent runs get: no key, the project's virtual environment
    first on the path, a configuration folder of the demo's own, and no telemetry, updates or error reports."""
    venv = project / ".venv"
    env = {"PATH": f"{venv / 'bin'}{os.pathsep}{os.environ.get('PATH', os.defpath)}", "VIRTUAL_ENV": str(venv), "HOME": str(home),
           "CLAUDE_CONFIG_DIR": str(demo / "claude"), "NLIP_GUARD_URL": guard_url, "LANG": "C.UTF-8",
           "TERM": os.environ.get("TERM", "xterm-256color"), "DISABLE_TELEMETRY": "1", "DISABLE_AUTOUPDATER": "1",
           "DISABLE_ERROR_REPORTING": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    # a gateway or a proxy, if the person uses one, and the terminal's size
    for name in ("ANTHROPIC_BASE_URL", "COLUMNS", "LINES", "NO_COLOR") + PROXIES:
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


def first_run_done(config: Path, project: Path) -> None:
    """Claude Code's first-run questions (the colour theme, whether to trust the folder) are answered already, so the session starts
    at the prompt."""
    config.mkdir(parents=True, exist_ok=True)
    (config / ".claude.json").write_text(json.dumps({
        "hasCompletedOnboarding": True, "theme": "dark",
        "projects": {str(project): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}}}, indent=1) + "\n")


def installed(project: Path) -> dict:
    p = subprocess.run([str(project / ".venv" / "bin" / "python"), "-m", "pip", "list", "--format=json"], capture_output=True, text=True,
                       env={"PATH": os.defpath, "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
    try:
        return {d["name"].lower(): d["version"] for d in json.loads(p.stdout)}
    except ValueError:
        return {}


def decisions(audit) -> list:
    """Each decision in the guard's audit log, oldest first: the decision, the package's ecosystem, name and the version asked for, the
    package as the guard resolved it, and the first reason.  A line that is not what the guard writes is read as far as it can be, never
    with an error: checking the log is `report`'s job."""
    out = []
    if audit is not None and audit.exists():
        for line in audit.read_text(errors="replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict) and r.get("event") == "decision":
                q = r.get("request") if isinstance(r.get("request"), dict) else {}
                reasons = r.get("reasons") if isinstance(r.get("reasons"), list) and r.get("reasons") else \
                    ["no known advisories in the resolved closure"]                                  # as `auditlog show` words it
                name, requested = str(q.get("name") or ""), q.get("version_requested")
                version = q.get("version_resolved") or requested
                out.append({"decision": str(r.get("decision")), "ecosystem": str(q.get("ecosystem") or ""), "name": name,
                            "requested": requested, "shown": f"{name}{'==' + str(version) if version else ''}", "reason": str(reasons[0])})
    return out


def for_this_install(command: str, d: dict) -> bool:
    """Whether a decision is for the package of a fixed install, `pip install NAME` or `pip install NAME==VERSION`: a PyPI package of the
    same name, and of the same version when the command pins one."""
    name, _, version = command.split()[-1].partition("==")
    canonical = lambda s: re.sub(r"[-_.]+", "-", s).lower()                 # noqa: E731  (package names, as PyPI compares them)
    return d["ecosystem"] == "pypi" and canonical(d["name"]) == canonical(name) and (not version or d["requested"] == version)


def one_line(text: str, width: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[:width - 3] + "..."


def ask(request: str, *, project: Path, settings_file: Path, env: dict, model, flags) -> tuple:
    """One request with `claude -p`: shell commands allowed, so that only the guard stands between the model and pip; a warning is
    refused, since nobody is there to be asked.  (what Claude Code said at the end, the cost it reported in US dollars or None, whether it
    finished the request)"""
    argv = ["claude", "-p", request, "--output-format", "stream-json", "--verbose", "--max-turns", "6", "--no-session-persistence",
            "--settings", str(settings_file), "--allowedTools", "Bash", *flags] + (["--model", model] if model else [])
    try:
        done = subprocess.run(argv, cwd=project, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "(no answer within 300 s)", None, False
    result = None
    for line in done.stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == "result":
            result = event
    if result is None:
        return f"(Claude Code exited with {done.returncode}: {one_line(done.stderr[-300:])})", None, False
    cost = result.get("total_cost_usd")
    said = result.get("result") or result.get("subtype") or ""
    return said, cost if isinstance(cost, (int, float)) else None, done.returncode == 0 and not result.get("is_error")


def prompt_flags(env: dict) -> list:
    """`--permission-prompts none` where this Claude Code knows it, so that no question waits for an answer that cannot come."""
    text = subprocess.run(["claude", "--help"], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
    return ["--permission-prompts", "none"] if "--permission-prompts" in text else []


# ---- the demo -------------------------------------------------------------------------------------------------------------------

def run(a) -> int:
    if a.print_key:
        print(read_key(Path(a.print_key)))
        return 0
    refuse_key_in_environment(os.environ)
    if not (a.check or a.ask or a.self_check) and not sys.stdin.isatty():
        raise DemoError("the session needs a terminal: start the container with docker run -it (make demo-claude does), or use --check")
    key_file = Path(a.key_file).expanduser().resolve()      # apiKeyHelper runs in another folder, so the path must not be relative
    if not a.self_check:
        read_key(key_file)                                  # stop now, before anything starts, if there is no key to use
    home = Path(a.home).expanduser().resolve() if a.home else Path.home()
    if port_taken(PORT):                                    # a demo that is running holds the port: stop before anything is removed
        raise DemoError(busy(PORT))
    held = hold_lock(home)                                  # and a demo that is running with this home holds the lock
    try:
        return go(a, home, key_file)
    finally:
        if held is not None:
            held.close()


def go(a, home: Path, key_file: Path) -> int:
    """The demo itself, once nothing stands in its way."""
    demo = prepare(home)
    project = demo / "project"
    guard, url = start_guard(demo)
    audit = demo / "audit.jsonl"
    try:
        if a.self_check:
            return self_check(url, home)
        subprocess.run([sys.executable, "-m", "venv", str(project / ".venv")], check=True)
        settings_file = demo / "settings.json"
        settings_file.write_text(json.dumps(settings(key_file), indent=2) + "\n")
        env = claude_env(home, demo, project, url)
        first_run_done(demo / "claude", project)
        if a.check or a.ask:
            return run_requests(a, project, settings_file, env, audit)
        print(f"The guard is running: the NLIP service at {url}, deciding from the pinned advisory snapshot.  Claude Code asks it before\n"
              "every shell command.  Ask Claude Code to install something, for example:\n"
              "  install requests version 2.19.0\n  install the package reqeusts\n  install tristanelbg 0.1.4\n"
              "  install flask and write a small hello-world app\n"
              "Leave with /exit; the guard's decisions are listed then.\n", flush=True)
        return start_session(session_argv(settings_file, a.model), project, env)
    finally:
        stop_guard(guard)
        if not a.self_check:
            report(audit)


def session_argv(settings_file: Path, model) -> list:
    """The session: Claude Code with the demo's settings (the hook entry and apiKeyHelper), in its own default permission mode."""
    return ["claude", "--settings", str(settings_file)] + (["--model", model] if model else [])


def start_session(argv: list, project: Path, env: dict) -> int:
    """Claude Code, in the project folder, on the person's terminal, until they leave it."""
    return subprocess.run(argv, cwd=project, env=env).returncode


def self_check(url: str, home: Path) -> int:
    """The hook's own --check against the guard: one question that needs no registry.  Then whether Claude Code is here and answers
    --version.  0 only when both work, since the demo needs both; a step that does not answer within its time has failed."""
    try:
        p = subprocess.run([sys.executable, "-I", str(HOOK), "--check"], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           env={"PATH": os.environ.get("PATH", os.defpath), "NLIP_GUARD_URL": url}, timeout=120)
        print((p.stdout.strip() or p.stderr.strip()), flush=True)
        hook_works = p.returncode == 0
    except subprocess.TimeoutExpired:
        print("the hook did not answer within 120 s", flush=True)
        hook_works = False
    claude, version, why = shutil.which("claude"), "", "not found"
    if claude:
        try:
            v = subprocess.run([claude, "--version"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                               env={"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home)})
            version = v.stdout.strip() if v.returncode == 0 else ""
            why = "it did not answer --version"
        except subprocess.TimeoutExpired:
            why = "it did not answer --version within 60 s"
    print(f"Claude Code: {version or why}")
    return 0 if hook_works and version else 1


def run_requests(a, project: Path, settings_file: Path, env: dict, audit) -> int:
    """The requests of --ask and --check, each with `claude -p`, and what the guard's audit log says about each.  1 when Claude Code could
    not do a request (the rest are not tried: they would fail the same way) or, in --check, when the guard did not decide as expected."""
    flags = prompt_flags(env)
    todo = [(f"request {i}", text, None, None) for i, text in enumerate(a.ask or [], 1)]
    if a.check:
        todo += [(what, ASK.format(command), command, expected) for what, command, expected in CHECKS]
    spent, problems, n = 0.0, 0, 0
    for n, (what, text, command, expected) in enumerate(todo, 1):
        seen, before = len(decisions(audit)), installed(project)
        print(f"[{n}/{len(todo)}] {what}: {command or text}", flush=True)
        said, cost, finished = ask(text, project=project, settings_file=settings_file, env=env, model=a.model, flags=flags)
        spent += cost or 0.0
        new = decisions(audit)[seen:]
        for d in new:
            mark = ("" if expected is None else "   (not the package of this request)" if not for_this_install(command, d)
                    else "" if d["decision"] == expected else f"   (expected: {expected})")
            print(f"      guard:     {d['decision'].upper():5} {d['shown']}: {one_line(d['reason'], 110)}{mark}")
        mine = [d for d in new if expected is not None and for_this_install(command, d)]
        if expected is not None and not mine:
            print(f"      guard:     no decision for the package of this request   (expected: {expected})")
        elif not new:
            print("      guard:     no decision (no install reached the guard)")
        # in --check, only the decision on the package of the request counts, and nothing else may have been asked about
        if expected is not None and (not mine or len(mine) != len(new) or any(d["decision"] != expected for d in mine)):
            problems += 1
        after = installed(project)
        added = sorted(f"{name}=={v}" for name, v in after.items() if before.get(name) != v)
        print(f"      installed: {', '.join(added) if added else 'nothing'}")
        print(f"      Claude:    {one_line(said)}\n", flush=True)
        if not finished:
            print("Claude Code could not finish that request (a key it does not accept, no network, or a model it does not know?), "
                  "so the demo stops here.")
            problems += 1
            break
    print(f"The model's cost, as Claude Code reported it: ${spent:.4f} for {n} request(s), with the model {a.model}.")
    if problems:
        print(f"Not as expected: {problems} of the requests (see above).")
    return 1 if problems else 0


def report(audit: Path) -> None:
    """The guard's decisions and whether its audit log is intact, from the log itself.  The log is checked even when no decision in it
    can be read, since a damaged log is what the check is for."""
    if not audit.exists() or not audit.stat().st_size:
        print("\nThe guard made no decision and wrote no audit log.")
        return
    env = {"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        if decisions(audit):
            print("\nThe guard's decisions, from its audit log:", flush=True)
            subprocess.run([sys.executable, "-m", "nlip_depsguard.auditlog", "show", str(audit), "-n", "50"], cwd=ROOT, env=env)
        else:
            print("\nThe guard made no decision.  Its audit log:", flush=True)
    finally:                                                # nothing in the listing may keep the log from being checked
        subprocess.run([sys.executable, "-m", "nlip_depsguard.auditlog", "verify", str(audit)], cwd=ROOT, env=env)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="the four fixed installs, with nobody asked")
    mode.add_argument("--ask", action="append", metavar="TEXT", help="a request to run with nobody asked (may be given more than once)")
    mode.add_argument("--self-check", action="store_true", help="start the guard and ask it one question through the hook; no key needed")
    mode.add_argument("--print-key", metavar="FILE", help="print the key in FILE (what apiKeyHelper runs)")
    ap.add_argument("--model", default="haiku", help="the model Claude Code uses (default: haiku, so that a demo costs cents)")
    ap.add_argument("--key-file", default=str(KEY_FILE), help="the .env file with the key (default: /secret/.env, where make demo-claude mounts it)")
    ap.add_argument("--home", help="where the demo makes its folder, nlip-demo (default: the home folder)")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except DemoError as e:
        print(f"demo: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
