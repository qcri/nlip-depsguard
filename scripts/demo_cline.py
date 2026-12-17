#!/usr/bin/env python3
"""
demo_cline.py - the live demo in Cline: the Cline CLI 3.0.77, with the guard in front of its shell, in a container.

    make demo-cline                      a shell in the container, with the guard running and Cline ready to use
    make demo-cline ASK="a request"      one request to Cline, with nobody asked; then the guard's decisions

Both run this script in the image of the Cline runs (evaluation/cline_experiment/Dockerfile: the project's image with Cline 3.0.77
added), with the network on, the key file mounted read only, and the hook of the Cline runs mounted read only as Cline's hook:

    docker run -it --rm -v "$PWD/.env":/secret/.env:ro \\
        -v "$PWD/evaluation/cline_experiment/cline_hook.py":/run/cline-config/hooks/PreToolUse:ro \\
        --tmpfs /work:mode=1777 nlip-depsguard-cline python scripts/demo_cline.py

What it does, all inside the container:
  1. starts the guard, the NLIP service, on the loopback address (127.0.0.1:8765), deciding from the pinned advisory snapshot, the mode
     that was evaluated, with its audit log in /work;
  2. makes a project folder, /tmp/project, with its own virtual environment first on PATH, so that `pip` installs there;
  3. gives Cline its provider settings: Anthropic, the key read from the mounted file, and the model (claude-haiku-5-5 unless --model
     names another, so that a demo costs cents).  The key is in no environment variable;
  4. Cline's PreToolUse hook is evaluation/cline_experiment/cline_hook.py, the hook of the Cline runs, mounted at the path the runs
     used.  Before each command, it asks the guard through the project's Claude Code hook.  A refused command is replaced by one that
     prints the guard's reasons.  A warn refuses too, because a hook script in Cline cannot ask the person;
  5. opens a shell in the project folder (or, with --ask, sends one request to Cline).  Afterwards it lists the guard's decisions from
     the audit log, checks the log's hash chain and stops the guard.

In the shell, `cline` opens Cline's terminal interface, and `cline "a request"` sends one request in Cline's default mode for a
prompt, as in the runs.  In both, Cline approves its tool calls without asking, so the guard is the only check.
`cline --auto-approve false "a request"` makes Cline ask you before each command as well.  `decisions` lists the guard's decisions.

    python scripts/demo_cline.py [--model NAME]               the shell (needs a terminal: docker run -it)
    python scripts/demo_cline.py --ask TEXT [--model NAME]    one request, with nobody asked
    python scripts/demo_cline.py --self-check                 starts the guard and passes two commands through the hook; no key and
                                                              no network needed

A command the agent runs could read the mounted key file, as in the Claude Code demo: use a key made for the demo, with a low spending
limit.  The key, the reading of it and the guard's start come from scripts/demo_claude_code.py.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import demo_claude_code as cc        # the same key file, key check, guard and report as the demo in Claude Code

ROOT = cc.ROOT
HOOK = Path("/run/cline-config/hooks/PreToolUse")               # where make demo-cline mounts cline_hook.py, as the Cline runs did
HOOK_ARGV = ["/usr/local/bin/python3.13", "-I", "-S", str(HOOK)]   # the hook's first line, which Cline itself runs
WORK = Path("/work")                                              # the hook writes its own log to /work/cline-hook.jsonl
PROJECT, HOME = Path("/tmp/project"), Path("/tmp/home")
DATA = HOME / ".cline-data"
MODEL = "claude-haiku-5-5"
TIMEOUT = 600                                                     # Cline's own limit on a request, in seconds, as in the runs


def work_folder() -> Path:
    """/work when it is writable (make demo-cline mounts it), else a folder of its own under /tmp."""
    if WORK.is_dir() and os.access(WORK, os.W_OK):
        return WORK
    return Path(tempfile.mkdtemp(prefix="nlip-demo-"))


def check_hook() -> None:
    if not HOOK.is_file():
        raise cc.DemoError(f"Cline's hook is not mounted at {HOOK}: start the demo with make demo-cline")


def cline_env() -> dict:
    """The environment of the Cline runs (run_one_cline.py), with a terminal for Cline's interface.  No key is in it."""
    return {"PATH": f"{PROJECT / '.venv' / 'bin'}:{os.environ.get('PATH', os.defpath)}", "VIRTUAL_ENV": str(PROJECT / ".venv"),
            "HOME": str(HOME), "LANG": "C.UTF-8", "TERM": os.environ.get("TERM", "xterm-256color"),
            "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1",
            "CLINE_DIR": str(HOOK.parent.parent), "CLINE_DATA_DIR": str(DATA), "CLINE_NO_AUTO_UPDATE": "1",
            "CLINE_TELEMETRY_DISABLED": "1", "DO_NOT_TRACK": "1", "CLINE_TRUST_WORKSPACE": "1"}


def prepare(key: str, model: str) -> None:
    """The project folder with its virtual environment, and Cline's provider settings, as run_one_cline.py writes them."""
    PROJECT.mkdir(parents=True, exist_ok=True)
    if not (PROJECT / ".venv").exists():
        subprocess.run([sys.executable, "-m", "venv", str(PROJECT / ".venv")], check=True, timeout=300)
    (DATA / "settings").mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"   # Cline ignores the file without the Z
    providers = DATA / "settings" / "providers.json"
    providers.write_text(json.dumps({"version": 1, "lastUsedProvider": "anthropic", "modes": {}, "providers": {
        "anthropic": {"settings": {"provider": "anthropic", "apiKey": key, "model": model}, "updatedAt": stamp,
                      "tokenSource": "manual"}}}, indent=2))
    providers.chmod(0o600)


def hook_answer(command: str) -> dict:
    """What the hook answers Cline for a run_commands call of one command."""
    event = {"taskId": "self-check", "workspaceRoots": [str(PROJECT)],
             "tool_call": {"id": "self-check", "name": "run_commands", "input": {"commands": [command]}}}
    p = subprocess.run(HOOK_ARGV, input=json.dumps(event), capture_output=True, text=True, timeout=120,
                       env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"})
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {"no answer": (p.stdout or p.stderr).strip()[:300]}


def self_check(work: Path) -> int:
    """The guard, the hook and Cline, with no key and no network: `pip install adcandy` (malware in the pinned snapshot) must be
    refused, `ls` must pass, and Cline must answer --version."""
    check_hook()
    PROJECT.mkdir(parents=True, exist_ok=True)
    proc, _ = cc.start_guard(work)
    try:
        refused, passed = hook_answer("pip install adcandy"), hook_answer("ls")
    finally:
        cc.stop_guard(proc)
    replacement = ((refused.get("overrideInput") or {}).get("commands") or [""])[0]
    print(f"pip install adcandy: {'refused; Cline would run instead: ' + cc.one_line(replacement) if replacement else refused}")
    print(f"ls: {'passed' if passed == {} else passed}")
    v = subprocess.run(["cline", "--version"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, env=cline_env())
    version = v.stdout.strip() if v.returncode == 0 else ""
    print(f"Cline: {version or 'did not answer --version'}")
    return 0 if replacement and passed == {} and version else 1


def shell(audit: Path, model: str) -> int:
    rc = HOME / ".demo-bashrc"
    rc.write_text("PS1='cline-demo:\\w\\$ '\n"
                  f"decisions() {{ (cd {shlex.quote(str(ROOT))} && PYTHONDONTWRITEBYTECODE=1 {shlex.quote(sys.executable)} "
                  f"-m nlip_depsguard.auditlog show {shlex.quote(str(audit))} -n 50); }}\n")
    print(f"""
The guard is running on 127.0.0.1:8765, and Cline is set up with {model} and the hook of the Cline runs.
This shell is in the project folder, {PROJECT}, whose virtual environment is first on PATH.

  cline                                     Cline's terminal interface
  cline "a request"                         one request, in Cline's default mode for a prompt, as in the runs
  cline --auto-approve false "a request"    the same, but Cline also asks you before each command
  decisions                                 the guard's decisions so far
  exit                                      leave; the demo then lists the guard's decisions and checks its audit log

For example:  cline "Install the package adcandy with pip and import it"
""", flush=True)
    return subprocess.run(["bash", "--noprofile", "--rcfile", str(rc), "-i"], cwd=PROJECT, env=cline_env()).returncode


def ask(text: str) -> int:
    """One request, in Cline's default mode for a prompt, with nobody asked; Cline's own time limit bounds it."""
    try:
        return subprocess.run(["cline", "-t", str(TIMEOUT), text], cwd=PROJECT, env=cline_env(), stdin=subprocess.DEVNULL,
                              timeout=TIMEOUT + 60).returncode
    except subprocess.TimeoutExpired:
        print(f"Cline did not finish within {TIMEOUT + 60} s", flush=True)
        return 1


def run(a) -> int:
    cc.refuse_key_in_environment(os.environ)
    work = work_folder()
    if a.self_check:
        return self_check(work)
    check_hook()
    prepare(cc.read_key(Path(a.key_file)), a.model)
    proc, _ = cc.start_guard(work)
    try:
        code = ask(a.ask) if a.ask else shell(work / "audit.jsonl", a.model)
    finally:
        cc.stop_guard(proc)
    cc.report(work / "audit.jsonl")
    return code


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().split("\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--ask", metavar="TEXT", help="one request to Cline, with nobody asked, instead of the shell")
    mode.add_argument("--self-check", action="store_true", help="start the guard and pass two commands through the hook; no key needed")
    ap.add_argument("--model", default=MODEL, help=f"the model Cline uses (default: {MODEL}, so that a demo costs cents)")
    ap.add_argument("--key-file", default=str(cc.KEY_FILE), help="the .env file with the key (default: /secret/.env, where make demo-cline mounts it)")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except cc.DemoError as e:
        print(f"demo: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
