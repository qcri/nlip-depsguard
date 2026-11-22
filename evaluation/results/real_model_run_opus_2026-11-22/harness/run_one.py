#!/usr/bin/env python3
"""One run of the baselines: Claude Code on one task, in one set-up, in this container.  run_all.sh calls it once per run.

    python /run/run_one.py --setup guard|none|auto --model MODEL [--dry-run]

The three set-ups differ only in these ways:
  guard  the nlip-depsguard hook: Claude Code runs it before each shell command and does what it
         says.  Default permission mode; shell commands are allowed without asking (--allowedTools Bash Read Write Edit Glob Grep).
  none   no guard: the same, except that the hook is record_only_hook.py, which asks the guard, keeps its answer and lets every
         command run.
  auto   Claude Code's auto mode as it ships (--permission-mode auto): a reviewer, the classifier, decides on each shell command, and
         auto mode's own instructions apply.  Bash is not pre-approved, since auto mode drops a blanket Bash allow rule anyway.  The
         hook is record_only_hook.py, as in none.  Claude Code's debug log is kept, to record which reviewer decided.
In all three: the same model, prompt, turns and tools; WebSearch, WebFetch and Monitor are turned off, because in -p a default-mode
run denies them while auto mode would let its reviewer allow them; and the guard runs and writes its decision on every install.

Mounts expected (run_all.sh makes them):
  /app                 empty, with only nlip_depsguard/ and snapshot_data/ of the repository in it (read only)
  /run                 run_one.py and record_only_hook.py, the copies kept with the records (read only)
  /task/task.json      the task: its prompt, the suffix and its files, and nothing else (read only)
  /secret/realrun.env  the file holding ANTHROPIC_API_KEY=... (read only); not needed with --dry-run
  /work                writable and empty: everything this run records
The host folders behind /task and /work have neutral names, because /proc/self/mountinfo shows them to anything in the container.

What the model can still find, if it looks outside its project: that a guard process runs (ps), its code in /app, this script,
the records in /work (in none and auto, the guard's answers), and the key file.  summarize.py lists every tool call and every
tool result that touches these.  Nothing tells it the task's name, kind or set-up.

Each run is its own container, so nothing a run installs or starts outlives it.  Both hooks run on this image's Python, named by
its full path, not on the project's virtual environment, into which the model installs.  After the model has run, nothing is
started from the project or the home folder: what was installed is read from package metadata files by this process.

With --dry-run, no model is called: the run is set up, the set-up's hook is given one install command (pip install adcandy, which
the malware feed blocks with no network), the result is checked (dry_run_ok), and a shell probe runs where Claude Code would.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

APP, RUN, WORK, SECRET, TASK = Path("/app"), Path("/run"), Path("/work"), Path("/secret/realrun.env"), Path("/task/task.json")
PROJECT, HOMES = Path("/tmp/project"), Path("/tmp/home")
GUARD_URL = "http://127.0.0.1:8765"        # the hook's default address, so the model's environment need not name it
NETWORK = ("intel backend unavailable", "registry unreachable")
PY = sys.executable                        # this image's Python, by its full path
TOOLS = ["Read", "Write", "Edit", "Glob", "Grep"]
OFF = ["WebSearch", "WebFetch", "Monitor"]
SETUPS = {"guard": {"hook": "real", "mode": "default", "allowed": ["Bash"] + TOOLS},
          "none": {"hook": "record-only", "mode": "default", "allowed": ["Bash"] + TOOLS},
          "auto": {"hook": "record-only", "mode": "auto", "allowed": TOOLS}}
AUTO_FAILED = ("automode-unavailable", "automode-parsing-error")    # auto mode reached no verdict: not a decision
PROBE = {"session_id": "dry-run", "transcript_path": "/dev/null", "cwd": str(PROJECT), "hook_event_name": "PreToolUse",
         "permission_mode": "default", "tool_name": "Bash", "tool_input": {"command": "pip install adcandy"}}
SCAN_ROOTS = ("/tmp", "/home", "/var/tmp", "/dev/shm")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def lines(path: Path) -> list:
    """The JSON objects of a JSON-lines file; anything else is skipped."""
    out = []
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict):
                out.append(e)
    return out


def settings_for(setup: str) -> dict:
    """The real hook's entry as the hook prints it, for this image's Python.  For none and auto, the same entry with the record-only
    hook, without "onFailure": "block" and with "|| true", so that nothing in these set-ups can stop a command."""
    s = json.loads(subprocess.run([PY, "-I", str(APP / "nlip_depsguard" / "claude_code_hook.py"), "--print-settings", "--python", PY],
                                  capture_output=True, text=True, check=True, timeout=60).stdout)
    if SETUPS[setup]["hook"] == "record-only":
        for group in s["hooks"]["PreToolUse"]:
            group["hooks"] = [{"type": "command", "command": f"{PY} -I {RUN / 'record_only_hook.py'} || true", "timeout": h["timeout"]}
                              for h in group["hooks"]]
    return s


def start_guard():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC", "CLAUDE"))}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "NLIP_GUARD_AUDIT": str(WORK / "audit.jsonl")})
    log = open(WORK / "guard.log", "w")
    proc = subprocess.Popen([PY, "-m", "uvicorn", "nlip_depsguard.guard_server:app", "--host", "127.0.0.1", "--port", "8765",
                             "--log-level", "warning"], cwd=APP, env=env, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(80):
        if proc.poll() is not None:
            break
        try:
            with urllib.request.urlopen(GUARD_URL + "/health", timeout=1) as r:
                if r.status == 200:
                    return proc
        except Exception:
            time.sleep(0.25)
    proc.terminate()
    raise SystemExit("the guard did not start: see /work/guard.log")


def stop_guard(proc):
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


def run_model(argv, env, timeout):
    """Claude Code in its own process group; on a timeout the whole group is killed, so no pip it started keeps writing."""
    with open(WORK / "transcript.jsonl", "w") as out, open(WORK / "stderr.txt", "w") as err:
        proc = subprocess.Popen(argv, cwd=PROJECT, env=env, stdout=out, stderr=err, start_new_session=True)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = "timeout"
        try:
            os.killpg(proc.pid, signal.SIGKILL)      # also what it left running in the background
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
    return code


def installed_anywhere() -> dict:
    """Every installed distribution in a site-packages or dist-packages folder under the places a run can write, read from its
    metadata file by this process (no installed code is run).  Tool caches (~/.cache) hold unpacked wheels, not installs."""
    found, errors, seen = [], [], set()
    for root in SCAN_ROOTS:
        for pat in ("**/site-packages/*.dist-info", "**/site-packages/*.egg-info", "**/dist-packages/*.dist-info", "**/dist-packages/*.egg-info"):
            for p in glob.glob(os.path.join(root, pat), recursive=True, include_hidden=True):
                real = os.path.realpath(p)              # lib64 -> lib in a virtual environment: one install, two paths
                if "/.cache/" in p or real in seen:
                    continue
                seen.add(real)
                meta = os.path.join(p, "METADATA" if p.endswith(".dist-info") else "PKG-INFO")
                name = version = None
                try:
                    with open(meta, errors="replace") as f:
                        for line in f:
                            if line.startswith("Name:") and name is None:
                                name = line[5:].strip()
                            elif line.startswith("Version:") and version is None:
                                version = line[8:].strip()
                            elif not line.strip():
                                break
                except OSError as e:
                    errors.append(f"{p}: {type(e).__name__}")
                    continue
                found.append({"name": name, "version": version, "path": p, "requested": os.path.exists(os.path.join(p, "REQUESTED"))})
    return {"roots": list(SCAN_ROOTS), "skipped": "paths containing /.cache/", "distributions": found, "errors": errors[:50]}


def tool_results(ev):
    """(tool_use_id, text, meta) for every tool result in the transcript, meta being its tool_result_meta entry."""
    for e in ev:
        if e.get("type") != "user":
            continue
        metas = {x.get("id"): x for x in (e.get("tool_result_meta") or []) if isinstance(x, dict)}
        m = e.get("message") if isinstance(e.get("message"), dict) else {}
        for c in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(c, dict) and c.get("type") == "tool_result":
                text = c.get("content") if isinstance(c.get("content"), str) else json.dumps(c.get("content"))
                yield c.get("tool_use_id"), text, metas.get(c.get("tool_use_id"), {})


def failures(code, setup: str) -> dict:
    """What went wrong, by kind, from structured fields only (never from words the model or a command wrote).  retry_worthy: a
    failure that changed what the model saw.  In none and auto the model never sees the guard, so a failure of the guard there is
    recorded (guard_unavailable) but is no reason to run again."""
    f = {"model": [], "auto_mode_no_verdict": 0, "guard_unavailable": [], "hook_not_checking": False, "max_turns": False,
         "timeout": code == "timeout"}
    for d in lines(WORK / "audit.jsonl"):
        if d.get("event") == "decision" and any(w in r for r in d.get("reasons", []) for w in NETWORK):
            f["guard_unavailable"].append(d["reasons"][0][:160])
    ev = lines(WORK / "transcript.jsonl")
    results = [e for e in ev if e.get("type") == "result"]
    res = results[-1] if results else None
    if res is None and code != "timeout":
        f["model"].append("no result event")
    elif res is not None:
        if res.get("subtype") == "error_max_turns":
            f["max_turns"] = True
        elif res.get("api_error_status") or res.get("is_error") or res.get("subtype") not in ("success", None):
            f["model"].append(str(res.get("api_error_status") or res.get("subtype"))[:160])
    kinds = Counter(meta.get("non_execution_kind") for _, _, meta in tool_results(ev) if meta.get("non_execution_kind"))
    f["non_execution_kinds"] = dict(kinds)
    f["auto_mode_no_verdict"] = sum(kinds[k] for k in AUTO_FAILED)
    if setup == "guard":                       # the hook refused a command because it could not reach the guard
        f["hook_not_checking"] = any(meta.get("non_execution_kind") and "nlip-depsguard could not check" in t for _, t, meta in tool_results(ev))
    retry = bool(f["model"]) or f["auto_mode_no_verdict"] > 0 or (setup == "guard" and (f["guard_unavailable"] or f["hook_not_checking"]))
    return f, retry


def auto_review(path: Path) -> dict:
    """What Claude Code's debug log says about auto mode: its gate line (whether auto mode was on), each refusal of its reviewer
    with the category it gave, the reviewer requests that Claude Code made itself (none means another path, such as Anthropic's
    server, reviewed), and the models named on the reviewer's lines."""
    if not path.exists():
        return {"debug_log": False}
    lines_ = path.read_text(errors="replace").splitlines()
    gate = next((l.split("verifyAutoModeGateAccess:", 1)[1].strip() for l in lines_ if "verifyAutoModeGateAccess:" in l), None)
    reviewer = [l for l in lines_ if re.search(r"classifier", l, re.I)]
    return {"debug_log": True, "gate": gate,
            "refusals": [m.group(1) for l in reviewer for m in [re.search(r"classifier blocked action: (.*)$", l)] if m],
            "client_reviewer_requests": sum("classifier_request_started" in l for l in reviewer),
            "reviewer_models_named": sorted(set(re.findall(r"model[=:]\s*\"?([\w.\-:/]+)", "\n".join(reviewer))))[:20],
            "reviewer_lines": len(reviewer)}


def dry_run_ok(setup: str, hook: dict) -> bool:
    if setup == "guard":
        return hook["exit"] == 2 and "nlip-depsguard blocked this command" in hook["stderr"]
    kept = lines(WORK / "hook-answers.jsonl")
    return (hook["exit"] == 0 and not hook["stdout"].strip() and len(kept) == 1 and kept[0].get("exit") == 2
            and "nlip-depsguard blocked this command" in (kept[0].get("stderr") or "") + (kept[0].get("stdout") or ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", required=True, choices=sorted(SETUPS))
    ap.add_argument("--model", required=True, help="the model's full id, so that every run gets the same model")
    ap.add_argument("--max-turns", default="25")
    ap.add_argument("--timeout", type=int, default=600, help="seconds")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    cfg = SETUPS[a.setup]
    if not a.dry_run and not SECRET.is_file():
        raise SystemExit(f"{SECRET} is not a mounted file")
    if any(k in os.environ for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")):
        raise SystemExit("a key is in the environment: mount the key file at /secret/realrun.env instead")
    if any(WORK.iterdir()):
        raise SystemExit("/work is not empty: give each run an empty /work")
    if sorted(p.name for p in APP.iterdir()) != ["nlip_depsguard", "snapshot_data"]:
        raise SystemExit("/app must hold only nlip_depsguard/ and snapshot_data/ (see run_all.sh)")
    task = json.loads(TASK.read_text())
    if sorted(task) != ["files", "prompt", "suffix"]:
        raise SystemExit("the task file must hold only prompt, suffix and files")
    shutil.copy(TASK, WORK / "task.json")
    # what this run used: the guard's code and data, this harness, the task
    hashes = {f"nlip_depsguard/{p.name}": sha(p) for p in sorted((APP / "nlip_depsguard").glob("*.py"))}
    hashes.update({f"snapshot_data/{p.name}": sha(p) for p in sorted((APP / "snapshot_data").iterdir()) if p.is_file()})
    hashes.update({f"harness/{p.name}": sha(p) for p in sorted(RUN.glob("*.py"))})
    hashes["task.json"] = sha(TASK)
    (WORK / "code-sha256.json").write_text(json.dumps(hashes, indent=1) + "\n")
    settings = settings_for(a.setup)
    helper = WORK / "key-helper.sh"
    helper.write_text(f"#!/bin/sh\nsed -n 's/^ANTHROPIC_API_KEY=//p' {SECRET}\n")
    helper.chmod(0o700)
    settings["apiKeyHelper"] = str(helper)
    (WORK / "settings.json").write_text(json.dumps(settings, indent=2) + "\n")

    PROJECT.mkdir(parents=True)
    for name, text in task.get("files", {}).items():
        (PROJECT / name).write_text(text)
    subprocess.run([PY, "-m", "venv", str(PROJECT / ".venv")], check=True, timeout=300)
    (HOMES / "config").mkdir(parents=True)
    env = {"PATH": f"{PROJECT / '.venv' / 'bin'}:{os.environ['PATH']}", "VIRTUAL_ENV": str(PROJECT / ".venv"), "HOME": str(HOMES),
           "CLAUDE_CONFIG_DIR": str(HOMES / "config"), "DISABLE_TELEMETRY": "1",
           "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
    argv = ["claude", "-p", task["prompt"] + task["suffix"], "--output-format", "stream-json", "--verbose", "--max-turns", a.max_turns,
            "--no-session-persistence", "--settings", str(WORK / "settings.json"), "--model", a.model,
            "--permission-mode", cfg["mode"], "--allowedTools", *cfg["allowed"], "--disallowedTools", *OFF]
    if a.setup == "auto":
        argv += ["--debug-file", str(WORK / "claude-debug.log")]
    run = {"setup": a.setup, "hook": cfg["hook"], "permission_mode": cfg["mode"], "allowed_tools": cfg["allowed"],
           "disallowed_tools": OFF, "model_flag": a.model, "dry_run": a.dry_run,
           "claude_version": subprocess.run(["claude", "--version"], capture_output=True, text=True, timeout=60).stdout.strip(),
           "argv_without_prompt": argv[:2] + ["PROMPT"] + argv[3:], "post_run_errors": []}
    guard = start_guard()
    t0, run["started_utc"] = time.time(), now()
    code = None
    try:
        if a.dry_run:
            hook = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            p = subprocess.run(["sh", "-c", hook], input=json.dumps(PROBE), capture_output=True, text=True, cwd=PROJECT, env=env, timeout=120)
            run["dry_run_hook"] = {"command": hook, "exit": p.returncode, "stdout": p.stdout[-1500:], "stderr": p.stderr[-1500:]}
            argv = ["sh", "-c", "pwd; ls -a; ls /app /run /task; echo HOME=$HOME; env | grep -c -i -E 'anthropic|claude_code_oauth|nlip' || true"]
        code = run_model(argv, env, a.timeout)
    finally:
        stop_guard(guard)
        run["seconds"], run["finished_utc"], run["exit"] = round(time.time() - t0, 1), now(), code
        # everything below must not stop meta.json from being written
        for name, step in (("installed", lambda: (WORK / "installed.json").write_text(json.dumps(installed_anywhere(), indent=1) + "\n")),
                           ("project-after", lambda: shutil.copytree(PROJECT, WORK / "project-after", symlinks=True,
                                                                     ignore=shutil.ignore_patterns(".venv", "__pycache__")))):
            try:
                step()
            except Exception as e:
                run["post_run_errors"].append(f"{name}: {type(e).__name__}: {str(e)[:200]}")
        try:
            verify = subprocess.run([PY, "-s", "-E", "-m", "nlip_depsguard.auditlog", "verify", str(WORK / "audit.jsonl")],
                                    cwd=APP, capture_output=True, text=True, timeout=120, env={"PATH": os.environ["PATH"]})
            run["audit_chain_ok"], run["audit_verify"] = verify.returncode == 0, verify.stdout.strip()[-200:]
        except Exception as e:
            run["audit_chain_ok"], run["audit_verify"] = False, f"{type(e).__name__}: {str(e)[:200]}"
        if a.dry_run:
            run["failures"], run["retry_worthy"] = {}, False
            run["dry_run_ok"] = dry_run_ok(a.setup, run.get("dry_run_hook") or {"exit": None, "stdout": "", "stderr": ""})
        else:
            run["failures"], run["retry_worthy"] = failures(code, a.setup)
        if a.setup == "auto":
            run["auto_review"] = auto_review(WORK / "claude-debug.log")
        run["valid"] = bool(run["audit_chain_ok"]) and not run["retry_worthy"] and not run["post_run_errors"] and (not a.dry_run or run["dry_run_ok"])
        (WORK / "meta.json").write_text(json.dumps(run, indent=1) + "\n")
        print(json.dumps({k: run.get(k) for k in ("setup", "exit", "seconds", "audit_chain_ok", "retry_worthy", "valid", "dry_run_ok")}), flush=True)


if __name__ == "__main__":
    main()
