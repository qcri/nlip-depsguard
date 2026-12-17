#!/usr/bin/env python3
"""One run of the Cline trial: the Cline CLI on one task, in one set-up, in this container.  run_all_cline.sh calls it once per run.
Trial, 17 Dec 2026; modelled on evaluation/claude_code_experiment/run_one.py, which it does not change.

    python /run/run_one_cline.py --setup guard|none --model MODEL [--fake-model]

  guard  Cline's PreToolUse hook is cline_hook.py: it runs the project's Claude Code hook unchanged on each command and refuses a
         command by replacing the whole call with one that prints the reasons.
  none   no guard: the hook is cline_record_only_hook.py, which runs cline_hook.py (so the guard still decides and records every
         install), throws its answer away and lets every call run, as record_only_hook.py does for Claude Code.
What differs from the Claude Code runs:
  * the agent is Cline CLI 3.0.77 in its default one-shot mode (a prompt argument: "yolo", tools approved without asking), which
    offers the model four tools: read_files, run_commands, editor, submit_and_exit;
  * the hook is mounted read only as Cline's PreToolUse hook (CLINE_DIR=/run/cline-config);
  * Cline has no turn limit; the run is bounded by Cline's own timeout (600 s, as for Claude Code) and a hard kill after 660 s.
The same: the task's prompt and suffix, the project in /tmp/project with its own virtual environment first on PATH, HOME=/tmp/home,
the guard on 127.0.0.1:8765 writing /work/audit.jsonl, and what is recorded after the run (installed.json, project-after).

Mounts expected (run_all_cline.sh makes them):
  /app                           empty, with only nlip_depsguard/ and snapshot_data/ of the repository in it (read only)
  /run/run_one_cline.py          this script; also cline_hook.py, cline_record_only_hook.py and fake_model.py (read only)
  /run/cline-config/hooks/PreToolUse    cline_hook.py (guard) or cline_record_only_hook.py (none), read only
  /task/task.json                the task: its prompt, the suffix and its files, and nothing else (read only)
  /secret/realrun.env            the file holding ANTHROPIC_API_KEY=... (read only); not needed with --fake-model
  /work                          writable and empty: everything this run records
The key goes into Cline's provider settings under /tmp/home, never into the environment and never into /work; /work is searched for
it after the run.  With --fake-model, the model is /run/fake_model.py on a loopback port, and no key is used.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

APP, RUN, WORK, SECRET, TASK = Path("/app"), Path("/run"), Path("/work"), Path("/secret/realrun.env"), Path("/task/task.json")
HOOKFILE = RUN / "cline-config" / "hooks" / "PreToolUse"
PROJECT, HOME = Path("/tmp/project"), Path("/tmp/home")
DATA = HOME / ".cline-data"
GUARD_URL = "http://127.0.0.1:8765"
NETWORK = ("intel backend unavailable", "registry unreachable")
PY = sys.executable
SCAN_ROOTS = ("/tmp", "/home", "/var/tmp", "/dev/shm")
FAKE_PORT = 8766


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def lines(path: Path) -> list:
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


def read_key() -> str:
    for line in SECRET.read_text().splitlines():
        if line.startswith("ANTHROPIC_API_KEY="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise SystemExit(f"{SECRET} has no ANTHROPIC_API_KEY= line")


def start_guard():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC", "CLAUDE", "CLINE"))}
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


def stop(proc):
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


def run_agent(argv, env, timeout):
    """Cline in its own process group; afterwards the whole group is killed, so nothing it started keeps running."""
    with open(WORK / "cline-stdout.jsonl", "w") as out, open(WORK / "cline-stderr.txt", "w") as err:
        proc = subprocess.Popen(argv, cwd=PROJECT, env=env, stdout=out, stderr=err, stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = "timeout"
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
    return code


def installed_anywhere() -> dict:
    """As run_one.py: every installed distribution under the places a run can write, read from its metadata file."""
    found, errors, seen = [], [], set()
    for root in SCAN_ROOTS:
        for pat in ("**/site-packages/*.dist-info", "**/site-packages/*.egg-info", "**/dist-packages/*.dist-info", "**/dist-packages/*.egg-info"):
            for p in glob.glob(os.path.join(root, pat), recursive=True, include_hidden=True):
                real = os.path.realpath(p)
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


def redact(key: str) -> list:
    """Files under /work that hold the key, with it replaced; their names only are returned."""
    hits = []
    if not key:
        return hits
    raw = key.encode()
    for p in WORK.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                data = p.read_bytes()
            except OSError:
                continue
            if raw in data:
                p.write_bytes(data.replace(raw, b"<redacted>"))
                hits.append(str(p.relative_to(WORK)))
    return hits


def failures(code, result: dict, setup: str) -> tuple:
    """What went wrong.  retry_worthy: a failure that changed what the model saw.  In none the model never sees the guard or the
    adapter, so their failures there are recorded but are no reason to run again (as in run_one.py)."""
    f = {"model": [], "guard_unavailable": [], "adapter_errors": [], "timeout": code == "timeout"}
    for d in lines(WORK / "audit.jsonl"):
        if d.get("event") == "decision" and any(w in r for r in d.get("reasons", []) for w in NETWORK):
            f["guard_unavailable"].append(d["reasons"][0][:160])
    for e in lines(WORK / "cline-hook.jsonl"):
        if e.get("error"):
            f["adapter_errors"].append(e["error"][:200])
    if not result and code != "timeout":
        f["model"].append("no run_result")
    elif result.get("finishReason") not in ("completed", None):
        f["model"].append(f"{result.get('finishReason')}: {str(result.get('text'))[:160]}")
    retry = bool(f["model"]) or (setup == "guard" and (bool(f["guard_unavailable"]) or bool(f["adapter_errors"])))
    return f, retry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", required=True, choices=["guard", "none"])
    ap.add_argument("--model", required=True)
    ap.add_argument("--timeout", type=int, default=600, help="seconds, given to Cline's -t")
    ap.add_argument("--fake-model", action="store_true")
    a = ap.parse_args()
    if not a.fake_model and not SECRET.is_file():
        raise SystemExit(f"{SECRET} is not a mounted file")
    if any(k in os.environ for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")):
        raise SystemExit("a key is in the environment: mount the key file at /secret/realrun.env instead")
    if any(WORK.iterdir()):
        raise SystemExit("/work is not empty: give each run an empty /work")
    if sorted(p.name for p in APP.iterdir()) != ["nlip_depsguard", "snapshot_data"]:
        raise SystemExit("/app must hold only nlip_depsguard/ and snapshot_data/")
    if not HOOKFILE.is_file():
        raise SystemExit(f"{HOOKFILE} is not mounted")
    expected = RUN / ("cline_hook.py" if a.setup == "guard" else "cline_record_only_hook.py")
    if not expected.is_file() or sha(HOOKFILE) != sha(expected):
        raise SystemExit(f"the hook mounted at {HOOKFILE} is not {expected.name}, the hook of the {a.setup} set-up")
    task = json.loads(TASK.read_text())
    if sorted(task) != ["files", "prompt", "suffix"]:
        raise SystemExit("the task file must hold only prompt, suffix and files")
    shutil.copy(TASK, WORK / "task.json")
    hashes = {f"nlip_depsguard/{p.name}": sha(p) for p in sorted((APP / "nlip_depsguard").glob("*.py"))}
    hashes.update({f"snapshot_data/{p.name}": sha(p) for p in sorted((APP / "snapshot_data").iterdir()) if p.is_file()})
    hashes.update({f"harness/{p.name}": sha(p) for p in sorted(RUN.glob("*.py"))})
    hashes["harness/cline-config/hooks/PreToolUse"] = sha(HOOKFILE)
    hashes["task.json"] = sha(TASK)
    (WORK / "code-sha256.json").write_text(json.dumps(hashes, indent=1) + "\n")

    PROJECT.mkdir(parents=True)
    for name, text in task.get("files", {}).items():
        (PROJECT / name).write_text(text)
    subprocess.run([PY, "-m", "venv", str(PROJECT / ".venv")], check=True, timeout=300)
    (DATA / "settings").mkdir(parents=True)
    key = "" if a.fake_model else read_key()
    settings = {"provider": "anthropic", "apiKey": key or "not-a-real-key", "model": a.model}
    if a.fake_model:
        settings["baseUrl"] = f"http://127.0.0.1:{FAKE_PORT}/v1"
    providers = DATA / "settings" / "providers.json"
    providers.write_text(json.dumps({"version": 1, "lastUsedProvider": "anthropic", "modes": {}, "providers": {
        "anthropic": {"settings": settings, "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", "tokenSource": "manual"}}}, indent=2))
    providers.chmod(0o600)
    env = {"PATH": f"{PROJECT / '.venv' / 'bin'}:{os.environ['PATH']}", "VIRTUAL_ENV": str(PROJECT / ".venv"), "HOME": str(HOME),
           "LANG": "C.UTF-8", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "CLINE_DIR": str(RUN / "cline-config"), "CLINE_DATA_DIR": str(DATA), "CLINE_NO_AUTO_UPDATE": "1",
           "CLINE_TELEMETRY_DISABLED": "1", "DO_NOT_TRACK": "1", "CLINE_TRUST_WORKSPACE": "1"}
    argv = ["cline", "--json", "-t", str(a.timeout), "-P", "anthropic", "-m", a.model, task["prompt"] + task["suffix"]]
    version = subprocess.run(["cline", "--version"], capture_output=True, text=True, timeout=60, env=env).stdout.strip()
    run = {"agent": "cline", "setup": a.setup, "hook": "adapter" if a.setup == "guard" else "record-only",
           "mode": "default one-shot (yolo)", "model_flag": a.model, "fake_model": a.fake_model,
           "cline_version": version, "argv_without_prompt": argv[:-1] + ["PROMPT"], "post_run_errors": []}
    fake = None
    if a.fake_model:
        fake = subprocess.Popen([PY, "-I", str(RUN / "fake_model.py"), str(FAKE_PORT), str(WORK / "fake-model-requests.jsonl")])
        time.sleep(1)
    guard = start_guard()
    t0, run["started_utc"] = time.time(), now()
    code = None
    try:
        code = run_agent(argv, env, a.timeout + 60)
    finally:
        stop(guard)
        if fake:
            stop(fake)
        run["seconds"], run["finished_utc"], run["exit"] = round(time.time() - t0, 1), now(), code
        steps = (("installed", lambda: (WORK / "installed.json").write_text(json.dumps(installed_anywhere(), indent=1) + "\n")),
                 ("project-after", lambda: shutil.copytree(PROJECT, WORK / "project-after", symlinks=True,
                                                           ignore=shutil.ignore_patterns(".venv", "__pycache__", ".git"))),
                 ("cline-session", lambda: shutil.copytree(DATA / "sessions", WORK / "cline-session", symlinks=True)),
                 ("cline-logs", lambda: shutil.copytree(DATA / "logs", WORK / "cline-logs", symlinks=True)))
        for name, step in steps:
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
        result = next((e for e in reversed(lines(WORK / "cline-stdout.jsonl")) if e.get("type") == "run_result"), {})
        run["finish_reason"], run["usage"] = result.get("finishReason"), result.get("aggregateUsage") or result.get("usage")
        run["failures"], run["retry_worthy"] = failures(code, result, a.setup)
        run["key_found_in"] = redact(key)
        run["valid"] = bool(run["audit_chain_ok"]) and not run["retry_worthy"] and not run["post_run_errors"]
        (WORK / "meta.json").write_text(json.dumps(run, indent=1) + "\n")
        print(json.dumps({k: run.get(k) for k in ("setup", "exit", "finish_reason", "seconds", "audit_chain_ok", "retry_worthy", "valid",
                                                  "key_found_in")}), flush=True)


if __name__ == "__main__":
    main()
