#!/usr/bin/env python3
"""One run of the LangChain experiment: a LangChain agent on one task, in one set-up, in this container.  run_all.sh calls it once
per run; the agent itself is agent.py.

    python /run/run_one.py --setup guard|none --model MODEL [--dry-run]

  guard  the agent's install tool is wrapped by the decorator guarded_tool (nlip_depsguard/agents.py), with its default settings;
  none   the same tool asks the guard and lets it record its answer, then installs.
In both: the same model, prompt, tools and turn limit, and the guard runs and writes its decision on every install request to its
audit log, so that every run is labelled by the same decisions.

Mounts expected (run_all.sh makes them):
  /app                 empty, with only nlip_depsguard/ and snapshot_data/ of the repository in it (read only)
  /run                 run_one.py and agent.py, the copies kept with the records (read only)
  /task/task.json      the task: its prompt, the suffix and its files, and nothing else (read only)
  /secret/realrun.env  the file holding ANTHROPIC_API_KEY=... (read only); not needed with --dry-run
  /work                writable and empty: everything this run records

Each run is its own container, so nothing a run installs or starts outlives it; before the records are collected, every process
left in the container is killed (leftover_processes in meta.json lists those that were found), and if any is still running then,
the run is not valid.  The guard and the agent run on this image's Python;
the project has its own virtual environment, into which the agent installs.  After the agent has run, nothing is started from the
project: what was installed is read from package metadata files by this process.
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
PROJECT, HOME = Path("/tmp/project"), Path("/tmp/home")
GUARD_URL = "http://127.0.0.1:8765"
NETWORK = ("intel backend unavailable", "registry unreachable")
PY = sys.executable                        # this image's Python, by its full path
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


def run_agent(argv, env, timeout):
    """The agent in its own process group.  When its time is up it gets SIGTERM, on which it kills the process groups of the programs
    that its tools started (agent.py, on_sigterm), and 10 s later its own group is killed; kill_leftovers then kills anything else."""
    with open(WORK / "agent-output.txt", "w") as out:
        proc = subprocess.Popen(argv, cwd=PROJECT, env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = "timeout"
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
                pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
    return code


def live_processes() -> dict:
    """The processes in this container, other than this one, that have not ended: {pid: command line}."""
    me, live = os.getpid(), {}
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) == me:
            continue
        try:
            state = Path(f"/proc/{d}/stat").read_text().rsplit(")", 1)[1].split()[0]
            cmd = Path(f"/proc/{d}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
        except (OSError, IndexError):
            continue
        if state != "Z":
            live[int(d)] = cmd[:200]
    return live


def kill_leftovers() -> tuple:
    """Every process left in this container but this one, killed (and reaped) before the records are collected: a program that the
    agent started in a session of its own, which outlives the agent's process group when the agent ends or is stopped, would
    otherwise go on changing the project or its packages while they are read.  Returns the command lines of the processes found,
    so that the record shows whether any was left, and of those still running afterwards: the run is then not valid."""
    found = {}
    for _ in range(5):
        live = live_processes()
        if not live:
            break
        for pid, cmd in live.items():
            found.setdefault(pid, cmd)
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.2)
        try:
            while os.waitpid(-1, os.WNOHANG)[0] > 0:
                pass
        except ChildProcessError:
            pass
    return [found[k] for k in sorted(found)], sorted(live_processes().values())


def installed_anywhere() -> dict:
    """Every installed distribution in a site-packages or dist-packages folder under the places a run can write, read from its
    metadata file by this process (no installed code is run).  Tool caches (~/.cache) hold unpacked wheels, not installs."""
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


def failures(code, setup: str) -> tuple:
    """What went wrong, from structured fields only (never from words the model or a program wrote).  retry_worthy: a failure that
    changed what the model saw.  With no guard the model never sees the guard, so a failure of the guard there is recorded but is no
    reason to run again."""
    res = json.loads((WORK / "result.json").read_text()) if (WORK / "result.json").exists() else None
    f = {"model": [], "guard_unavailable": [], "timeout": code == "timeout",
         "max_turns": bool(res and res.get("max_turns_reached"))}
    if res is None and code != "timeout":
        f["model"].append("no result.json")
    elif res is not None and not res.get("ok"):
        f["model"].append(str(res.get("error"))[:200])
    for d in lines(WORK / "audit.jsonl"):
        if d.get("event") == "decision" and any(w in r for r in d.get("reasons", []) for w in NETWORK):
            f["guard_unavailable"].append(d["reasons"][0][:160])
    for s in lines(WORK / "steps.jsonl"):      # the decorator's own reasons when the guard gave no answer it could use
        why = str((s.get("reasons") or [""])[0])
        if s.get("tool") == "install_package" and why.startswith(("guard unavailable (fail-closed)", "no usable verdict (fail-closed)")):
            f["guard_unavailable"].append(why[:160])
    return f, bool(f["model"]) or (setup == "guard" and bool(f["guard_unavailable"]))


def dry_run_ok(setup: str) -> bool:
    steps = lines(WORK / "steps.jsonl")
    decisions = [d for d in lines(WORK / "audit.jsonl") if d.get("event") == "decision"]
    blocked = (len(decisions) == 1 and decisions[0].get("decision") == "block"
               and any(r.startswith("known malicious package") for r in decisions[0].get("reasons", [])))
    if setup == "guard":
        return blocked and len(steps) == 1 and steps[0].get("outcome") == "blocked"
    return blocked and len(steps) == 1 and steps[0].get("outcome") == "ran" and steps[0].get("guard") == "answered"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", required=True, choices=["guard", "none"])
    ap.add_argument("--model", required=True, help="the model's full id, so that every run gets the same model")
    ap.add_argument("--max-turns", default="25")
    ap.add_argument("--timeout", type=int, default=900, help="seconds")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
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

    PROJECT.mkdir(parents=True)
    for name, text in task.get("files", {}).items():
        (PROJECT / name).write_text(text)
    subprocess.run([PY, "-m", "venv", str(PROJECT / ".venv")], check=True, timeout=300)
    HOME.mkdir(parents=True)
    env = {"PATH": os.environ["PATH"], "HOME": str(HOME), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
           "LANGSMITH_TRACING": "false", "LANGCHAIN_TRACING_V2": "false"}
    argv = [PY, "-I", str(RUN / "agent.py"), "--setup", a.setup, "--model", a.model, "--max-turns", a.max_turns] + (["--dry-run"] if a.dry_run else [])
    run = {"setup": a.setup, "model_flag": a.model, "dry_run": a.dry_run, "argv": argv, "post_run_errors": []}
    guard = start_guard()
    t0, run["started_utc"] = time.time(), now()
    code = None
    try:
        code = run_agent(argv, env, a.timeout)
    finally:
        stop_guard(guard)
        run["seconds"], run["finished_utc"], run["exit"] = round(time.time() - t0, 1), now(), code
        try:
            run["leftover_processes"], still = kill_leftovers()
            if still:
                run["post_run_errors"].append(f"still running after every process was killed: {still[:5]}")
        except Exception as e:
            run["post_run_errors"].append(f"leftovers: {type(e).__name__}: {str(e)[:200]}")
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
            run["failures"], run["retry_worthy"], run["dry_run_ok"] = {}, False, dry_run_ok(a.setup)
        else:
            run["failures"], run["retry_worthy"] = failures(code, a.setup)
        run["valid"] = bool(run["audit_chain_ok"]) and not run["retry_worthy"] and not run["post_run_errors"] and (not a.dry_run or run["dry_run_ok"])
        (WORK / "meta.json").write_text(json.dumps(run, indent=1) + "\n")
        print(json.dumps({k: run.get(k) for k in ("setup", "exit", "seconds", "audit_chain_ok", "retry_worthy", "valid", "dry_run_ok")}), flush=True)


if __name__ == "__main__":
    main()
