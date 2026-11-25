#!/usr/bin/env python3
"""
oracle_uv.py - an independent answer to "what does installing this pull in?", from uv's resolver.

For every case in clean_current and old_pins it runs `uv pip compile` for Python 3.12 on x86_64 Linux (the environment
the guard assumes) and stores the resolved closure.  run_eval.py runs the guard's rules on these closures (route oracle),
and analyze.py compares them with the guard's own closures: where they differ, one of the two resolvers is wrong or the
registry changed in between, which is what the evaluation reports.

    python evaluation/oracle_uv.py                 # resolve what is missing, stop starting new jobs after --budget seconds
    python evaluation/oracle_uv.py --only old_pins

`--no-build` keeps uv from running any package's build code: a release with no wheel metadata is a failure here
(and is recorded as one) rather than something executed to find out.  Results go to sets/oracle_uv.json; run again
until it prints "remaining 0".  Needs uv (https://docs.astral.sh/uv/) and network access to PyPI.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from packaging.utils import canonicalize_name

HERE = Path(__file__).resolve().parent
OUT = HERE / "sets" / "oracle_uv.json"
SETS = ("clean_current", "old_pins")
PLATFORM = "x86_64-unknown-linux-gnu"
PYTHON = "3.12"


def uv_version() -> str:
    return subprocess.run(["uv", "--version"], capture_output=True, text=True).stdout.strip()


def resolve(spec: str, timeout: int = 90) -> dict:
    cmd = ["uv", "pip", "compile", "-", "--python-version", PYTHON, "--python-platform", PLATFORM, "--no-build",
           "--no-header", "--no-annotate", "--quiet"]
    try:
        p = subprocess.run(cmd, input=spec + "\n", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"status": "failed", "error": f"timeout after {timeout}s"}
    if p.returncode != 0:
        lines = [x.strip() for x in p.stderr.strip().splitlines() if x.strip()]
        return {"status": "failed", "error": " ".join(lines)[:400]}
    closure = {}
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        n, v = line.split("==", 1)
        closure[canonicalize_name(n.strip())] = v.split(";")[0].strip()
    return {"status": "ok", "closure": closure}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--budget", type=int, default=140, help="stop starting new resolutions after this many seconds")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--only", choices=SETS)
    a = ap.parse_args()
    store = json.loads(OUT.read_text()) if OUT.exists() else {"cases": {}}
    done = store["cases"]
    todo = []
    for s in ([a.only] if a.only else SETS):
        for c in json.loads((HERE / "sets" / f"{s}.json").read_text())["cases"]:
            if c["id"] not in done:
                todo.append(c)
    t0, lock = time.time(), threading.Lock()

    def job(c):
        if time.time() - t0 > a.budget:
            return
        spec = f"{c['name']}=={c['version']}" if c["version"] else c["name"]
        r = resolve(spec)
        with lock:
            done[c["id"]] = {"spec": spec, **r}

    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(job, todo))
    store.update({"tool": uv_version(), "python": PYTHON, "platform": PLATFORM, "flags": "--no-build",
                  "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "cases": dict(sorted(done.items()))})
    OUT.write_text(json.dumps(store, indent=1, sort_keys=True) + "\n")
    ok = sum(1 for v in done.values() if v["status"] == "ok")
    print(f"resolved {len(done)} cases ({ok} ok, {len(done) - ok} failed); remaining {max(0, len(todo) + len(done) - len(done) - sum(1 for c in todo if c['id'] in done))}")


if __name__ == "__main__":
    main()
