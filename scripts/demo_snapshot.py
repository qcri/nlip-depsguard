"""
demo_snapshot.py - the guard as an NLIP service deciding from the pinned snapshot, end to end.

Starts guard_server with NLIP_GUARD_BACKEND=snapshot, sends NLIP messages (structured JSON and plain install text),
prints each verdict, and stops the server.  Nothing is installed.  Package metadata (versions, dependencies) is read
from pypi.org, so this needs access to PyPI; the advisory knowledge comes only from snapshot_data/.

    python scripts/demo_snapshot.py [--port 8791]
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from nlip_sdk.nlip import NLIP_Factory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))      # the package nlip_depsguard is at the root

from nlip_depsguard.nlip_clients import NLIPClient, json_part      # noqa: E402
CASES = [  # (what we show, kind, payload)
    ("current requests", "json", ("pypi", "requests", None)),
    ("old requests with known advisories", "json", ("pypi", "requests", "2.19.0")),
    ("made-up package name", "json", ("pypi", "flask-superjson-utils-pro", None)),
    ("mistyped name of a popular package", "json", ("pypi", "reqeusts", None)),
    ("known malicious release", "json", ("pypi", "tristanelbg", "0.1.4")),
    ("removed malicious package", "json", ("pypi", "htps1", None)),
    ("critical flaw one level down", "json", ("pypi", "docker-compose", "1.23.2")),
    ("old advisory, newer release", "json", ("pypi", "scrapy", None)),
    ("an agent's shell text", "text", "pip install requests==2.19.0 tristanelbg==0.1.4"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8791)
    port = ap.parse_args().port
    log = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "nlip_depsguard.guard_server:app", "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env={**os.environ, "NLIP_GUARD_BACKEND": "snapshot", "PYTHONDONTWRITEBYTECODE": "1"},
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(160):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/health", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.25)
        else:
            print("server did not start; log:", Path(log.name).read_text()[-600:])
            return 1
        c = NLIPClient(f"http://127.0.0.1:{port}")
        print(f"{'case':<36}{'decision':<9}{'ms':>7}  why")
        for label, kind, payload in CASES:
            t = time.perf_counter()
            if kind == "json":
                from nlip_depsguard.nlip_clients import vet_message
                rsp = c.send(vet_message(*payload))
            else:
                rsp = c.send(NLIP_Factory.create_text(payload))
            ms = round((time.perf_counter() - t) * 1000)
            v = json_part(rsp, "verdict")
            why = "; ".join(r for x in v["verdicts"] for r in (x["reasons"] or ["no known advisories in the resolved closure"]))
            for x in v["verdicts"]:                       # a block for another reason: what the name may have been meant to be
                if x.get("lookalike") and x["decision"] == "block":
                    why += f"; did you mean {x['lookalike']['of']}?"
            print(f"{label:<36}{v['decision']:<9}{ms:>7}  {why[:150]}")
        snap = v["verdicts"][0].get("intel_data", {})
        print(f"\ndecided from snapshot {snap.get('snapshot_id')} (sources as of {snap.get('as_of')}); backend: {v['verdicts'][0]['intel']}")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())
