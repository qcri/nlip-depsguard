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
import re
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import httpx
from nlip_sdk.nlip import NLIP_Factory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))      # the package nlip_depsguard is at the root

from nlip_depsguard.nlip_clients import NLIPClient, json_part      # noqa: E402
CASES = [  # (what the case shows, kind, payload); the output names the package or command asked about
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


def why_lines(v: dict) -> list[str]:
    """Each reason of a verdict on a line of its own, without the registry address, cut to 76 characters; a blocked name that
    is one slip from a popular one also gets 'did you mean ...?'."""
    lines = []
    for x in v["verdicts"]:
        for reason in x["reasons"] or ["no known advisories in the resolved closure"]:
            lines += re.sub(r": https?://\S+?/(?=;|$)", "", reason).split("; ")
        if x.get("lookalike") and x["decision"] == "block":
            lines.append(f"did you mean {x['lookalike']['of']}?")
    return [textwrap.shorten(line, 76, placeholder=" ...") for line in lines]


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
        asked = [payload if kind == "text" else payload[1] + (f"=={payload[2]}" if payload[2] else "") for _, kind, payload in CASES]
        width = max(len(a) for a, (_, kind, _) in zip(asked, CASES) if kind == "json")      # a shell command gets a line of its own
        print(f"{'asked about':<{width}}  {'answer':<6}  why")
        for what, (_, kind, payload) in zip(asked, CASES):
            if kind == "json":
                from nlip_depsguard.nlip_clients import vet_message
                rsp = c.send(vet_message(*payload))
            else:
                rsp = c.send(NLIP_Factory.create_text(payload))
                print(what)
                what = ""
            v = json_part(rsp, "verdict")
            first, *rest = why_lines(v)
            print(f"{what:<{width}}  {v['decision']:<6}  {first}")
            for line in rest:
                print(f"{'':<{width}}  {'':<6}  {line}")
        snap = v["verdicts"][0].get("intel_data", {})
        print(f"\ndecided from snapshot {snap.get('snapshot_id')} (sources as of {snap.get('as_of')}); backend: {v['verdicts'][0]['intel']}")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())
