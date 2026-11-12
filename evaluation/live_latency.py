#!/usr/bin/env python3
"""
live_latency.py - how long does a decision take against the real registry, from where this is run?

    python evaluation/live_latency.py --label "cloud container, datacenter network"
    python evaluation/live_latency.py --label "laptop, home wifi" --every 12      a smaller sample

Needs network access to pypi.org and files.pythonhosted.org.  Writes results/live_latency.json; analyze.py adds it to the
summary.  Not part of the reproduction: timings depend on the network and the registry's load that minute, so this file is
a dated measurement with its environment written down, not a result that has to come out again.

What is measured: a deterministic sample of the evaluation sets (every Nth case of each), one decision at a time, each with
a fresh guard and no cache ("cold": every registry answer is fetched), through one HTTP client that keeps its connections
open between decisions, as a long-running service would.  A second identical request is timed too ("warm": answered from the
guard's cache, no network).  Decisions are compared with the replayed ones in results/cases.jsonl.gz: a difference means the
registry changed since the answers were recorded (a new release, a yanked file), not that the guard is non-deterministic.
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import json
import math
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from nlip_depsguard.guard import Guard, InstallRequest        # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel   # noqa: E402

SETS = ("clean_current", "old_pins", "made_up", "malicious")
UA = {"User-Agent": "nlip-depsguard-eval/0.1 (latency measurement)"}


def q(xs: list, p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, math.ceil(p * len(xs)) - 1))] if xs else float("nan")


def summary(xs: list) -> dict:
    return {"n": len(xs), "median": round(statistics.median(xs), 1), "p95": round(q(xs, .95), 1), "max": round(max(xs), 1)} if xs else {"n": 0}


async def main(args) -> int:
    snap = Snapshot.load(DEFAULT_DIR)
    base = {}
    with gzip.open(HERE / "results" / "cases.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            if r["route"] == "guard" and r["set"] in SETS:
                base[(r["set"], r["id"])] = r
    cases = []
    for s in SETS:
        cs = json.loads((HERE / "sets" / f"{s}.json").read_text())["cases"]
        cases += [(s, c) for c in cs[::args.every]]
    rows, t0 = [], time.time()
    async with httpx.AsyncClient(timeout=30, headers=UA, follow_redirects=True,
                                 limits=httpx.Limits(max_connections=16, max_keepalive_connections=16)) as client:
        for s, c in cases:
            if time.time() - t0 > args.budget:
                print(f"time budget of {args.budget} s used up after {len(rows)} of {len(cases)} cases")
                break
            g = Guard(SnapshotIntel(client, snap))
            req = InstallRequest("pypi", c["name"], c["version"])
            t = time.perf_counter()
            v = await g.vet(req)
            cold = (time.perf_counter() - t) * 1000
            t = time.perf_counter()
            await g.vet(req)
            warm = (time.perf_counter() - t) * 1000
            old = base.get((s, c["id"]))
            rows.append({"set": s, "id": c["id"], "decision": v["decision"], "n": v["closure_size"], "calls": v["http_calls"],
                         "cold_ms": round(cold, 1), "warm_ms": round(warm, 3), "unavailable": any("intel backend unavailable" in r for r in v["reasons"]),
                         "same_as_replay": None if old is None else old["decision"] == v["decision"]})
    out = {"label": args.label, "measured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "python": platform.python_version(), "platform": f"{platform.system()} {platform.machine()}", "httpx": httpx.__version__,
           "snapshot_id": snap.info()["snapshot_id"], "sample": f"every {args.every}th case of {', '.join(SETS)}", "cases": len(rows),
           "by_set": {}, "unavailable": sum(r["unavailable"] for r in rows),
           "same_as_replay": {"same": sum(r["same_as_replay"] is True for r in rows), "different": sum(r["same_as_replay"] is False for r in rows)},
           "different_cases": [{"id": r["id"], "set": r["set"], "now": r["decision"]} for r in rows if r["same_as_replay"] is False]}
    for s in SETS:
        rs = [r for r in rows if r["set"] == s]
        out["by_set"][s] = {"cold_ms": summary([r["cold_ms"] for r in rs]), "warm_ms": summary([r["warm_ms"] for r in rs]),
                            "registry_calls": {"median": statistics.median([r["calls"] for r in rs]) if rs else None, "max": max([r["calls"] for r in rs], default=None)}}
    both = [r for r in rows if r["set"] in ("clean_current", "old_pins")]
    out["by_closure_size"] = {}
    for label, lo, hi in (("1", 1, 1), ("2-5", 2, 5), ("6-15", 6, 15), ("16+", 16, 10**6)):
        rs = [r for r in both if lo <= r["n"] <= hi]
        if rs:
            out["by_closure_size"][label] = summary([r["cold_ms"] for r in rs])
    path = HERE / "results" / "live_latency.json"
    path.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(f"{out['label']}: {len(rows)} decisions, {out['unavailable']} with the registry unavailable, "
          f"{out['same_as_replay']['same']} same / {out['same_as_replay']['different']} different from the replayed decision")
    for s, v in out["by_set"].items():
        print(f"  {s:14s} cold median {v['cold_ms'].get('median')} ms, p95 {v['cold_ms'].get('p95')} ms, max {v['cold_ms'].get('max')} ms; "
              f"warm median {v['warm_ms'].get('median')} ms; calls median {v['registry_calls']['median']}, max {v['registry_calls']['max']}")
    print("  by closure size:", {k: f"{v['median']} / {v['p95']} / {v['max']} ms" for k, v in out["by_closure_size"].items()})
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--label", required=True, help="where this runs, e.g. 'cloud container, datacenter network' (written into the result)")
    ap.add_argument("--every", type=int, default=6, help="take every Nth case of each set (default 6: about 180 decisions)")
    ap.add_argument("--budget", type=int, default=150, help="stop starting new cases after this many seconds")
    sys.exit(asyncio.run(main(ap.parse_args())))
