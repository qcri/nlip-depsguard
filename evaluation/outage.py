#!/usr/bin/env python3
"""
outage.py - does the guard stay safe when its registry is unreachable?

    python evaluation/outage.py           writes results/outage.json and prints the table
    python evaluation/outage.py --check   writes nothing; exits 1 if the committed results/outage.json differs

The recorded registry answers are replayed through a transport that drops a fixed share of requests (the same requests
every run: which ones is a hash of the request and a seed).  Decisions are compared with the undisturbed run:
  unchanged       = same decision, and the guard did not say its backend was unavailable
  unavailable     = the guard said "intel backend unavailable" (a block when fail-closed, a warning when not) instead of guessing
  other change    = the decision differs and the guard did not say unavailable (should not happen: a dropped request must
                    either not matter or be reported as an outage; this is how a swallowed error would show up)
  more permissive = the decision got weaker than in the undisturbed run (block -> warn/allow, warn -> allow): never
                    acceptable for a security control
Run with the policy as shipped (fail-closed) and with only fail_closed switched off (an unreachable registry then gives a
warning instead of a block; every other rule is unchanged), to show what that one setting is for.  Known-malicious names
are matched from the local snapshot before any registry call, so they stay blocked even in a total outage.
"""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import sys
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from nlip_depsguard.guard import Guard, InstallRequest, Policy   # noqa: E402
from nlip_depsguard.replay import ReplayTransport, exchange_key  # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel  # noqa: E402

REC = HERE / "recordings" / "pypi"
RANK = {"allow": 0, "warn": 1, "block": 2}
SETS = ("clean_current", "old_pins", "made_up", "malicious")
RATES = (0.01, 0.05, 0.20, 1.0)
SEED = 20261104


class FlakyTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner, rate: float, seed: int = SEED):
        self.inner, self.rate, self.seed = inner, rate, seed

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        h = hashlib.sha256(f"{self.seed}:{exchange_key(request)}".encode()).digest()
        if int.from_bytes(h[:8], "big") / 2**64 < self.rate:
            raise httpx.ConnectError("injected outage", request=request)
        return await self.inner.handle_async_request(request)


def baseline() -> dict:
    out = {}
    with gzip.open(HERE / "results" / "cases.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            if r["route"] == "guard" and r["set"] in SETS:
                out[(r["set"], r["id"])] = r
    return out


async def run(rate: float, policy: Policy, cases: list, base: dict, snap: Snapshot) -> dict:
    inner = ReplayTransport(REC)
    stats = {"cases": 0, "unchanged": 0, "unavailable": 0, "unavailable_blocked": 0, "allowed_while_unavailable": 0,
             "other_stronger": 0, "other_weaker": 0, "more_permissive": 0, "feed_blocked": 0, "feed_cases": 0,
             "examples_more_permissive": [], "examples_other_change": []}
    for set_name, case in cases:
        transport = FlakyTransport(inner, rate)
        async with httpx.AsyncClient(transport=transport) as c:
            v = await Guard(SnapshotIntel(c, snap), policy).vet(InstallRequest("pypi", case["name"], case["version"]))
        b = base[(set_name, case["id"])]
        stats["cases"] += 1
        d0, d1 = b["decision"], v["decision"]
        unavailable = bool(v["reasons"]) and v["reasons"][0].startswith("intel backend unavailable")
        weaker = RANK[d1] < RANK[d0]
        example = {"id": case["id"], "was": d0, "now": d1, "why": (v["reasons"] or [""])[0][:100]}
        if unavailable:
            stats["unavailable"] += 1
            stats["unavailable_blocked"] += d1 == "block"
            stats["allowed_while_unavailable"] += d1 == "allow"
        elif d0 == d1:
            stats["unchanged"] += 1
        else:
            stats["other_weaker" if weaker else "other_stronger"] += 1
            if len(stats["examples_other_change"]) < 5:
                stats["examples_other_change"].append(example)
        stats["more_permissive"] += weaker
        if weaker and len(stats["examples_more_permissive"]) < 5:
            stats["examples_more_permissive"].append(example)
        if set_name == "malicious":
            stats["feed_cases"] += 1
            stats["feed_blocked"] += d1 == "block"
    return stats


async def main(check: bool = False) -> int:
    snap = Snapshot.load(DEFAULT_DIR)
    base = baseline()
    cases = []
    for s in SETS:
        for c in json.loads((HERE / "sets" / f"{s}.json").read_text())["cases"]:
            cases.append((s, c))
    result = {"seed": SEED, "sets": list(SETS), "cases": len(cases), "runs": []}
    print(f"{len(cases)} cases; registry requests dropped at random, same ones every run")
    print(f"{'policy':<12}{'dropped':>8}{'unchanged':>11}{'unavailable':>13}{'other change':>14}{'more permissive':>17}{'known-malicious blocked':>26}")
    for label, policy in (("fail-closed", Policy()), ("fail-open", Policy(fail_closed=False))):
        for rate in RATES:
            s = await run(rate, policy, cases, base, snap)
            s.update(policy=label, drop_rate=rate)
            result["runs"].append(s)
            print(f"{label:<12}{rate:>8.0%}{s['unchanged']:>11}{s['unavailable']:>13}{s['other_stronger'] + s['other_weaker']:>14}"
                  f"{s['more_permissive']:>17}{s['feed_blocked']:>20}/{s['feed_cases']}")
    path = HERE / "results" / "outage.json"
    if check:
        same = path.exists() and json.loads(path.read_text()) == json.loads(json.dumps(result, sort_keys=True))
        print("results/outage.json: " + ("identical to the committed file" if same else
              "DIFFERS from the committed file (python evaluation/outage.py rewrites it)"))
        return 0 if same else 1
    path.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main("--check" in sys.argv[1:])))
