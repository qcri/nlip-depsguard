#!/usr/bin/env python3
"""
walk_speed.py - what does it save to start the dependency walk's registry requests early?  (simulated time, exact, offline)

    python evaluation/walk_speed.py           writes results/walk_speed.json and prints the table
    python evaluation/walk_speed.py --check   writes nothing; exits 1 if the committed results/walk_speed.json differs

A cold decision is dominated by registry round trips: about two requests per package (the version list, then the release
record), and the walk used to make them one after another.  It now starts the requests it is about to need early and side
by side (guard.PyPIIntel.LOOK_AHEAD); every decision is still taken in the walk's own order.  Timing that against the live
registry depends on the network that minute, so this measures the walk's structure instead: the recorded registry answers
are replayed with a fixed delay per request (DELAY_MS, about what one request to PyPI costs from a datacenter: live_latency.json
has 40 to 80 ms) on a virtual clock.  The clock jumps to the next timer whenever nothing is ready to run, so a delay costs no
real time and the result does not depend on this machine or its load; the numbers are exactly reproducible.

Every closure with two or more packages in the two closure sets (284 of the 600 cases) is vetted cold twice, once with the
strictly sequential walk and once as shipped.  The two must agree on the decision, the closure, the notes and the number of
requests: starting requests early may change when a request is made, never which ones or what the walk concludes.
Time here is the time the registry requests take; computing is not counted (it is a few milliseconds, see summary.md).
"""
from __future__ import annotations

import asyncio
import heapq
import json
import statistics
import sys
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from nlip_depsguard.guard import Guard, InstallRequest        # noqa: E402
from nlip_depsguard.replay import ReplayTransport             # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel   # noqa: E402

REC = HERE / "recordings" / "pypi"
DELAY_MS = 50
BUCKETS = (("2-5", 2, 5), ("6-15", 6, 15), ("16+", 16, 10 ** 6))


class VirtualLoop(asyncio.SelectorEventLoop):
    """An event loop whose clock only moves when nothing else can run: it jumps to the next timer.  `await asyncio.sleep(d)`
    then takes no real time but advances loop.time() by exactly d, and requests that overlap in the simulation overlap
    exactly.  (Uses the loop's timer heap, which CPython's asyncio has had since 3.4.)"""

    def __init__(self):
        super().__init__()
        self._virtual = 0.0

    def time(self) -> float:
        return self._virtual

    def _run_once(self):
        while self._scheduled and self._scheduled[0]._cancelled:      # what the base class does lazily
            heapq.heappop(self._scheduled)._scheduled = False
        if not self._ready and self._scheduled:
            self._virtual = max(self._virtual, self._scheduled[0]._when)
        super()._run_once()


class Delay(httpx.AsyncBaseTransport):
    def __init__(self, inner):
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(DELAY_MS / 1000)
        return await self.inner.handle_async_request(request)


class SequentialIntel(SnapshotIntel):
    """The same backend with the strictly sequential walk: one registry request after another."""
    LOOK_AHEAD = False


def stats(xs: list) -> dict:
    xs = sorted(xs)
    return {"n": len(xs), "median": round(statistics.median(xs), 1), "p95": round(xs[min(len(xs) - 1, int(0.95 * len(xs)))], 1),
            "max": round(xs[-1], 1), "total": round(sum(xs), 1)}


async def measure() -> dict:
    snap = Snapshot.load(DEFAULT_DIR)
    loop = asyncio.get_running_loop()
    inner = ReplayTransport(REC)
    rows = []
    for set_name in ("clean_current", "old_pins"):
        for case in json.loads((HERE / "sets" / f"{set_name}.json").read_text())["cases"]:
            pair = {}
            for early in (False, True):
                async with httpx.AsyncClient(transport=Delay(inner)) as client:
                    g = Guard((SnapshotIntel if early else SequentialIntel)(client, snap))
                    t = loop.time()
                    v = await g.vet(InstallRequest("pypi", case["name"], case["version"]))
                    pair[early] = ((loop.time() - t) * 1000, v)
            (ms_seq, a), (ms_early, b) = pair[False], pair[True]
            if a["closure_size"] < 2:
                continue
            same = [a["decision"], a["reasons"], a["closure"], a["closure_complete"], a["notes"], a["http_calls"]] == \
                   [b["decision"], b["reasons"], b["closure"], b["closure_complete"], b["notes"], b["http_calls"]]
            rows.append({"n": a["closure_size"], "calls": a["http_calls"], "sequential": ms_seq, "early": ms_early, "same": same})
    out = {"delay_ms": DELAY_MS, "concurrency": 8, "cases": len(rows), "identical": sum(r["same"] for r in rows),
           "requests": sum(r["calls"] for r in rows), "by_closure_size": {}}
    for label, lo, hi in BUCKETS:
        rs = [r for r in rows if lo <= r["n"] <= hi]
        out["by_closure_size"][label] = {
            "sequential": stats([r["sequential"] for r in rs]), "early": stats([r["early"] for r in rs]),
            "median_requests": statistics.median(r["calls"] for r in rs),
            "median_speedup": round(statistics.median(r["sequential"] / r["early"] for r in rs), 2)}
    out["all"] = {"sequential": stats([r["sequential"] for r in rows]), "early": stats([r["early"] for r in rows])}
    out["all"]["speedup"] = round(out["all"]["sequential"]["total"] / out["all"]["early"]["total"], 2)
    return out


def main(check: bool) -> int:
    loop = VirtualLoop()
    asyncio.set_event_loop(loop)
    try:
        result = loop.run_until_complete(measure())
    finally:
        loop.close()
    print(f"{result['cases']} closures with 2+ packages, registry answers replayed with {result['delay_ms']} ms per request on a virtual clock; "
          f"{result['identical']} of {result['cases']} gave the same decision, closure and requests both ways")
    print(f"{'closure':>8}{'cases':>7}{'requests':>10}{'sequential median':>20}{'early median':>14}{'speed-up':>10}{'sequential p95':>16}{'early p95':>11}")
    for label, v in result["by_closure_size"].items():
        print(f"{label:>8}{v['sequential']['n']:>7}{v['median_requests']:>10g}{v['sequential']['median']:>17.0f} ms{v['early']['median']:>11.0f} ms"
              f"{v['median_speedup']:>9.2f}x{v['sequential']['p95']:>13.0f} ms{v['early']['p95']:>8.0f} ms")
    a = result["all"]
    print(f"{'all':>8}{result['cases']:>7}{result['requests']:>10}{a['sequential']['total'] / 1000:>18.1f} s{a['early']['total'] / 1000:>12.1f} s{a['speedup']:>9.2f}x   (total time)")
    path = HERE / "results" / "walk_speed.json"
    if check:
        same = path.exists() and json.loads(path.read_text()) == json.loads(json.dumps(result, sort_keys=True))
        print("results/walk_speed.json: " + ("identical to the committed file" if same else
              "DIFFERS from the committed file (python evaluation/walk_speed.py rewrites it)"))
        return 0 if same and result["identical"] == result["cases"] else 1
    path.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    return 0 if result["identical"] == result["cases"] else 1


if __name__ == "__main__":
    sys.exit(main("--check" in sys.argv[1:]))
