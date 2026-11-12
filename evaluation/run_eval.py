#!/usr/bin/env python3
"""
run_eval.py - run the guard and its baselines over the evaluation sets and record what each one decided.

    python evaluation/run_eval.py                        replay the recorded registry answers: no network, writes results/
    python evaluation/run_eval.py --check                replay and compare with the committed results/cases.jsonl.gz (timings ignored); writes nothing
    python evaluation/run_eval.py --record               fetch the registry answers that are missing and record them (resumable)
    python evaluation/run_eval.py --sets made_up --limit 20     a quick look at part of one set
    python evaluation/analyze.py                         turn results/cases.jsonl.gz into the tables (summary.md / summary.json)

Routes (every route sees the same recorded registry answers):
  guard      the guard as shipped: pinned advisory snapshot + registry metadata, whole dependency closure
  pypi_adv   the same guard on PyPI's own advisory field instead of the snapshot (what a PyPI-only audit sees)
  root_only  the guard's rules, but only the requested package is checked (no dependency closure)
  existence  allow if the release exists on the registry, block if not (what most "does this package exist" checks do)
  oracle     the guard's rules on the dependency closure that uv resolved (evaluation/oracle_uv.py): isolates closure errors

The routes that are the guard itself (guard, root_only, oracle) also run the look-alike rule on the pinned list of popular names
(lookalike.py), as the shipped service does; pypi_adv and existence stand for other tools and do not.  The rule only ever warns, and
no committed set holds a name it flags that the guard does not already block for another reason, so no decision here depends on it:
lookalike_eval.py measures the rule itself.

Sets: see sets/*.json.  "malicious_simulated" re-runs the malicious set against a registry that still lists every release,
i.e. the moments before takedown, where only the malware feed can tell.  Replay needs no network and gives the same
decisions every time; only the timings vary.
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import json
import platform
import sys
import time
from dataclasses import asdict
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from nlip_depsguard.guard import Closure, Guard, InstallRequest, IntelError, NotFound, PkgRef, Policy, PyPIIntel   # noqa: E402
from nlip_depsguard.lookalike import PopularNames                                                                     # noqa: E402
from nlip_depsguard.replay import CachingTransport, ReplayTransport                                                   # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel                                              # noqa: E402

REC = HERE / "recordings" / "pypi"
OUT = HERE / "results"
UA = {"User-Agent": "nlip-depsguard-eval/0.1"}
CLOSURE_ROUTES = ("guard", "pypi_adv", "root_only", "existence", "oracle")
SHORT_ROUTES = ("guard", "pypi_adv", "existence")
PLAN = [  # (name in the results, sets/<file>.json, routes, registry)
    ("clean_current", "clean_current", CLOSURE_ROUTES, "real"),
    ("old_pins", "old_pins", CLOSURE_ROUTES, "real"),
    ("made_up", "made_up", SHORT_ROUTES, "real"),
    ("real_name_variants", "real_name_variants", SHORT_ROUTES, "real"),
    ("malicious", "malicious", SHORT_ROUTES, "real"),
    ("malicious_simulated", "malicious", SHORT_ROUTES, "simulated"),
]
KINDS = [("known malicious package", "feed-malicious"), ("malicious-package advisory", "malicious"),
         ("itself has", "root-advisory"), ("only by extrapolation", "extrapolated"),
         ("critical advisory in transitive", "transitive-critical"), ("transitive dependencies carry", "transitive-advisories"),
         ("closure may be incomplete", "incomplete"), ("not found in registry", "not-found"),
         ("the malware feed also lists", "feed-name-match"), ("intel backend unavailable", "unavailable"),
         ("cannot vet this install form", "unvettable"), ("is not supported by backend", "unsupported"),
         ("no release to vet", "no-release")]


class LiveTransport(httpx.AsyncBaseTransport):
    """Fetches through a normal httpx client, so the proxy and CA settings of the environment apply (httpx ignores them
    for a bare transport).  A failed attempt is retried; after three the error reaches the guard, which fails closed."""

    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30, headers=UA, limits=httpx.Limits(max_connections=32, max_keepalive_connections=16))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        last: Exception = RuntimeError("no attempt")
        for i in range(3):
            try:
                r = await self.client.request(request.method, str(request.url), headers=request.headers, content=request.content)
                headers = [(k, v) for k, v in r.headers.items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
                return httpx.Response(r.status_code, headers=headers, content=r.content, request=request)
            except httpx.HTTPError as e:
                last = e
            except Exception as e:                                       # noqa: BLE001  (anyio errors during the TLS handshake)
                last = httpx.ConnectError(f"{type(e).__name__}: {e}", request=request)
            await asyncio.sleep(0.5 * (i + 1))
        raise last

    async def aclose(self) -> None:
        """No-op: the per-case clients share this transport and each closes it when it ends.  Call close()."""

    async def close(self) -> None:
        await self.client.aclose()


def stable(row: dict) -> dict:
    """A result row without its timings: what has to be identical on every machine."""
    return {k: v for k, v in row.items() if k not in ("ms", "warm_ms")}


def differences(rows: list, committed: list) -> list:
    """Rows that differ from the committed ones, matched on (set, id, route); timings are ignored."""
    old = {(r["set"], r["id"], r["route"]): stable(r) for r in committed}
    out = []
    for r in rows:
        k, new = (r["set"], r["id"], r["route"]), stable(r)
        if k not in old:
            out.append({"key": k, "problem": "not in the committed results"})
        elif new != old[k]:
            out.append({"key": k, "problem": {f: (old[k].get(f), new.get(f)) for f in sorted(set(old[k]) | set(new))
                                              if old[k].get(f) != new.get(f)}})
    return out


def load_committed(path: Path = OUT / "cases.jsonl.gz") -> list:
    with gzip.open(path, "rt") as f:
        return [json.loads(line) for line in f]


def kinds(reasons: list) -> list:
    return sorted({k for r in reasons for needle, k in KINDS if needle in r})


class RootOnlyIntel(SnapshotIntel):
    """Baseline: look up the requested package alone, as a check that ignores what it pulls in would."""
    name = "snapshot+root-only"

    async def closure(self, eco: str, name: str, version: str, extras: tuple = (), prereleases: bool = False) -> Closure:
        return Closure([PkgRef(eco, canonicalize_name(name), version)])     # what an extra adds is left out like every other dependency


class OracleIntel(SnapshotIntel):
    """The guard's advisory data and rules on a closure resolved by another tool (uv)."""
    name = "snapshot+uv-closure"

    def __init__(self, client, snapshot, closure: dict):
        super().__init__(client, snapshot)
        self._closure = closure

    async def closure(self, eco: str, name: str, version: str, extras: tuple = (), prereleases: bool = False) -> Closure:
        root = canonicalize_name(name)
        refs = [PkgRef(eco, root, self._closure[root])]
        refs += [PkgRef(eco, n, v) for n, v in sorted(self._closure.items()) if n != root]
        if extras:                  # oracle_uv.py resolved each case without extras: what they add is not in the closure
            return Closure(refs, [f"the uv closure of {name} {version} was resolved without the extras {', '.join(extras)}"],
                           incomplete=True)
        if prereleases:             # ... and without pre-releases, which pip --pre may pick for the dependencies
            return Closure(refs, [f"the uv closure of {name} {version} was resolved without pre-releases"], incomplete=True)
        return Closure(refs)


def simulated_registry(cases: list) -> httpx.MockTransport:
    """A registry that still lists every release in `cases` (clean metadata, no dependencies, no advisories)."""
    vers = {canonicalize_name(c["name"]): c["version"] or "1.0.0" for c in cases}

    def handler(request: httpx.Request) -> httpx.Response:
        parts = request.url.path.strip("/").split("/")
        if request.url.host == "pypi.org" and len(parts) >= 2 and parts[1] in vers:
            n, v = parts[1], vers[parts[1]]
            if parts[0] == "simple":
                return httpx.Response(200, json={"meta": {"api-version": "1.1"}, "name": n, "versions": [v]})
            if parts[0] == "pypi" and len(parts) == 4:
                return httpx.Response(200, json={
                    "info": {"name": n, "version": v, "requires_dist": [], "requires_python": None, "yanked": False},
                    "urls": [{"packagetype": "bdist_wheel", "filename": f"{n}-{v}-py3-none-any.whl",
                              "url": f"https://files.pythonhosted.org/packages/sim/{n}-{v}-py3-none-any.whl"}],
                    "vulnerabilities": []})
        return httpx.Response(404, json={})

    return httpx.MockTransport(handler)


async def existence(client, case: dict) -> dict:
    """allow if the release is on the registry, block if it is not."""
    intel = PyPIIntel(client)
    try:
        ver = case["version"] or await intel.resolve_version(InstallRequest("pypi", case["name"], None))
        await intel.release(case["name"], ver)
        return {"decision": "allow", "reasons": [], "closure_size": 1, "closure": [], "closure_complete": None,
                "http_calls": intel.http_calls, "request": {"version_resolved": ver}}
    except NotFound as e:
        return {"decision": "block", "reasons": [f"not found in registry: {e}"], "closure_size": 0, "closure": [],
                "closure_complete": None, "http_calls": intel.http_calls, "request": {"version_resolved": None}}
    except IntelError as e:
        return {"decision": "block", "reasons": [f"intel backend unavailable (fail-closed): {e}"], "closure_size": 0,
                "closure": [], "closure_complete": None, "http_calls": intel.http_calls, "request": {"version_resolved": None}}


def make_guard(route: str, client, snap: Snapshot, oracle_closure, popular: PopularNames = None):
    if route == "guard":
        return Guard(SnapshotIntel(client, snap), popular=popular)
    if route == "pypi_adv":                                         # a baseline that stands for another tool: no look-alike rule
        return Guard(PyPIIntel(client))
    if route == "root_only":
        return Guard(RootOnlyIntel(client, snap), popular=popular)
    if route == "oracle":
        return Guard(OracleIntel(client, snap, oracle_closure), popular=popular)
    raise ValueError(route)


async def run_case(set_name: str, case: dict, routes: tuple, transport, snap: Snapshot, oracle: dict, popular: PopularNames = None) -> list:
    rows = []
    async with httpx.AsyncClient(transport=transport, headers=UA, follow_redirects=True) as client:
        for route in routes:
            warm = None
            t = time.perf_counter()
            if route == "existence":
                v = await existence(client, case)
            elif route == "oracle":
                o = oracle.get(case["id"])
                if not o or o["status"] != "ok":
                    continue
                root = canonicalize_name(case["name"])
                if root not in o["closure"]:
                    continue
                g = make_guard(route, client, snap, o["closure"], popular)
                v = await g.vet(InstallRequest("pypi", case["name"], o["closure"][root]))
            else:
                g = make_guard(route, client, snap, None, popular)
                req = InstallRequest("pypi", case["name"], case["version"])
                v = await g.vet(req)
                if route == "guard":
                    ms_cold = (time.perf_counter() - t) * 1000
                    t2 = time.perf_counter()
                    again = await g.vet(req)
                    warm = {"warm_ms": round((time.perf_counter() - t2) * 1000, 3), "warm_cache": again["cache"]}
                    t = time.perf_counter() - ms_cold / 1000
            ms = (time.perf_counter() - t) * 1000 if warm is None else ms_cold
            r = {"set": set_name, "id": case["id"], "route": route, "decision": v["decision"], "kinds": kinds(v["reasons"]),
                 "reason": (v["reasons"][0] if v["reasons"] else "")[:220], "n": v["closure_size"],
                 "complete": v["closure_complete"], "ms": round(ms, 1), "calls": v["http_calls"],
                 "root_version": v["request"]["version_resolved"]}
            if route in ("guard", "oracle"):
                r["closure"] = sorted(v["closure"])
            if warm:
                r.update(warm)
            rows.append(r)
    return rows


async def main(args) -> int:
    snap = Snapshot.load(DEFAULT_DIR)
    popular = PopularNames.load()
    oracle_path = HERE / "sets" / "oracle_uv.json"
    oracle = json.loads(oracle_path.read_text())["cases"] if oracle_path.exists() else {}
    real = CachingTransport(LiveTransport(), REC) if args.record else ReplayTransport(REC)
    wanted = set(args.sets.split(",")) if args.sets else None
    sem = asyncio.Semaphore(args.workers)
    t0 = time.time()
    rows, cut, order = [], 0, []

    async def one(set_name, case, routes, transport):
        nonlocal cut
        async with sem:
            if args.record and time.time() - t0 > args.budget:
                cut += 1
                return []
            return await run_case(set_name, case, routes, transport, snap, oracle, popular)

    jobs = []
    for set_name, file, routes, registry in PLAN:
        if wanted and set_name not in wanted:
            continue
        cases = json.loads((HERE / "sets" / f"{file}.json").read_text())["cases"]
        if args.limit:
            cases = cases[:args.limit]
        transport = simulated_registry(cases) if registry == "simulated" else real
        for c in cases:
            jobs.append(one(set_name, c, routes, transport))
    for part in await asyncio.gather(*jobs):
        rows += part
    if args.record:
        await real.close()
    bad = [r for r in rows if "unavailable" in r["kinds"] and r["route"] != "existence"]
    if args.check:
        committed = load_committed()
        diffs = differences(rows, committed)
        partial = bool(args.limit or wanted)
        print(f"{len(rows)} decisions replayed and compared with results/cases.jsonl.gz ({len(committed)} rows): {len(diffs)} differ"
              + (" (partial run)" if partial else ""))
        for d in diffs[:8]:
            print("  ", d)
        if not partial and len(rows) != len(committed):
            print(f"  this run produced {len(rows)} rows, the committed file holds {len(committed)}")
            return 1
        if bad:
            print(f"  {len(bad)} decisions could not be replayed (answer missing from recordings/pypi)")
        return 0 if not diffs and not bad else 1
    if args.record:
        print(f"fetched {real.fetched} new registry answers; {cut} cases not started (time budget); "
              f"{len(bad)} decisions with the registry unavailable; recordings: {sum(1 for _ in REC.glob('*.json.gz'))} files")
        for why, n in __import__("collections").Counter(r["reason"][:160] for r in bad).most_common(3):
            print(f"  {n} x {why}")
        done = cut == 0 and not bad
        print("recording complete" if done else "run again to continue")
        return 0 if done else 3
    if bad:
        print(f"{len(bad)} decisions could not be replayed (answer missing from recordings/pypi); first: {bad[0]['id']} {bad[0]['route']}")
        print("run with --record to fill the gaps")
    if args.limit or wanted:
        print(f"{len(rows)} results (partial run, results/ not written)")
        return 0 if not bad else 3
    OUT.mkdir(parents=True, exist_ok=True)
    with gzip.GzipFile(OUT / "cases.jsonl.gz", "wb", mtime=0) as f:
        for r in rows:
            f.write((json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n").encode())
    meta = {"snapshot": snap.info(), "policy": asdict(Policy()), "popular_names": {"id": popular.id, "count": len(popular.names)},
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}", "rows": len(rows),
            "recorded_exchanges": sum(1 for _ in REC.glob("*.json.gz")),
            "oracle": {k: v for k, v in json.loads(oracle_path.read_text()).items() if k != "cases"} if oracle_path.exists() else None}
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")
    print(f"wrote {len(rows)} results to {OUT.relative_to(ROOT)}/cases.jsonl.gz")
    return 0 if not bad else 3


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--record", action="store_true", help="fetch missing registry answers from the live registry and record them")
    ap.add_argument("--budget", type=int, default=140, help="with --record: stop starting new cases after this many seconds")
    ap.add_argument("--workers", type=int, default=0, help="cases in parallel (default 8 when recording, 1 when replaying)")
    ap.add_argument("--sets", help="comma-separated subset of: " + ", ".join(p[0] for p in PLAN))
    ap.add_argument("--limit", type=int, default=0, help="only the first N cases of each set")
    ap.add_argument("--check", action="store_true", help="replay and compare with the committed results (timings ignored); writes nothing")
    a = ap.parse_args()
    if a.check and a.record:
        ap.error("--check replays recorded answers; it cannot be combined with --record")
    a.workers = a.workers or (8 if a.record else 1)
    sys.exit(asyncio.run(main(a)))
