"""
validate_snapshot.py - check the snapshot's version matching against an independent source: PyPI's own per-release
advisory list (the `vulnerabilities` field of https://pypi.org/pypi/NAME/VERSION/json).

    python scripts/validate_snapshot.py                        # ask PyPI about a deterministic sample, compare, save the answers
    python scripts/validate_snapshot.py --truth validation/pypi_answers.json.gz   # compare against saved answers (no network)
    python scripts/validate_snapshot.py --packages 150 --seed 7
    python scripts/validate_snapshot.py --osv   # also ask api.osv.dev about the same versions; writes osv_answers.json.gz and
                                                # osv_report.json (prepared, not yet run)

The sample: packages that have at least one vulnerability in the snapshot (a fixed set of well-known ones plus a seeded
random draw); for each, versions just below and at/after every range boundary, a few random versions, and the latest.
Two advisories are "the same" when they share an id or alias.  Differences are listed, not hidden: some are expected
(PyPI's data keeps moving after the snapshot was pinned; PyPI lists records the snapshot's three sources do not).
"""
from __future__ import annotations

import argparse
import asyncio
import bisect
import gzip
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))      # the package nlip_depsguard is at the root

from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot      # noqa: E402

HERE = ROOT      # validation/ stays at the root
OUT = HERE / "validation"
ALWAYS = ["django", "pillow", "urllib3", "requests", "flask", "jinja2", "numpy", "cryptography", "pyyaml", "werkzeug",
          "tensorflow", "setuptools", "certifi", "aiohttp", "sqlalchemy", "paramiko", "lxml", "pip", "twisted", "scrapy"]
UA = {"User-Agent": "nlip-depsguard/0.1 (validate_snapshot)"}
OSV = "https://api.osv.dev/v1"


def _pv(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None


def pick_versions(all_versions: list, entries: list, rng: random.Random, n_random: int = 3) -> list:
    """Versions just below and at/after each range boundary, a few random ones, and the latest."""
    parsed = sorted((v, s) for s in all_versions if (v := _pv(s)) is not None)
    if not parsed:
        return []
    keys = [v for v, _ in parsed]
    chosen = {parsed[-1][1]}
    for e in entries:
        for ev in e["ranges"]:
            for _, val in ev:
                b = _pv(val)
                if b is None:
                    continue
                i = bisect.bisect_left(keys, b)
                if i > 0:
                    chosen.add(parsed[i - 1][1])
                if i < len(parsed):
                    chosen.add(parsed[i][1])
    chosen |= {s for _, s in rng.sample(parsed, min(n_random, len(parsed)))}
    boundary = sorted(chosen, key=lambda s: _pv(s))
    return boundary if len(boundary) <= 10 else sorted(rng.sample(boundary, 10), key=lambda s: _pv(s))


async def fetch_truth(sn: Snapshot, n_packages: int, seed: int, concurrency: int = 8) -> dict:
    rng = random.Random(seed)
    with_vulns = sorted(k for k, es in sn._pkgs.items() if any(e["kind"] == "vuln" for e in es))
    wanted = [k for k in ALWAYS if k in sn._pkgs] + rng.sample(with_vulns, min(n_packages, len(with_vulns)))
    wanted = list(dict.fromkeys(wanted))
    sem = asyncio.Semaphore(concurrency)
    pairs, errors = [], []
    async with httpx.AsyncClient(headers=UA, follow_redirects=True, timeout=30) as c:
        async def get(url, **kw):
            async with sem:
                for attempt in range(3):
                    try:
                        r = await c.get(url, **kw)
                        if r.status_code == 404:
                            return None
                        r.raise_for_status()
                        return r.json()
                    except (httpx.HTTPError, ValueError):
                        await asyncio.sleep(0.5 * (attempt + 1))
                raise RuntimeError(f"giving up on {url}")

        async def one_package(name):
            idx = await get(f"https://pypi.org/simple/{name}/", headers={"Accept": "application/vnd.pypi.simple.v1+json"})
            if not idx:
                errors.append(f"{name}: not on PyPI")
                return
            vers = pick_versions(idx.get("versions") or [], sn._pkgs[name], random.Random(f"{seed}:{name}"))
            for v in vers:
                d = await get(f"https://pypi.org/pypi/{name}/{v}/json")
                if d is None:
                    errors.append(f"{name}=={v}: 404")
                    continue
                pairs.append({"name": name, "version": v, "vulns": [
                    {"id": x.get("id", ""), "aliases": sorted(x.get("aliases") or []), "withdrawn": bool(x.get("withdrawn")),
                     "fixed_in": sorted(x.get("fixed_in") or [])} for x in d.get("vulnerabilities") or []]})

        await asyncio.gather(*(one_package(n) for n in wanted))
    pairs.sort(key=lambda p: (p["name"], _pv(p["version"]) or Version("0"), p["version"]))
    return {"source": "https://pypi.org/pypi/NAME/VERSION/json (field: vulnerabilities)", "seed": seed,
            "fetched_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "packages_sampled": len(wanted),
            "errors": errors, "pairs": pairs}


def _ids(items) -> set:
    out: set = set()
    for ids in items:
        out |= ids
    return out


def compare(sn: Snapshot, truth: dict) -> dict:
    """Compare per (package, version) pair.  Each difference is filed as
      source gap        one side never lists that advisory (by id or alias) for the package at any sampled version:
                        the two data sets differ in what they contain, not in how a version is matched;
      range difference  both sides know the advisory for this package but disagree about this version."""
    pairs = truth["pairs"]
    pypi_known: dict = {}
    for p in pairs:
        pypi_known.setdefault(p["name"], set()).update(
            _ids({v["id"], *v["aliases"]} for v in p["vulns"] if not v["withdrawn"]))
    exact = snap_only_pairs = pypi_only_pairs = both_pairs = 0
    pypi_flagged = snap_flagged = both_flagged = sev_known = sev_total = 0
    kinds = {"snapshot_only_source_gap": 0, "snapshot_only_range_difference": 0,
             "pypi_only_source_gap": 0, "pypi_only_range_difference": 0}
    matched = 0
    diffs = []
    for p in pairs:
        theirs = [v for v in p["vulns"] if not v["withdrawn"]]
        ours = sn.lookup(p["name"], p["version"])
        their_ids = [{v["id"], *v["aliases"]} for v in theirs]
        our_ids = [{a.id, *a.aliases} for a in ours]
        all_ours, all_theirs = _ids(our_ids), _ids(their_ids)
        snap_known = _ids({e["id"], *e["aliases"]} for e in sn._pkgs.get(p["name"], ()))
        snap_only = [(a.id, "source_gap" if not ids & pypi_known[p["name"]] else "range_difference")
                     for a, ids in zip(ours, our_ids) if not ids & all_theirs]
        pypi_only = [(v["id"], "source_gap" if not ids & snap_known else "range_difference")
                     for v, ids in zip(theirs, their_ids) if not ids & all_ours]
        for _, k in snap_only:
            kinds["snapshot_only_" + k] += 1
        for _, k in pypi_only:
            kinds["pypi_only_" + k] += 1
        matched += len(ours) - len(snap_only)
        sev_total += len(ours)
        sev_known += sum(a.severity is not None for a in ours)
        pypi_flagged += bool(theirs)
        snap_flagged += bool(ours)
        both_flagged += bool(theirs) and bool(ours)
        if snap_only and pypi_only:
            both_pairs += 1
        elif snap_only:
            snap_only_pairs += 1
        elif pypi_only:
            pypi_only_pairs += 1
        else:
            exact += 1
        if snap_only or pypi_only:
            diffs.append({"package": p["name"], "version": p["version"], "snapshot_only": snap_only, "pypi_only": pypi_only})
    n = len(pairs)
    pct = lambda a, b: round(100.0 * a / b, 2) if b else None             # noqa: E731
    agree = n - (snap_flagged - both_flagged) - (pypi_flagged - both_flagged)
    return {
        "snapshot_id": sn.manifest["snapshot_id"], "pypi_answers_fetched_utc": truth.get("fetched_utc"),
        "packages": len({p["name"] for p in pairs}), "pairs": n,
        "pairs_identical_advisory_sets": exact, "pairs_identical_pct": pct(exact, n),
        "pairs_snapshot_has_extra": snap_only_pairs, "pairs_pypi_has_extra": pypi_only_pairs, "pairs_both_differ": both_pairs,
        "pairs_pypi_flags_any": pypi_flagged, "pairs_snapshot_flags_any": snap_flagged, "pairs_both_flag_any": both_flagged,
        "flag_agreement_pairs": agree, "flag_agreement_pct": pct(agree, n),
        "advisories_matched": matched, **kinds,
        "snapshot_advisories_with_severity_pct": pct(sev_known, sev_total),
        "disagreements": diffs,
    }


async def fetch_osv(pairs: list, client: httpx.AsyncClient = None, batch: int = 500) -> dict:
    """What OSV.dev says about each (package, version): the ids of every matching record.  OSV's own matcher is the
    reference implementation for the OSV range rules the snapshot re-implements, so this is the sharper test."""
    own = client is None
    c = client or httpx.AsyncClient(headers=UA, timeout=60)
    answers = []
    try:
        for i in range(0, len(pairs), batch):
            chunk = pairs[i:i + batch]
            queries = [{"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]} for p in chunk]
            found = [set() for _ in chunk]
            pending = list(range(len(chunk)))
            tokens: dict = {}
            while pending:
                body = {"queries": [{**queries[j], **({"page_token": tokens[j]} if j in tokens else {})} for j in pending]}
                r = await c.post(f"{OSV}/querybatch", json=body)
                r.raise_for_status()
                nxt = []
                for j, res in zip(pending, r.json()["results"]):
                    found[j] |= {v["id"] for v in res.get("vulns") or []}
                    if res.get("next_page_token"):
                        tokens[j] = res["next_page_token"]
                        nxt.append(j)
                pending = nxt
            answers += [{"name": p["name"], "version": p["version"], "ids": sorted(f)} for p, f in zip(chunk, found)]
    finally:
        if own:
            await c.aclose()
    return {"source": "api.osv.dev /v1/querybatch", "fetched_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "answers": answers}


def compare_osv(sn: Snapshot, osv: dict) -> dict:
    """OSV ids are individual records (PYSEC-..., GHSA-..., MAL-...); the snapshot's advisories merge twins, so an id
    counts as known when it is a snapshot advisory's id or alias."""
    exact = n = 0
    kinds = {"snapshot_only_source_gap": 0, "snapshot_only_range_difference": 0,
             "osv_only_source_gap": 0, "osv_only_range_difference": 0}
    flag_agree = osv_flags = snap_flags = 0
    diffs = []
    for a in osv["answers"]:
        n += 1
        ours = sn.lookup(a["name"], a["version"])
        o = set(a["ids"])
        ours_ids = [{x.id, *x.aliases} for x in ours]
        s_ids = _ids(ours_ids)
        known = _ids({e["id"], *e["aliases"]} for e in sn._pkgs.get(canonicalize_name(a["name"]), ()))
        osv_only = [(i, "range_difference" if i in known else "source_gap") for i in sorted(o) if i not in s_ids]
        snap_only = [(x.id, "range_difference" if ids & _osv_known(osv, a["name"]) else "source_gap")
                     for x, ids in zip(ours, ours_ids) if not ids & o]
        for _, k in osv_only:
            kinds["osv_only_" + k] += 1
        for _, k in snap_only:
            kinds["snapshot_only_" + k] += 1
        osv_flags += bool(o)
        snap_flags += bool(ours)
        flag_agree += bool(o) == bool(ours)
        if not osv_only and not snap_only:
            exact += 1
        else:
            diffs.append({"package": a["name"], "version": a["version"], "snapshot_only": snap_only, "osv_only": osv_only})
    pct = lambda x, y: round(100.0 * x / y, 2) if y else None             # noqa: E731
    return {"snapshot_id": sn.manifest["snapshot_id"], "osv_answers_fetched_utc": osv.get("fetched_utc"), "pairs": n,
            "pairs_identical_advisory_sets": exact, "pairs_identical_pct": pct(exact, n),
            "flag_agreement_pct": pct(flag_agree, n), "pairs_osv_flags_any": osv_flags, "pairs_snapshot_flags_any": snap_flags,
            **kinds, "disagreements": diffs}


def _osv_known(osv: dict, name: str) -> set:
    cache = osv.setdefault("_known", {})
    if name not in cache:
        cache[name] = set().union(*[set(a["ids"]) for a in osv["answers"] if a["name"] == name] or [set()])
    return cache[name]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", default=str(DEFAULT_DIR))
    ap.add_argument("--truth", help="saved PyPI answers; no network")
    ap.add_argument("--osv", action="store_true", help="also ask api.osv.dev about the same versions (needs that host)")
    ap.add_argument("--osv-answers", help="saved OSV answers (json.gz); compare without network")
    ap.add_argument("--packages", type=int, default=120, help="random packages besides the fixed list")
    ap.add_argument("--seed", type=int, default=20261104)
    ap.add_argument("--out", default=str(OUT))
    a = ap.parse_args(argv)
    sn = Snapshot.load(a.snapshot)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.osv or a.osv_answers:
        default_truth = HERE / "validation" / "pypi_answers.json.gz"
        pairs_src = Path(a.truth) if a.truth else default_truth
        if not a.osv_answers and not pairs_src.exists():
            print(f"ERROR: {pairs_src} not found (the saved PyPI answers end in .json.gz; "
                  f"without --truth, validation/{default_truth.name} is used)")
            return 2
        if a.osv_answers:
            osv = json.loads(gzip.decompress(Path(a.osv_answers).read_bytes()))
        else:
            pairs = json.loads(gzip.decompress(pairs_src.read_bytes()))["pairs"]
            try:
                osv = asyncio.run(fetch_osv(pairs))
            except httpx.HTTPError as e:
                print(f"BLOCKED: api.osv.dev could not be reached from this machine: {type(e).__name__}: {e}")
                return 2
            (out / "osv_answers.json.gz").write_bytes(gzip.compress(
                (json.dumps(osv, sort_keys=True, separators=(",", ":")) + "\n").encode(), compresslevel=9, mtime=0))
        rep = compare_osv(sn, osv)
        (out / "osv_report.json").write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n")
        print(json.dumps({k: v for k, v in rep.items() if k != "disagreements"}, indent=1))
        for d in rep["disagreements"][:40]:
            print("  differs:", d)
        return 0
    if a.truth:
        if not Path(a.truth).exists():
            print(f"ERROR: {a.truth} not found (the saved PyPI answers end in .json.gz)")
            return 2
        raw = Path(a.truth).read_bytes()
        truth = json.loads(gzip.decompress(raw) if a.truth.endswith(".gz") else raw)
    else:
        truth = asyncio.run(fetch_truth(sn, a.packages, a.seed))
        (out / "pypi_answers.json.gz").write_bytes(gzip.compress(
            (json.dumps(truth, sort_keys=True, separators=(",", ":")) + "\n").encode(), compresslevel=9, mtime=0))
        print(f"asked PyPI about {len(truth['pairs'])} (package, version) pairs in {truth['packages_sampled']} packages; "
              f"{len(truth['errors'])} lookups failed")
    rep = compare(sn, truth)
    (out / "report.json").write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n")
    head = {k: v for k, v in rep.items() if k != "disagreements"}
    print(json.dumps(head, indent=1))
    for d in rep["disagreements"][:40]:
        print("  differs:", d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
