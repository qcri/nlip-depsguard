"""
live_check.py - exercise the deps.dev + OSV backend against the REAL services and compare it with the PyPI-only
backend.  Every real response is recorded under fixtures/live/ so that the tests (test_live_replay.py) and docs/make_examples.py
can replay it offline, and so that the canned data in test_offline.py can be checked against real data.

    python scripts/live_check.py                    # run everything, record to fixtures/live
    python scripts/live_check.py --out DIR          # record somewhere else
    python scripts/live_check.py --replay DIR       # no network: re-run from recorded responses (writes nothing)
    python scripts/live_check.py --replay DIR --update-baseline   # after an intended behaviour change: refresh replay_baseline.json

Needs only httpx and packaging (pip install httpx packaging).
Exit code 0 = ran against the real services; 2 = deps.dev and/or OSV could not be reached (the report says why).

History: the first real run (4 Nov 2026) exposed four problems, now fixed and covered by test_live_fixes.py:
  sphinx==1.8.0 was vetted as sphinx==9.1.1 by the PyPI resolver; ansible-base==2.10.0 (no dependency metadata) was
  read as "no dependencies" by the deps.dev route; removed malicious packages were blocked for the wrong reason; and OSV
  returned each flaw as a PYSEC and a GHSA record, so requests==2.19.0 showed 10 advisories for 5 flaws.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))      # the package nlip_depsguard is at the root

from nlip_depsguard.guard import DepsDevOsvIntel, Guard, InstallRequest, PkgRef, PyPIIntel
from nlip_depsguard.replay import ReplayTransport, recording_hooks      # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel      # noqa: E402

FORMAT = 2        # bump when the report layout or the set of requests changes; test_live_replay.py fails on older recordings
CASES = [  # (ecosystem, name, version or None)
    ("pypi", "requests", None), ("pypi", "requests", "2.19.0"), ("pypi", "flask-superjson-utils-pro", None),
    ("pypi", "awscli", "1.16.0"), ("pypi", "boto3", "1.9.0"), ("pypi", "docker-compose", "1.23.2"),
    ("pypi", "moto", "1.3.7"), ("pypi", "sphinx", "1.8.0"), ("pypi", "tox", "3.0.0"),
    ("pypi", "celery", "4.2.0"), ("pypi", "ansible-base", "2.10.0"), ("pypi", "Ruamel_YAML", None),
    # npm goes through deps.dev + OSV only; event-stream 3.3.6 is the 2018 incident: critical advisory on the root,
    # and its dependency flatmap-stream 0.1.1 is a malicious package.
    ("npm", "lodash", "4.17.15"), ("npm", "express", "4.16.0"), ("npm", "event-stream", "3.3.6"),
    ("npm", "left-pad", None), ("npm", "expresss-superjson-guardian-xl", None),
]
# Known-malicious releases and the advisory id OSV is expected to return.  PyPI ones: OpenSSF malicious-packages
# (MAL-* ids), pinned copy of that dataset; they are removed from PyPI, so only a malware feed can flag them.
# npm one: GitHub advisory for the malicious flatmap-stream release.
MALICIOUS = [("pypi", "tristanelbg", "0.1.4", "MAL-2024-6168"), ("pypi", "htps1", "0.2.3", "MAL-2024-5207"),
             ("pypi", "dial-xl", "0.0.1", "MAL-2025-3741"), ("pypi", "discorder", "2.8", "MAL-2024-5077"),
             ("npm", "flatmap-stream", "0.1.1", "GHSA-9x64-5r7x-2q53")]
UA = {"User-Agent": "nlip-depsguard/0.2 (live_check)"}


def client(args, sub: str) -> httpx.AsyncClient:
    if args.replay:
        return httpx.AsyncClient(transport=ReplayTransport(Path(args.replay) / sub), headers=UA, follow_redirects=True)
    return httpx.AsyncClient(headers=UA, follow_redirects=True, timeout=30,
                             event_hooks=recording_hooks(Path(args.out) / sub, slim=True))     # what the guard reads, nothing more


async def vet(g: Guard, eco: str, name: str, ver):
    t = time.perf_counter()
    v = await g.vet(InstallRequest(eco, name, ver))
    return v, round((time.perf_counter() - t) * 1000)


def closure_map(v: dict, eco: str) -> dict:
    """{package: version} from the labels of a verdict's closure ('name==ver' for PyPI, 'name@ver' otherwise)."""
    out = {}
    for label in v["closure"]:
        n, ver = label.rsplit("==", 1) if "==" in label else label.rsplit("@", 1)
        out[canonicalize_name(n) if eco == "pypi" else n] = ver
    return out


def same_version(a: str, b: str) -> bool:
    try:                                  # deps.dev pads PyPI versions ("3.13" -> "3.13.0"): compare as PEP 440
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


async def collect(args) -> dict:
    rows, unreachable, mal = [], [], []
    snap = Snapshot.load(DEFAULT_DIR)
    async with client(args, "pypi") as c_py, client(args, "depsdev_osv") as c_dd:
        py = Guard(PyPIIntel(c_py))
        sg = Guard(SnapshotIntel(c_py, snap))                           # pinned advisory snapshot + registry metadata
        dd = Guard(DepsDevOsvIntel(c_dd, registry=PyPIIntel(c_py)))      # the registry cross-check goes to fixtures/.../pypi
        for eco, name, ver in CASES:
            b, tb = await vet(dd, eco, name, ver)
            a, ta = await vet(py, eco, name, ver) if eco == "pypi" else (None, None)
            s, ts = await vet(sg, eco, name, ver) if eco == "pypi" else (None, None)
            if b["reasons"] and b["reasons"][0].startswith("intel backend unavailable"):
                unreachable.append(b["reasons"][0])
            row = {"case": f"{name}=={ver}" if ver else name, "eco": eco,
                   "pypi": a["decision"] if a else None, "pypi_ms": ta, "pypi_closure": a["closure_size"] if a else None,
                   "pypi_complete": a["closure_complete"] if a else None,
                   "snap": s["decision"] if s else None, "snap_ms": ts, "snap_closure": s["closure_size"] if s else None,
                   "snap_complete": s["closure_complete"] if s else None,
                   "snap_reasons": [r[:200] for r in s["reasons"][:3]] if s else None,
                   "dd": b["decision"], "dd_ms": tb, "dd_closure": b["closure_size"], "dd_complete": b["closure_complete"],
                   "dd_version": b["request"]["version_resolved"],
                   "closure_only_in_pypi": [], "closure_only_in_dd": [], "version_diffs": [],
                   "root_adv_pypi": sorted(x["id"] for x in a["root_advisories"]) if a else None,
                   "root_adv_dd": sorted(x["id"] for x in b["root_advisories"]),
                   "dd_severities": sorted({x["severity"] or "none" for x in b["root_advisories"]}),
                   "dd_reasons": [r[:200] for r in b["reasons"][:3]], "dd_notes": [n[:200] for n in b["notes"][:3]]}
            if a is not None:
                A, B = closure_map(a, eco), closure_map(b, eco)
                row["closure_only_in_pypi"] = sorted(set(A) - set(B))[:8]
                row["closure_only_in_dd"] = sorted(set(B) - set(A))[:8]
                row["version_diffs"] = [{"package": n, "pypi": A[n], "dd": B[n]}
                                        for n in sorted(set(A) & set(B)) if not same_version(A[n], B[n])][:8]
            rows.append(row)
        for eco, name, ver, mid in MALICIOUS:
            label = f"{name}=={ver}" if eco == "pypi" else f"{name}@{ver}"
            try:
                got = await DepsDevOsvIntel(c_dd, verify_deps=False).advisories([PkgRef(eco, name, ver)])
                ids = [x.id for x in next(iter(got.values()))]
                v, _ = await vet(dd, eco, name, ver)
                mal.append({"package": label, "eco": eco, "expected": mid, "osv_ids": ids, "found": mid in ids,
                            "guard_decision": v["decision"], "guard_reason": (v["reasons"] or [""])[0][:200]})
            except Exception as e:                                          # noqa: BLE001
                mal.append({"package": label, "eco": eco, "expected": mid, "error": f"{type(e).__name__}: {e}"[:200]})
    return {"format": FORMAT, "mode": "replay" if args.replay else "live", "snapshot_id": snap.manifest["snapshot_id"],
            "unreachable": sorted(set(unreachable)), "cases": rows, "malicious": mal}


def _fingerprint(report: dict) -> dict:
    """The report without timings and mode: what a faithful replay must reproduce exactly."""
    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not k.endswith("_ms") and k != "mode"}
        if isinstance(o, list):
            return [strip(x) for x in o]
        return o
    return strip(report)


def differences(recorded: dict, replayed: dict) -> list:
    a, b = _fingerprint(recorded), _fingerprint(replayed)
    out = []
    if a.get("snapshot_id") != b.get("snapshot_id"):
        out.append(f"snapshot: recorded {a.get('snapshot_id')!r} != replayed {b.get('snapshot_id')!r}")
    for ra, rb in zip(a["cases"], b["cases"]):
        for k in sorted(set(ra) | set(rb)):                 # a field that appears or disappears is a difference too
            if ra.get(k) != rb.get(k):
                out.append(f"{ra['case']}: {k}: recorded {ra.get(k)!r} != replayed {rb.get(k)!r}")
    for ra, rb in zip(a["malicious"], b["malicious"]):
        for k in sorted(set(ra) | set(rb)):
            if ra.get(k) != rb.get(k):
                out.append(f"{ra['package']}: {k}: recorded {ra.get(k)!r} != replayed {rb.get(k)!r}")
    if len(a["cases"]) != len(b["cases"]) or len(a["malicious"]) != len(b["malicious"]):
        out.append("different number of cases")
    return out


def print_table(report: dict) -> None:
    """pypi = PyPI only; snap = pinned advisory snapshot + registry; dd = deps.dev + OSV (* = closure flagged incomplete)."""
    dash = lambda x: "-" if x is None else str(x)                                   # noqa: E731
    print(f"{'case':<34}{'pypi':<7}{'snap':<7}{'dd':<8}{'pkgs py/dd':<12}{'ms py/snap/dd':<22}notes")
    for r in report["cases"]:
        notes = (f"only pypi: {r['closure_only_in_pypi']} " if r["closure_only_in_pypi"] else "") + \
                (f"only dd: {r['closure_only_in_dd']} " if r["closure_only_in_dd"] else "") + \
                (f"version diffs: {len(r['version_diffs'])}" if r["version_diffs"] else "")
        print(f"{r['case']:<34}{dash(r['pypi']):<7}{dash(r['snap']):<7}{r['dd'] + ('*' if r['dd_complete'] is False else ''):<8}"
              f"{dash(r['pypi_closure']) + '/' + str(r['dd_closure']):<12}"
              f"{'/'.join(dash(x) for x in (r['pypi_ms'], r['snap_ms'], r['dd_ms'])):<22}{notes.strip()}")
    both = [r for r in report["cases"] if r["pypi"] is not None]
    agree = [r for r in both if r["pypi"] == r["snap"] == r["dd"]]
    print(f"\nall three routes agree on {len(agree)} of {len(both)} PyPI cases (snapshot {report['snapshot_id']})")
    print("\nknown-malicious releases:")
    for m in report["malicious"]:
        print("  ", m)


async def main(args) -> int:
    report = await collect(args)
    print_table(report)
    if args.replay:
        base = Path(args.replay) / "replay_baseline.json"      # golden file: what the current code makes of the recordings
        live = Path(args.replay) / "live_check_report.json"    # verbatim output of the live run that made them
        if args.update_baseline:
            base.write_text(json.dumps(_fingerprint(report), indent=1, sort_keys=True) + "\n")
            print(f"\nbaseline written: {base}")
            return 0
        for label, path in (("baseline", base), ("live report", live)):
            if path.exists():
                recorded = json.loads(path.read_text())
                if recorded.get("format") != FORMAT:
                    print(f"\n{label} has format {recorded.get('format')}, this script writes {FORMAT}: run it live again to re-record")
                    continue
                diff = differences(recorded, report)
                print(f"\nreplay reproduces the {label} exactly" if not diff else f"\nreplay differs from the {label}:\n  " + "\n  ".join(diff))
                break
        return 0
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "live_check_report.json").write_text(json.dumps(report, indent=2))
    if report["unreachable"]:
        print("\nBLOCKED: deps.dev and/or OSV could not be reached from this machine:\n  " + report["unreachable"][0])
        return 2
    print(f"\nreport and raw responses: {out}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="fixtures/live", help="where to record raw responses (live mode)")
    ap.add_argument("--replay", help="re-run from responses recorded in this directory (no network; writes nothing unless --update-baseline)")
    ap.add_argument("--update-baseline", action="store_true",
                    help="with --replay: store what the current code makes of the recordings as replay_baseline.json (review the diff first)")
    sys.exit(asyncio.run(main(ap.parse_args())))
