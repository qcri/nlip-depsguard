#!/usr/bin/env python3
"""
lookalike_index.py - how many of ALL registered PyPI names would the look-alike rule flag?

    python evaluation/lookalike_index.py          needs network access to pypi.org; writes results/lookalike_index.json

lookalike_eval.py measures the rule on lists that are in the repository.  This asks the registry itself: it downloads PyPI's list of
every project name (the Simple index, one request, about 10 MB), keeps the names that are not in the pinned list of popular names,
and asks the rule about each of them with the settings the guard ships with.  A dated measurement, not part of the reproduction:
the index changes every hour.  It records the index serial, so the count can be tied to the exact state that was asked.

What it shows: how many names a person could be warned about, out of how many exist.  What it does not show: how often an install
meets one of them (that depends on what agents install: popular packages are never flagged, and the index counts every project once
whatever its downloads), or which of them are squats.  Known malware is mostly removed from PyPI, so the pinned malware feed lists
almost none of the names that are still registered; that is why the share of flagged names the feed knows is recorded, and why it
says nothing about how many are squats.
"""
from __future__ import annotations

import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from nlip_depsguard.guard import Policy                           # noqa: E402
from nlip_depsguard.lookalike import PopularNames                 # noqa: E402
from packaging.utils import canonicalize_name      # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot         # noqa: E402

URL = "https://pypi.org/simple/"
ACCEPT = "application/vnd.pypi.simple.v1+json"
OUT = HERE / "results" / "lookalike_index.json"
SETTINGS = [(1000, 6), (1000, 5), (1000, 4), (300, 6), (3000, 6), (1000, 8)]       # (protected names, shortest protected name); the first is the default


def fetch() -> dict:
    r = httpx.get(URL, headers={"Accept": ACCEPT, "User-Agent": "nlip-depsguard-eval/0.1"}, timeout=180, follow_redirects=True)
    r.raise_for_status()
    return r.json()


def measure(index: dict, pop: PopularNames, feed: set) -> dict:
    """The measurement itself, on an index as PyPI's Simple API serves it ({"meta": {"_last-serial": ...}, "projects": [{"name": ...}]}).
    No network: main() fetches the index, and the tests give it a small one."""
    pol = Policy()
    assert SETTINGS[0] == (pol.lookalike_top, pol.lookalike_min_length), "the first setting must be the one the guard ships with"
    names = sorted({canonicalize_name(p["name"]) for p in index["projects"]})
    asked = [n for n in names if pop.rank(n) is None]
    rows = []
    for top, min_length in SETTINGS:
        hits = [(n, pop.near(n, top, min_length)) for n in asked]
        hits = [(n, h) for n, h in hits if h]
        rows.append({"protected": top, "min_length": min_length, "flagged": len(hits), "share": round(len(hits) / len(asked), 5) if asked else None,
                     "one_in": round(len(asked) / len(hits)) if hits else None, "_hits": hits})
    shipped = rows[0]["_hits"]
    return {"index_serial": index["meta"]["_last-serial"], "popular_names_id": pop.id,
            "projects_in_index": len(names), "in_popular_list": len(names) - len(asked), "asked": len(asked),
            "settings": {"protected_names": pol.lookalike_top, "shortest_protected_name": pol.lookalike_min_length},
            "flagged": rows[0]["flagged"], "share": rows[0]["share"], "one_in": rows[0]["one_in"],
            "by_kind": dict(sorted(Counter(h.kind for _n, h in shipped).items())),
            "most_imitated": [[t, c] for t, c in sorted(Counter(h.target for _n, h in shipped).items(), key=lambda x: (-x[1], x[0]))[:15]],
            "flagged_names_in_malware_feed": sum(n in feed for n, _h in shipped), "registered_names_in_malware_feed": sum(n in feed for n in asked),
            "settings_table": [{k: v for k, v in r.items() if k != "_hits"} for r in rows],
            "flagged_names": [{"name": n, "of": h.target, "rank": h.rank, "kind": h.kind} for n, h in shipped]}


def main() -> int:
    snap = Snapshot.load(DEFAULT_DIR)
    out = {"measured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "python": platform.python_version(),
           "platform": f"{platform.system()} {platform.machine()}", "snapshot_id": snap.info()["snapshot_id"],
           **measure(fetch(), PopularNames.load(), set(snap.malware_names()))}
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(f"index serial {out['index_serial']}: {out['projects_in_index']} projects, {out['in_popular_list']} in the popular list, {out['asked']} asked; "
          f"{out['flagged']} flagged ({100 * out['share']:.3f}%, one in {out['one_in']}); kinds {out['by_kind']}; "
          f"{out['flagged_names_in_malware_feed']} of the flagged are in the malware feed ({out['registered_names_in_malware_feed']} of all asked)")
    for r in out["settings_table"]:
        print(f"  protect top {r['protected']:5d}, names of {r['min_length']}+ characters: {r['flagged']:5d} flagged ({100 * r['share']:.3f}%, one in {r['one_in']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
