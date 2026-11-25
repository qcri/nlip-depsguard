#!/usr/bin/env python3
"""
name_pool.py - how many of the names an assistant might plausibly invent are still free on PyPI?

    python evaluation/name_pool.py        asks PyPI about every candidate the made_up set was drawn from and writes
                                          sets/made_up_pool.json (needs network; the committed file is the record)

The made_up set holds only names PyPI answered 404 for, so an existence check blocks all of them by construction.  This file
records the other side: of the candidates the generator produced (a popular project plus a topic and a suffix, and
one-keystroke slips of popular names), how many were already registered on the day, and how many of those the pinned
malware feed lists.  A registered name passes an existence check.  The guard then decides it by advisories, the malware feed,
the dependency closure and the look-alike rule (nlip_depsguard/lookalike.py), which only warns.  The names come from fixed rules, not from a language model, so the shares describe the
generator and are not an estimate of what a model hallucinates.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import build_sets                                  # noqa: E402
from packaging.utils import canonicalize_name      # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot         # noqa: E402


def main() -> int:
    cand = build_sets.candidate_names()
    snap = Snapshot.load(DEFAULT_DIR)

    def status(item):
        with build_sets.client() as c:
            return build_sets.fetch(c, f"https://pypi.org/simple/{canonicalize_name(item[0])}/", build_sets.SIMPLE)[0]

    codes = build_sets.pmap(status, cand)
    rows = [{"name": n, "kind": k, "base": b, "registered": code == 200, "in_malware_feed": bool(snap.malware_any(canonicalize_name(n)))}
            for (n, k, b), code in zip(cand, codes)]
    by_kind = {}
    for kind in ("composed", "typo"):
        rs = [r for r in rows if r["kind"] == kind]
        by_kind[kind] = {"candidates": len(rs), "registered": sum(r["registered"] for r in rs),
                         "free": sum(not r["registered"] for r in rs),
                         "registered_and_in_malware_feed": sum(r["registered"] and r["in_malware_feed"] for r in rs),
                         "free_but_in_malware_feed": sum((not r["registered"]) and r["in_malware_feed"] for r in rs)}
    total = {k: sum(v[k] for v in by_kind.values()) for k in by_kind["composed"]}
    build_sets.write(build_sets.SETS / "made_up_pool.json", {
        "set": "made_up_pool", "format": 1, "checked_utc": build_sets.now(), "seed": build_sets.SEED, "snapshot_id": snap.info()["snapshot_id"],
        "what": "every candidate the made_up generator produced, whether PyPI had it registered when asked, and whether the pinned malware feed lists the name",
        "total": total, "by_kind": by_kind, "rows": rows})
    print(f"{total['candidates']} candidates: {total['registered']} registered on PyPI, {total['free']} free "
          f"({total['registered_and_in_malware_feed']} registered names are in the malware feed, {total['free_but_in_malware_feed']} free names are)")
    for kind, v in by_kind.items():
        print(f"  {kind:9s}{v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
