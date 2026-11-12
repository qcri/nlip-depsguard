#!/usr/bin/env python3
"""
lookalikes_live.py - what does the guard say about look-alike names that are already registered?

    python evaluation/lookalikes_live.py          needs network access to pypi.org; writes results/lookalikes_live.json

The made_up set holds only names PyPI did not have.  sets/made_up_pool.json (name_pool.py) lists the generated candidates
that were registered when asked.  This vets each of them against the live registry with the guard as shipped, and records
decision, closure and reason.  A dated measurement, not part of the reproduction: names get registered, yanked and removed
over time.  There is no ground truth here (a registered look-alike can be a harmless project or a squat); the point is how
often the guard's own rules (advisories, malware feed, dependency closure, installable release) have anything to say.

Each name is vetted twice in the same run: by the guard without the look-alike rule (the "decisions" below, so the numbers stay
comparable with the runs before the rule existed) and by the guard as shipped, with the pinned list of popular names loaded
("decisions_with_rule").  The difference is what the rule adds on these names.
"""
from __future__ import annotations

import asyncio
import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from nlip_depsguard.guard import Guard, InstallRequest                    # noqa: E402
from nlip_depsguard.lookalike import PopularNames                         # noqa: E402
from run_eval import UA, kinds                             # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel  # noqa: E402


async def main() -> int:
    pool = json.loads((HERE / "sets" / "made_up_pool.json").read_text())
    names = [r for r in pool["rows"] if r["registered"]]
    snap = Snapshot.load(DEFAULT_DIR)
    popular = PopularNames.load()
    rows = []
    async with httpx.AsyncClient(timeout=30, headers=UA, follow_redirects=True) as client:
        for r in names:
            v = await Guard(SnapshotIntel(client, snap)).vet(InstallRequest("pypi", r["name"], None))
            w = await Guard(SnapshotIntel(client, snap), popular=popular).vet(InstallRequest("pypi", r["name"], None))
            rows.append({"name": r["name"], "kind": r["kind"], "base": r["base"], "decision": v["decision"], "closure_size": v["closure_size"],
                         "complete": v["closure_complete"], "kinds": kinds(v["reasons"]), "reason": (v["reasons"] or [""])[0][:200],
                         "decision_with_rule": w["decision"], "lookalike": w["lookalike"]})
    out = {"measured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "python": platform.python_version(),
           "platform": f"{platform.system()} {platform.machine()}", "snapshot_id": snap.info()["snapshot_id"], "pool_checked_utc": pool["checked_utc"],
           "popular_names_id": popular.id, "n": len(rows), "decisions": dict(Counter(r["decision"] for r in rows)),
           "decisions_with_rule": dict(Counter(r["decision_with_rule"] for r in rows)),
           "flagged_by_rule": sum(r["lookalike"] is not None for r in rows),
           "moved_by_rule": dict(Counter(f"{r['decision']} to {r['decision_with_rule']}" for r in rows if r["decision"] != r["decision_with_rule"])),
           "block_reasons": dict(Counter(k for r in rows if r["decision"] == "block" for k in r["kinds"])),
           "warn_reasons": dict(Counter(k for r in rows if r["decision"] == "warn" for k in r["kinds"])), "rows": rows}
    (HERE / "results" / "lookalikes_live.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(f"{out['n']} registered look-alikes vetted live ({out['measured_utc']}): {out['decisions']}; "
          f"blocks: {out['block_reasons']}; warns: {out['warn_reasons']}\n"
          f"with the look-alike rule: {out['decisions_with_rule']} ({out['flagged_by_rule']} flagged; moved: {out['moved_by_rule']})")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
