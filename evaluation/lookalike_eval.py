#!/usr/bin/env python3
"""
lookalike_eval.py - what does the look-alike rule flag, and what does it cost in false alarms?

    python evaluation/lookalike_eval.py            work it out and write results/lookalike.json (no network, nothing else written)
    python evaluation/lookalike_eval.py --check    work it out and compare with the committed file; writes nothing

The rule (lookalike.py) warns about a name that is one slip from the name of a much more popular PyPI project while being a project
that few people download.  It never blocks.  Everything below is worked out from files in the repository (the pinned list of popular
names, the pinned advisory snapshot, the committed test sets), so the result is the same on every machine.  Five measurements:

  1. malware names     the PyPI names the pinned malware feed lists.  How many look like a top-1,000 name?  The feed already blocks these
                       names; the figure says what share of known malicious names are of the kind the rule can see at all, which is
                       the share that a new malicious name of the same kind, not yet in any feed, could be caught as
  2. legitimate names  the rule on projects that are not squats.  The list's own ranks 10,001 to 15,000 are held out: the list is
                       treated as if it stopped at rank 10,000, and the rule is asked about the next 5,000 most downloaded projects.
                       Every project in the real list is established and never flagged, so this is a leave-out estimate of how
                       often a legitimate project just outside the list would be flagged.  (The whole PyPI name list: lookalike_index.py, live.)
  3. odds              how much more often the malware names are flagged than the legitimate ones
  4. test sets         what the rule says about the names of the committed evaluation sets and of the name pool
  5. settings          how the two shares above move with the rule's settings (how many names are protected, how short a name may be,
                       how long the established list is)

Not measured here: whether a flagged name is a squat.  There is no ground truth for a name that is registered and not in a feed;
that is why the rule only warns.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from analyze import wilson                         # noqa: E402
from nlip_depsguard.guard import Policy                           # noqa: E402
from nlip_depsguard.lookalike import PopularNames                 # noqa: E402
from packaging.utils import canonicalize_name      # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot         # noqa: E402

OUT = HERE / "results" / "lookalike.json"
SETS = HERE / "sets"
KEPT = 10000                                       # the held-out measurement pretends the established list stops at this rank
GRID = [                                           # (protected names, shortest protected name, established list) for the settings table
    (300, 6, KEPT), (1000, 6, KEPT), (3000, 6, KEPT),
    (1000, 4, KEPT), (1000, 5, KEPT), (1000, 7, KEPT), (1000, 8, KEPT),
    (1000, 6, 1000), (1000, 6, 5000),
]
EXAMPLES = 12


def share(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "share": round(k / n, 5) if n else None, "ci95": [round(lo, 5), round(hi, 5)]}


def ask(pop: PopularNames, names: list, top: int, min_length: int) -> list:
    """(name, Near) for every name the rule flags; names that are in the list itself are not asked."""
    out = []
    for n in names:
        hit = pop.near(n, top, min_length)
        if hit:
            out.append((n, hit))
    return out


def row(name: str, hit) -> dict:
    return {"name": name, "of": hit.target, "rank": hit.rank, "kind": hit.kind}


def summary(hits: list) -> dict:
    ordered = sorted(hits, key=lambda x: (x[1].rank, x[0]))
    return {"by_kind": dict(sorted(Counter(h.kind for _n, h in hits).items())),
            "most_imitated": [[t, c] for t, c in sorted(Counter(h.target for _n, h in hits).items(), key=lambda x: (-x[1], x[0]))[:10]],
            "examples": [row(n, h) for n, h in ordered[:EXAMPLES]]}


def names_of(set_name: str) -> list:
    cases = json.loads((SETS / f"{set_name}.json").read_text())["cases"]
    return sorted({canonicalize_name(c["name"]) for c in cases})


def measure() -> dict:
    full = PopularNames.load()
    pol = Policy()
    top, minlen = pol.lookalike_top, pol.lookalike_min_length
    snap = Snapshot.load(DEFAULT_DIR)
    feed = sorted(n for n in snap.malware_names())

    # 1. malware names ------------------------------------------------------------------------------------------------------
    established = [n for n in feed if full.rank(n)]
    asked = [n for n in feed if not full.rank(n)]
    hits = ask(full, asked, top, minlen)
    malware = {"names_in_feed": len(feed), "established": len(established), **share(len(hits), len(asked)), **summary(hits)}

    # 2. legitimate names the list does not know ----------------------------------------------------------------------------
    left_in = PopularNames(full.names[:KEPT])
    held_out = full.names[KEPT:]
    legit_hits = ask(left_in, held_out, top, minlen)
    legit = {"list_stops_at_rank": KEPT, **share(len(legit_hits), len(held_out)), **summary(legit_hits),
             "flagged": [row(n, h) for n, h in sorted(legit_hits, key=lambda x: x[0])]}
    malware_for_odds = [n for n in feed if not left_in.rank(n)]
    m_hits = ask(left_in, malware_for_odds, top, minlen)
    # 3. odds: the same list for both, so the two shares are comparable
    odds = {"list_stops_at_rank": KEPT, "malware": share(len(m_hits), len(malware_for_odds)), "legitimate": share(len(legit_hits), len(held_out))}
    odds["ratio"] = round((len(m_hits) / len(malware_for_odds)) / (len(legit_hits) / len(held_out)), 1)

    # 4. the committed test sets and the name pool --------------------------------------------------------------------------
    sets = {}
    for s in ("clean_current", "old_pins", "real_name_variants", "malicious", "made_up"):
        ns = names_of(s)
        est = [n for n in ns if full.rank(n)]
        h = ask(full, [n for n in ns if not full.rank(n)], top, minlen)
        sets[s] = {"names": len(ns), "established": len(est), "flagged": len(h), "kinds": dict(sorted(Counter(x.kind for _n, x in h).items()))}
    pool = json.loads((SETS / "made_up_pool.json").read_text())
    pool_rows = {}
    for kind in ("composed", "typo"):
        rs = [r for r in pool["rows"] if r["kind"] == kind]
        reg = [r["name"] for r in rs if r["registered"]]
        free = [r["name"] for r in rs if not r["registered"]]
        pool_rows[kind] = {"candidates": len(rs), "flagged": len(ask(full, [canonicalize_name(n) for n in [r["name"] for r in rs]], top, minlen)),
                           "registered": len(reg), "registered_flagged": len(ask(full, [canonicalize_name(n) for n in reg], top, minlen)),
                           "free": len(free), "free_flagged": len(ask(full, [canonicalize_name(n) for n in free], top, minlen))}
    registered_flagged = sorted((r["name"], ask(full, [canonicalize_name(r["name"])], top, minlen)) for r in pool["rows"] if r["registered"])
    registered_flagged = [row(canonicalize_name(n), h[0][1]) for n, h in registered_flagged if h]
    # why a registered one-keystroke slip was not flagged: the name it slips is shorter than the rule protects, is outside the top
    # `top`, or the slip is itself an established project; anything else would be a gap in the rule
    why = Counter()
    for r in pool["rows"]:
        n, base = canonicalize_name(r["name"]), canonicalize_name(r["base"])
        if r["kind"] != "typo" or not r["registered"] or full.near(n, top, minlen):
            continue
        why["the name it slips has fewer than %d characters" % minlen if len(base) < minlen else
            "the name it slips is not among the top %d" % top if (full.rank(base) or 10 ** 9) > top else
            "the slip is itself an established project" if full.rank(n) else "other"] += 1
    pool_rows["typo"]["registered_not_flagged_because"] = dict(sorted(why.items()))

    # 5. settings -----------------------------------------------------------------------------------------------------------
    grid = []
    for t, m, kept in GRID:
        pop = PopularNames(full.names[:kept])
        ho = full.names[kept:]
        mal = [n for n in feed if not pop.rank(n)]
        lh, mh = len(ask(pop, ho, t, m)), len(ask(pop, mal, t, m))
        grid.append({"protected": t, "min_length": m, "list_stops_at_rank": kept, "legitimate": share(lh, len(ho)), "malware": share(mh, len(mal)),
                     "default": (t, m) == (top, minlen) and kept == KEPT})
    # what each step down in the shortest protected name adds: new flags among malware names and among legitimate ones
    steps = []
    by_len = {g["min_length"]: g for g in grid if g["protected"] == top and g["list_stops_at_rank"] == KEPT}
    for longer, shorter in ((8, 7), (7, 6), (6, 5), (5, 4)):
        a, b = by_len[longer], by_len[shorter]
        am, al = b["malware"]["k"] - a["malware"]["k"], b["legitimate"]["k"] - a["legitimate"]["k"]
        steps.append({"from_min_length": longer, "to_min_length": shorter, "added_malware_names": am, "added_legitimate_names": al,
                      "malware_to_legitimate": round((am / b["malware"]["n"]) / (al / b["legitimate"]["n"]), 1) if al else None})
    return {"what": "the look-alike rule on the pinned list of popular names: what it flags among known squats, what it flags among legitimate projects, "
                    "and how that moves with its settings (no network; see evaluation/lookalike_eval.py)",
            "popular_names_id": full.id, "popular_names_count": len(full.names), "snapshot_id": snap.info()["snapshot_id"],
            "settings": {"protected_names": top, "shortest_protected_name": minlen, "warn_only": True},
            "malware_names": malware, "legitimate_names": legit, "odds": odds, "sets": sets,
            "name_pool": {"by_kind": pool_rows, "registered_and_flagged": registered_flagged}, "settings_table": grid,
            "shorter_names": steps}


def render(r: dict) -> str:
    m, L, o = r["malware_names"], r["legitimate_names"], r["odds"]
    lines = [f"list {r['popular_names_id']} ({r['popular_names_count']} names), snapshot {r['snapshot_id']}, "
             f"protecting the top {r['settings']['protected_names']} names of {r['settings']['shortest_protected_name']}+ characters",
             f"malware-feed names: {m['k']} of {m['n']} flagged ({100 * m['share']:.2f}%; {m['names_in_feed']} in the feed, {m['established']} of them established); kinds {m['by_kind']}",
             f"legitimate (ranks {L['list_stops_at_rank'] + 1} to {r['popular_names_count']}, list stopped at {L['list_stops_at_rank']}): "
             f"{L['k']} of {L['n']} flagged ({100 * L['share']:.2f}%)",
             f"odds: malware names are flagged {o['ratio']}x as often as legitimate ones"]
    p = r["name_pool"]["by_kind"]
    lines.append(f"name pool: registered one-keystroke slips flagged {p['typo']['registered_flagged']} of {p['typo']['registered']}; "
                 f"registered composed names flagged {p['composed']['registered_flagged']} of {p['composed']['registered']}")
    return "\n".join(lines)


def main(argv: list) -> int:
    new = measure()
    text = json.dumps(new, indent=1, sort_keys=True) + "\n"
    if "--check" in argv:
        if not OUT.exists():
            print(f"{OUT.relative_to(ROOT)} is missing: python evaluation/lookalike_eval.py")
            return 1
        old = json.loads(OUT.read_text())
        same = old == json.loads(text)
        print(render(new))
        print("the look-alike measurements come out as committed" if same else
              "DIFFERENT from the committed results/lookalike.json: " + ", ".join(k for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)))
        return 0 if same else 1
    OUT.write_text(text)
    print(render(new))
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
