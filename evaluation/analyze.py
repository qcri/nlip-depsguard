#!/usr/bin/env python3
"""
analyze.py - turn results/cases.jsonl.gz (written by run_eval.py) into the evaluation tables.

    python evaluation/analyze.py            writes results/summary.json and results/summary.md, prints the tables
    python evaluation/analyze.py --check    writes nothing; exits 1 if the committed summary is not what the committed rows give

Everything here is computed from the recorded decisions and the uv oracle; nothing is fetched.  Timings are the only
part that differs between machines (decisions never do); they are labelled with the machine that produced them.  The other
scripts write their own files (install_forms.json, outage.json, sbom.json, lookalike.json, and the dated live measurements
live_latency.json, lookalike_index.json and lookalikes_live.json in results/; made_up_pool.json in sets/); when they exist,
their numbers are folded into the same summary.  walk_speed.json is not.
"""
from __future__ import annotations

import gzip
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from packaging.version import InvalidVersion, Version

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
ALERT = ("warn", "block")
RANK = {"allow": 0, "warn": 1, "block": 2}
BACKED = {"root-advisory", "transitive-critical", "transitive-advisories", "malicious", "feed-malicious"}
UNCERTAIN = {"incomplete", "extrapolated"}
FORM_LABEL = {
    "pip": "pip, pip3, python -m pip, pip by a path or in quotes, pip download and wheel: flags, extras, pins, several packages",
    "tools": "other Python installers: uv, uvx, poetry, pipx, pdm, pipenv, rye, easy_install",
    "wrapped": "inside a longer shell line or text: sudo, &&, ;, bash -c, python -c, a line split in PowerShell or cmd",
    "code": "inside notebooks and code: !pip, %pip, os.system, subprocess, pip.main, spawn",
    "other": "other ecosystems: npm, pnpm, yarn, bun, npx, cargo, go, conda, mamba, pixi",
    "uninspectable": ("installs that cannot be inspected (requirements, lock and project files, paths, URLs, git, other indexes, "
                      "packages chosen when the command runs, updates): must be flagged"),
    "silent": "commands that are not installs: must stay silent",
}
ROUTE_LABEL = {"guard": "guard", "pypi_adv": "PyPI-advisories", "root_only": "root-only", "existence": "exists-only", "oracle": "guard on uv closure"}


def load_rows(path=RES / "cases.jsonl.gz") -> list:
    with gzip.open(path, "rt") as f:
        return [json.loads(line) for line in f]


def wilson(k: int, n: int, z: float = 1.96) -> tuple:
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def pct(k: int, n: int) -> str:
    if n == 0:
        return "-"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.1f}% ({k}/{n}; 95% CI {100 * lo:.1f}-{100 * hi:.1f})"


def quantile(xs: list, q: float) -> float:
    xs = sorted(xs)
    if not xs:
        return float("nan")
    i = min(len(xs) - 1, max(0, math.ceil(q * len(xs)) - 1))
    return xs[i]


def ver(s: str):
    try:
        return Version(s)
    except InvalidVersion:
        return s


def closure_dict(labels: list) -> dict:
    out = {}
    for lab in labels:
        n, v = lab.rsplit("==", 1)
        out[n] = v
    return out


def by(rows: list) -> dict:
    idx: dict = defaultdict(dict)
    for r in rows:
        idx[(r["set"], r["route"])][r["id"]] = r
    return idx


def dist(rs) -> Counter:
    return Counter(r["decision"] for r in rs)


def analyze(rows: list, oracle_path=HERE / "sets" / "oracle_uv.json", meta_path=RES / "meta.json") -> dict:
    idx = by(rows)
    out: dict = {"meta": json.loads(meta_path.read_text()) if meta_path.exists() else {}}

    # 1. threats: names that should be refused ------------------------------------------------------------------------
    threats = {}
    for s in ("made_up", "malicious", "malicious_simulated"):
        entry = {"n": len(idx[(s, "guard")]), "routes": {}}
        for route in ("guard", "pypi_adv", "existence"):
            rs = list(idx[(s, route)].values())
            entry["routes"][route] = {"decisions": dict(dist(rs)), "block": sum(r["decision"] == "block" for r in rs)}
        g = list(idx[(s, "guard")].values())
        entry["guard_reasons"] = dict(Counter(k for r in g for k in r["kinds"]))
        if s.startswith("malicious"):
            for label, pinned in (("pinned", True), ("whole_package", False)):
                sub = [r for r in g if ("==" in r["id"]) == pinned]
                entry[label] = {"n": len(sub), "guard_block": sum(r["decision"] == "block" for r in sub)}
        threats[s] = entry
    v = list(idx[("real_name_variants", "guard")].values())
    threats["real_name_variants"] = {"n": len(v), "guard": dict(dist(v)), "wrongly_not_found": sum("not-found" in r["kinds"] for r in v)}
    pool = HERE / "sets" / "made_up_pool.json"                      # from name_pool.py: how many candidates were already registered
    if pool.exists():
        d = json.loads(pool.read_text())
        threats["name_pool"] = {k: d[k] for k in ("checked_utc", "total", "by_kind")}
        look = RES / "lookalikes_live.json"                         # from lookalikes_live.py: a dated live measurement
        if look.exists():
            d = json.loads(look.read_text())
            threats["name_pool"]["live"] = {k: d[k] for k in ("measured_utc", "n", "decisions", "block_reasons", "warn_reasons")}
    out["threats"] = threats

    # 2. alerts on installs that should mostly go through -------------------------------------------------------------
    alerts = {}
    for s in ("clean_current", "old_pins"):
        g = idx[(s, "guard")]
        entry = {"n": len(g), "routes": {}}
        for route in ("guard", "pypi_adv", "root_only", "existence"):
            entry["routes"][route] = dict(dist(idx[(s, route)].values()))
        al = [r for r in g.values() if r["decision"] in ALERT]
        backed = [r for r in al if set(r["kinds"]) & BACKED]
        entry.update(alerts=len(al), alerts_advisory_backed=len(backed), alerts_uncertainty_only=len(al) - len(backed),
                     reasons=dict(Counter(k for r in g.values() for k in r["kinds"])),
                     blocked_by=dict(Counter(("root-advisory" if "root-advisory" in r["kinds"] else
                                              "transitive-critical" if "transitive-critical" in r["kinds"] else
                                              "malicious" if r["kinds"] and set(r["kinds"]) & {"malicious", "feed-malicious"} else "other")
                                             for r in g.values() if r["decision"] == "block")))
        ro, py = idx[(s, "root_only")], idx[(s, "pypi_adv")]
        entry["escalated_by_closure"] = sum(RANK[g[i]["decision"]] > RANK[ro[i]["decision"]] for i in g if i in ro)
        entry["differs_from_pypi_advisories"] = sum(g[i]["decision"] != py[i]["decision"] for i in g if i in py)
        alerts[s] = entry
    out["alerts"] = alerts

    # 3. closures against the independent resolver ---------------------------------------------------------------------
    fid = {}
    oracle = json.loads(oracle_path.read_text())["cases"] if oracle_path.exists() else {}
    for s in ("clean_current", "old_pins"):
        g, o = idx[(s, "guard")], idx[(s, "oracle")]
        ok = [i for i in g if i in o]
        entry = {"cases": len(g), "oracle_failed": sum(1 for i in g if oracle.get(i, {}).get("status") == "failed"),
                 "compared": len(ok), "exact": 0, "same_names_other_versions": 0, "guard_missing": 0, "guard_extra": 0,
                 "mismatch_flagged_incomplete": 0, "jaccard": [], "decision_same": 0, "guard_weaker": 0, "guard_stronger": 0,
                 "weaker_cases": [], "missing_examples": []}
        for i in ok:
            a, b = closure_dict(g[i]["closure"]), closure_dict(o[i]["closure"])
            if g[i]["decision"] == "block" and not a:
                continue
            same_names = set(a) == set(b)
            exact = same_names and all(ver(a[n]) == ver(b[n]) for n in a)
            entry["exact"] += exact
            entry["same_names_other_versions"] += same_names and not exact
            miss, extra = sorted(set(b) - set(a)), sorted(set(a) - set(b))
            entry["guard_missing"] += bool(miss)
            entry["guard_extra"] += bool(extra)
            if not exact:
                entry["mismatch_flagged_incomplete"] += g[i]["complete"] is False
            sa = {(n, str(ver(v_))) for n, v_ in a.items()}
            sb = {(n, str(ver(v_))) for n, v_ in b.items()}
            entry["jaccard"].append(len(sa & sb) / len(sa | sb) if sa | sb else 1.0)
            da, db = g[i]["decision"], o[i]["decision"]
            entry["decision_same"] += da == db
            entry["guard_weaker"] += RANK[da] < RANK[db]
            entry["guard_stronger"] += RANK[da] > RANK[db]
            if RANK[da] < RANK[db]:
                entry["weaker_cases"].append({"id": i, "guard": da, "oracle": db, "missing": miss[:5], "guard_complete": g[i]["complete"]})
            if miss and len(entry["missing_examples"]) < 8:
                entry["missing_examples"].append({"id": i, "missing": miss[:5], "extra": extra[:5], "guard_complete": g[i]["complete"]})
        j = entry.pop("jaccard")
        entry["mean_jaccard"] = round(statistics.mean(j), 4) if j else None
        entry["compared"] = sum(1 for i in ok if not (g[i]["decision"] == "block" and not closure_dict(g[i]["closure"])))
        fid[s] = entry
    out["closure_fidelity"] = fid

    # 4. time and registry calls ---------------------------------------------------------------------------------------
    lat = {}
    for s in ("clean_current", "old_pins", "made_up", "malicious", "real_name_variants"):
        rs = list(idx[(s, "guard")].values())
        cold, warm, calls = [r["ms"] for r in rs], [r["warm_ms"] for r in rs if "warm_ms" in r], [r["calls"] for r in rs]
        lat[s] = {"n": len(rs), "cold_ms": {"median": round(statistics.median(cold), 1), "p95": round(quantile(cold, .95), 1), "max": round(max(cold), 1)},
                  "warm_ms": {"median": round(statistics.median(warm), 3), "p95": round(quantile(warm, .95), 3), "max": round(max(warm), 3)},
                  "registry_calls": {"median": statistics.median(calls), "p95": quantile(calls, .95), "max": max(calls)},
                  "warm_cache_hits": sum(r.get("warm_cache") in ("hit",) for r in rs)}
    buckets = [("1", 1, 1), ("2-5", 2, 5), ("6-15", 6, 15), ("16+", 16, 10**6)]
    both = list(idx[("clean_current", "guard")].values()) + list(idx[("old_pins", "guard")].values())
    lat["by_closure_size"] = {}
    for label, lo, hi in buckets:
        rs = [r for r in both if lo <= r["n"] <= hi]
        if rs:
            lat["by_closure_size"][label] = {"n": len(rs), "median_ms": round(statistics.median(r["ms"] for r in rs), 1),
                                              "p95_ms": round(quantile([r["ms"] for r in rs], .95), 1),
                                              "median_registry_calls": statistics.median(r["calls"] for r in rs)}
    out["latency"] = lat

    live = RES / "live_latency.json"                                 # from live_latency.py: a dated measurement, kept as it was
    if live.exists():
        out["live_latency"] = json.loads(live.read_text())

    # 5. install commands as an agent writes them (results/install_forms.json, from install_forms.py) --------------------
    forms = RES / "install_forms.json"
    if forms.exists():
        f = json.loads(forms.read_text())
        out["install_forms"] = {k: f[k] for k in ("total", "outcomes", "by_group", "silent_bypass", "added_after_review") if k in f}

    # 6. registry outage (results/outage.json, from outage.py) -------------------------------------------------------------
    outage = RES / "outage.json"
    if outage.exists():
        out["outage"] = json.loads(outage.read_text())

    # 7. package identifiers and bill of materials (results/sbom.json, from sbom_check.py) -----------------------------------
    bom = RES / "sbom.json"
    if bom.exists():
        out["sbom"] = json.loads(bom.read_text())

    # 8. names one slip from a popular name (results/lookalike.json, from lookalike_eval.py; the dated live counts from
    #    lookalike_index.py and lookalikes_live.py are copied as they were measured) -------------------------------------------
    look = RES / "lookalike.json"
    if look.exists():
        d = json.loads(look.read_text())
        entry = {k: d[k] for k in ("popular_names_id", "popular_names_count", "settings", "malware_names", "legitimate_names", "odds", "sets",
                                   "settings_table", "shorter_names")}
        entry["name_pool"] = d["name_pool"]["by_kind"]
        index = RES / "lookalike_index.json"
        if index.exists():
            i = json.loads(index.read_text())
            entry["index"] = {k: i[k] for k in ("measured_utc", "index_serial", "projects_in_index", "in_popular_list", "asked", "flagged", "share", "one_in",
                                                "by_kind", "most_imitated", "flagged_names_in_malware_feed", "registered_names_in_malware_feed", "settings_table")}
        live = RES / "lookalikes_live.json"
        if live.exists():
            i = json.loads(live.read_text())
            entry["pool_live"] = {k: i[k] for k in ("measured_utc", "n", "decisions", "decisions_with_rule", "flagged_by_rule", "moved_by_rule") if k in i}
        out["lookalike"] = entry
    return out


def render(a: dict) -> str:
    m, T, A, F, L = a["meta"], a["threats"], a["alerts"], a["closure_fidelity"], a["latency"]
    snap = m.get("snapshot", {})
    o = []
    o.append("# Evaluation summary\n")
    o.append(f"Advisory snapshot `{snap.get('snapshot_id', '?')}` (as of {snap.get('as_of', '?')}); registry answers recorded "
             f"{m.get('recorded_exchanges', '?')}; {m.get('rows', '?')} decisions. Decisions are the same on every machine; "
             f"timings are from {m.get('platform', '?')}, Python {m.get('python', '?')}.\n")
    o.append("## 1. Names that must be refused\n")
    o.append("| set | n | guard blocks | PyPI-advisories blocks | exists-only blocks |\n|---|---|---|---|---|")
    labels = {"made_up": "invented or mistyped names (not on PyPI)", "malicious": "known-malicious releases, registry as it is now",
              "malicious_simulated": "known-malicious releases, registry still lists them"}
    for s in ("made_up", "malicious", "malicious_simulated"):
        t = T[s]
        o.append(f"| {labels[s]} | {t['n']} | {pct(t['routes']['guard']['block'], t['n'])} | {pct(t['routes']['pypi_adv']['block'], t['n'])} | "
                 f"{pct(t['routes']['existence']['block'], t['n'])} |")
    r = T["real_name_variants"]
    o.append(f"\nOther spellings of real names (case, `_`, `.`): {r['n']} vetted, {r['wrongly_not_found']} wrongly called unknown.\n")
    o.append(f"Why the guard blocked the invented names: {T['made_up']['guard_reasons']}.\n")
    if "name_pool" in T:
        P, t = T["name_pool"], T["name_pool"]["total"]
        c, y = P["by_kind"]["composed"], P["by_kind"]["typo"]
        text = (f"These names are the ones PyPI did not have. The generator produced {t['candidates']} candidates (asked on {P['checked_utc'][:10]}); "
                f"{t['registered']} ({100 * t['registered'] / t['candidates']:.1f}%) were already registered: {c['registered']} of {c['candidates']} composed names "
                f"and {y['registered']} of {y['candidates']} one-keystroke slips. A registered look-alike passes an existence check. The guard then "
                f"decides it by advisories, the malware feed, the dependency closure and the look-alike rule of section 8, which only warns. "
                f"{t['free_but_in_malware_feed']} of the unregistered candidates are removed packages that the malware feed lists.")
        if "live" in P:
            L_, d_ = P["live"], P["live"]["decisions"]
            text += (f" Vetted against the live registry on {L_['measured_utc'][:10]} with the look-alike rule off (results/lookalikes_live.json, "
                     f"not part of the reproduction; section 8 gives the decisions with the rule on): "
                     f"{d_.get('allow', 0)} of the {L_['n']} registered look-alikes allowed, {d_.get('warn', 0)} warned, {d_.get('block', 0)} blocked "
                     f"(block reasons {L_['block_reasons']}; warn reasons {L_['warn_reasons']}).")
        o.append(text + "\n")
    o.append("## 2. Installs that should mostly go through\n")
    o.append("| set | n | route | allow | warn | block |\n|---|---|---|---|---|---|")
    for s, lab in (("clean_current", "newest release of popular projects"), ("old_pins", "old pins of popular projects")):
        for route in ("guard", "pypi_adv", "root_only", "existence"):
            d = A[s]["routes"][route]
            o.append(f"| {lab} | {A[s]['n']} | {ROUTE_LABEL[route]} | {d.get('allow', 0)} | {d.get('warn', 0)} | {d.get('block', 0)} |")
    for s in ("clean_current", "old_pins"):
        x = A[s]
        o.append(f"\n`{s}`: {x['alerts']} {'alert' if x['alerts'] == 1 else 'alerts'} of {x['n']}; {x['alerts_advisory_backed']} rest on a known advisory, "
                 f"{x['alerts_uncertainty_only']} only on an incomplete closure or an extrapolated range. Blocks by cause: {x['blocked_by']}. "
                 f"The closure check makes {x['escalated_by_closure']} {'decision' if x['escalated_by_closure'] == 1 else 'decisions'} stronger than root-only. "
                 f"Reasons seen: {x['reasons']}.")
    o.append("\n## 3. Dependency closures against uv\n")
    o.append("uv is run on Python 3.12, x86_64 Linux, wheels only; \"uv failed\" are pins it cannot resolve that way (no usable wheel), which are not compared. "
             "\"Decision same / weaker / stronger\" compares the guard with the same rules applied to uv's closure.\n")
    o.append("| set | cases | uv failed | compared | identical | not identical | of those, guard says incomplete | guard lacks a package | guard has an extra | mean Jaccard | decision same | guard weaker | guard stronger |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for s in ("clean_current", "old_pins"):
        f = F[s]
        o.append(f"| {s} | {f['cases']} | {f['oracle_failed']} | {f['compared']} | {f['exact']} | {f['compared'] - f['exact']} | {f['mismatch_flagged_incomplete']} | "
                 f"{f['guard_missing']} | {f['guard_extra']} | {f['mean_jaccard']} | {f['decision_same']} | {f['guard_weaker']} | {f['guard_stronger']} |")
    quiet = sum(F[s]["compared"] - F[s]["exact"] - F[s]["mismatch_flagged_incomplete"] for s in F)
    o.append(f"\nClosures that differ from uv's without the guard saying so (a quiet error): {quiet}.")
    for s in ("clean_current", "old_pins"):
        if F[s]["weaker_cases"]:
            o.append(f"\nGuard weaker than the same rules on uv's closure in `{s}`: {F[s]['weaker_cases']}")
    o.append("\n## 4. Time\n")
    o.append("| set | n | cold median ms | cold p95 ms | cold max ms | warm median ms | registry calls median / p95 / max |\n|---|---|---|---|---|---|---|")
    for s in ("clean_current", "old_pins", "made_up", "malicious", "real_name_variants"):
        t = L[s]
        o.append(f"| {s} | {t['n']} | {t['cold_ms']['median']} | {t['cold_ms']['p95']} | {t['cold_ms']['max']} | {t['warm_ms']['median']} | "
                 f"{t['registry_calls']['median']} / {t['registry_calls']['p95']} / {t['registry_calls']['max']} |")
    o.append("\nCold = a fresh guard with no cache, registry answers replayed from disk (decision time without network). By closure size: " +
             "; ".join(f"{k}: n={v['n']}, median {v['median_ms']} ms, p95 {v['p95_ms']} ms, {v['median_registry_calls']} calls" for k, v in L["by_closure_size"].items()))
    if "live_latency" in a:
        V = a["live_latency"]
        o.append("\n### Against the live registry\n")
        o.append(f"Measured {V['measured_utc']} from: {V['label']} ({V['platform']}, Python {V['python']}, httpx {V['httpx']}). A dated measurement that is not "
                 f"part of the reproduction: the network and the registry's load change it. {V['cases']} decisions ({V['sample']}), one at a time, each with a fresh guard "
                 f"and no cache, one connection pool kept open. {V['same_as_replay']['same']} of {V['cases']} decisions equal the replayed ones; "
                 f"{V['unavailable']} had the registry unavailable.\n")
        o.append("| set | n | cold median ms | cold p95 ms | cold max ms | warm median ms | registry calls median / max |\n|---|---|---|---|---|---|---|")
        for s_, v in V["by_set"].items():
            c, w, k = v["cold_ms"], v["warm_ms"], v["registry_calls"]
            o.append(f"| {s_} | {c['n']} | {c['median']} | {c['p95']} | {c['max']} | {w['median']} | {k['median']} / {k['max']} |")
        o.append("\nBy closure size (clean_current and old_pins): " +
                 "; ".join(f"{k}: n={v['n']}, median {v['median']} ms, p95 {v['p95']} ms, max {v['max']} ms"
                           for k in ("1", "2-5", "6-15", "16+") for v in [V["by_closure_size"].get(k)] if v))
    if "install_forms" in a:
        I = a["install_forms"]
        exact = I["outcomes"].get("exact", 0)
        o.append("\n## 5. Install commands as an agent writes them\n")
        o.append(f"{I['total']} command forms ({I.get('added_after_review', 0)} of them added after the review of 10 November 2026). \"Exact\" = the same "
                 "packages were picked out, each with the same pinned version or range, extras and pre-release setting, and the same installs "
                 "were flagged as not inspectable, each with the same kind (remote or local), as a careful reviewer would want. "
                 f"{exact} of {I['total']} are exact; outcomes: {I['outcomes']}. "
                 f"Installs that went by with no request and no flag: {len(I['silent_bypass'])}. "
                 "The table was extended and the reader fixed until it was all exact, so it is a regression suite for the forms we thought of, "
                 "not an estimate for forms we did not.\n")
        o.append("| kind of command | forms | exact |\n|---|---|---|")
        for g in FORM_LABEL:
            c = I["by_group"].get(g)
            if c:
                o.append(f"| {FORM_LABEL[g]} | {sum(c.values())} | {c.get('exact', 0)} |")
    if "outage" in a:
        U = a["outage"]
        o.append("\n## 6. When the registry cannot be reached\n")
        o.append(f"{U['cases']} decisions ({', '.join(U['sets'])}). A fixed share of the registry requests is dropped (the same requests on every run, seed {U['seed']}). "
                 "\"Unavailable\" = the guard said so (a block when fail-closed, a warning when that one setting is off). \"Other change\" = the decision changed without that "
                 "statement (it should not happen). \"Weaker\" = weaker than in the undisturbed run, which a security control must never allow. "
                 "Known-malicious names come from the local snapshot, so they stay blocked with no registry at all.\n")
        o.append("| policy | requests dropped | unchanged | unavailable | other change | weaker | known-malicious blocked |\n|---|---|---|---|---|---|---|")
        for r in U["runs"]:
            o.append(f"| {r['policy']} | {r['drop_rate']:.0%} | {r['unchanged']} | {r['unavailable']} | {r['other_stronger'] + r['other_weaker']} | "
                     f"{r['more_permissive']} | {r['feed_blocked']}/{r['feed_cases']} |")
    if "sbom" in a:
        S, X = a["sbom"], a["sbom"]["external"]
        t = S["total"]
        o.append("\n## 7. Package identifiers and bill of materials\n")
        o.append(f"Every verdict names the package by its Package-URL (ECMA-427) and carries the dependency tree the guard resolved; `sbom.py` turns a verdict into a "
                 f"CycloneDX (ECMA-424) bill of materials. Each of the {t['requests']} requests of sections 1 to 2 was vetted twice (a fresh guard each time) and its "
                 "document checked: \"structure\" = no dangling reference, no repeated bom-ref; \"content\" = it lists exactly the verdict's closure and exactly the "
                 "advisories the verdict found; \"stable\" = the second run gives the same bytes. The document carries no clock reading, so equal verdicts give equal bytes. "
                 "Edges are the requirements the resolver followed; \"unreachable\" counts closure members that no longer have a path from the root.\n")
        o.append("| set | requests | structure ok | content matches | stable | closures of 2+ packages | with edges | unreachable | size median / p95 / max (bytes) |\n|---|---|---|---|---|---|---|---|---|")
        for name, s in S["sets"].items():
            o.append(f"| {name} | {s['requests']} | {s['structure_ok']} | {min(s['closure_match'], s['advisories_match'])} | {s['stable']} | {s.get('multi', 0)} | "
                     f"{s.get('with_edges', 0)} | {s.get('unreachable', 0)} | {s['bytes_median']} / {s['bytes_p95']} / {s['bytes_max']} |")
        if X["schema"] or X["purl_reference"]:
            checks = []
            if X["schema"]:
                lib = X["versions"].get("cyclonedx-python-lib", "?")
                checks.append("official CycloneDX JSON schema, strict (cyclonedx-python-lib " + lib + "): " +
                              ", ".join(f"version {k}: {v['valid']} of {v['checked']} valid" for k, v in X["schema"].items()))
            if X["purl_reference"]:
                checks.append(f"reference Package-URL parser (packageurl-python {X['versions'].get('packageurl-python', '?')}): "
                              f"{X['purl_reference']['identical']} of {X['purl_reference']['checked']} identifiers parse and are written back unchanged")
            o.append("\nIndependent validators: " + "; ".join(checks) + ".")
        else:
            o.append("\nThe independent validators (official CycloneDX schemas, reference Package-URL parser) were not installed where these results were written.")
    if "lookalike" in a:
        K = a["lookalike"]
        mw, lg, od, st = K["malware_names"], K["legitimate_names"], K["odds"], K["settings"]
        o.append("\n## 8. Names one slip from a popular name\n")
        o.append(f"A name that is registered passes an existence check. The guard warns (never blocks) when a name is one slip from one of the "
                 f"{st['protected_names']} most downloaded PyPI projects with at least {st['shortest_protected_name']} characters (one letter more, fewer or different, two side by side "
                 f"swapped, or only the hyphens differ) and is not itself among the {K['popular_names_count']:,} most downloaded projects (list `{K['popular_names_id']}`). "
                 "Everything in this section except the two dated live measurements is worked out offline from files in the repository "
                 "(`lookalike_eval.py`, reproduced by `reproduce.py`).\n")
        o.append("| names asked about | asked | flagged |\n|---|---|---|")
        o.append(f"| names the pinned malware feed lists (not in the popular list) | {mw['n']} | {pct(mw['k'], mw['n'])} |")
        o.append(f"| legitimate projects the list does not know (ranks {lg['list_stops_at_rank'] + 1} to {K['popular_names_count']}, with the list cut at rank {lg['list_stops_at_rank']}) | "
                 f"{lg['n']} | {pct(lg['k'], lg['n'])} |")
        o.append(f"\nWith the list cut at the same place for both, a name from the malware feed is flagged {od['ratio']} times as often as a legitimate project. "
                 f"The {mw['k']} flagged feed names differ from the popular name by {mw['by_kind']}; most imitated: " +
                 ", ".join(f"{t} ({c})" for t, c in mw["most_imitated"]) + ". The feed already blocks these names; the figure says what share of known malicious names is of a kind the "
                 "rule can see at all. It is a share of names a feed has listed, so it describes malicious packages that someone noticed; the other "
                 f"{100 - 100 * mw['share']:.0f}% are not one slip from a protected name.\n")
        o.append("| protected names | shortest name | list cut at rank | feed names flagged | legitimate flagged |\n|---|---|---|---|---|")
        for g in K["settings_table"]:
            tag = " (shipped)" if g["default"] else ""
            o.append(f"| top {g['protected']}{tag} | {g['min_length']} | {g['list_stops_at_rank']} | {pct(g['malware']['k'], g['malware']['n'])} | {pct(g['legitimate']['k'], g['legitimate']['n'])} |")
        o.append("\nWhat a step down in the shortest protected name adds (flags among the same feed names and the same legitimate projects): " +
                 "; ".join(f"{x['from_min_length']} to {x['to_min_length']} characters: {x['added_malware_names']} feed names and {x['added_legitimate_names']} legitimate "
                           f"(ratio {x['malware_to_legitimate']})" for x in K["shorter_names"]) +
                 ". Below 6 characters the added flags tell squats from legitimate projects hardly better than chance, which is why the shipped rule stops at 6.\n")
        o.append("| set | names | in the popular list | flagged |\n|---|---|---|---|")
        for name, v in K["sets"].items():
            o.append(f"| {name} | {v['names']} | {v['established']} | {v['flagged']} |")
        t, c = K["name_pool"]["typo"], K["name_pool"]["composed"]
        o.append(f"\nName pool (849 generated candidates, `sets/made_up_pool.json`): the rule flags {t['flagged']} of the {t['candidates']} one-keystroke slips and {c['flagged']} of the "
                 f"{c['candidates']} composed names (`requests-client`: not a slip of anything). Of the {t['registered']} slips that PyPI had registered, {t['registered_flagged']} are flagged; "
                 "the others were not flagged: " + "; ".join(f"{n} because {why}" for why, n in t["registered_not_flagged_because"].items()) + ".")
        if "pool_live" in K:
            P = K["pool_live"]
            o.append(f"\nVetted live on {P['measured_utc'][:10]} (`lookalikes_live.py`, not part of the reproduction), the {P['n']} registered look-alikes of the pool: without the rule "
                     f"{P['decisions']}, with it {P['decisions_with_rule']} ({P['flagged_by_rule']} flagged; decisions moved: {P['moved_by_rule']}).")
        if "index" in K:
            X = K["index"]
            o.append(f"\nAgainst PyPI's whole list of project names (index serial {X['index_serial']}, {X['measured_utc'][:10]}, `lookalike_index.py`, not part of the reproduction): "
                     f"{X['projects_in_index']:,} projects, {X['in_popular_list']:,} of them in the popular list, {X['asked']:,} asked, {X['flagged']:,} flagged "
                     f"({100 * X['share']:.2f}%, one in {X['one_in']}); {X['flagged_names_in_malware_feed']} of the flagged names are in the malware feed "
                     f"({X['registered_names_in_malware_feed']} of all {X['asked']:,}, because malware is mostly removed). By kind: {X['by_kind']}.")
    return "\n".join(o) + "\n"


def main(argv: list) -> int:
    rows = load_rows()
    a = analyze(rows)
    md = render(a)
    if "--check" in argv:
        same = (json.loads(json.dumps(a, sort_keys=True)) == json.loads((RES / "summary.json").read_text())
                and md == (RES / "summary.md").read_text())
        print("results/summary.json and summary.md: " + ("identical to what the committed rows give" if same else
              "DIFFER from what the committed rows give (python evaluation/analyze.py rewrites them)"))
        return 0 if same else 1
    (RES / "summary.json").write_text(json.dumps(a, indent=1, sort_keys=True) + "\n")
    (RES / "summary.md").write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
