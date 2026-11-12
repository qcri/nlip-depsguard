#!/usr/bin/env python3
"""
sbom_check.py - does every decision come with a valid package identifier and a valid, stable bill of materials?

    python evaluation/sbom_check.py            replay the requests, write results/sbom.json
    python evaluation/sbom_check.py --check    replay and compare with the committed results/sbom.json; writes nothing

For each request in the evaluation sets (clean_current, old_pins, made_up, real_name_variants, malicious: 1,200 in all) the
guard vets the package with the pinned snapshot, the pinned list of popular names and the recorded registry answers, and sbom.cyclonedx() turns the verdict
into a CycloneDX bill of materials.  Checked on every one:

  structure   no dangling reference, no repeated bom-ref, every purl is its component's bom-ref (sbom.structural_problems)
  content     the document lists exactly the packages of the verdict's closure and exactly the advisories the verdict found
  stability   a second, independent run (fresh guard, nothing cached) gives the same bytes

and, when the standards' own tools are installed (pip install -r requirements-validate.txt):

  schema      the official CycloneDX JSON schemas, versions 1.7 and 1.6, strict (cyclonedx-python-lib)
  purl        every identifier is parsed by the reference Package-URL implementation (packageurl-python) and written back unchanged

Without those two packages the first three checks still run and are compared; the last two are skipped and say so.
No network, no clock: replayed registry answers only (evaluation/recordings/pypi).
"""
from __future__ import annotations

import asyncio
import copy
import json
import math
import sys
from importlib import metadata
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nlip_depsguard import sbom                                                                       # noqa: E402
from nlip_depsguard.guard import Guard, InstallRequest                                           # noqa: E402
from nlip_depsguard.lookalike import PopularNames                                                # noqa: E402
from nlip_depsguard.replay import ReplayTransport                                                # noqa: E402
from run_eval import REC, UA                                                      # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel                         # noqa: E402

SETS = ("clean_current", "old_pins", "made_up", "real_name_variants", "malicious")
OUT = HERE / "results" / "sbom.json"
WORKERS = 16


def validators():
    """The optional oracles: (schema validators by spec version, Package-URL parser, their versions)."""
    schema, parser, versions = None, None, {}
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        schema = {"1.7": JsonStrictValidator(SchemaVersion.V1_7), "1.6": JsonStrictValidator(SchemaVersion.V1_6)}
        versions["cyclonedx-python-lib"] = metadata.version("cyclonedx-python-lib")
    except ImportError:
        pass
    try:
        from packageurl import PackageURL
        parser = PackageURL
        versions["packageurl-python"] = metadata.version("packageurl-python")
    except ImportError:
        pass
    return schema, parser, versions


def reachable(comps: list) -> int:
    seen, stack = {0}, [0]
    while stack:
        for j in comps[stack.pop()]["depends_on"] or []:
            if j not in seen:
                seen.add(j)
                stack.append(j)
    return len(seen)


def nearest_rank(xs: list, q: float):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, math.ceil(q * len(xs)) - 1))] if xs else 0


async def vet_twice(case: dict, transport, snap: Snapshot, popular: PopularNames) -> tuple:
    """(verdict, bom text of the first run, bom text of an independent second run)."""
    texts, first = [], None
    for _ in range(2):
        async with httpx.AsyncClient(transport=transport, headers=UA, follow_redirects=True) as client:
            v = await Guard(SnapshotIntel(client, snap), popular=popular).vet(InstallRequest("pypi", case["name"], case["version"]))
        bom = sbom.cyclonedx(v)
        texts.append(sbom.dumps(bom) if bom is not None else None)
        first = first or v
    return first, texts[0], texts[1]


def advisory_ids(v: dict) -> set:
    return {a["id"] for a in v["root_advisories"]} | {i for t in v["transitive"] for i in t["advisories"]}


def check_one(v: dict, text: str, again: str, schema, parser) -> dict:
    """What is true of one verdict's document: counters that add up over a set."""
    bom = json.loads(text)
    root = bom["metadata"]["component"]
    listed = [root, *bom.get("components", [])]
    comps = v["components"]
    r = {"structure_ok": not sbom.structural_problems(bom), "stable": text == again,
         "advisories_match": advisory_ids(v) == {x["id"] for x in bom.get("vulnerabilities", [])},
         "bytes": len(text.encode()), "components": len(listed), "vulnerabilities": len(bom.get("vulnerabilities", []))}
    if comps and v["closure_size"] <= 200:        # the verdict's closure list is cut at 200 names
        r["closure_match"] = {f"{c['name']}=={c['version']}" for c in comps} == set(v["closure"]) \
            and {c["purl"] for c in comps} == {c["bom-ref"] for c in listed}
    else:
        r["closure_match"] = len(listed) == 1 and root["purl"] == v["request"]["purl"]
    if len(comps) > 1:
        r["multi"] = 1
        if comps[0]["depends_on"] is not None:
            r["with_edges"] = 1
            r["edges"] = sum(len(c["depends_on"]) for c in comps)
            lost = len(comps) - reachable(comps)
            r["unreachable"] = lost
            r["closures_with_unreachable"] = 1 if lost else 0
    if schema:
        for spec, validator in schema.items():
            err = validator.validate_str(sbom.dumps(sbom.cyclonedx(v, spec)))
            r[f"valid_{spec}"] = err is None
    if parser:
        for c in listed:
            r["purls"] = r.get("purls", 0) + 1
            r["purls_identical"] = r.get("purls_identical", 0) + (parser.from_string(c["purl"]).to_string() == c["purl"])
    return r


async def run(limit: int = 0) -> dict:
    snap = Snapshot.load(DEFAULT_DIR)
    popular = PopularNames.load()
    schema, parser, versions = validators()
    transport = ReplayTransport(REC)
    sem = asyncio.Semaphore(WORKERS)
    per_set: dict = {}

    async def one(name: str, case: dict):
        async with sem:
            v, text, again = await vet_twice(case, transport, snap, popular)
        if text is None:
            return name, case, {"no_bom": 1}
        return name, case, check_one(v, text, again, schema, parser)

    jobs = []
    for name in SETS:
        cases = json.loads((HERE / "sets" / f"{name}.json").read_text())["cases"]
        jobs += [one(name, c) for c in (cases[:limit] if limit else cases)]
    rows = await asyncio.gather(*jobs)
    for name in SETS:
        mine = [r for n, _, r in rows if n == name]
        if not mine:
            continue
        s = {"requests": len(mine), "no_bom": sum(r.get("no_bom", 0) for r in mine)}
        for k in ("structure_ok", "stable", "advisories_match", "closure_match", "multi", "with_edges", "edges", "unreachable",
                  "closures_with_unreachable", "components", "vulnerabilities", "purls", "purls_identical", "valid_1.7", "valid_1.6"):
            if any(k in r for r in mine):
                s[k] = sum(int(r.get(k, 0)) for r in mine)
        sizes = [r["bytes"] for r in mine if "bytes" in r]
        s["bytes_median"], s["bytes_p95"], s["bytes_max"] = nearest_rank(sizes, .5), nearest_rank(sizes, .95), max(sizes, default=0)
        per_set[name] = s
    total = {k: sum(s.get(k, 0) for s in per_set.values())
             for k in ("requests", "no_bom", "structure_ok", "stable", "advisories_match", "closure_match", "multi", "with_edges", "edges",
                       "unreachable", "closures_with_unreachable", "components", "vulnerabilities")}
    external = {"versions": versions, "schema": None, "purl_reference": None}
    if schema:
        external["schema"] = {spec: {"checked": total["requests"] - total["no_bom"], "valid": sum(s.get(f"valid_{spec}", 0) for s in per_set.values())}
                              for spec in schema}
    if parser:
        external["purl_reference"] = {"checked": sum(s.get("purls", 0) for s in per_set.values()),
                                      "identical": sum(s.get("purls_identical", 0) for s in per_set.values())}
    return {"sets": per_set, "total": total, "external": external}


def comparable(res: dict, other: dict) -> tuple:
    """Two results without what may legitimately differ: library versions, and the oracle checks when one side lacks them."""
    a, b = copy.deepcopy(res), copy.deepcopy(other)
    for x in (a, b):
        x["external"].pop("versions", None)
    if a["external"]["schema"] is None or b["external"]["schema"] is None:
        for x in (a, b):
            x["external"]["schema"] = None
            for s in x["sets"].values():
                s.pop("valid_1.7", None), s.pop("valid_1.6", None)
    if a["external"]["purl_reference"] is None or b["external"]["purl_reference"] is None:
        for x in (a, b):
            x["external"]["purl_reference"] = None
            for s in x["sets"].values():
                s.pop("purls", None), s.pop("purls_identical", None)
    return a, b


def describe(res: dict) -> str:
    t, e = res["total"], res["external"]
    lines = [f"{t['requests']} requests, {t['requests'] - t['no_bom']} documents; structure ok {t['structure_ok']}, closure and advisories match "
             f"{t['closure_match']}/{t['advisories_match']}, same bytes on a second run {t['stable']}; {t['multi']} closures of 2+ packages, "
             f"{t['with_edges']} with recorded edges ({t['edges']} edges), {t['unreachable']} packages unreachable from the root"]
    lines.append("CycloneDX schemas: " + (", ".join(f"{k} {v['valid']}/{v['checked']} valid" for k, v in e["schema"].items()) if e["schema"] else "skipped (cyclonedx-python-lib not installed)"))
    lines.append("reference Package-URL parser: " + (f"{e['purl_reference']['identical']}/{e['purl_reference']['checked']} identical" if e["purl_reference"] else "skipped (packageurl-python not installed)"))
    return "\n".join(lines)


def main(argv: list) -> int:
    limit = int(argv[argv.index("--limit") + 1]) if "--limit" in argv else 0
    res = asyncio.run(run(limit))
    print(describe(res))
    if limit:
        print("(partial run, nothing written or compared)")
        return 0
    if "--check" in argv:
        old = json.loads(OUT.read_text())
        a, b = comparable(json.loads(json.dumps(res, sort_keys=True)), old)
        same = a == b
        print("results/sbom.json: " + ("identical to the committed file" if same else
              "DIFFERS from the committed file (python evaluation/sbom_check.py rewrites it)"))
        if not same:
            for name in a["sets"]:
                if a["sets"][name] != b["sets"].get(name):
                    print("  ", name, {k: (b["sets"].get(name, {}).get(k), v) for k, v in a["sets"][name].items() if b["sets"].get(name, {}).get(k) != v})
        return 0 if same else 1
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
