"""
sbom.py - package identifiers (Package-URL, ECMA-427) and a CycloneDX (ECMA-424) bill of materials for a verdict.

Pure functions over the verdict dict that guard.Guard.vet() returns.  No network, no clock, no randomness: the same
verdict gives the same bytes, so the output can be compared, hashed and replayed.

    purl("pypi", "Requests", "2.19.0")        -> "pkg:pypi/requests@2.19.0"
    cyclonedx(verdict)                        -> a CycloneDX 1.7 BOM (dict) describing the vetted closure, the advisories
                                                 found in it and the decision, or None when the request names no package
    structural_problems(bom)                  -> consistency problems a schema cannot see (dangling references, ...)

What the BOM carries
  metadata.component   the package the agent asked for (root of the closure)
  components           every other package in the closure, each identified by its PURL (also its bom-ref)
  dependencies         who requires whom, when the backend recorded the edges (omitted when it did not: "unknown")
  vulnerabilities      one entry per advisory, with the components it affects
  metadata.properties  the decision, the reasons, the policy and the versions of the data behind it: the advisory data, and the list of
                       popular names when the look-alike rule ran ("depsguard:..."); the extras asked for, when there were any
                       (a Package-URL names the package only, so requests[socks] and requests have the same one)
No timestamp is written: the BOM is a function of the verdict, and a clock reading would make equal verdicts differ.
The caller may add one (metadata.timestamp) when it archives the document.

Ecosystems.  There are identifier types for the four ecosystems whose install commands the guard reads (pypi, npm, cargo,
golang), so that every request it reads can be named, also one it does not vet: the guard vets PyPI, and npm only with the
optional deps.dev backend.  A request it did not vet is named at the version asked for, when one was.

Names.  PyPI names are PEP 503 normalised (lowercase, runs of "-", "_" and "." become "-"), the identifier PyPI, OSV and
deps.dev use; the purl-spec only asks to lowercase and map "_" to "-", so a name with a dot (zope.interface) is written
zope-interface here.  The other type rules follow the reference implementation (packageurl-python); the tests
compare against it.  Percent-encoding follows ECMA-427 clause 5.4 (everything outside letters, digits and ".-_~" is
encoded; the colon is never encoded).
"""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Optional
from urllib.parse import quote

from packaging.utils import canonicalize_name

TOOL = {"type": "application", "name": "nlip-depsguard", "version": "0.1.0"}
SPEC_VERSIONS = ("1.7", "1.6")       # CycloneDX versions this module writes; 1.7 is ECMA-424 2nd edition, 1.6 the 1st
DEFAULT_SPEC = "1.7"
SUMMARY_MAX = 240                    # advisory summaries are cut here (with "...") to keep verdicts small

_PURL_TYPE = {"pypi": "pypi", "npm": "npm", "cargo": "cargo", "go": "golang"}


# --------------------------------------------------------------------------- Package-URL

def _pct(s: str) -> str:
    return quote(s, safe="").replace("%3A", ":")


def canonical_name(ecosystem: str, name: str) -> str:
    """The spelling used in identifiers: PEP 503 for PyPI, lowercase for npm, as published for the others."""
    eco = (ecosystem or "").lower()
    if eco == "pypi":
        return canonicalize_name(name)
    if eco == "npm":
        scope, sep, rest = name.partition("/") if name.startswith("@") else ("", "", name)
        return f"{scope}{sep}{rest.lower()}"
    return name


def purl(ecosystem: str, name: str, version: Optional[str] = None) -> Optional[str]:
    """Package-URL for a package, or None for an ecosystem without a PURL type here (or an empty name)."""
    eco = (ecosystem or "").lower()
    ptype = _PURL_TYPE.get(eco)
    if ptype is None or not name:
        return None
    name = canonical_name(eco, name)
    if eco == "npm" and name.startswith("@") and "/" in name:
        segments = name.split("/", 1)                       # "@scope/pkg": the scope is the namespace, "@" encoded as %40
    elif eco == "go":
        segments = name.split("/")                          # "github.com/org/mod": namespace "github.com/org", name "mod"
    else:
        segments = [name]
    out = f"pkg:{ptype}/" + "/".join(_pct(s) for s in segments if s)
    return out + (f"@{_pct(version)}" if version else "")


# --------------------------------------------------------------------------- CycloneDX

_SOURCES = {                                                # advisory id prefix -> (database, page for an id)
    "GHSA": ("GitHub Advisory Database", "https://github.com/advisories/{}"),
    "PYSEC": ("PyPI Advisory Database", "https://osv.dev/vulnerability/{}"),
    "MAL": ("OpenSSF Malicious Packages", "https://osv.dev/vulnerability/{}"),
    "CVE": ("National Vulnerability Database", "https://nvd.nist.gov/vuln/detail/{}"),
}
_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


def _source(advisory_id: str) -> dict:
    name, page = _SOURCES.get(advisory_id.split("-")[0].upper(), ("OSV", "https://osv.dev/vulnerability/{}"))
    return {"name": name, "url": page.format(quote(advisory_id, safe=""))}


def _compact(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def trim_summary(text: str) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= SUMMARY_MAX else text[:SUMMARY_MAX - 3].rstrip() + "..."


def _component(c: dict) -> dict:
    out = {"type": "library", "bom-ref": c["purl"], "name": c["name"], "purl": c["purl"]}
    if c.get("version"):
        out["version"] = c["version"]
    return out


def _vulnerabilities(comps: list) -> list:
    """One entry per advisory id, listing every component it matches."""
    by_id: dict = {}
    for c in comps:
        for a in c.get("advisories") or []:
            entry = by_id.setdefault(a["id"], {"adv": a, "affects": []})
            affect = {"ref": c["purl"]}
            if c.get("version"):
                affect["versions"] = [{"version": c["version"], "status": "unknown" if a.get("extrapolated") else "affected"}]
            entry["affects"].append(affect)
    out = []
    for vid in sorted(by_id):
        a, v = by_id[vid]["adv"], {"id": vid, "source": _source(vid)}
        if a.get("aliases"):
            v["references"] = [{"id": x, "source": _source(x)} for x in sorted(a["aliases"])]
        if _SEVERITY.get(a.get("severity") or ""):
            v["ratings"] = [{"severity": _SEVERITY[a["severity"]], "method": "other"}]
        if a.get("summary"):
            v["description"] = trim_summary(a["summary"])
        if a.get("fixed_in"):
            v["recommendation"] = "Use a release that contains the fix: " + ", ".join(sorted(a["fixed_in"]))
        props = []
        if a.get("malicious"):
            props.append({"name": "depsguard:malicious", "value": "true"})
        if a.get("extrapolated"):
            props.append({"name": "depsguard:extrapolated", "value": "true"})
        if props:
            v["properties"] = props
        v["affects"] = sorted(by_id[vid]["affects"], key=lambda x: x["ref"])
        out.append(v)
    return out


def cyclonedx(verdict: dict, spec_version: str = DEFAULT_SPEC) -> Optional[dict]:
    """CycloneDX BOM for one verdict, or None when the request names no package (an install form the guard cannot read)."""
    if spec_version not in SPEC_VERSIONS:
        raise ValueError(f"spec_version must be one of {SPEC_VERSIONS}")
    req = verdict.get("request") or {}
    root_purl = req.get("purl")
    if not root_purl:
        return None
    comps = verdict.get("components") or []
    if not comps:            # the guard stopped before a closure existed (unknown name, known malware, outage): the root alone,
        # at the version its purl names (the one vetted, or else the one asked for)
        comps = [{"purl": root_purl, "name": canonical_name(req.get("ecosystem", ""), req.get("name", "")),
                  "version": req.get("version_resolved") or req.get("version_requested"), "depends_on": None,
                  "advisories": verdict.get("root_advisories") or []}]
    root, rest = comps[0], sorted(comps[1:], key=lambda c: c["purl"])
    props = [{"name": "depsguard:decision", "value": verdict.get("decision", "")}]
    props += [{"name": "depsguard:reason", "value": r} for r in verdict.get("reasons") or []]
    if req.get("extras"):            # what the extras add is in the components; this says that they were asked for
        props.append({"name": "depsguard:extras", "value": ",".join(req["extras"])})
    complete = verdict.get("closure_complete")
    props.append({"name": "depsguard:closure-complete", "value": "unknown" if complete is None else str(bool(complete)).lower()})
    props.append({"name": "depsguard:intel", "value": str(verdict.get("intel", ""))})
    if verdict.get("intel_data"):
        props.append({"name": "depsguard:advisory-data", "value": _compact(verdict["intel_data"])})
    if verdict.get("lookalike_data"):
        props.append({"name": "depsguard:lookalike-data", "value": _compact(verdict["lookalike_data"])})
    if verdict.get("policy"):
        props.append({"name": "depsguard:policy", "value": _compact(verdict["policy"])})
    bom: dict = {
        "bomFormat": "CycloneDX", "specVersion": spec_version, "version": 1,
        "metadata": {"tools": {"components": [dict(TOOL)]}, "component": _component(root), "properties": props},
    }
    if rest:
        bom["components"] = [_component(c) for c in rest]
    if all(c.get("depends_on") is not None for c in comps):         # the edges are known for every node (possibly none)
        refs = [c["purl"] for c in comps]
        bom["dependencies"] = [{"ref": c["purl"], **({"dependsOn": sorted(refs[j] for j in c["depends_on"])} if c["depends_on"] else {})}
                               for c in sorted(comps, key=lambda c: c["purl"])]
    else:
        bom["metadata"]["properties"].append({"name": "depsguard:dependency-graph", "value": "not recorded"})
    vulns = _vulnerabilities(comps)
    if vulns:
        bom["vulnerabilities"] = vulns
    bom["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:nlip-depsguard:bom:" + hashlib.sha256(_compact(bom).encode()).hexdigest()))
    return bom


def dumps(bom: dict, indent: Optional[int] = None) -> str:
    """The BOM as JSON text with sorted keys: equal BOMs give equal bytes."""
    return json.dumps(bom, sort_keys=True, indent=indent, ensure_ascii=False,
                      separators=None if indent else (",", ":"))


def structural_problems(bom: dict) -> list:
    """Consistency a JSON schema cannot express: every reference points at a component, no bom-ref is used twice, each
    component's purl is its bom-ref.  An empty list means none found."""
    problems, refs = [], []
    meta = (bom.get("metadata") or {}).get("component")
    comps = ([meta] if meta else []) + list(bom.get("components") or [])
    for c in comps:
        refs.append(c.get("bom-ref"))
        if c.get("purl") != c.get("bom-ref"):
            problems.append(f"component {c.get('name')}: purl {c.get('purl')!r} is not its bom-ref {c.get('bom-ref')!r}")
    for r in sorted({r for r in refs if refs.count(r) > 1}, key=str):
        problems.append(f"bom-ref {r} is used by more than one component")
    known = set(refs)
    for d in bom.get("dependencies") or []:
        for r in [d.get("ref"), *(d.get("dependsOn") or [])]:
            if r not in known:
                problems.append(f"dependencies: {r!r} is not a component")
    if "dependencies" in bom:
        listed = {d.get("ref") for d in bom["dependencies"]}
        problems += [f"dependencies: no entry for component {r}" for r in sorted(known - listed, key=str)]
    for v in bom.get("vulnerabilities") or []:
        for a in v.get("affects") or []:
            if a.get("ref") not in known:
                problems.append(f"vulnerability {v.get('id')}: affects {a.get('ref')!r}, which is not a component")
    return problems
