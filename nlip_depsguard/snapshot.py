"""
snapshot.py - a pinned, redistributable advisory snapshot for the NLIP dependency guard (PyPI first), and the backend
that decides from it.

Why: the guard's decision should depend only on the request, local state and policy.  Live advisory services change
from minute to minute, can be unreachable, and make results impossible to reproduce.  The snapshot freezes the
advisory knowledge at three pinned GitHub commits; when the guard asks "is this version known to be vulnerable or
malicious?" it reads nothing but this file.  (Package metadata - which versions exist and what they depend on - still
comes from the registry, exactly as pip would read it; evaluations replay that from recordings.)

    python -m nlip_depsguard.snapshot reproduce             # fetch the pinned commits, rebuild, compare the hash (one command)
    python -m nlip_depsguard.snapshot fetch --dest DIR      # sparse, shallow checkouts of the pinned commits only
    python -m nlip_depsguard.snapshot build --pypa DIR --ghsa DIR --mal DIR [--out snapshot_data]
    python -m nlip_depsguard.snapshot verify | info | query PACKAGE [VERSION]

Sources (OSV format; see snapshot_data/ATTRIBUTION.md for licences):
    pypa  github.com/pypa/advisory-database      vulns/                        PYSEC records
    ghsa  github.com/github/advisory-database    advisories/github-reviewed/   GHSA records (reviewed only)
    mal   github.com/ossf/malicious-packages     osv/malicious/pypi/           MAL records (malicious packages)

Building needs PyYAML (the PyPA records are YAML); using the snapshot needs only the standard library plus
`packaging`.  Output is byte-for-byte deterministic: the manifest's data_sha256 is the hash of the uncompressed data.
"""
from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Optional

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .guard import Advisory, InstallRequest, PyPIIntel, is_malicious, severity_of

SCHEMA = 1
HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE.parent / "snapshot_data"
DATA_FILE = "pypi.json.gz"
SOURCES = {
    "pypa": {"repo": "https://github.com/pypa/advisory-database", "path": "vulns", "license": "CC-BY-4.0",
             "name": "PyPA Advisory Database (PYSEC records)"},
    "ghsa": {"repo": "https://github.com/github/advisory-database", "path": "advisories/github-reviewed",
             "license": "CC-BY-4.0", "name": "GitHub Advisory Database, reviewed advisories (GHSA records)"},
    "mal": {"repo": "https://github.com/ossf/malicious-packages", "path": "osv/malicious/pypi",
            "license": "Apache-2.0", "name": "OpenSSF Malicious Packages (MAL records)"},
}
SEV_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_ID_PREF = {"PYSEC": 0, "GHSA": 1, "MAL": 2}        # which id leads when several records describe one vulnerability


class SnapshotError(Exception):
    """The snapshot is missing, truncated or does not match its manifest."""


# --------------------------------------------------------------------------- version matching (OSV semantics, PEP 440)

@lru_cache(maxsize=1 << 16)
def _pv(s: str) -> Optional[Version]:
    try:
        return Version(s)
    except InvalidVersion:
        return None


_ZERO = Version("0")


def _is_zero(val: str) -> bool:
    v = _pv(val.strip())
    return v is not None and v == _ZERO


def _range_hit(v: Version, events: list) -> Optional[bool]:
    """Evaluate one OSV ECOSYSTEM range for version v: sort the events, switch 'affected' on at each introduced <= v and
    off at each fixed <= v or last_affected < v.  None when an event version is not valid PEP 440."""
    parsed = []
    for kind, val in events:
        if kind == "introduced" and _is_zero(val):
            parsed.append((_ZERO, kind, True))         # "from the very beginning", also for dev/pre-releases below 0
            continue
        pv = _pv(val)
        if pv is None:
            return None
        parsed.append((pv, kind, False))
    parsed.sort(key=lambda t: t[0])                    # stable: ties keep the record's order
    hit = False
    for pv, kind, floor in parsed:
        if kind == "introduced":
            if floor or v >= pv:
                hit = True
        elif kind == "fixed":
            if v >= pv:
                hit = False
        elif kind == "last_affected":
            if v > pv:
                hit = False
    return hit


_DATE_AND_TAG = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[-_.]?([A-Za-z0-9]+))?")
_RELEASE_AND_TAG = re.compile(r"(\d+(?:\.\d+)*)[-_.+]?([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")


@lru_cache(maxsize=1 << 12)
def _readable(val: str) -> str:
    """A range bound that is not PEP 440, as the PEP 440 version it stands for; the bound itself when there is none.
    Three forms occur in the advisory databases:
      a backslash left from a CPE name    "0.2.0-alpha\\.33" is 0.2.0a33
      a date                              "2024-09-25" is 20240925, as projects that number releases by date write it
      a release with a tag of its own     "4.1.0-NA", "2.6.0-cu124", "0.7.11p3", "7.2.0-12.1": the tag is read as a local
                                          version label (4.1.0+na), which sorts just after the release and before the next
                                          one, so as a last_affected or fixed bound it counts the release itself as affected
    A tag after a date is read the same way ("2018-04-22b" is 20180422+b)."""
    if _pv(val) is not None:
        return val
    plain = val.replace("\\", "")
    if _pv(plain) is not None:
        return plain
    m = _DATE_AND_TAG.fullmatch(plain)
    if m:
        release, tag = m.group(1) + m.group(2) + m.group(3), m.group(4)
    else:
        m = _RELEASE_AND_TAG.fullmatch(plain)
        release, tag = (m.group(1), m.group(2)) if m else ("", "")
    guess = release + (f"+{tag}" if tag else "")
    return guess if release and _pv(guess) is not None else val


def _as_date(v: Version) -> Optional[Version]:
    """A release numbered by its date, as the YYYYMMDD number a date bound is read as (_readable): 20240918 itself, and 2024.9.18
    as 20240918.  None for any other release (3.2.5, 2030.1, 99.0): a date bound says nothing about those."""
    rel = v.release
    if len(rel) == 1 and 19000101 <= rel[0] <= 29991231:
        return v
    if len(rel) == 3 and 1900 <= rel[0] <= 2999 and 1 <= rel[1] <= 12 and 1 <= rel[2] <= 31:
        return Version(f"{rel[0]:04d}{rel[1]:02d}{rel[2]:02d}")
    return None


def _hit(v: Version, events: list) -> bool:
    """_range_hit, with a bound that is not PEP 440 read as _readable reads it; a range whose bound cannot be read even so
    matches nothing.  A range with a date for a bound ("2024-09-25") is read only against a release numbered by its date
    (_as_date): against any other, as against dokuwiki 1.3.3 under a record about the PHP wiki of that name, it matches
    nothing, as before bounds were read at all.  Only lookups read bounds this way: building the snapshot keeps _range_hit as
    it is (_covered), so the data, and the snapshot id that is its hash, stay the same."""
    hit = _range_hit(v, events)
    if hit is None:
        if any(_pv(val) is None and _DATE_AND_TAG.fullmatch(val.replace("\\", "")) for _, val in events):
            v = _as_date(v)
            if v is None:
                return False
        hit = _range_hit(v, [[kind, _readable(val)] for kind, val in events])
    return bool(hit)


def match_state(version: str, ranges: list, versions: list, horizon: Optional[str] = None) -> Optional[bool]:
    """None: not affected.  False: affected, confirmed (named in the record's list, or inside a range at or below the
    newest version the record itself lists).  True: affected only by extrapolation - a range reaches a release newer
    than anything the record lists, so the record may simply never have been updated (e.g. an open-ended 2017
    advisory read against today's release).  A candidate version that is not valid PEP 440 matches by exact string.
    A range bound that is not PEP 440 is read as _readable says."""
    v = _pv(version)
    if v is None:
        return False if version in versions else None
    for s in versions:
        if s == version or _pv(s) == v:
            return False
    if any(_hit(v, ev) for ev in ranges):
        h = _pv(horizon) if horizon else None
        return bool(h is not None and v > h)
    return None


def version_affected(version: str, ranges: list, versions: list) -> bool:
    return match_state(version, ranges, versions) is not None


def _first_fixed_after(version: str, ranges: list) -> Optional[str]:
    v = _pv(version)
    if v is None:
        return None
    best = None
    for ev in ranges:
        for kind, val in ev:
            pv = _pv(_readable(val)) if kind == "fixed" else None       # the bound as the advisory writes it is what is shown
            if pv is not None and pv > v and (best is None or pv < best[0]):
                best = (pv, val)
    return best[1] if best else None


def _all_versions(ranges: list) -> bool:
    """A range that starts at the beginning and never ends: every release is affected."""
    return any(len(ev) == 1 and ev[0][0] == "introduced" and _is_zero(ev[0][1]) for ev in ranges)


# --------------------------------------------------------------------------- building

def _yaml_load(text: str):
    try:
        import yaml
    except ImportError as e:                                                        # pragma: no cover
        raise SystemExit("building the snapshot needs PyYAML for the PyPA records (build time only): "
                         "pip install pyyaml") from e
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


def _records(root: Path, stats: collections.Counter):
    for p in sorted(root.rglob("*")):
        if p.suffix not in (".json", ".yaml", ".yml") or not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "PyPI" not in text:                                                      # cheap pre-filter
            continue
        try:
            rec = json.loads(text) if p.suffix == ".json" else _yaml_load(text)
        except Exception:                                                           # noqa: BLE001
            stats["unparsable_files"] += 1
            continue
        if isinstance(rec, dict) and rec.get("id"):
            yield rec


def _severity(rec: dict):
    label = severity_of(rec)
    if label is None:
        return None, "none"
    return label, ("label" if (rec.get("database_specific") or {}).get("severity") else "cvss3")


def _covered(s: str, ranges: list) -> bool:
    v = _pv(s)
    return v is not None and any(_range_hit(v, ev) for ev in ranges)


def _entries(rec: dict, stats: collections.Counter) -> list:
    """One normalized entry per PyPI package named in an OSV record.  Withdrawn records yield nothing."""
    if rec.get("withdrawn"):
        stats["withdrawn_skipped"] += 1
        return []
    rid = str(rec["id"])
    per: dict = {}
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") != "PyPI" or not pkg.get("name"):
            continue
        slot = per.setdefault(canonicalize_name(str(pkg["name"])), {"ranges": [], "versions": []})
        for rg in a.get("ranges") or []:
            if str(rg.get("type", "")).upper() in ("ECOSYSTEM", "SEMVER"):
                ev = [[k, str(val)] for e in rg.get("events") or [] for k, val in e.items()
                      if k in ("introduced", "fixed", "last_affected")]
                if ev:
                    slot["ranges"].append(ev)
        slot["versions"] += [str(v) for v in a.get("versions") or []]
    if not per:
        return []
    summary = (rec.get("summary") or (rec.get("details") or "").strip().split("\n")[0] or "").strip()[:160]
    sev, sev_src = _severity(rec)
    kind = "malware" if is_malicious(rid, summary) else "vuln"
    aliases = sorted({str(x) for x in rec.get("aliases") or []} - {rid})
    out = []
    for key, slot in sorted(per.items()):
        ranges, listed = slot["ranges"], sorted(set(slot["versions"]))
        horizon = None
        if kind == "vuln" and listed:                       # the newest release this record itself knew about
            known = [(v, x) for x in listed if (v := _pv(x)) is not None]
            horizon = max(known)[1] if known else None
        for ev in ranges:
            if any(_pv(val) is None and not (k == "introduced" and _is_zero(val)) for k, val in ev):
                stats["ranges_with_unparseable_versions"] += 1
        extra = [s for s in listed if not _covered(s, ranges)]       # keep only what the ranges do not already say
        if not ranges and not extra:
            stats["entries_without_ranges_or_versions"] += 1
            continue
        out.append({"pkg": key, "id": rid, "aliases": aliases, "kind": kind, "summary": summary, "severity": sev,
                    "severity_source": sev_src, "ranges": ranges, "versions": extra, "horizon": horizon,
                    "all_versions": _all_versions(ranges)})
    return out


def _join_severity(entries: list) -> int:
    """Fill a missing severity from another record of the same vulnerability (shared id or alias), e.g. a PYSEC record
    that carries no score borrows the label of its GHSA twin.  Deterministic: entries are visited in sorted order."""
    parent: dict = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in entries:
        for a in e["aliases"]:
            parent[find(e["id"])] = find(a)
    best: dict = {}
    for e in entries:
        if e["severity"]:
            r = find(e["id"])
            if r not in best or SEV_RANK[e["severity"]] > SEV_RANK[best[r][0]]:
                best[r] = (e["severity"], e["id"])
    filled = 0
    for e in entries:
        if not e["severity"] and find(e["id"]) in best:
            e["severity"], src = best[find(e["id"])]
            e["severity_source"] = "alias:" + src
            filled += 1
    return filled


def _git(*args, cwd=None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _commit_info(repo: Path) -> dict:
    try:
        return {"commit": _git("rev-parse", "HEAD", cwd=repo), "commit_date": _git("log", "-1", "--format=%cI", cwd=repo)}
    except (subprocess.CalledProcessError, FileNotFoundError):
        return {"commit": "unknown", "commit_date": ""}


def _utc(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if iso else ""


def build(pypa, ghsa, mal, out, commits: Optional[dict] = None) -> dict:
    """Read the three source checkouts and write manifest.json, pypi.json.gz and ATTRIBUTION.md into `out`."""
    stats: collections.Counter = collections.Counter()
    roots = {"pypa": Path(pypa), "ghsa": Path(ghsa), "mal": Path(mal)}
    entries: list = []
    sources: dict = {}
    for key, root in roots.items():
        base = root / SOURCES[key]["path"]
        if not base.is_dir():
            raise SystemExit(f"{key}: expected directory {base} (is {root} a checkout of {SOURCES[key]['repo']}?)")
        info = (commits or {}).get(key) or _commit_info(root)
        read = used = 0
        for rec in _records(base, stats):
            es = _entries(rec, stats)
            read += 1
            used += len(es)
            entries += es
        sources[key] = {**{k: SOURCES[key][k] for k in ("repo", "path", "license")}, **info,
                        "records_read": read, "entries_used": used}
    entries.sort(key=lambda e: (e["pkg"], e["id"]))
    filled = _join_severity(entries)
    packages: dict = {}
    for e in entries:
        packages.setdefault(e["pkg"], []).append({k: v for k, v in e.items() if k != "pkg"})
    data = {"schema": SCHEMA, "ecosystem": "PyPI", "packages": packages}
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    sev = collections.Counter((e["severity"] or "none") for e in entries if e["kind"] == "vuln")
    sev_src = collections.Counter(e["severity_source"].split(":")[0] for e in entries if e["kind"] == "vuln")
    dates = [_utc(s["commit_date"]) for s in sources.values() if s.get("commit_date")]
    manifest = {
        "schema": SCHEMA, "snapshot_id": hashlib.sha256(raw).hexdigest()[:12], "data_file": DATA_FILE,
        "data_sha256": hashlib.sha256(raw).hexdigest(), "ecosystems": ["PyPI"], "as_of": max(dates) if dates else "",
        "sources": sources,
        "counts": {"packages": len(packages), "entries": len(entries),
                   "vuln": sum(e["kind"] == "vuln" for e in entries), "malware": sum(e["kind"] == "malware" for e in entries),
                   "malware_whole_package": sum(e["all_versions"] for e in entries if e["kind"] == "malware"),
                   "severity_of_vulns": dict(sorted(sev.items())), "severity_source_of_vulns": dict(sorted(sev_src.items())),
                   "severity_filled_from_alias": filled, **dict(sorted(stats.items()))},
        "built_by": "snapshot.py",
    }
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / DATA_FILE).write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (out / "ATTRIBUTION.md").write_text(_attribution(manifest))
    return manifest


def _attribution(m: dict) -> str:
    lines = ["# Attribution", "",
             "`pypi.json.gz` is a trimmed, merged and normalized copy of PyPI-related records from the sources below, "
             "pinned at the commits shown. Changes: only the fields the guard needs were kept (ids, aliases, summary "
             "cut to 160 characters, affected ranges and versions, severity label), withdrawn records were dropped, "
             "and a missing severity was filled from another record of the same vulnerability where one exists.", ""]
    for key, s in m["sources"].items():
        lines.append(f"- {SOURCES[key]['name']}: {s['repo']} at commit `{s['commit']}`. Licence: {s['license']}.")
    lines += ["", "CC-BY-4.0 data requires credit to the original authors, which this file gives; Apache-2.0 data "
              "comes with the licence text at https://www.apache.org/licenses/LICENSE-2.0.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- reading

def _merge(pairs: list, version: Optional[str]) -> list:
    """Collapse records that describe the same vulnerability (shared id or alias) into one Advisory each.  `pairs` are
    (entry, extrapolated).  A merged advisory counts as extrapolated only if every record behind it is."""
    groups: list = []
    for e, ex in sorted(pairs, key=lambda t: t[0]["id"]):
        ids = {e["id"], *e["aliases"]}
        hit = [g for g in groups if g["ids"] & ids]
        if not hit:
            groups.append({"ids": set(ids), "members": [(e, ex)]})
            continue
        first = hit[0]
        first["ids"] |= ids
        first["members"].append((e, ex))
        for g in hit[1:]:
            first["ids"] |= g["ids"]
            first["members"] += g["members"]
            groups.remove(g)
    out = []
    for g in groups:
        ms = sorted(g["members"], key=lambda t: (_ID_PREF.get(t[0]["id"].split("-")[0], 9), t[0]["id"]))
        head = ms[0][0]
        sevs = [e["severity"] for e, _ in ms if e["severity"]]
        fixes = {f for e, _ in ms for f in [_first_fixed_after(version, e["ranges"]) if version else None] if f}
        out.append(Advisory(id=head["id"], aliases=sorted(g["ids"] - {head["id"]}),
                            summary=next((e["summary"] for e, _ in ms if e["summary"]), ""),
                            fixed_in=sorted(fixes, key=lambda s: (_pv(_readable(s)) or _ZERO, s)),
                            severity=max(sevs, key=SEV_RANK.__getitem__) if sevs else None,
                            malicious=any(e["kind"] == "malware" for e, _ in ms),
                            extrapolated=all(ex for _, ex in ms)))
    return sorted(out, key=lambda a: a.id)


def _hits(entries, version: str) -> list:
    out = []
    for e in entries:
        st = match_state(version, e["ranges"], e["versions"], e.get("horizon"))
        if st is not None:
            out.append((e, st))
    return out


class Snapshot:
    def __init__(self, packages: dict, manifest: dict):
        self._pkgs = packages
        self.manifest = manifest

    @classmethod
    def load(cls, path=DEFAULT_DIR) -> "Snapshot":
        d = Path(path)
        try:
            man = json.loads((d / "manifest.json").read_text())
            raw = gzip.decompress((d / man["data_file"]).read_bytes())
        except (OSError, ValueError, KeyError, EOFError) as e:
            raise SnapshotError(f"cannot read snapshot in {d}: {e}") from e
        if hashlib.sha256(raw).hexdigest() != man.get("data_sha256"):
            raise SnapshotError(f"{d}: data file does not match its manifest (modified or incomplete)")
        data = json.loads(raw)
        if data.get("schema") != SCHEMA:
            raise SnapshotError(f"{d}: unsupported snapshot schema {data.get('schema')!r}")
        return cls(data["packages"], man)

    def lookup(self, name: str, version: str) -> list:
        """Advisories (vulnerabilities and malware) that affect this exact version."""
        return _merge(_hits(self._pkgs.get(canonicalize_name(name), ()), version), version)

    def malware_for(self, name: str, version: Optional[str] = None) -> list:
        """Malware records for a request made *before* any registry lookup: those covering the pinned version, or, when
        no version is pinned, those marking every release of the package as malicious."""
        es = [e for e in self._pkgs.get(canonicalize_name(name), ()) if e["kind"] == "malware"]
        if version:
            return _merge(_hits(es, version), version)
        return _merge([(e, False) for e in es if e["all_versions"]], None)

    def malware_any(self, name: str) -> list:
        """Every malware record that names this package, whatever the version."""
        return _merge([(e, False) for e in self._pkgs.get(canonicalize_name(name), ()) if e["kind"] == "malware"], None)

    def malware_names(self) -> list:
        """Every package name that has at least one malware record, sorted (the look-alike evaluation asks about them)."""
        return sorted(n for n, es in self._pkgs.items() if any(e["kind"] == "malware" for e in es))

    def info(self) -> dict:
        m = self.manifest
        return {"snapshot_id": m["snapshot_id"], "as_of": m.get("as_of", ""),
                "sources": {k: v["commit"][:12] for k, v in m["sources"].items()}}


class SnapshotIntel(PyPIIntel):
    """Advisory knowledge from the pinned snapshot; package metadata (versions, dependencies) from the registry, read
    the same way pip would.  PyPI's own `vulnerabilities` field is deliberately ignored: decisions depend on the
    snapshot, not on whatever the registry says today."""
    name = "snapshot+pypi-json"

    def __init__(self, client, snapshot: Snapshot, concurrency: int = 8, ttl: float = 600.0):
        super().__init__(client, concurrency, ttl)
        self.snap = snapshot

    async def advisories(self, refs: list) -> dict:
        return {r: self.snap.lookup(r.name, r.version) for r in refs}

    async def prescreen(self, req: InstallRequest) -> list:
        return self.snap.malware_for(req.name, req.version) if req.ecosystem.lower() == "pypi" else []

    async def name_malware(self, req: InstallRequest) -> list:
        return self.snap.malware_any(req.name) if req.ecosystem.lower() == "pypi" else []

    def data_info(self) -> dict:
        return self.snap.info()


# --------------------------------------------------------------------------- fetching pinned sources

def fetch(dest, pins: dict) -> dict:
    """Shallow, sparse checkouts of exactly the pinned commits (only the directories the builder reads)."""
    dest = Path(dest)
    roots = {}
    for key, src in SOURCES.items():
        if key not in pins:                  # lets a slow fetch be done one source at a time
            continue
        d = dest / key
        roots[key] = d
        if (d / ".git").exists():
            try:
                if _git("rev-parse", "HEAD", cwd=d) == pins[key]:
                    continue
            except subprocess.CalledProcessError:
                pass
        d.mkdir(parents=True, exist_ok=True)
        _git("init", "-q", cwd=d)
        _git("remote", "remove", "origin", cwd=d) if "origin" in _git("remote", cwd=d).split() else None
        _git("remote", "add", "origin", src["repo"], cwd=d)
        _git("sparse-checkout", "set", "--cone", src["path"], cwd=d)
        _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", pins[key], cwd=d)
        _git("checkout", "-q", "FETCH_HEAD", cwd=d)
        if _git("rev-parse", "HEAD", cwd=d) != pins[key]:
            raise SystemExit(f"{key}: checked out {_git('rev-parse', 'HEAD', cwd=d)}, wanted {pins[key]}")
    return roots


def _pins(manifest_dir) -> dict:
    man = json.loads((Path(manifest_dir) / "manifest.json").read_text())
    return {k: v["commit"] for k, v in man["sources"].items()}


def verify(path=DEFAULT_DIR) -> Snapshot:
    return Snapshot.load(path)          # raises SnapshotError on a hash mismatch


def reproduce(path=DEFAULT_DIR, work=None) -> bool:
    """Fetch the pinned commits, rebuild, and compare the data hash with the shipped manifest."""
    pins = _pins(path)
    shipped = json.loads((Path(path) / "manifest.json").read_text())["data_sha256"]
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(work) if work else Path(tmp)
        roots = fetch(base / "sources", pins)
        m = build(roots["pypa"], roots["ghsa"], roots["mal"], base / "rebuilt", commits={
            k: {"commit": pins[k], "commit_date": _git("log", "-1", "--format=%cI", cwd=roots[k])} for k in roots})
    ok = m["data_sha256"] == shipped
    print(f"rebuilt data sha256 {m['data_sha256'][:16]}...  shipped {shipped[:16]}...  -> {'IDENTICAL' if ok else 'MISMATCH'}")
    return ok


# --------------------------------------------------------------------------- command line

def _cli(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("fetch", help="check out the pinned source commits")
    s.add_argument("--dest", required=True)
    s.add_argument("--dir", default=str(DEFAULT_DIR), help="snapshot directory holding the manifest with the pins")
    s = sub.add_parser("build", help="build a snapshot from three source checkouts")
    for k in ("pypa", "ghsa", "mal"):
        s.add_argument(f"--{k}", required=True, help=f"checkout of {SOURCES[k]['repo']}")
    s.add_argument("--out", default=str(DEFAULT_DIR))
    s = sub.add_parser("verify", help="check the data file against the manifest")
    s.add_argument("dir", nargs="?", default=str(DEFAULT_DIR))
    s = sub.add_parser("info", help="print the manifest summary")
    s.add_argument("dir", nargs="?", default=str(DEFAULT_DIR))
    s = sub.add_parser("reproduce", help="fetch the pinned commits, rebuild, and compare hashes")
    s.add_argument("--dir", default=str(DEFAULT_DIR))
    s.add_argument("--work", help="keep the checkouts and the rebuilt copy here")
    s = sub.add_parser("query", help="show what the snapshot knows about a package")
    s.add_argument("package")
    s.add_argument("version", nargs="?")
    s.add_argument("--dir", default=str(DEFAULT_DIR))
    a = ap.parse_args(argv)
    if a.cmd == "build":
        m = build(a.pypa, a.ghsa, a.mal, a.out)
        print(json.dumps({k: m[k] for k in ("snapshot_id", "as_of", "counts")}, indent=2))
    elif a.cmd == "fetch":
        print(json.dumps({k: str(v) for k, v in fetch(a.dest, _pins(a.dir)).items()}, indent=2))
    elif a.cmd == "verify":
        sn = verify(a.dir)
        print(f"ok: snapshot {sn.manifest['snapshot_id']} matches its manifest")
    elif a.cmd == "info":
        print(json.dumps(json.loads((Path(a.dir) / "manifest.json").read_text()), indent=2))
    elif a.cmd == "reproduce":
        return 0 if reproduce(a.dir, a.work) else 1
    elif a.cmd == "query":
        sn = Snapshot.load(a.dir)
        if a.version:
            res = sn.lookup(a.package, a.version)
            print(json.dumps([vars(x) for x in res], indent=2) if res else f"no advisories for {a.package}=={a.version}")
        else:
            for e in sn._pkgs.get(canonicalize_name(a.package), ()):
                print(f"{e['id']:<22}{e['kind']:<8}{(e['severity'] or '-'):<9}ranges={e['ranges']} "
                      f"+{len(e['versions'])} listed  {e['summary'][:60]}")
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
