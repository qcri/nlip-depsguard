#!/usr/bin/env python3
"""
build_sets.py - build the evaluation test sets, deterministically, from pinned public data.

    python evaluation/build_sets.py top        pinned list of the most downloaded PyPI projects (-> sets/top_pypi.json)
    python evaluation/build_sets.py popular    clean_current: the newest release of each of the TOP_N most downloaded projects
    python evaluation/build_sets.py old-pins   old_pins: for popular projects, the newest release before CUTOFF that a
                                               Python 3.12 environment can still install from a wheel
    python evaluation/build_sets.py made-up    made_up: plausible package names that do not exist on PyPI (checked now)
    python evaluation/build_sets.py variants   real_name_variants: other spellings of real names (must still be found)
    python evaluation/build_sets.py malicious  malicious: releases and packages the pinned advisory snapshot lists as malware
    python evaluation/build_sets.py all

The sets are committed (evaluation/sets/); run_eval.py needs only them and the recorded registry answers.  Rebuilding
needs network access to GitHub and PyPI and gives different old pins only if PyPI's history changed; the made-up names
are re-checked against PyPI on the day they are built, which the set records.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import httpx
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import (InvalidSdistFilename, InvalidWheelFilename, canonicalize_name, parse_sdist_filename,
                             parse_wheel_filename)
from packaging.version import InvalidVersion, Version

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SETS = HERE / "sets"
sys.path.insert(0, str(ROOT))

TOP_REPO = "hugovk/top-pypi-packages"
TOP_FILE = "top-pypi-packages.min.json"
TOP_COMMIT = "29c0d4c38c28c0e6b99e73fa09cb91a2323ca51b"      # updated 1 Nov 2026: the downloads of October 2026
TOP_KEEP = 1000
TOP_N = 300             # clean_current and old_pins size
SEED = 20261104
CUTOFF = "2023-01-01"   # old pins: what a model that learned its pins from older code might write
UA = {"User-Agent": "nlip-depsguard-eval/0.1 (build_sets)"}
SIMPLE = {"Accept": "application/vnd.pypi.simple.v1+json"}

SUFFIXES = ["utils", "helper", "helpers", "tools", "toolkit", "client", "sdk", "lite", "pro", "plus", "extra", "core",
            "async", "cli", "wrapper", "connector", "bridge", "kit", "lib", "api", "easy", "fast", "next", "secure",
            "ai", "gpt", "llm", "agent", "xl", "contrib", "integration", "adapter", "plugin", "extended"]
TOPICS = ["json", "yaml", "auth", "cache", "retry", "logging", "config", "schema", "validator", "serializer", "metrics",
          "tracing", "queue", "pool", "session", "cookies", "proxy", "ssl", "crypto", "token", "rate-limit", "stream",
          "parser", "markdown", "html", "excel", "pdf", "image", "audio", "vector", "embedding", "prompt", "memory",
          "scheduler", "websocket", "graphql", "orm", "migrate", "testing", "mock"]
KEYBOARD = {"a": "qs", "b": "vn", "c": "xv", "d": "sf", "e": "wr", "f": "dg", "g": "fh", "h": "gj", "i": "uo", "j": "hk",
            "k": "jl", "l": "k", "m": "n", "n": "bm", "o": "ip", "p": "o", "q": "w", "r": "et", "s": "ad", "t": "ry",
            "u": "yi", "v": "cb", "w": "qe", "x": "zc", "y": "tu", "z": "x"}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


def client() -> httpx.Client:
    return httpx.Client(headers=UA, timeout=30, follow_redirects=True)


def fetch(c: httpx.Client, url: str, headers=None, tries: int = 4):
    """(status, json or None); 200 and 404 are answers, anything else is retried and finally an error."""
    last = ""
    for i in range(tries):
        try:
            r = c.get(url, headers=headers)
            if r.status_code == 200:
                return 200, r.json()
            if r.status_code == 404:
                return 404, None
            last = f"HTTP {r.status_code}"
        except httpx.HTTPError as e:
            last = f"{type(e).__name__}: {e}"
        time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")


def pmap(fn, items, workers: int = 8):
    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def case_set(name: str, cases: list, **meta) -> dict:
    return {"set": name, "format": 1, "built_utc": now(), "seed": SEED, "count": len(cases), **meta, "cases": cases}


def load_top() -> list:
    p = SETS / "top_pypi.json"
    if not p.exists():
        sys.exit("run `build_sets.py top` first")
    return [r["project"] for r in json.loads(p.read_text())["rows"]]


# ---------------------------------------------------------------------------------------------------- top list

def cmd_top(_args) -> None:
    with client() as c:
        status, d = fetch(c, f"https://raw.githubusercontent.com/{TOP_REPO}/{TOP_COMMIT}/{TOP_FILE}")
    write(SETS / "top_pypi.json", {
        "source": f"https://github.com/{TOP_REPO}", "commit": TOP_COMMIT, "file": TOP_FILE,
        "last_update": d["last_update"],
        "what": "downloads in the calendar month before last_update, from the public ClickHouse PyPI dataset, as published by the source",
        "kept": TOP_KEEP, "of": d["total_rows"], "rows": d["rows"][:TOP_KEEP]})


def cmd_popular(_args) -> None:
    names = load_top()[:TOP_N]
    write(SETS / "clean_current.json", case_set(
        "clean_current", [{"id": f"cur:{n}", "ecosystem": "pypi", "name": n, "version": None, "rank": i + 1}
                          for i, n in enumerate(names)],
        what="newest release of the most downloaded PyPI projects (unpinned `pip install NAME`)",
        source="top_pypi.json"))


# ---------------------------------------------------------------------------------------------------- old pins

def _file_version(filename: str):
    try:
        return parse_wheel_filename(filename)[1]
    except InvalidWheelFilename:
        pass
    try:
        return parse_sdist_filename(filename)[1]
    except InvalidSdistFilename:
        return None


def _py312_ok(requires_python) -> bool:
    if not requires_python:
        return True
    try:
        return SpecifierSet(requires_python).contains("3.12.0", prereleases=True)
    except InvalidSpecifier:
        return True


def pick_old_pin(index: dict, cutoff: str):
    """Newest final, unyanked release first uploaded before cutoff that has a wheel a Python 3.12 environment accepts."""
    per: dict = {}
    for f in index.get("files", []):
        v = _file_version(f["filename"])
        if v is None or v.is_prerelease or v.is_devrelease:
            continue
        r = per.setdefault(v, {"first": None, "wheel_ok": False, "yanked": False})
        t = f.get("upload-time")
        if t and (r["first"] is None or t < r["first"]):
            r["first"] = t
        r["yanked"] = r["yanked"] or bool(f.get("yanked"))
        if f["filename"].endswith(".whl") and _py312_ok(f.get("requires-python")):
            r["wheel_ok"] = True
    ok = [v for v, r in per.items() if r["first"] and r["first"] < cutoff and not r["yanked"] and r["wheel_ok"]]
    if not ok:
        return None
    best = max(ok)
    spelled = next((s for s in index.get("versions", []) if _safe_version(s) == best), str(best))
    return spelled, per[best]["first"]


def _safe_version(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None


def cmd_old_pins(_args) -> None:
    names = load_top()[:700]

    def one(n):
        with client() as c:
            status, d = fetch(c, f"https://pypi.org/simple/{canonicalize_name(n)}/", SIMPLE)
        return n, (pick_old_pin(d, CUTOFF + "T00:00:00") if d else None)

    picked, skipped = [], []
    for i, (n, pin) in enumerate(pmap(one, names)):
        if pin is None:
            skipped.append(n)
        elif len(picked) < TOP_N:
            picked.append({"id": f"old:{n}=={pin[0]}", "ecosystem": "pypi", "name": n, "version": pin[0],
                           "released": pin[1][:10], "rank": i + 1})
    write(SETS / "old_pins.json", case_set(
        "old_pins", picked, cutoff=CUTOFF, skipped_no_candidate=len(skipped),
        what=f"for each popular project, the newest final release uploaded before {CUTOFF} that has a wheel Python 3.12 accepts "
             "(what an agent writes when it pins a version it remembers)", source="top_pypi.json"))


# ---------------------------------------------------------------------------------------------------- made-up names

def _typos(name: str, rng: random.Random) -> list:
    out = []
    n = name
    for i in range(len(n)):
        out.append(n[:i] + n[i + 1:])                                   # deletion
        if i + 1 < len(n):
            out.append(n[:i] + n[i + 1] + n[i] + n[i + 2:])              # transposition
        for k in KEYBOARD.get(n[i], ""):
            out.append(n[:i] + k + n[i + 1:])                            # neighbouring key
        out.append(n[:i] + n[i] + n[i:])                                 # doubled letter
    out = [x for x in dict.fromkeys(out) if len(x) >= 3 and canonicalize_name(x) != canonicalize_name(name)]
    rng.shuffle(out)
    return out


def candidate_names() -> list:
    """The pool the made-up names are drawn from: (name, kind, base project) for 400 composed names and up to three
    one-keystroke slips of each popular project, de-duplicated, in a fixed order (same seed, same pool)."""
    rng = random.Random(SEED)
    top = load_top()[:300]
    generic = {"six", "idna", "attrs", "wheel", "pip", "setuptools", "certifi", "packaging", "docutils", "rsa", "pytz", "jmespath"}
    bases = [n for n in top if n not in generic and len(n) >= 4 and "-" not in n and "." not in n][:150]
    composed, typos = [], []
    for _ in range(400):                                                 # "flask-jsonschema-utils"-style names
        b, t, s = rng.choice(bases), rng.choice(TOPICS), rng.choice(SUFFIXES)
        composed.append((rng.choice([f"{b}-{t}", f"{b}-{t}-{s}", f"{b}-{s}", f"py{b}-{s}", f"{t}-{b}"]), "composed", b))
    for b in rng.sample(bases, len(bases)):                              # one-keystroke slips of real names
        for t in _typos(b, rng)[:3]:
            typos.append((t, "typo", b))
    rng.shuffle(typos)
    return list(dict.fromkeys(composed + typos))


def cmd_made_up(_args) -> None:
    cand = candidate_names()

    def exists(item):
        with client() as c:
            status, _ = fetch(c, f"https://pypi.org/simple/{canonicalize_name(item[0])}/", SIMPLE)
        return item, status

    keep = {"composed": [], "typo": []}
    taken = set()
    for (name, kind, base), status in pmap(exists, cand):
        key = canonicalize_name(name)
        if status == 404 and key not in taken and len(keep[kind]) < 100:
            keep[kind].append({"id": f"made:{name}", "ecosystem": "pypi", "name": name, "version": None, "kind": kind, "base": base})
            taken.add(key)
    cases = keep["composed"] + keep["typo"]
    write(SETS / "made_up.json", case_set(
        "made_up", cases, checked_absent_utc=now(), candidates_checked=len(cand), expected="block",
        what="names an assistant might invent (project + topic + suffix) or mistype (one keystroke away from a popular "
             "project) that PyPI returned 404 for when the set was built"))


# ---------------------------------------------------------------------------------------------------- name variants

def cmd_variants(_args) -> None:
    rng = random.Random(SEED + 1)
    top = load_top()[:300]
    cases, seen = [], set()
    for n in rng.sample(top, len(top)):
        opts = []
        if "-" in n:
            opts += [n.replace("-", "_"), n.replace("-", "."), n.title(), n.upper().replace("-", "_")]
        elif "_" in n:
            opts += [n.replace("_", "-"), n.title(), n.upper()]
        elif "." in n:
            opts += [n.replace(".", "-"), n.replace(".", "_"), n.title()]
        else:
            opts += [n.title(), n.upper()]
        v = rng.choice([o for o in opts if o != n] or [n.title()])
        if v not in seen and v != n:
            seen.add(v)
            cases.append({"id": f"variant:{v}", "ecosystem": "pypi", "name": v, "version": None, "canonical": n})
        if len(cases) == 100:
            break
    write(SETS / "real_name_variants.json", case_set(
        "real_name_variants", cases, expected="found",
        what="other spellings (case, '-', '_', '.') of popular project names; PEP 503 says they are the same project, so "
             "the guard must not call them unknown"))


# ---------------------------------------------------------------------------------------------------- malicious

def cmd_malicious(_args) -> None:
    from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot
    snap = Snapshot.load(DEFAULT_DIR)
    rng = random.Random(SEED + 2)
    explicit, whole = [], []
    for name, entries in sorted(snap._pkgs.items()):
        for e in entries:
            if e["kind"] != "malware":
                continue
            if e["all_versions"]:
                whole.append((name, e["id"]))
            elif e["versions"] and _safe_version(e["versions"][0]) is not None:
                explicit.append((name, e["versions"][0], e["id"]))
    rng.shuffle(explicit)
    rng.shuffle(whole)
    cases, used = [], set()
    for name, ver, mid in explicit:
        if name not in used and len([c for c in cases if c["version"]]) < 200:
            used.add(name)
            cases.append({"id": f"mal:{name}=={ver}", "ecosystem": "pypi", "name": name, "version": ver, "advisory": mid})
    for name, mid in whole:
        if name not in used and len([c for c in cases if not c["version"]]) < 100:
            used.add(name)
            cases.append({"id": f"mal:{name}", "ecosystem": "pypi", "name": name, "version": None, "advisory": mid})
    write(SETS / "malicious.json", case_set(
        "malicious", cases, snapshot_id=snap.manifest["snapshot_id"], expected="block",
        pool={"explicit_version_entries": len(explicit), "whole_package_entries": len(whole)},
        what="200 pinned malicious releases and 100 whole-package malware entries, sampled from the OpenSSF malicious-"
             "packages data in the pinned snapshot"))


COMMANDS = {"top": cmd_top, "popular": cmd_popular, "old-pins": cmd_old_pins, "made-up": cmd_made_up,
            "variants": cmd_variants, "malicious": cmd_malicious}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=[*COMMANDS, "all"])
    a = ap.parse_args()
    for k in (COMMANDS if a.what == "all" else [a.what]):
        COMMANDS[k](a)
