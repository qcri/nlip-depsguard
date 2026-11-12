"""
lookalike.py - is this package name a near miss of a much more popular one?

A name that does not exist is stopped by the registry check.  A name that does exist is not: somebody may have registered it because
models, and people, make that slip (`reqeusts`, `aiohhttp`, `python-dateutl`).  This file answers one question about a name: is it one
keystroke from the name of a project that millions of people install, while being a project that few do?  The guard warns on it.  It
never blocks on it: nothing in a name tells a squat from a small legitimate project that happens to sit one slip away.  Of the next
5,000 most downloaded projects, 24 (0.5%) would be flagged; of all 917,000 registered names that are not in the list, 1,724 (0.19%)
are (evaluation/lookalike_eval.py and lookalike_index.py).  The rule asks the person to check the name, and nothing more.

The answer rests on one pinned list, snapshot_data/popular_pypi.json.gz: the 15,000 most downloaded PyPI projects of the month before
the snapshot, in rank order, names only.  Nothing is fetched when the guard decides.

  * "popular" (a name to be protected): the first `top` of the list (default 1,000) with at least `min_length` characters (default 6:
    a short name is one slip from too many other names)
  * "established" (a name that is not to be doubted): anywhere in the list.  A project with that many downloads is not a squat
  * "looks like": after PEP 503 normalisation (case, `-`, `_` and `.` are one) the two differ by one inserted, missing or changed
    character, or by two characters side by side swapped, or only by their hyphens (`xml-to-dict`, `xmltodict`)

    python -m nlip_depsguard.lookalike query NAME       which popular project does NAME look like, if any
    python -m nlip_depsguard.lookalike info | verify    the list that is installed, and whether it is intact
    python -m nlip_depsguard.lookalike reproduce        fetch the pinned source, rebuild the list, compare it (needs network)
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
from collections import namedtuple
from pathlib import Path
from typing import Optional

from packaging.utils import canonicalize_name

SCHEMA = 1
HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE.parent / "snapshot_data"
DATA_FILE = "popular_pypi.json.gz"
SOURCE = {"repo": "https://github.com/hugovk/top-pypi-packages", "file": "top-pypi-packages.min.json",
          "commit": "29c0d4c38c28c0e6b99e73fa09cb91a2323ca51b"}
KEEP = 15000                    # how many names of the source are kept

Near = namedtuple("Near", "target rank kind")        # the popular name, its rank (1 = most downloaded), how the two differ
KINDS = ("substitution", "insertion", "deletion", "transposition", "separator")


class PopularError(Exception):
    """The list is missing, damaged or does not match what it says it is."""


def one_apart(a: str, b: str) -> Optional[str]:
    """How `a` differs from `b` when it is by exactly one edit, else None.  An "insertion" means `a` has one character more than `b`."""
    if a == b:
        return None
    la, lb = len(a), len(b)
    if la == lb:
        d = [i for i in range(la) if a[i] != b[i]]
        if len(d) == 1:
            return "substitution"
        if len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]:
            return "transposition"
        return None
    if abs(la - lb) != 1:
        return None
    short, long_ = (a, b) if la < lb else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    if short[i:] != long_[i + 1:]:
        return None
    return "insertion" if la > lb else "deletion"


def _neighbourhood(s: str) -> set:
    """The name and each name made by taking one character out: two names one edit apart share a member."""
    return {s} | {s[:i] + s[i + 1:] for i in range(len(s))}


def list_id(names: list) -> str:
    return hashlib.sha256("\n".join(names).encode()).hexdigest()[:12]


class PopularNames:
    def __init__(self, names: list, info: Optional[dict] = None):
        self.names = list(names)
        self._rank = {n: i for i, n in enumerate(self.names, 1)}
        self._info = {"popular_names_id": list_id(self.names), "count": len(self.names), **(info or {})}
        self._index: dict = {}                 # (top, min_length) -> (by neighbourhood, by name without hyphens)

    @classmethod
    def load(cls, path=DEFAULT_DIR) -> "PopularNames":
        """Read the list and check it: a file that is missing, cut short, reordered or edited stops the service, with no fallback."""
        p = Path(path)
        p = p / DATA_FILE if p.is_dir() else p
        try:
            doc = json.loads(gzip.decompress(p.read_bytes()))
        except (OSError, ValueError, EOFError) as e:
            raise PopularError(f"the list of popular names cannot be read from {p}: {type(e).__name__}") from e
        names = doc.get("names") if isinstance(doc, dict) else None
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(names, list) or not names \
                or not all(isinstance(n, str) for n in names):
            raise PopularError(f"{p} is not a list of popular names this version reads")
        if doc.get("count") != len(names) or doc.get("id") != list_id(names):
            raise PopularError(f"{p} does not match its own id: it was changed after it was made")
        if len(set(names)) != len(names) or any(canonicalize_name(n) != n for n in names):
            raise PopularError(f"{p} holds a name twice or a name that is not in its normal form")
        return cls(names, {k: doc[k] for k in ("source", "commit", "last_update", "ranked_by") if k in doc})

    def info(self) -> dict:
        return dict(self._info)

    @property
    def id(self) -> str:
        return self._info["popular_names_id"]

    def rank(self, name: str) -> Optional[int]:
        return self._rank.get(canonicalize_name(name))

    def _built(self, top: int, min_length: int):
        key = (top, min_length)
        if key not in self._index:
            near, bare = {}, {}
            for rank, name in enumerate(self.names[:top], 1):
                if len(name) < min_length:
                    continue
                for k in _neighbourhood(name):
                    near.setdefault(k, []).append((rank, name))
                bare.setdefault(name.replace("-", ""), []).append((rank, name))
            self._index[key] = (near, bare, max((len(n) for n in self.names[:top]), default=0))
        return self._index[key]

    def near(self, name: str, top: int = 1000, min_length: int = 6) -> Optional[Near]:
        """The most popular project this name looks like, or None.  Not for a name that is itself in the list."""
        a = canonicalize_name(name)
        if a in self._rank:
            return None
        near, bare, longest = self._built(top, min_length)
        found = []
        if len(a) <= longest + 1:                                  # a name longer than that is not one edit from any protected name,
            found = [c for k in _neighbourhood(a) for c in near.get(k, ())]       # and its neighbourhood would take quadratic time
        found += [c for c in bare.get(a.replace("-", ""), ()) if c[1] != a]       # the hyphens alone can add any length, at linear cost
        for rank, target in sorted(set(found)):
            kind = one_apart(a, target)
            if kind is None and a.replace("-", "") == target.replace("-", ""):
                kind = "separator"
            if kind:
                return Near(target, rank, kind)
        return None


# ---- making and checking the list ----------------------------------------------------------------------------------------------

def build_from(source: dict) -> dict:
    """The document for snapshot_data/, from the source file's parsed JSON.  Names only: no download counts are kept."""
    names, seen = [], set()
    for row in source["rows"]:
        n = canonicalize_name(row["project"])
        if n not in seen:
            seen.add(n)
            names.append(n)
    names = names[:KEEP]
    return {"schema": SCHEMA, "id": list_id(names), "count": len(names), "names": names,
            "what": "PyPI projects, most downloaded first (names only), for telling a look-alike name from a popular one",
            "ranked_by": "downloads in the calendar month before last_update, from the public ClickHouse PyPI dataset, as published "
                         "by the source",                   # (as evaluation/build_sets.py says it; the file of 4 Nov 2026 says "last 30 days")
            "source": SOURCE["repo"], "file": SOURCE["file"], "commit": SOURCE["commit"], "last_update": source.get("last_update")}


def write(doc: dict, path=DEFAULT_DIR) -> Path:
    p = Path(path)
    p = p / DATA_FILE if p.is_dir() else p
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    with open(p, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as z:       # mtime 0: the same bytes on every run
        z.write(raw)
    return p


def fetch_source() -> dict:
    import httpx
    url = f"https://raw.githubusercontent.com/{SOURCE['repo'].split('github.com/')[1]}/{SOURCE['commit']}/{SOURCE['file']}"
    r = httpx.get(url, timeout=120, follow_redirects=True)
    r.raise_for_status()
    return r.json()


def reproduce(path=DEFAULT_DIR) -> bool:
    mine = build_from(fetch_source())
    have = PopularNames.load(path)
    same = mine["names"] == have.names and mine["id"] == have.id
    print(f"rebuilt from {SOURCE['repo']} at {SOURCE['commit'][:12]}: id {mine['id']}, {mine['count']} names; installed: id {have.id}, "
          f"{len(have.names)} names: {'identical' if same else 'DIFFERENT'}")
    return same


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("query")
    q.add_argument("name")
    q.add_argument("--top", type=int, default=1000)
    q.add_argument("--min-length", type=int, default=6)
    sub.add_parser("info")
    sub.add_parser("verify")
    sub.add_parser("reproduce")
    sub.add_parser("build")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "build":
            p = write(build_from(fetch_source()))
            print(f"wrote {p}: {PopularNames.load(p).info()}")
            return 0
        if a.cmd == "reproduce":
            return 0 if reproduce() else 1
        pop = PopularNames.load()
        if a.cmd == "info":
            print(json.dumps(pop.info(), indent=2))
        elif a.cmd == "verify":
            print(f"ok: {len(pop.names)} names, id {pop.id}")
        else:
            hit = pop.near(a.name, a.top, a.min_length)
            rank = pop.rank(a.name)
            print(f"{a.name}: {'in the list at rank %d' % rank if rank else 'not in the list'}; " +
                  (f"looks like {hit.target} (rank {hit.rank}, {hit.kind})" if hit else "looks like no popular project"))
        return 0
    except PopularError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
