"""
guard.py - deterministic dependency-vetting engine of nlip-depsguard.

Decision path: (1) resolve the transitive closure of the requested package, (2) look up known
advisories for every node, (3) apply an explicit policy.  No LLM anywhere on this path.

Intel backends (same interface; guard_server.py picks one):
  DepsDevOsvIntel  api.deps.dev (resolved closure) + api.osv.dev (advisories incl. MAL-* entries), for PyPI and npm only.
                   The plugin's default.  Needs both hosts reachable.
  PyPIIntel        pypi.org only.  Own resolver over `requires_dist` + PyPI's `vulnerabilities`
                   field.  Works where only package registries are reachable.  PyPI only, and PyPI's advisory records
                   carry no severity.
The pinned advisory snapshot of the nlip-depsguard repository (SnapshotIntel, snapshot.py) is not part of the plugin.

One rule differs from the guard of the nlip-depsguard repository (nlip_depsguard/guard.py): an npm version range or tag
(lodash@^3.0.0, lodash@next) is kept in InstallRequest.specifier, and Guard.vet answers at least warn for it (Guard._npm_range).
"""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import logging
import math
import os
import re
import shlex
import time
from collections import OrderedDict, deque
from email.parser import Parser
from dataclasses import asdict, dataclass, field
from typing import Optional
from urllib.parse import quote

import httpx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from . import auditlog
from . import sbom

log = logging.getLogger("depsguard")
RANK ={"allow": 0, "warn": 1, "block": 2}
LOOKALIKE_KINDS = {"substitution": "one letter differs", "insertion": "one letter more", "deletion": "one letter fewer",
                   "transposition": "two letters swapped", "separator": "only the hyphens differ"}


def _ordinal(n: int) -> str:
    return f"{n}{'th' if 10 <= n % 100 <= 20 else {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')}"
# Malware advisories are identified by the OSSF "MAL-" id prefix or a summary that *starts* with
# "Malicious package/code ..." / "Malware ...".  A bare keyword search is wrong: ordinary DoS advisories say
# "a malicious JWE token" (this produced a false block in the first run of the spike).
_MAL_RE = re.compile(r"^\s*(?:malicious\s+(?:package|code|version)s?|malware)\b", re.I)

# Fixed marker environment: resolution must not depend on the host interpreter (reproducibility).
PY_ENV = {
    "python_version": "3.12", "python_full_version": "3.12.0", "implementation_name": "cpython",
    "implementation_version": "3.12.0", "os_name": "posix", "sys_platform": "linux",
    "platform_system": "Linux", "platform_machine": "x86_64", "platform_release": "",
    "platform_version": "", "platform_python_implementation": "CPython",
}
PY_FULL = Version("3.12.0")


def _ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 1)


def is_malicious(adv_id: str, summary: str) -> bool:
    return adv_id.startswith("MAL-") or bool(_MAL_RE.search(summary or ""))


def _version(s) -> Optional[Version]:
    """PEP 440 version, or None when the string is missing or not a valid version."""
    try:
        return Version(s) if s is not None else None
    except InvalidVersion:
        return None


class NotFound(Exception):
    """Package, version or constraint not present in the registry."""


class IntelError(Exception):
    """Intel backend unreachable or misbehaving (network, policy denial, HTTP 5xx)."""


class NoInstallableRelease(NotFound):
    """Releases that satisfy the request exist, but none of those looked at installs on the guard's fixed Python (PY_ENV):
    each is yanked or needs another Python version.  A NotFound, so that a dependency in this state is flagged as one that
    cannot be resolved; for the requested package itself the guard gives this reason, not "not found" (Guard._vet)."""

    def __init__(self, name: str, spec, matching: int, why: list):
        self.matching, self.why = matching, list(why)         # why: "yanked" or "python", one per release looked at
        cond = f" that satisfy '{spec}'" if str(spec) else ""
        py, yanked = self.why.count("python"), self.why.count("yanked")
        counts = ", ".join(([f"{py} need{'s' if py == 1 else ''} another Python version"] if py else [])
                           + ([f"{yanked} {'is' if yanked == 1 else 'are'} yanked"] if yanked else []))
        where = f"Python {PY_ENV['python_version']}, the guard's fixed environment"
        if len(self.why) < matching:            # the older ones were not looked at (PyPIIntel.MAX_TRIED)
            super().__init__(f"none of the {len(self.why)} newest of the {matching} releases of {name}{cond} installs on "
                             f"{where}: {counts}")
        else:
            super().__init__(f"no release of {name}{cond.replace(' satisfy ', ' satisfies ')} installs on {where}: {counts}")


@dataclass
class Advisory:
    id: str
    aliases: list = field(default_factory=list)
    summary: str = ""
    fixed_in: list = field(default_factory=list)
    severity: Optional[str] = None
    malicious: bool = False
    extrapolated: bool = False        # matched only by a range reaching past the newest version the advisory lists


_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_ID_RANK = {"PYSEC": 0, "GHSA": 1, "MAL": 2}      # which database's id names a merged advisory


def merge_aliases(advs: list) -> list:
    """One Advisory per vulnerability.  Databases republish the same flaw under their own id (a PYSEC and a GHSA record
    for one CVE) and list each other as aliases; counting them separately made 'requests==2.19.0 itself has 10 known
    advisories' mean 5.  Records that share an id or alias are merged: the id from the preferred database names the
    group, the other ids become aliases, the highest severity and every fixed version are kept."""
    parent = list(range(len(advs)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict = {}
    for i, a in enumerate(advs):
        for tok in {a.id, *a.aliases}:
            j = owner.setdefault(tok, i)
            if j != i:
                parent[find(i)] = find(j)
    groups: dict = {}
    for i, a in enumerate(advs):
        groups.setdefault(find(i), []).append(a)
    out = []
    for members in groups.values():
        if len(members) == 1:
            out.append(members[0])
            continue
        members.sort(key=lambda a: (_ID_RANK.get(a.id.split("-")[0], 3), a.id))
        head = members[0]
        ids = {a.id for a in members} | {t for a in members for t in a.aliases}
        sevs = [a.severity for a in members if a.severity]
        out.append(Advisory(id=head.id, aliases=sorted(ids - {head.id}),
                            summary=next((a.summary for a in members if a.summary), ""),
                            fixed_in=sorted({f for a in members for f in a.fixed_in}),
                            severity=max(sevs, key=lambda x: _SEV_RANK.get(x, 0)) if sevs else None,
                            malicious=any(a.malicious for a in members),
                            extrapolated=all(a.extrapolated for a in members)))
    return sorted(out, key=lambda a: a.id)


@dataclass(frozen=True)
class PkgRef:
    ecosystem: str
    name: str
    version: str

    def label(self) -> str:
        return f"{self.name}=={self.version}" if self.ecosystem == "pypi" else f"{self.name}@{self.version}"


@dataclass
class Closure:
    refs: list                        # root first
    notes: list = field(default_factory=list)
    incomplete: bool = False          # True when some node's dependencies could not be determined
    edges: Optional[list] = None      # (i, j) pairs, sorted: refs[i] requires refs[j].  None: the backend did not record them


def normal_extras(names) -> tuple:
    """Extra names sorted, without repeats, and normalised the way pip compares them, like package names (PEP 685):
    "Socks", "socks" and " socks " are one extra.  A single string, or any other single value, is one name."""
    if names is None:
        return ()
    if isinstance(names, str) or not isinstance(names, (list, tuple, set, frozenset)):
        names = (names,)
    return tuple(sorted({canonicalize_name(str(e).strip()) for e in names if str(e).strip()}))


@dataclass
class InstallRequest:
    ecosystem: str
    name: str
    version: Optional[str] = None
    source: str = "structured"        # structured | text
    raw: str = ""
    specifier: str = ""               # non-exact specifier text: pypi, e.g. ">=2,<3"; npm, a range or a tag, e.g. "^3.0.0", "next"
    unvettable: str = ""              # set when the install form cannot be inspected: why
    unvettable_kind: str = ""         # "remote" (URL / VCS / alternate index) | "local" (file or path not visible)
    extras: tuple = ()                # PyPI extras asked for, as in requests[socks]: the packages they add are vetted too
    prereleases: bool = False         # the installer may pick a pre-release: pip --pre, uv --prerelease allow, poetry --allow-prereleases
    dependency_prereleases: bool = False   # ... for the packages it pulls in too: pip --pre, uv --prerelease allow, pipenv --pre, PIP_PRE
                                           # (poetry's --allow-prereleases, pdm's --pre and rye's --pre are for the package named only)

    def __post_init__(self):
        self.extras = normal_extras(self.extras)


# --------------------------------------------------------------------------- intel backends

class _FetchAgain(Exception):
    """For a caller waiting on an answer that another caller was fetching: that fetch ended without an answer the waiter has
    to take, so the waiter fetches it itself.  Either the caller that was fetching was cancelled (its decision ran out of
    time), or the registry could not be reached (IntelError): each decision fails closed on its own requests only."""


_EARLY = contextvars.ContextVar("depsguard_early", default=False)     # True inside the requests _Ahead starts


def _trim(cache: dict, ttl: Optional[float], limit: Optional[int]) -> None:
    """Drop the entries of a _once cache that have expired, and past `limit` entries the oldest, from its front (the cache holds its
    entries in the order their fetches started).  A fetch in flight is never dropped: trimming stops at it."""
    now = time.monotonic()
    while cache:
        key, entry = next(iter(cache.items()))
        if isinstance(entry, asyncio.Future):
            break
        if (limit is None or len(cache) <= limit) and (ttl is None or now - entry[0] < ttl):
            break
        del cache[key]


async def _once(cache: dict, key, factory, ttl: Optional[float] = None, limit: Optional[int] = None):
    """Run factory() at most once per key (and per ttl seconds), even under concurrent callers.
    Completed entries are stored as (monotonic_timestamp, value); in-flight ones as a Future.  A caller that is cancelled
    while it waits for someone else's fetch does not cancel that fetch (shield), and if the caller that was fetching is
    cancelled, a waiter takes over instead of failing with it.  A failure is never stored, and a registry that could not be
    reached (IntelError) is not passed on either: a waiter then asks the registry itself, so that only a decision's own
    requests can make it fail closed, and two decisions in one message decide as they would one after the other.  (A request
    started early, by _Ahead, is one no decision made.)  A "not found" is an answer, not a failure, and is passed on."""
    while True:
        entry = cache.get(key)
        if entry is None:
            break
        if isinstance(entry, asyncio.Future):
            try:
                return await asyncio.shield(entry)
            except _FetchAgain:
                continue
        stamp, val = entry
        if ttl is None or time.monotonic() - stamp < ttl:
            return val
        cache.pop(key, None)
        break
    fut = asyncio.get_running_loop().create_future()
    cache[key] = fut
    try:
        val = await factory()
    except BaseException as e:
        cache.pop(key, None)
        if not fut.done():
            passed_on = isinstance(e, Exception) and not isinstance(e, IntelError)
            fut.set_exception(e if passed_on else _FetchAgain())
            fut.exception()  # mark retrieved
        raise
    cache[key] = (time.monotonic(), val)
    _trim(cache, ttl, limit)                                # a long-running service keeps what it looked up lately, not all of it
    if not fut.done():
        fut.set_result(val)
    return val


class _Ahead:
    """Registry requests started before the resolver asks for them.

    The resolver still takes every decision itself, in its own order, from the same cached answers, so starting requests
    early can only make it quicker; it cannot change what it concludes.  A request that fails here because the registry
    could not be reached decides nothing: the failure is not remembered, and a resolver that was already waiting for that
    answer is not handed it (see _once).  The resolver asks again when, and only when, it needs that answer, and meets a
    failure only in a request of its own (fail-closed)."""

    def __init__(self):
        self.running: set = set()

    def start(self, coro) -> None:
        ctx = contextvars.copy_context()    # the task runs in a copy of this context that says "early"; the walk's stays as it is
        ctx.run(_EARLY.set, True)
        task = ctx.run(asyncio.ensure_future, coro)
        self.running.add(task)
        task.add_done_callback(self._done)

    def _done(self, task) -> None:
        self.running.discard(task)
        if not task.cancelled():
            task.exception()                # mark retrieved: nobody awaits these tasks one by one

    def cancel(self) -> None:
        """Stop the requests started here, for a walk that has been cancelled.  Whoever else waits for one of their answers
        fetches it itself (see _once)."""
        for task in list(self.running):
            task.cancel()

    async def drain(self) -> None:
        """Wait until every request started here has finished, so that a walk leaves nothing running behind it.
        (asyncio.wait, not gather: if the caller is cancelled, requests that other callers share are not cancelled.)"""
        while self.running:
            await asyncio.wait(list(self.running))


class Intel:
    name = "base"
    ecosystems: tuple = ()
    MAX_CLOSURE = 500             # packages: a dependency tree this large is not walked to its end (flagged incomplete -> warn)

    def __init__(self, client: httpx.AsyncClient, concurrency: int = 8, ttl: float = 600.0):
        self.client = client
        self.ttl = ttl
        self.sem = asyncio.Semaphore(concurrency)
        self.http_calls = 0

    async def _request(self, method: str, url: str, **kw):
        async with self.sem:
            self.http_calls += 1
            try:
                r = await self.client.request(method, url, timeout=30, **kw)
            except httpx.HTTPError as e:
                raise IntelError(f"{type(e).__name__}: {e}") from e
        if r.status_code == 404:
            raise NotFound(url)
        if r.status_code >= 400:
            raise IntelError(f"HTTP {r.status_code} from {url}")
        return r.json()

    async def _request_text(self, method: str, url: str, **kw) -> str:
        async with self.sem:
            self.http_calls += 1
            try:
                r = await self.client.request(method, url, timeout=30, **kw)
            except httpx.HTTPError as e:
                raise IntelError(f"{type(e).__name__}: {e}") from e
        if r.status_code == 404:
            raise NotFound(url)
        if r.status_code >= 400:
            raise IntelError(f"HTTP {r.status_code} from {url}")
        return r.text

    async def resolve_version(self, req: InstallRequest) -> str:
        raise NotImplementedError

    async def closure(self, eco: str, name: str, version: str, extras: tuple = (), prereleases: bool = False) -> Closure:
        """The dependency tree of one release, with the packages that the requested `extras` of that release add.  prereleases:
        the installer may pick a pre-release of any package in it (pip --pre), not only a final release."""
        raise NotImplementedError

    async def advisories(self, refs: list) -> dict:
        raise NotImplementedError

    async def prescreen(self, req: "InstallRequest") -> list:
        """Malware-feed advisories that already cover this request by name (and by version when one is pinned),
        checked before any registry lookup.  Backends without a local feed return nothing."""
        return []

    async def name_malware(self, req: "InstallRequest") -> list:
        """Malware-feed advisories that list this name for any version.  Used only to explain a 'not found': a removed
        package that the feed knew as malicious deserves a better reason than 'possibly hallucinated'."""
        return []

    def data_info(self) -> dict:
        """Provenance of the data behind a decision (snapshot id and source commits); empty for live backends."""
        return {}


# "extra == 'socks'" (either side, any comparison) in a marker as packaging writes it out: str(marker) uses double quotes
_MARKER_EXTRA = re.compile(r'\bextra\s*(?:===|==|!=|~=|<=|>=|<|>|not\s+in|in)\s*"([^"]*)"'
                           r'|"([^"]*)"\s*(?:===|==|!=|~=|<=|>=|<|>|not\s+in|in)\s*extra\b')


def _applies(marker, active) -> Optional[bool]:
    """Whether a requirement's marker switches it on here, for one of the extras in `active` ("" for none); None when packaging
    cannot evaluate it (UndefinedComparison: extra ~= "a", python_version ~= "x"), which the walk records as a gap."""
    try:
        return any(marker.evaluate({**PY_ENV, "extra": e}) for e in active)
    except ValueError:
        return None


def _extras_used(requires_dist: list, extras: tuple) -> set:
    """Those of `extras` (normalised) that some requirement of a release depends on: its marker compares `extra` with the
    name, whatever else it says (platform, Python version), or it switches the requirement on here the way the walk reads
    it.  An extra outside this set adds no package to the release's tree."""
    used: set = set()
    for rs in requires_dist:
        try:
            marker = Requirement(rs).marker
        except InvalidRequirement:
            continue
        if marker is None:
            continue
        for m in _MARKER_EXTRA.finditer(str(marker)):
            used.add(canonicalize_name(m.group(1) if m.group(1) is not None else m.group(2)))
        try:
            if not marker.evaluate({**PY_ENV, "extra": ""}):
                used |= {e for e in extras if marker.evaluate({**PY_ENV, "extra": e})}
        except ValueError:          # e.g. 'extra ~= "a"' (UndefinedComparison): cannot tell, so do not claim the extra adds nothing
            used |= set(extras)
    return used & set(extras)


class PyPIIntel(Intel):
    name = "pypi-json"
    ecosystems = ("pypi",)
    BASE = "https://pypi.org"
    LOOK_AHEAD = True                 # False: a strictly sequential walk (the tests check that both give the same closure)
    MAX_TRIED = 100                   # releases select looks at, newest first, for one that installs here: one request each
    CACHE_MAX = 20_000                # version lists, and release records, kept at most (each also expires after ttl seconds)

    def __init__(self, client, concurrency: int = 8, ttl: float = 600.0):
        super().__init__(client, concurrency, ttl)
        self._versions: dict = {}
        self._releases: dict = {}

    async def versions(self, name: str) -> dict:
        key = canonicalize_name(name)

        async def go():
            d = await self._request("GET", f"{self.BASE}/simple/{key}/",
                                    headers={"Accept": "application/vnd.pypi.simple.v1+json"})
            raw = d.get("versions")
            if raw is None:  # older index without PEP 700 'versions'
                legacy = await self._request("GET", f"{self.BASE}/pypi/{key}/json")
                raw = list((legacy.get("releases") or {}).keys())
            out = {}
            for s in raw:
                try:
                    out[Version(s)] = s
                except InvalidVersion:
                    continue
            return out

        return await _once(self._versions, key, go, self.ttl, self.CACHE_MAX)

    async def _wheel_metadata(self, urls: list):
        """PyPI's JSON `requires_dist` is null for many older releases even when the wheel declares dependencies.
        Fall back to the wheel's PEP 658 `.metadata` sibling (metadata only, no wheel download, nothing executed).
        A wheel with no such file (404) leaves the dependencies "unknown", which warns; a file server that could not be
        reached raises IntelError, which the guard turns into a block (fail-closed)."""
        wheels = [u for u in urls if u.get("packagetype") == "bdist_wheel"
                  and str(u.get("url", "")).startswith("https://files.pythonhosted.org/")]
        wheels.sort(key=lambda u: ("none-any" not in u.get("filename", ""), u.get("filename", "")))
        failed = None
        for u in wheels[:2]:
            try:
                text = await self._request_text("GET", u["url"] + ".metadata", follow_redirects=True)
            except NotFound:
                continue                    # this wheel has no .metadata file: try the next one
            except IntelError as e:         # the file server could not be reached: that is an outage, not an answer
                failed = e
                continue
            msg = Parser().parsestr(text, headersonly=True)
            return msg.get_all("Requires-Dist") or [], msg.get("Requires-Python"), "wheel-metadata"
        if failed is not None:              # cannot tell whether this release has dependencies: fail closed, do not guess
            raise failed
        return [], None, "unknown"

    async def release(self, name: str, version: str) -> dict:
        key = (canonicalize_name(name), version)

        async def go():
            d = await self._request("GET", f"{self.BASE}/pypi/{key[0]}/{quote(version, safe='')}/json")
            info = d.get("info") or {}
            advs = []
            for v in d.get("vulnerabilities") or []:
                if v.get("withdrawn"):
                    continue
                lines = (v.get("summary") or v.get("details") or "").strip().splitlines()
                summary = lines[0][:160] if lines else ""
                advs.append(Advisory(id=v.get("id", ""), aliases=list(v.get("aliases") or []), summary=summary,
                                     fixed_in=list(v.get("fixed_in") or []),
                                     malicious=is_malicious(v.get("id", ""), summary)))
            rd, rp, source = info.get("requires_dist"), info.get("requires_python"), "json"
            if rd is None:
                rd, rp2, source = await self._wheel_metadata(d.get("urls") or [])
                rp = rp or rp2
            return {"requires_dist": rd or [], "requires_python": rp, "yanked": bool(info.get("yanked")),
                    "advisories": merge_aliases(advs), "deps_source": source}

        return await _once(self._releases, key, go, self.ttl, self.CACHE_MAX)

    async def candidates(self, name: str, spec: SpecifierSet) -> list:
        """Release strings that satisfy `spec`, newest first (no per-release lookups yet)."""
        specs = list(spec)
        if len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version:
            return [specs[0].version]           # exact pin: no need to list every release
        vs = await self.versions(name)
        return [vs[v] for v in sorted(spec.filter(vs.keys()), reverse=True)]

    @staticmethod
    def _cannot_install(rel: dict) -> str:
        """Why a release cannot be installed under the pinned interpreter: "yanked", or "python" when its Requires-Python
        leaves PY_FULL out; "" when it can be."""
        if rel["yanked"]:
            return "yanked"
        rp = rel["requires_python"]
        if rp:
            try:
                if not SpecifierSet(rp).contains(PY_FULL, prereleases=True):
                    return "python"
            except Exception:
                pass
        return ""

    async def select(self, name: str, spec: SpecifierSet) -> str:
        """The newest release that satisfies `spec` and installs under the pinned interpreter, for the requested package.
        Release records are read one at a time, newest first, so a package whose newest release installs costs one request."""
        cands, why = await self.candidates(name, spec), []
        for s in cands[:self.MAX_TRIED]:
            w = self._cannot_install(await self.release(name, s))     # NotFound propagates for a listed, missing release
            if not w:
                return s
            why.append(w)
        if not cands:
            raise NotFound(f"no installable version of {name} satisfies '{spec}'")
        raise NoInstallableRelease(name, spec, len(cands), why)

    async def select_fit(self, name: str, spec: SpecifierSet, fits) -> tuple:
        """Like select, but prefer the newest release for which fits(version, release) holds, i.e. whose own
        requirements agree with the versions already chosen.  pip backtracks the same way: the newest
        sphinxcontrib-websupport is skipped when it needs a newer Sphinx than the one being installed.
        Returns (version, fitted); fitted is False when every candidate clashes and the newest one was returned.
        Only the 16 newest releases are tried.  When none of them installs here, the dependency is left unresolved and the
        walk flags the tree incomplete (warn); older releases are not looked at, so that one pick costs at most 16 release
        lookups (the requested package itself is picked by select, which looks further back)."""
        cands, first, why = await self.candidates(name, spec), None, []
        for s in cands[:16]:
            rel = await self.release(name, s)
            w = self._cannot_install(rel)
            if w:
                why.append(w)
                continue
            if fits(s, rel):
                return s, True
            if first is None:
                first = s
        if first is None:
            if not cands:
                raise NotFound(f"no installable version of {name} satisfies '{spec}'")
            raise NoInstallableRelease(name, spec, len(cands), why)
        return first, False

    async def resolve_version(self, req: InstallRequest) -> str:
        if req.version:
            return req.version
        # pip --pre and the like: the newest release the installer may pick includes pre-releases (candidates() filters by the spec)
        return await self.select(req.name, SpecifierSet(req.specifier, prereleases=True if req.prereleases else None))

    async def _lookup(self, name: str, spec: SpecifierSet) -> None:
        """Look-ahead for select_fit: what it asks for first when `name` has to be picked for `spec`, i.e. the version
        list and the newest candidate's release record.  The answers land in the caches select_fit reads."""
        try:
            cands = await self.candidates(name, spec)
            if cands:
                await self.release(name, cands[0])
        except (NotFound, IntelError):
            pass                            # left for the resolver to meet, if it needs this answer

    async def closure(self, eco: str, name: str, version: str, extras: tuple = (), prereleases: bool = False) -> Closure:
        """The dependency closure of one release, resolved the way pip would (see _walk), with the requirements that the
        requested extras of the release switch on.  Requests for the packages the walk is about to pick are started early
        and run side by side; every decision is still taken in the walk's own order, so the closure is the one a strictly
        sequential walk would give (evaluation/ checks this on every case).  prereleases: pick the newest release, a
        pre-release included, for every dependency, as pip --pre does; otherwise pre-releases only as pip takes them without it."""
        ahead = _Ahead()
        try:
            return await self._walk(eco, name, version, ahead, normal_extras(extras), prereleases)
        except asyncio.CancelledError:      # the decision ran out of time (Guard.deadline), or its caller went away: nothing is worth waiting for
            ahead.cancel()
            raise
        finally:
            await ahead.drain()

    async def _walk(self, eco: str, name: str, version: str, ahead: _Ahead, root_extras: tuple = (), prereleases: bool = False) -> Closure:
        root = canonicalize_name(name)
        chosen = {root: version}          # the requested version is final: nothing below may replace it
        # What each dependency's specifier starts from: with pip --pre a pre-release is a candidate like any release (packaging's
        # filter then keeps it); without, packaging keeps one only when the specifier names one or nothing else is there, as pip does.
        anything = SpecifierSet(prereleases=True) if prereleases else SpecifierSet()
        specs: dict = {}
        extras: dict = {root: set(root_extras)} if root_extras else {}    # package -> extras asked of it, by the request or a requirement
        root_rel = None                   # the root's release record, as the walk first read it
        expanded: dict = {}
        notes: list = []
        unknown: list = []
        needs: dict = {}                  # package -> the packages it requires; rebuilt each time the package is expanded
        gap = False                       # a requirement could not be followed or reconciled
        queue = deque([root])
        steps = 0
        started: set = set()              # (package, specifier) pairs whose look-ahead has been started
        capped = False                    # the closure reached MAX_CLOSURE packages

        def satisfied(d: str, spec: SpecifierSet) -> bool:
            """True when a version of `d` is already chosen and `spec` allows it: nothing to pick."""
            cur = chosen.get(d)
            cv = _version(cur)
            return cur is not None and (not spec or (cv is not None and spec.contains(cv, prereleases=True)))

        def look_ahead(n: str, rel: dict) -> None:
            """Start the requests that expanding `n` will make first.  For the first requirement on each package, nothing
            the walk does before reaching it can change whether that package has to be picked or for which specifier,
            so these requests are ones the walk makes anyway: they only start earlier and side by side.  The same
            conditions as in the loop below, without awaiting anything."""
            if len(chosen) + len(started) >= self.MAX_CLOSURE:
                return                      # past the cap the walk picks nothing new: no early requests either
            seen: dict = {}
            active = set(extras.get(n, set())) | {""}
            for rs in rel["requires_dist"]:
                try:
                    r = Requirement(rs)
                except InvalidRequirement:
                    continue
                if r.url or (r.marker and not _applies(r.marker, active)):      # (one it cannot evaluate: no early request)
                    continue
                d = canonicalize_name(r.name)
                if d == root:
                    continue
                first = d not in seen
                spec = seen.get(d, specs.get(d, anything)) & r.specifier
                seen[d] = spec
                if first and not satisfied(d, spec) and (d, str(spec)) not in started:
                    if len(chosen) + len(started) >= self.MAX_CLOSURE:
                        return
                    started.add((d, str(spec)))
                    ahead.start(self._lookup(d, spec))

        def clashes(d: str, rel: dict) -> list:
            """Requirements of a candidate release of `d` that the versions chosen so far would violate."""
            active, bad = set(extras.get(d, set())) | {""}, []
            for rs in rel["requires_dist"]:
                try:
                    r = Requirement(rs)
                except InvalidRequirement:
                    continue
                if r.url or not r.specifier:
                    continue
                if r.marker and not _applies(r.marker, active):     # (one it cannot evaluate is a gap of the walk's)
                    continue
                t = canonicalize_name(r.name)
                cv = _version(chosen.get(t))
                if cv is not None and not r.specifier.contains(cv, prereleases=True):
                    bad.append(f"{r.name}{r.specifier} (chosen: {chosen[t]})")
            return bad

        while queue and steps < 400:
            steps += 1
            n = queue.popleft()
            v = chosen[n]
            sig = (v, frozenset(extras.get(n, set())))
            if expanded.get(n) == sig:
                continue
            expanded[n] = sig
            needs[n] = set()
            rel = await self.release(n, v)      # NotFound here means the root itself does not exist
            if n == root and root_rel is None:
                root_rel = rel
            if rel["deps_source"] == "unknown":
                unknown.append(f"{n}=={v}")
            active = set(extras.get(n, set())) | {""}
            if self.LOOK_AHEAD:
                look_ahead(n, rel)
            for rs in rel["requires_dist"]:
                try:
                    req = Requirement(rs)
                except InvalidRequirement:
                    notes.append(f"unparseable requirement {rs!r} in {n}=={v}")
                    gap = True
                    continue
                if req.url:
                    notes.append(f"{n}=={v}: direct-URL dependency {req.name} skipped")
                    gap = True
                    continue
                applies = _applies(req.marker, active) if req.marker else True
                if applies is None:
                    notes.append(f"{n}=={v}: requirement {rs!r} has a marker that cannot be evaluated")
                    gap = True
                    continue
                if not applies:
                    continue
                d = canonicalize_name(req.name)
                spec = specs.get(d, anything) & req.specifier
                specs[d] = spec
                changed = False
                if req.extras:
                    cur = extras.setdefault(d, set())
                    if not set(req.extras) <= cur:
                        cur |= set(req.extras)
                        changed = True
                if d == root:                   # a dependency that needs the root again (cycle): never swap the root's version
                    needs[n].add(d)
                    rv = _version(version)
                    if spec and rv is not None and not spec.contains(rv, prereleases=True):
                        notes.append(f"{n}=={v} requires {req.name}{req.specifier}, which the requested {name}=={version} does not satisfy")
                        gap = True
                    if changed:
                        queue.append(d)
                    continue
                try:
                    cur_v = chosen.get(d)
                    if not satisfied(d, spec):
                        if cur_v is None and len(chosen) >= self.MAX_CLOSURE:
                            capped = True
                            break
                        newv, fitted = await self.select_fit(d, spec, lambda s, r_, d=d: not clashes(d, r_))
                        if not fitted:
                            bad = clashes(d, await self.release(d, newv))
                            notes.append(f"{n}=={v} requires {req.name}{req.specifier}, but even its newest installable release "
                                         f"({newv}) conflicts with {', '.join(bad)}; pip may pick differently")
                            gap = True
                        if newv != cur_v:
                            chosen[d] = newv
                            changed = True
                except NotFound as e:
                    notes.append(f"{n}=={v} requires {req.name}{req.specifier}: not resolvable ({e})")
                    gap = True
                    continue
                needs[n].add(d)
                if changed:
                    queue.append(d)
            if capped:
                break
        if capped:
            notes.append(f"dependency expansion stopped at {self.MAX_CLOSURE} packages; the closure is truncated")
            gap = True
        elif queue:
            notes.append("dependency expansion stopped after 400 steps; the closure is truncated")
            gap = True
        if unknown:
            notes.append("dependency metadata unavailable (no JSON requires_dist, no wheel metadata) for: "
                         + ", ".join(unknown[:6]))
        if root_extras and root_rel is not None and root_rel["deps_source"] != "unknown":
            # pip warns about an extra the release does not offer and installs the release without it: the tree vetted here.
            # The note goes first, so that the last note still explains a gap when there is one (the reason quotes the last).
            used = _extras_used(root_rel["requires_dist"], root_extras)
            notes[:0] = [f"no requirement of {name}=={version} depends on the extra '{e}', so it adds no packages"
                         for e in root_extras if e not in used]
        pos = {n: i for i, n in enumerate(chosen)}
        edges = sorted({(pos[a], pos[b]) for a, bs in needs.items() for b in bs if a in pos and b in pos})
        return Closure([PkgRef(eco, n, v) for n, v in chosen.items()], notes, incomplete=bool(unknown) or gap, edges=edges)

    async def advisories(self, refs: list) -> dict:
        rels = await asyncio.gather(*(self.release(r.name, r.version) for r in refs))
        return {r: rel["advisories"] for r, rel in zip(refs, rels)}


_CVSS3_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
            "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> Optional[float]:
    """CVSS v3.0/v3.1 base score from a vector such as 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', else None."""
    try:
        parts = vector.split("/")
        if not parts[0].startswith("CVSS:3."):
            return None
        m = dict(p.split(":", 1) for p in parts[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        w = _CVSS3_W
        iss = 1 - (1 - w["CIA"][m["C"]]) * (1 - w["CIA"][m["I"]]) * (1 - w["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        if impact <= 0:
            return 0.0
        expl = 8.22 * w["AV"][m["AV"]] * w["AC"][m["AC"]] * pr * w["UI"][m["UI"]]
        return _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10.0))
    except (KeyError, ValueError):
        return None


def _cvss_label(score: float) -> str:
    return "NONE" if score == 0 else "LOW" if score < 4 else "MEDIUM" if score < 7 else "HIGH" if score < 9 else "CRITICAL"


def severity_of(rec: dict) -> Optional[str]:
    """Severity label of an OSV record: GitHub's database_specific.severity when present (GHSA records), else computed
    from a CVSS v3 vector (most PYSEC records carry only the vector).  None when neither exists (MAL-* records)."""
    sev = (rec.get("database_specific") or {}).get("severity")
    if sev:
        s = str(sev).upper()
        return {"MODERATE": "MEDIUM"}.get(s, s)
    for s in rec.get("severity") or []:
        if str(s.get("type", "")).upper() == "CVSS_V3":
            score = cvss3_score(str(s.get("score", "")))
            if score is not None:
                return _cvss_label(score)
    return None


def _osv_to_advisory(rec: dict) -> Advisory:
    summary = (rec.get("summary") or (rec.get("details") or "").strip().split("\n")[0])[:160]
    fixed = sorted({e["fixed"] for a in rec.get("affected", []) for rg in a.get("ranges", [])
                    for e in rg.get("events", []) if "fixed" in e})
    return Advisory(id=rec["id"], aliases=list(rec.get("aliases") or []), summary=summary, fixed_in=fixed,
                    severity=severity_of(rec), malicious=is_malicious(rec["id"], summary))


class DepsDevOsvIntel(Intel):
    """Live-services backend.  Request/response shapes follow the public deps.dev v3 and OSV v1 docs and were checked
    against real responses recorded by scripts/live_check.py (fixtures/live; test_live_replay.py replays them offline).

    deps.dev lists a release without dependencies both when it has none and when it holds no metadata for it (old
    sdist-only uploads: ansible-base 2.10.0 came back as one node, no edges, no error).  So the registry is asked
    about every node without outgoing edges, and a missing dependency list marks the closure incomplete (warn)
    instead of reading as "no dependencies".

    PyPI and npm only: those two were checked against real answers.  The install commands of other ecosystems (cargo add,
    go get) are still read, and get the answer for an ecosystem the backend does not support (warn), as with every backend."""
    name = "deps.dev+osv"
    ecosystems = ("pypi", "npm")
    DEPSDEV = "https://api.deps.dev/v3"
    OSV = "https://api.osv.dev/v1"
    SYSTEM = {"pypi": "PYPI", "npm": "NPM"}
    OSV_ECO = {"pypi": "PyPI", "npm": "npm"}
    BATCH = 1000                      # OSV querybatch accepts at most 1000 queries per call
    MAX_PAGES = 20

    def __init__(self, client, concurrency: int = 8, ttl: float = 600.0, registry: Optional["Intel"] = None,
                 verify_deps: bool = True):
        super().__init__(client, concurrency, ttl)
        self.registry = (registry or PyPIIntel(client, concurrency, ttl)) if verify_deps else None

    @staticmethod
    def _pkg(eco: str, name: str) -> str:
        """Both services want PEP 503-normalised PyPI names."""
        return canonicalize_name(name) if eco == "pypi" else name

    async def resolve_version(self, req: InstallRequest) -> str:
        if req.version:
            return req.version
        d = await self._request("GET", f"{self.DEPSDEV}/systems/{self.SYSTEM[req.ecosystem]}/packages/"
                                       f"{quote(self._pkg(req.ecosystem, req.name), safe='')}")
        versions = d.get("versions") or []
        keys = [v["versionKey"]["version"] for v in versions if v.get("versionKey")]
        if req.ecosystem == "pypi" and (req.specifier or req.prereleases):     # honour "pip install 'pkg<2'" and pip install --pre
            spec, ok = SpecifierSet(req.specifier, prereleases=True if req.prereleases else None), []
            for s in keys:
                try:
                    if spec.contains(Version(s)):
                        ok.append((Version(s), s))
                except InvalidVersion:
                    continue
            if not ok:
                raise NotFound(f"{req.name}: no version satisfies '{req.specifier}'")
            return max(ok)[1]
        pick = next((v for v in versions if v.get("isDefault")), None)
        if pick:
            return pick["versionKey"]["version"]
        if not keys:
            raise NotFound(f"{req.name}: no versions")
        return keys[-1]

    async def _deps_known(self, name: str, version: str) -> bool:
        """True when the registry holds a dependency list for this release (an empty one counts)."""
        try:
            rel = await self.registry.release(name, version)
        except NotFound:
            return False            # deps.dev still lists a release the registry no longer serves
        return rel["deps_source"] != "unknown"

    async def closure(self, eco: str, name: str, version: str, extras: tuple = (), prereleases: bool = False) -> Closure:
        cl = await self._graph(eco, name, version)
        extras = normal_extras(extras)
        if extras:          # deps.dev resolves a release without extras: what they add was never looked at (last note: the reason quotes it)
            which = ("the extras " if len(extras) > 1 else "the extra ") + ", ".join("'" + e + "'" for e in extras)
            cl.notes.append(f"deps.dev resolves {name} {version} without extras, so the packages that {which} may add were not vetted")
            cl.incomplete = True
        if prereleases:     # nor does it pick pre-releases for the dependencies, as pip --pre may
            cl.notes.append(f"deps.dev resolves the dependencies of {name} {version} to final releases, so pre-releases that the "
                            "installer may pick for them were not vetted")
            cl.incomplete = True
        return cl

    async def _graph(self, eco: str, name: str, version: str) -> Closure:
        """The tree deps.dev resolved for one release, checked against the registry (see the class docstring)."""
        d = await self._request("GET", f"{self.DEPSDEV}/systems/{self.SYSTEM[eco]}/packages/"
                                       f"{quote(self._pkg(eco, name), safe='')}/versions/{quote(version, safe='')}:dependencies")
        raw = d.get("nodes") or []
        has_deps = {e.get("fromNode") for e in d.get("edges") or []}
        order = sorted(range(len(raw)), key=lambda i: raw[i].get("relation") != "SELF")
        refs, notes = [], []
        if len(order) > self.MAX_CLOSURE:
            notes.append(f"deps.dev lists {len(order)} packages; only the first {self.MAX_CLOSURE} are vetted, the closure is truncated")
            order = order[:self.MAX_CLOSURE]
        for i in order:
            vk = raw[i]["versionKey"]
            refs.append(PkgRef(eco, vk["name"], vk["version"]))
            notes += [f"{vk['name']}@{vk['version']}: {e}" for e in (raw[i].get("errors") or [])]
        if d.get("error"):
            notes.append(f"deps.dev: {d['error']}")
        if not refs:
            if d.get("error"):      # the package exists but deps.dev could not resolve it: vet the root alone, flagged incomplete
                return Closure([PkgRef(eco, name, version)], notes, incomplete=True)
            raise NotFound(f"{name}@{version}: empty dependency graph")
        incomplete = bool(notes)
        pos = {raw_i: k for k, raw_i in enumerate(order)}
        edges = sorted({(pos[e["fromNode"]], pos[e["toNode"]]) for e in d.get("edges") or []
                        if e.get("fromNode") in pos and e.get("toNode") in pos})
        if self.registry is not None and eco == "pypi":
            leaves = [raw[i]["versionKey"] for i in order if i not in has_deps]
            before = self.registry.http_calls
            known = await asyncio.gather(*(self._deps_known(vk["name"], vk["version"]) for vk in leaves))
            self.http_calls += self.registry.http_calls - before
            unknown = [f"{vk['name']}=={vk['version']}" for vk, ok in zip(leaves, known) if not ok]
            if unknown:
                notes.append("dependency metadata unavailable (no JSON requires_dist, no wheel metadata) for: "
                             + ", ".join(unknown[:6]))
                incomplete = True
        return Closure(refs, notes, incomplete=incomplete, edges=edges)

    async def _query_ids(self, chunk: list) -> list:
        """OSV querybatch for one chunk of refs, following next_page_token until every query is exhausted."""
        queries = [{"package": {"name": self._pkg(r.ecosystem, r.name), "ecosystem": self.OSV_ECO[r.ecosystem]},
                    "version": r.version} for r in chunk]
        ids: list = [[] for _ in chunk]
        pending = list(range(len(chunk)))
        for _ in range(self.MAX_PAGES):
            if not pending:
                break
            res = await self._request("POST", f"{self.OSV}/querybatch",
                                      json={"queries": [queries[i] for i in pending]})
            results = res.get("results", [])
            if len(results) != len(pending):
                raise IntelError(f"OSV querybatch returned {len(results)} results for {len(pending)} queries")
            nxt = []
            for i, x in zip(pending, results):
                ids[i] += [v["id"] for v in (x.get("vulns") or [])]
                if x.get("next_page_token"):
                    queries[i] = {**queries[i], "page_token": x["next_page_token"]}
                    nxt.append(i)
            pending = nxt
        if pending:
            raise IntelError("OSV querybatch pagination did not terminate")     # never silently truncate advisories
        return ids

    async def name_malware(self, req: "InstallRequest") -> list:
        """Malware records OSV holds for this name, any version: explains a 'not found' for a removed malicious package."""
        eco = req.ecosystem.lower()
        if eco not in self.OSV_ECO:
            return []
        body: dict = {"package": {"name": self._pkg(eco, req.name), "ecosystem": self.OSV_ECO[eco]}}
        found: dict = {}
        for _ in range(self.MAX_PAGES):
            try:
                res = await self._request("POST", f"{self.OSV}/query", json=body)
            except NotFound:        # OSV answers 200 {} for an unknown package; a 404 still means "no records"
                return [found[k] for k in sorted(found)]
            for rec in res.get("vulns") or []:
                if not rec.get("withdrawn"):
                    adv = _osv_to_advisory(rec)
                    if adv.malicious:
                        found[adv.id] = adv
            if not res.get("next_page_token"):
                return [found[k] for k in sorted(found)]
            body = {**body, "page_token": res["next_page_token"]}
        raise IntelError("OSV query pagination did not terminate")

    async def advisories(self, refs: list) -> dict:
        ids_per_ref: list = []
        for i in range(0, len(refs), self.BATCH):
            ids_per_ref += await self._query_ids(refs[i:i + self.BATCH])
        unique = sorted({i for ids in ids_per_ref for i in ids})
        recs = await asyncio.gather(*(self._request("GET", f"{self.OSV}/vulns/{quote(i, safe='')}") for i in unique))
        by_id = {r["id"]: _osv_to_advisory(r) for r in recs if not r.get("withdrawn")}
        return {r: merge_aliases([by_id[i] for i in ids if i in by_id]) for r, ids in zip(refs, ids_per_ref)}


# --------------------------------------------------------------------------- policy + guard

@dataclass
class Policy:
    block_not_found: bool = True            # unknown package/version: likely hallucinated or removed
    block_malicious: bool = True
    block_root_advisories: bool = True      # the requested package itself has known advisories
    block_extrapolated: bool = False        # ... also when every match is an extrapolation (warn instead)
    warn_transitive_advisories: bool = True
    block_transitive_severities: tuple = ("CRITICAL",)   # only effective when the backend supplies severity
    fail_closed: bool = True                # intel unreachable -> block (False -> warn)
    unvettable_remote: str = "block"        # install from a URL / VCS / alternate index: cannot be inspected
    unvettable_local: str = "warn"          # install from a file or path whose contents the guard cannot see
    warn_lookalike: bool = True             # a registered name one slip from a very popular package, and not popular itself (lookalike.py)
    lookalike_top: int = 1000               # "very popular": this many of the most downloaded projects ...
    lookalike_min_length: int = 6           # ... whose names are at least this long


class Guard:
    CACHE_MAX = 2048                  # verdicts each cache holds at most (decisions; unknown names): past that the oldest go

    def __init__(self, intel: Intel, policy: Optional[Policy] = None, cache_ttl: float = 600.0, neg_ttl: float = 60.0,
                 audit: Optional[auditlog.AuditLog] = None, deadline: Optional[float] = 60.0, popular=None):
        self.intel = intel
        self.popular = popular            # lookalike.PopularNames, or None: then no name is ever called a look-alike
        self.deadline = deadline          # seconds one decision may take before it is given up as unavailable (None: no limit)
        self.neg_ttl = neg_ttl
        self._neg: OrderedDict = OrderedDict()
        self.policy = policy or Policy()
        self.cache_ttl = cache_ttl
        self._cache: OrderedDict = OrderedDict()
        self.audit = audit
        if audit is not None:                # the first line says which policy and data the lines after it rest on
            try:
                audit.write("start", policy=asdict(self.policy), intel=intel.name, intel_data=intel.data_info(), pid=os.getpid(),
                            **({"lookalike_data": popular.info()} if popular is not None else {}))
            except auditlog.AuditError as e:
                if audit.required:           # a service that must keep a record does not start without being able to
                    raise
                log.error("audit log: the start line could not be written: %s", e)

    @staticmethod
    def _this_request(cached: dict, req, eco: str, version) -> dict:
        """The request fields of a verdict taken from a cache, for the request now made: a cache hit keeps the decision and the tree it
        was made for (the same release), and names the request as it was made this time (Six==1.17.0 after six), so that the
        answer and the audit log record the request that was made."""
        return {**cached, "name": req.name, "version_requested": req.version,
                "purl": None if req.unvettable else sbom.purl(eco, req.name, version or req.version)}

    def _pack(self, req, eco, version, decision, reasons, t0, **extra) -> dict:
        out = {
            "decision": decision, "reasons": reasons,
            "request": {"ecosystem": eco, "name": req.name, **({"extras": list(req.extras)} if req.extras else {}),
                        "version_requested": req.version, "version_resolved": version,
                        # a purl names the package (no extras), at the version vetted, or else at the version asked for
                        "purl": None if req.unvettable else sbom.purl(eco, req.name, version or req.version)},
            "root_advisories": [], "transitive": [], "closure_size": 0, "closure": [], "closure_complete": None,
            "components": [], "notes": [], "policy": asdict(self.policy),
            "intel": self.intel.name, "intel_data": self.intel.data_info(), "cache": "miss", "http_calls": 0,
            "timing_ms": {"total": _ms(t0)},
            "lookalike": self._lookalike(eco, req),
            "lookalike_data": {"popular_names_id": self.popular.id} if self._asks_lookalike(eco, req) else None,
        }
        out.update(extra)
        return out

    def _asks_lookalike(self, eco: str, req) -> bool:
        """Whether the look-alike rule is asked about this request: there is a list, the name is a PyPI name, and the install form is one the
        guard can read (a name taken from a URL or a file is not what the registry knows)."""
        return self.popular is not None and eco == "pypi" and not req.unvettable

    def _lookalike(self, eco: str, req) -> Optional[dict]:
        """The popular package this name looks like, as {"of", "rank", "kind"}: for any verdict, a block for another reason included, so
        that a caller can say "did you mean ...".  Whether it changes the decision is policy.warn_lookalike."""
        if not self._asks_lookalike(eco, req):
            return None
        hit = self.popular.near(req.name, self.policy.lookalike_top, self.policy.lookalike_min_length)
        return None if hit is None else {"of": hit.target, "rank": hit.rank, "kind": hit.kind}

    async def vet(self, req: InstallRequest, context: Optional[dict] = None) -> dict:
        """Vet one install request.  `context` says who asked (for the audit log only; it never changes the decision).  With an
        audit log, the decision is written to it before it is returned, and the verdict carries the receipt: "audit"."""
        out = self._npm_range(req, await self._decide(req))
        return out if self.audit is None else self._record(out, context)

    @staticmethod
    def _npm_range(req: InstallRequest, out: dict) -> dict:
        """The plugin's own rule.  For an npm version range or tag the guard vets the release that deps.dev marks as the default,
        which may not be the release that npm installs: an allow becomes a warn, and every answer that vetted a release says
        so.  The caches keep the answer without this rule, as a bare name (npm install lodash) gets it, so the answer is a copy."""
        version = out["request"].get("version_resolved")
        if req.ecosystem.lower() != "npm" or not req.specifier or not version:
            return out
        note = (f"the guard does not resolve npm version ranges or tags: for '{req.specifier[:60]}' it vetted {version}, the default "
                "release, which may not be the release that npm installs")
        return {**out, "decision": "warn" if out["decision"] == "allow" else out["decision"], "reasons": [*out["reasons"], note]}

    def _record(self, out: dict, context: Optional[dict]) -> dict:
        """Write the decision to the audit log.  The verdict that stays in the cache is the one without a receipt; the one handed
        out is a copy with it.  If the line cannot be written, a log that is `required` turns any verdict but a block into one."""
        try:
            line = self.audit.write("decision", **self._audit_fields(out, context))
        except Exception as e:               # disk full, file gone, damaged log; also a verdict that could not be turned into a line
            log.error("audit log: a decision could not be written: %s: %s", type(e).__name__, e)
            failed = {"written": False, "error": type(e).__name__}     # no path or message: the caller is the agent
            if self.audit.required and out["decision"] != "block":
                return {**out, "decision": "block", "audit": failed,
                        "reasons": ["the audit log cannot be written (fail-closed)", *out["reasons"]]}
            return {**out, "audit": failed}
        return {**out, "audit": {"seq": line["seq"], "hash": line["hash"]}}

    @staticmethod
    def _audit_fields(out: dict, context: Optional[dict]) -> dict:
        r = out["request"]
        advisories = sorted({a["id"] for a in out["root_advisories"]} | {i for t in out["transitive"] for i in t["advisories"]})
        purls = sorted(c["purl"] or f'{c["name"]}=={c["version"]}' for c in out["components"])     # a purl exists for four ecosystems only
        fields = {
            "request": {**{k: r.get(k) for k in ("ecosystem", "name", "version_requested", "version_resolved", "purl")},
                        **({"extras": r["extras"]} if r.get("extras") else {})},
            "decision": out["decision"], "reasons": out["reasons"][:10],
            "closure_size": out["closure_size"], "closure_complete": out["closure_complete"],
            "closure_sha256": hashlib.sha256("\n".join(purls).encode()).hexdigest() if purls else None,
            "advisories": advisories[:50], "advisories_total": len(advisories),
            "cache": out["cache"], "http_calls": out["http_calls"], "ms": round(out["timing_ms"]["total"]),
            "intel": out["intel"], "intel_data": out["intel_data"],
            "policy_sha256": hashlib.sha256(auditlog.canonical(out["policy"]).encode()).hexdigest(),
        }
        if context:
            fields["context"] = context
        return fields

    @staticmethod
    def _fresh(cache: OrderedDict, key, ttl: float) -> Optional[tuple]:
        """The (time, verdict) kept under key while it is younger than ttl; an older one is dropped."""
        hit = cache.get(key)
        if hit is not None and time.time() - hit[0] >= ttl:
            del cache[key]
            hit = None
        return hit

    def _keep(self, cache: OrderedDict, key, out: dict, ttl: float) -> None:
        """Keep a verdict under key.  The cache holds its entries in the order they were made, so the ones that have expired
        are at its front and go first; past CACHE_MAX entries the oldest go too.  A dropped entry only means that the next
        identical request is decided again, from the same data: no decision changes."""
        now = time.time()
        cache.pop(key, None)
        cache[key] = (now, out)
        while cache:
            stamp = next(iter(cache.values()))[0]
            if len(cache) <= self.CACHE_MAX and now - stamp < ttl:
                break
            cache.popitem(last=False)

    async def _decide(self, req: InstallRequest) -> dict:
        """The decision itself.  Unknown packages are negatively cached for neg_ttl seconds, so a hallucinated
        name does not cost a registry round trip every time the agent repeats it."""
        eco = req.ecosystem.lower()
        nkey = (eco, canonicalize_name(req.name) if eco == "pypi" else req.name, req.version, req.specifier, req.extras,
                req.prereleases, req.dependency_prereleases)     # with pre-releases a name may have a release that it has not without
        hit = self._fresh(self._neg, nkey, self.neg_ttl)
        if hit:
            return {**hit[1], "request": self._this_request(hit[1]["request"], req, eco, hit[1]["request"].get("version_resolved")),
                    "cache": "hit", "http_calls": 0, "timing_ms": {"total": 0.0}}
        t0, calls0 = time.perf_counter(), self.intel.http_calls
        try:
            out = await (asyncio.wait_for(self._vet(req), self.deadline) if self.deadline else self._vet(req))
        except asyncio.TimeoutError:      # slow registry or an enormous tree: the same answer as an unreachable registry, nothing cached
            mode = "fail-closed" if self.policy.fail_closed else "fail-open"
            return self._pack(req, eco, None, "block" if self.policy.fail_closed else "warn",
                              [f"intel backend unavailable ({mode}): vetting did not finish within {self.deadline:g} s"],
                              t0, http_calls=self.intel.http_calls - calls0)
        if not req.unvettable and out["reasons"] and out["reasons"][0].startswith("not found in registry"):
            self._keep(self._neg, nkey, out, self.neg_ttl)
        return out

    async def _vet(self, req: InstallRequest) -> dict:
        t0 = time.perf_counter()
        calls0 = self.intel.http_calls
        eco = req.ecosystem.lower()
        if req.unvettable:
            lvl = self.policy.unvettable_remote if req.unvettable_kind == "remote" else self.policy.unvettable_local
            return self._pack(req, eco, None, lvl, [f"cannot vet this install form: {req.unvettable}"], t0)
        if eco not in self.intel.ecosystems:
            return self._pack(req, eco, None, "warn",
                              [f"ecosystem '{eco}' is not supported by backend {self.intel.name}"], t0)
        pre = await self.intel.prescreen(req)
        if pre:                      # known malware: no registry lookup, so a removed package still gets the right reason
            ids = ", ".join(a.id for a in pre[:5]) + (" ..." if len(pre) > 5 else "")
            return self._pack(req, eco, req.version, "block" if self.policy.block_malicious else "warn",
                              [f"known malicious package: {ids} (matched in the malware feed by name, before any registry lookup)"],
                              t0, root_advisories=[asdict(a) for a in pre])
        timing: dict = {}
        version = None
        try:
            ts = time.perf_counter()
            version = await self.intel.resolve_version(req)
            timing["resolve_version"] = _ms(ts)
            key = (eco, canonicalize_name(req.name) if eco == "pypi" else req.name, version, req.extras,     # an extra changes the tree,
                   req.dependency_prereleases)                                                             # and so does pip --pre
            hit = self._fresh(self._cache, key, self.cache_ttl)
            if hit:                                 # the decision and the tree are the cached ones; the request is this one
                out = {**hit[1], "request": self._this_request(hit[1]["request"], req, eco, version)}
                out.update(cache="hit", http_calls=self.intel.http_calls - calls0, timing_ms={"total": _ms(t0), **timing})
                return out
            ts = time.perf_counter()
            closure = await self.intel.closure(eco, req.name, version, extras=req.extras, prereleases=req.dependency_prereleases)
            timing["closure"] = _ms(ts)
            ts = time.perf_counter()
            advs = await self.intel.advisories(closure.refs)
            timing["advisories"] = _ms(ts)
        except NoInstallableRelease as e:    # the name exists, so not "not found"; but no release here to vet.  A definite answer of
            # the registry, not an outage: under a fail-open policy it is still blocked, as a name with nothing to install is
            # (block_not_found), since an installer elsewhere would pick a release the guard never looked at
            block = self.policy.fail_closed or self.policy.block_not_found
            mode = "fail-closed" if self.policy.fail_closed else "blocked as not found" if block else "fail-open"
            return self._pack(req, eco, version, "block" if block else "warn",
                              [f"no release to vet ({mode}): the name is on the registry, but {e}"],
                              t0, http_calls=self.intel.http_calls - calls0)
        except NotFound as e:
            try:
                seen = await self.intel.name_malware(req)
            except IntelError as e2:
                mode = "fail-closed" if self.policy.fail_closed else "fail-open"
                return self._pack(req, eco, version,
                                  "block" if (self.policy.fail_closed or self.policy.block_not_found) else "warn",
                                  [f"intel backend unavailable ({mode}): the registry does not know this package ({e}) "
                                   f"and the malware feed could not be consulted ({e2})"],
                                  t0, http_calls=self.intel.http_calls - calls0)
            lvl = "block" if (self.policy.block_not_found or (seen and self.policy.block_malicious)) else "warn"
            why = f"not found in registry (possibly hallucinated, removed or mistyped): {e}"
            if seen:
                ids = ", ".join(a.id for a in seen[:5]) + (" ..." if len(seen) > 5 else "")
                why += (f"; the malware feed also lists this name ({ids}), "
                        "so it was probably a malicious package that has since been removed")
            return self._pack(req, eco, version, lvl, [why], t0, root_advisories=[asdict(a) for a in seen],
                              http_calls=self.intel.http_calls - calls0)
        except IntelError as e:
            lvl = "block" if self.policy.fail_closed else "warn"
            return self._pack(req, eco, version, lvl,
                              [f"intel backend unavailable ({'fail-closed' if self.policy.fail_closed else 'fail-open'}): {e}"],
                              t0, http_calls=self.intel.http_calls - calls0)

        p = self.policy
        decision, reasons = "allow", []

        def bump(level: str):
            nonlocal decision
            if RANK[level] > RANK[decision]:
                decision = level

        root = closure.refs[0]
        root_adv = advs.get(root, [])
        mal = [(r, a) for r in closure.refs for a in advs.get(r, []) if a.malicious]
        if mal:
            bump("block" if p.block_malicious else "warn")
            reasons.append("malicious-package advisory: " + ", ".join(f"{a.id} ({r.label()})" for r, a in mal[:5]))
        firm = [a for a in root_adv if p.block_extrapolated or not a.extrapolated]
        soft = [a for a in root_adv if a not in firm]
        if firm:
            bump("block" if p.block_root_advisories else "warn")
            ids = ", ".join(a.id for a in firm[:5]) + (" ..." if len(firm) > 5 else "")
            reasons.append(f"{root.label()} itself has {len(firm)} known advisories: {ids}")
        if soft:
            bump("warn")
            ids = ", ".join(a.id for a in soft[:5]) + (" ..." if len(soft) > 5 else "")
            reasons.append(f"{root.label()} matches {len(soft)} older advisories only by extrapolation (this release is newer than "
                           f"any version they list, so they may already be fixed): {ids}")
        trans = [(r, advs[r]) for r in closure.refs[1:] if advs.get(r)]
        if trans:
            crit = [(r, a) for r, lst in trans for a in lst
                    if (a.severity or "") in p.block_transitive_severities and (p.block_extrapolated or not a.extrapolated)]
            names = ", ".join(r.label() for r, _ in trans[:6]) + (" ..." if len(trans) > 6 else "")
            if crit:
                bump("block")
                reasons.append(f"critical advisory in transitive dependency: {crit[0][1].id} ({crit[0][0].label()})")
            elif p.warn_transitive_advisories:
                bump("warn")
                reasons.append(f"{len(trans)} transitive dependencies carry known advisories: {names}")
        if closure.incomplete:
            bump("warn")
            reasons.append("closure may be incomplete: " + (closure.notes[-1] if closure.notes else "dependency metadata unavailable"))
        look = self._lookalike(eco, req) if p.warn_lookalike else None
        if look:
            bump("warn")
            reasons.append(f"the name {req.name[:80]} looks like {look['of']}, the {_ordinal(look['rank'])} most downloaded PyPI project "
                           f"({LOOKALIKE_KINDS.get(look['kind'], look['kind'])}), and is not widely downloaded itself: "
                           "check that it is the package you mean")
        deps: dict = {}
        for i, j in closure.edges or []:
            deps.setdefault(i, []).append(j)
        components = [{"purl": sbom.purl(r.ecosystem, r.name, r.version), "name": r.name, "version": r.version,
                       "depends_on": None if closure.edges is None else sorted(deps.get(i, [])),
                       "advisories": [{**asdict(a), "summary": sbom.trim_summary(a.summary)} for a in advs.get(r, [])]}
                      for i, r in enumerate(closure.refs)]
        out = self._pack(
            req, eco, version, decision, reasons, t0,
            closure_complete=not closure.incomplete,
            root_advisories=[asdict(a) for a in root_adv],
            transitive=[{"package": r.name, "version": r.version, "advisories": [a.id for a in lst]} for r, lst in trans],
            components=components,
            closure_size=len(closure.refs), closure=[r.label() for r in closure.refs[:200]],
            notes=closure.notes[:20], http_calls=self.intel.http_calls - calls0,
            timing_ms={**timing, "total": _ms(t0)},
        )
        self._keep(self._cache, key, out, self.cache_ttl)
        return out


def summarize(v: dict) -> str:
    r = v["request"]
    name = r["name"] + (f'[{",".join(r["extras"])}]' if r.get("extras") else "")
    label = f'{name}=={r["version_resolved"]}' if r.get("version_resolved") else name
    why = "; ".join(v["reasons"]) if v["reasons"] else "no known advisories in the resolved closure"
    look = v.get("lookalike")
    if look and v["decision"] == "block":              # a block for another reason (usually "not found"): what the name may have been meant to be
        why += f"; did you mean {look['of']}? ({LOOKALIKE_KINDS.get(look['kind'], look['kind'])})"
    return (f'{v["decision"].upper()} {r["ecosystem"]}:{label} - {why} '
            f'[closure={v["closure_size"]}, {v["timing_ms"]["total"]} ms, cache={v["cache"]}]')


# --------------------------------------------------------------------------- request extraction

MAX_COMMAND_CHARS = 20_000       # an install command with more arguments than this is not read: shlex is quadratic on one huge token
_SEP = r"(?P<sep>^|[\s;&|`$(!%\"'])"        # also: bash -c "pip ...", os.system('pip ...'), !pip / %pip in notebooks
# pip, pip3, pip3.12, pip-3.6 (a name some distributions gave it), python -mpip and -Impip ("python -m pip" is read at "pip"), and
# python -m pip.__main__
_PIP = r"(?:-[A-Za-z]*m)?pip(?:-?[23](?:\.\d+)?)?(?:\.__main__)?"
_EXE = r"(?:\.exe)?[\"'`)]{0,2}"            # pip.exe; a name in quotes ("pip", 'pip'); $(which pip), `which pip` and "$(which pip)"
_VALUE = r"""(?:"[^"\n]*"|'[^'\n]*'|(?!\d+[<>])[^\s;&|`)"'<>-][^\s;&|`)<>]*)"""
# A redirection, which bash takes anywhere in a command: 2>/dev/null, >log, <&-, &>out.  A number before it (2>) only after a blank,
# and a value is never a number followed by < or >, so that there is one way to read each word (and the reading stays linear).
_REDIRECT = r"(?:[ \t]+\d+|[ \t]*)(?:&>>?|[<>]{1,2}[&|]?)[ \t]*[^\s;&|`)<>]+"
# Options between the installer and its verb, each with or without a value, and redirections: pip --quiet install, pip --timeout 60
# install, uv -q add, pip>/tmp/log install.  At most _MAX_OPTIONS of them, so that a text is read in linear time; a command with more
# is reported as one the guard cannot vet (_long_option_runs), not passed unread.
_OPTION = r"(?:[ \t]+-[^\s;&|`)<>]+(?:[ \t]+" + _VALUE + r")?|" + _REDIRECT + r")"
_MAX_OPTIONS = 12
_FLAGS = _OPTION + "{0,%d}" % _MAX_OPTIONS
# A pattern ends at the verb, at the end of a word; the arguments, to the end of the command ($(...) whole), are measured from
# there (_ARGS_TAIL).  So an install inside the arguments of a command that runs another one is found too: uvx pip install x,
# npx pnpm install.  A quote that opens a word and closes on the same line holds one argument, ; | & included: pip install
# 'requests; python_version>"3"' flask.  A quote after a letter closes the string the command sits in: bash -c 'pip install x' && ...
_END = r"(?=[\s;&|`)\"'<>]|$)"
_ARGS_TAIL = re.compile(r"""(?:[$<>]\([^()\n]*\)|[<>]&|&>|>\||(?<=[\s=])'[^'\n]*'|(?<=[\s=])"[^"\n]*"|[^\n;&|`)])*""")
_BLANKS = re.compile(r"[ \t]*")
_RUN_PREFIX = 1024              # what is read of a command that runs a program (uvx, npx, uv run): its options and the program
_MAX_NESTED = 256                # commands read inside the arguments of such commands, in one message; more are blocked as a whole
# npm 11.5.1's words for its install commands: their aliases and the unambiguous abbreviations npm takes (its lib/utils/cmd-list.js,
# read on 11 Nov 2026; those of init and update computed with that file's own deref on 12 Nov 2026).  npm also turns installTest into
# install-test.  pnpm's, yarn's and bun's are in their own --help and pages (pnpm 10.16.1's command names, read on 12 Nov 2026: update,
# up, upgrade).  init and create fetch and run a package named after their argument (_create_names); update and upgrade install newer
# versions of what the project lists.
_JS_VERBS = {
    "npm": {"install": "add i in ins inst insta instal install isnt isnta isntal isntall",
            "install-test": "install-t install-te install-tes install-test it",
            "ci": "ci clean-install ic install-cl install-cle install-clea install-clean isntall- isntall-c isntall-cl isntall-cle "
                  "isntall-clea isntall-clean",
            "install-ci-test": "cit clean-install- clean-install-t clean-install-te clean-install-tes clean-install-test install-ci "
                               "install-ci- install-ci-t install-ci-te install-ci-tes install-ci-test si sit",
            "exec": "exe exec x",
            "init": "cr cre crea creat create ini init inn inni innit",
            "update": "ud udp udpa udpat udpate up upd upda updat update upg upgr upgra upgrad upgrade"},
    "pnpm": {"install": "i install", "install-test": "it install-test", "add": "add", "dlx": "dlx", "create": "create",
             "update": "up update upgrade"},
    "yarn": {"add": "add", "install": "install", "dlx": "dlx", "create": "create",
             "upgrade": "up upgrade upgrade-interactive"},      # yarn 1's upgrade, yarn 2 and later's up
    "bun": {"add": "a add", "install": "i install", "x": "x", "create": "create", "update": "update"},
}
_JS_VERB = {(tool, w): verb for tool, verbs in _JS_VERBS.items() for verb, words in verbs.items() for w in words.split()}
_JS_WORDS = "|".join(sorted({w.replace("-", "-?") for _, w in _JS_VERB}, key=len, reverse=True))
# Install commands.  The group that matched names the installer (a "_v" group after it holds the verb), and _COMMANDS says how
# its arguments are read; words that name no install (poetry run, npm init) match too, and are left alone.
_CMD = [
    ("pypi", re.compile(_SEP + r"(?:(?P<uvpip>uv" + _EXE + _FLAGS + r"[ \t]+pip)" + _FLAGS + r"[ \t]+(?P<uvpip_v>install|sync)"
                        r"|(?P<pip>" + _PIP + r")" + _EXE + _FLAGS + r"[ \t]+(?P<pip_v>install|download|wheel|lock)"
                        r"|(?P<pipx>pipx)" + _EXE + _FLAGS
                        + r"[ \t]+(?P<pipx_v>install|run|inject|upgrade-all|upgrade-shared|upgrade|reinstall-all|reinstall)"
                        # pipx runpip <environment> <pip's own arguments>: pip install x in that environment
                        r"|(?P<runpip>pipx" + _EXE + _FLAGS + r"[ \t]+runpip" + _FLAGS + r"[ \t]+[^\s;&|`)<>-][^\s;&|`)<>]*)" + _FLAGS
                        + r"[ \t]+(?P<runpip_v>install|download|wheel|lock)"
                        r"|(?P<uvtool>uv" + _EXE + _FLAGS + r"[ \t]+tool)" + _FLAGS + r"[ \t]+(?P<uvtool_v>install|run|upgrade)"
                        r"|(?P<hatch>hatch" + _EXE + _FLAGS + r"[ \t]+env)" + _FLAGS + r"[ \t]+(?P<hatch_v>create)"
                        r"|(?P<pixi>pixi)" + _EXE + _FLAGS + r"[ \t]+(?P<pixi_v>add)"
                        r"|(?P<project>uv|poetry|pdm|rye|pipenv)" + _EXE + _FLAGS     # poetry self add x, rye tools install x
                        + r"[ \t]+(?:(?P<project_sub>self|tools)[ \t]+)?(?P<project_v>add|install|sync|run|update|upgrade)"
                        # python setup.py install and develop, with options and other setup.py commands before them (python setup.py build
                        # install runs each command it is given in turn), as the hook reads it
                        r"|(?P<setup>setup\.py)[\"']?(?:[ \t]+[^\s;&|`)\"'<>]+){0,12}?[ \t]+(?P<setup_v>install|develop)"
                        r"|(?P<alone>easy_install|pip-sync|uvx)" + _EXE + r")" + _END, re.I | re.M)),
    ("npm", re.compile(_SEP + r"(?:(?P<js>npm|pnpm|yarn|bun)" + _EXE + r"(?:[ \t]+(?:global|workspace[ \t]+[^\s;&|`)]+))?"
                       + _FLAGS + r"[ \t]+(?P<js_v>" + _JS_WORDS + r")"          # yarn global add x, yarn workspace app add x
                       r"|(?P<npmaudit>npm" + _EXE + _FLAGS + r"[ \t]+audit)" + _FLAGS + r"[ \t]+(?P<npmaudit_v>fix)"   # npm audit fix
                       r"|(?P<alone>npx|pnpx|bunx|yarn)" + _EXE + r")" + _END, re.I | re.M)),
    ("cargo", re.compile(_SEP + r"(?:(?P<cargo>cargo)" + _EXE + r"(?:[ \t]+\+[\w.-]+)?" + _FLAGS     # cargo +nightly install x: rustup's
                         + r"[ \t]+(?P<cargo_v>add|install|binstall|quickinstall|install-update)"         # choice of toolchain
                         r"|(?P<alone>cargo-binstall|cargo-quickinstall)" + _EXE + r")" + _END, re.I | re.M)),
    ("go", re.compile(_SEP + r"(?P<go>go)" + _EXE + _FLAGS + r"[ \t]+(?P<go_v>get|install|run)" + _END, re.I | re.M)),
    # conda's packages (conda, mamba, micromamba, and pixi but for pixi add --pypi, above), which no backend vets: each is reported
    # in the ecosystem "conda", which the guard answers as one it does not support (warn), as it answers npm, cargo and go in
    # snapshot mode.  conda env create and update install what an environment file lists, pip dependencies in it included.
    ("conda", re.compile(_SEP + r"(?:(?P<conda>conda|mamba|micromamba)" + _EXE + _FLAGS
                         + r"[ \t]+(?:(?P<conda_sub>env)[ \t]+)?(?P<conda_v>install|create|update|upgrade)"
                         r"|(?P<condalock>conda-lock)" + _EXE + _FLAGS + r"[ \t]+(?P<condalock_v>install)"   # what a conda-lock file lists
                         r"|(?P<pixi>pixi)" + _EXE + _FLAGS + r"[ \t]+(?:(?P<pixi_sub>global)[ \t]+(?P<pixi_v>install|update|upgrade|add|sync)"
                         r"|(?P<pixi_v2>install|update|upgrade|exec))"
                         r")" + _END, re.I | re.M)),
]
_INSTALLER = {"uvpip": "uv pip", "pip": "pip", "pipx": "pipx", "uvtool": "uv tool", "hatch": "hatch env", "pixi": "pixi",
              "cargo": "cargo", "go": "go", "setup": "setup.py", "runpip": "pip", "npmaudit": "npm audit", "condalock": "conda-lock"}   # the others are named by what matched: uv, poetry, npm, conda ...
# How the arguments of each install command are read: (the arguments that are not options, whether the project's own files are
# installed too, whose options these are: see _TOOL_OPTS and _OPTS).  The arguments that are not options are
#   packages: each one a package (or a path or URL, which cannot be vetted);
#   first:    the first one is the program run, and names its package unless an option did (uvx --from, npx --package, pipx
#             run --spec); what follows the program is its own;
#   options:  the first one is the program run, which names no package: only the options before it add packages (uv run --with
#             x prog);
#   files:    each one a file of requirements;   skip1: the first one is not a package (pipx inject ENV pkg ...);
#   none:     not packages (a project install: poetry install --with dev);   bare: there are none (yarn alone; yarn build runs a
#             script);   pixi: PyPI packages with --pypi, conda packages without it;
#   create:   the first one names the package that is fetched and run, by the tool's own rule (npm init vite runs create-vite:
#             _create_names); with none, nothing is fetched (npm init alone writes a package.json);
#   gorun:    the first one is the package run: one with @version is fetched (go run x@latest), a local one is not (go run .);
#   envfile:  an environment file installs the packages (conda env create): those named by -f, or else environment.yml.
# The project's own files (its lock file or manifest) are installed "always", or "if none" are named (npm install, go install).  For
# an update (poetry update x, npm update) they are "always": the versions it picks are the ones those files allow (_project_why).
_COMMANDS = {
    ("pip", "install"): ("packages", "", "pip"), ("pip", "download"): ("packages", "", "pip download"),
    ("pip", "wheel"): ("packages", "", "pip wheel"),           # pip download and pip wheel run a source release's build code too
    ("pip", "lock"): ("packages", "", "pip lock"),             # pip 25.1 and later: resolves what it names as pip install does
    ("uv pip", "install"): ("packages", "", "uv pip"), ("uv pip", "sync"): ("files", "", "uv pip"),
    ("pipx", "install"): ("packages", "", "pipx"), ("pipx", "run"): ("first", "", "pipx"), ("pipx", "inject"): ("skip1", "", "pipx"),
    ("easy_install", ""): ("packages", "", "exact"), ("pip-sync", ""): ("files", "if none", "pip-sync"),
    ("uvx", ""): ("first", "", "uv"), ("uv tool", "run"): ("first", "", "uv"), ("uv tool", "install"): ("first", "", "uv"),
    ("uv", "run"): ("options", "", "uv run"), ("uv", "add"): ("packages", "", "uv"), ("uv", "sync"): ("none", "always", "uv"),
    ("uv", "install"): ("packages", "", "uv"),                 # not a uv command: read as it always was
    ("poetry", "add"): ("packages", "", "poetry"), ("poetry", "install"): ("none", "always", "poetry"),
    ("poetry", "sync"): ("none", "always", "poetry"),
    ("pdm", "add"): ("packages", "", "pdm"), ("pdm", "install"): ("none", "always", "pdm"), ("pdm", "sync"): ("none", "always", "pdm"),
    ("rye", "add"): ("packages", "", "rye"), ("rye", "install"): ("packages", "", "rye"), ("rye", "sync"): ("none", "always", "rye"),
    ("pipenv", "install"): ("packages", "if none", "pipenv"), ("pipenv", "sync"): ("none", "always", "pipenv"),
    ("hatch env", "create"): ("none", "always", "project"), ("pixi", "add"): ("pixi", "", "pixi"),
    ("npm", "install"): ("packages", "if none", "npm"), ("npm", "install-test"): ("packages", "if none", "npm"),
    ("npm", "ci"): ("none", "always", "npm"), ("npm", "install-ci-test"): ("none", "always", "npm"),
    ("npm", "exec"): ("first", "", "npm exec"), ("npx", ""): ("first", "", "npx"),
    ("pnpm", "install"): ("packages", "if none", "pnpm"), ("pnpm", "install-test"): ("packages", "if none", "pnpm"),
    ("pnpm", "add"): ("packages", "", "pnpm"), ("pnpm", "dlx"): ("first", "", "pnpm dlx"), ("pnpx", ""): ("first", "", "pnpm dlx"),
    ("yarn", "add"): ("packages", "", "yarn"), ("yarn", "install"): ("none", "always", "yarn"), ("yarn", ""): ("bare", "always", "yarn"),
    ("yarn", "dlx"): ("first", "", "yarn dlx"),
    ("bun", "add"): ("packages", "", "bun"), ("bun", "install"): ("packages", "if none", "bun"), ("bun", "x"): ("first", "", "bunx"),
    ("bunx", ""): ("first", "", "bunx"),
    ("cargo", "add"): ("packages", "", "cargo"), ("cargo", "install"): ("packages", "", "cargo"),
    ("go", "get"): ("packages", "", "go"), ("go", "install"): ("packages", "if none", "go"),     # go install alone: the folder's package
    # read since 12 Nov 2026: the forms the hook held back when the guard was down, but the guard's reader did not read
    ("cargo", "binstall"): ("packages", "", "cargo binstall"), ("go", "run"): ("gorun", "", "go run"),
    ("setup.py", "install"): ("none", "always", "setup.py"), ("setup.py", "develop"): ("none", "always", "setup.py"),
    ("npm", "init"): ("create", "", "npm"), ("pnpm", "create"): ("create", "", "pnpm create"),
    ("yarn", "create"): ("create", "", "yarn create"), ("bun", "create"): ("create", "", "bun"),
    ("poetry", "update"): ("packages", "always", "poetry"), ("pdm", "update"): ("packages", "always", "pdm"),
    ("pipenv", "update"): ("packages", "always", "pipenv"), ("pipenv", "upgrade"): ("packages", "always", "pipenv"),
    ("npm", "update"): ("packages", "always", "npm"), ("pnpm", "update"): ("packages", "always", "pnpm update"),
    ("yarn", "upgrade"): ("packages", "always", "yarn upgrade"), ("bun", "update"): ("packages", "always", "bun"),
    ("pixi", "install"): ("none", "always", "pixi project"), ("pixi", "update"): ("none", "always", "pixi project"),
    ("pixi", "upgrade"): ("none", "always", "pixi project"), ("pixi global", "install"): ("packages", "", "pixi global"),
    ("pixi", "exec"): ("first", "", "pixi exec"),
    # read since the review panel of 12 Nov 2026: more commands that install or update packages, which the hook held back when the guard
    # was down (pipx's reference, pixi's, read on 12 Nov 2026).  pipx upgrade x and reinstall x install x anew (reinstall from the
    # spec it was first installed with); runpip runs pip in a pipx environment (pipx runpip ENV install x, read as pip install x).
    ("pipx", "upgrade"): ("packages", "", "pipx"), ("pipx", "reinstall"): ("packages", "always", "pipx"),
    ("pipx", "upgrade-all"): ("none", "always", "pipx"), ("pipx", "reinstall-all"): ("none", "always", "pipx"),
    ("pipx", "upgrade-shared"): ("none", "always", "pipx"), ("uv tool", "upgrade"): ("packages", "if none", "uv"),
    ("poetry self", "add"): ("packages", "", "poetry"), ("poetry self", "install"): ("none", "always", "poetry"),
    ("poetry self", "update"): ("none", "always", "poetry"), ("pdm self", "add"): ("packages", "", "pdm"),
    ("pdm self", "update"): ("none", "always", "pdm"), ("rye tools", "install"): ("packages", "", "rye"),
    ("npm audit", "fix"): ("none", "always", "npm"),
    ("cargo", "quickinstall"): ("packages", "", "cargo"), ("cargo", "install-update"): ("packages", "if none", "cargo"),
    ("cargo-binstall", ""): ("packages", "", "cargo binstall"), ("cargo-quickinstall", ""): ("packages", "", "cargo"),
    ("conda-lock", "install"): ("files", "if none", "conda-lock"), ("pixi global", "add"): ("packages", "", "pixi global"),
    ("pixi global", "update"): ("none", "always", "pixi global"), ("pixi global", "upgrade"): ("packages", "if none", "pixi global"),
    ("pixi global", "sync"): ("none", "always", "pixi global"),
}
for _tool in ("conda", "mamba", "micromamba"):
    _COMMANDS.update({(_tool, "install"): ("packages", "", "conda"), (_tool, "create"): ("packages", "", "conda"),
                      (_tool, "update"): ("packages", "if none", "conda"), (_tool, "upgrade"): ("packages", "if none", "conda"),
                      (_tool + " env", "create"): ("envfile", "", "conda"), (_tool + " env", "update"): ("envfile", "", "conda")})
# Commands that install nothing themselves but change where later installs come from.  Index settings written into a
# configuration file by other means (an editor, "echo ... >> pip.conf", uv.toml, pyproject.toml) are out of the reader's reach.
_SOURCE_CMD = [
    ("pip", re.compile(_SEP + _PIP + _EXE + _FLAGS + r"[ \t]+config" + _END, re.I | re.M)),           # pip config set / edit
    # npm config set registry URL (also npm c set and npm set), and pnpm's and yarn's own: yarn 1 config set registry, yarn 2 and
    # later npmRegistryServer
    ("npm", re.compile(_SEP + r"(?:npm|pnpm|yarn)" + _EXE + _FLAGS + r"[ \t]+(?:(?:config|c)[ \t]+)?set" + _END, re.I | re.M)),
    ("poetry", re.compile(_SEP + r"poetry" + _EXE + _FLAGS + r"[ \t]+source[ \t]+add" + _END, re.I | re.M)),
    ("pdm", re.compile(_SEP + r"pdm" + _EXE + _FLAGS + r"[ \t]+config" + _END, re.I | re.M)),         # pdm config pypi.url
]
_PIP_CONFIG_KEYS = {"index-url": "remote", "pypi-url": "remote", "extra-index-url": "remote", "find-links": "links"}
# The folder in front of an installer's name: .venv/bin/pip, /usr/bin/pip3, ~/.local/bin/uv, venv\Scripts\pip.exe, and \pip.
_TOOL = (r"(?:pip(?:-?[23](?:\.\d+)?)?(?:\.__main__)?|pip-sync|pipx|pipenv|easy_install|uvx|uv|poetry|pdm|rye|hatch|pixi|npx|pnpx|npm|pnpm|yarn|bunx|bun"
         r"|cargo|go|conda|mamba|micromamba|setup\.py)(?:\.exe)?")
_IN_FOLDER = re.compile(r"[/\\](?=" + _TOOL + r"(?:[\s\"'`);&|]|$))", re.I)
_WORD_END = frozenset(" \t\r\n;&|()<>\"'`")
# An installer's name followed by more options than the patterns above read (_MAX_OPTIONS), and a word that may be its verb: pip -q
# -q ... install x.  Each such command is reported as one the guard cannot vet (_long_option_runs).
_TOOL_AT = re.compile(_SEP + r"(?P<tool>(?:-[A-Za-z]*m)?" + _TOOL + r")" + _EXE + _END, re.I | re.M)
_LONG_RUN = re.compile(_OPTION + "{%d}" % (_MAX_OPTIONS + 1))
_ANY_RUN = re.compile(_OPTION + "*")
_VERB_WORD = re.compile(r"(?<![\w.-])(?:" + _JS_WORDS + r"|install|download|wheel|lock|sync|run|runpip|inject|tool|tools|env|create|add"
                        r"|update|upgrade|reinstall|exec|get|binstall|config|source|global|self|develop|pip)(?![\w.-])", re.I)
_NO_VERB = ("uvx", "npx", "pnpx", "bunx", "easy_install", "pip-sync")      # no verb follows their options
_TOOL_ECOSYSTEM = {**{t: "npm" for t in ("npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx")}, "cargo": "cargo", "go": "go",
                   **{t: "conda" for t in ("conda", "mamba", "micromamba", "pixi")}}
# What the shell joins into one word: pi''p, p""ip, pi$''p, p\ip, pi\<new line>p and pip'' are pip to bash, and p`ip is pip to
# PowerShell.  A word with such quoting inside it (or an empty pair of quotes next to it) that, joined, is an installer's name or one
# of the verbs above is read joined, so that pi''p install x is read as pip install x.  Any other word is left as it is: an apostrophe
# in prose (it's), a folder in a path, a package (which the reader takes through shlex in any case).  A single quote at either end
# of the word is left too: it may open or close the string the command sits in (bash -c 'pi''p install x').
_JOINED = re.compile(r"""(?:(?<![\w.$'"-])(?:\$?(?:''|""))+|(?<![\w.$-]))[\w.-]+(?:(?:\\\r?\n|\$(?=['"])|['"`\\])+[\w.-]+)*"""
                     r"""(?:\$?(?:''|""))*""")
_JOINS = re.compile(r"""\\\r?\n|\$(?=['"])|['"`\\]""")
_JOINED_WORD = re.compile(r"(?:-[A-Za-z]*m)?" + _TOOL + "|" + _JS_WORDS + r"|install|download|wheel|sync|run|inject|tool|env|create|add"
                          r"|update|upgrade|exec|get|binstall|config|source|global|develop|lock|runpip|reinstall|self|tools|audit"
                          r"|quickinstall", re.I)
# pip's own options, as its parser lists them for the install command (which takes pip's general options too) in pip 21.2.4,
# 24.3.1, 26.1.2 and 26.2.1, read on 10 Nov 2026: the long ones that take a value, and those that do not.  Like any optparse
# program, pip also takes an unambiguous prefix of a long option: --extra=URL is --extra-index-url=URL.  The reader resolves a
# prefix the same way, for pip itself only; uv, poetry and the others take only the whole name.
_PIP_VALUE = frozenset("""--abi --all-releases --build --build-constraint --build-dir --build-directory --cache-dir --cert
    --client-cert --config-settings --constraint --default-timeout --editable --exists-action --extra-index-url --find-links
    --global-option --group --implementation --index-url --install-option --keyring-provider --local-log --log --log-file
    --no-binary --only-binary --only-final --platform --prefix --progress-bar --proxy --pypi-url --python --python-version
    --refresh-package --report --requirement --requirements-from-script --resume-retries --retries --root --root-user-action
    --source --source-dir --source-directory --src --target --timeout --trusted-host --upgrade-strategy --uploaded-prior-to
    --use-deprecated --use-feature""".split())
_PIP_FLAG = frozenset("""--break-system-packages --check-build-dependencies --compile --debug --disable-pip-version-check
    --dry-run --force-reinstall --help --ignore-installed --ignore-requires-python --isolated --no-build-isolation --no-cache-dir
    --no-clean --no-color --no-compile --no-dependencies --no-deps --no-index --no-input --no-proxy-env --no-python-version-warning
    --no-require-hashes --no-use-pep517 --no-user --no-warn-conflicts --no-warn-script-location --only-dependencies --only-deps
    --pre --prefer-binary --quiet --require-hashes --require-venv --require-virtualenv --upgrade --use-pep517 --user --verbose
    --version""".split())
_PIP_LONG = tuple(sorted(_PIP_VALUE | _PIP_FLAG))
# Options that change where packages come from, or point at files the guard cannot see.  They used to be skipped
# silently (a fail-open hole: "pip install -r reqs.txt", "--extra-index-url ...").  They now yield an "unvettable"
# request and the policy decides: block for remote sources, warn for local files.  "links" is --find-links: remote for
# a URL, local for a folder.  pip's names, and those that uv (--index, --default-index, --requirements, --overrides ...)
# and pipenv (--pypi-mirror) add.
_PYPI_SOURCE = {
    "remote": {"-i", "--index-url", "--pypi-url", "--extra-index-url", "--index", "--default-index", "--pypi-mirror",
               "--config-file"},             # uv's: a configuration file can name an index, as UV_CONFIG_FILE and PIP_CONFIG_FILE can
    "links": {"-f", "--find-links"},
    "files": {"-r", "--requirement", "--requirements", "-c", "--constraint", "--constraints", "-e", "--editable", "-b",
              "--build-constraint", "--build-constraints", "--override", "--overrides", "--requirements-from-script", "--group"},
}
_PYPI_VALUE = _PIP_VALUE | {"-t", "-C", "--allow-insecure-host"}     # options whose value is not a package
# The names that mean something else in a project tool (uv add, poetry add, pdm add, rye add, pipenv install): poetry's
# --source names a source set up for the project (pip's --source is where editable checkouts go); --group names the group a
# package is added to (pip's --group installs a group from pyproject.toml); uv's and poetry's --editable, and uv's
# --no-binary and --no-build, take no value.
_PROJECT = {"--source": ("remote", True), "--group": ("plain", True), "-e": ("", False), "--editable": ("", False),
            "--no-binary": ("", False), "--no-build": ("", False)}
_PROJECT_TOOLS = ("project", "uv", "uv run", "poetry", "pdm", "rye", "pipenv")
_PIP_ITSELF = ("pip", "pip download", "pip wheel", "pip lock")     # the families that take pip's abbreviations


def _table(plain: str = "", flag: str = "", pkg: str = "", remote: str = "", files: str = "", pip: str = "",
           channel: str = "") -> dict:
    """An options table: option -> (group, takes a value).  "pkg": the value is a package to install (uvx --from x); "pip": the
    value is more arguments for the pip the tool runs (pipx --pip-args, pipenv --extra-pip-args), read as pip's own; "channel": a
    conda channel, which is another source when it is a URL or a folder (conda install -c https://...), and not when it is a name
    (conda-forge): the conda packages are answered as ones the guard does not vet in any case."""
    out: dict = {}
    for group, names, takes in (("plain", plain, True), ("", flag, False), ("pkg", pkg, True), ("remote", remote, True),
                                ("files", files, True), ("pip", pip, True), ("channel", channel, True)):
        out.update((n, (group, takes)) for n in names.split())
    return out


# Each PyPI tool's own options, looked at before pip's names: those pip has not got, or has with another meaning.
_TOOL_OPTS = {
    # pip download and pip wheel: what pip install has not got (pip 26.2.1's own parser, read on 11 Nov 2026; --build-option, older pips)
    "pip download": _table(plain="-d --dest --destination-dir --destination-directory"),
    "pip wheel": _table(plain="-w --wheel-dir --build-option", flag="--no-verify"),
    # pip lock, "experimental", added in pip 25.1 (pip.pypa.io/en/stable/cli/pip_lock/ and pip's changelog, read on 12 Nov 2026): it
    # takes pip install's options for what to resolve and where from, its build backend options, and -o, the file it writes
    "pip lock": _table(plain="-o --output"),
    # pipx install, run and inject (pipx.pypa.io/stable/reference/cli.html, read on 11 Nov 2026): -f is --force, -e a flag; pipx
    # install --lock installs what a pylock.toml file lists
    "pipx": _table(plain="--suffix --python-args --fetch-python --cooldown --backend --include-resources-from --output --app --skip",
                   flag="-f --force -e --editable", pkg="--spec --with --preinstall", files="--lock", pip="--pip-args"),
    # pip-tools' pip-sync (pip-tools.pypa.io/en/latest/reference/pip-sync/, read on 11 Nov 2026): a configuration file can name an index
    "pip-sync": _table(plain="--python-executable", remote="--config"),
    # uv 0.8.17's add, sync, run, tool run and tool install (their --help, read on 11 Nov 2026)
    "uv": _table(plain="-p -P -m --marker --script --python-platform --python-preference --exclude-newer --exclude-newer-package "
                       "--fork-strategy --index-strategy --link-mode --resolution --prerelease --reinstall-package --upgrade-package "
                       "--no-binary-package --no-build-package --no-build-isolation-package --config-setting --config-settings-package "
                       "--torch-backend --extra --no-extra --only-group --no-group --package --no-install-package --output-format "
                       "--directory --project --color --env-file --optional --bounds --branch --rev --tag",
                 pkg="-w --with --from --with-executables-from", files="--with-editable --with-requirements"),
    # poetry 2.3.2's add, install and sync (their --help, read on 11 Nov 2026): --with names a group of the project
    "poetry": _table(plain="-G -E --extras --optional --platform --markers --with --without --only -P --project --directory"),
    # pdm add, install and sync (pdm-project.org/latest/reference/cli/, read on 11 Nov 2026): -e takes the editable package itself
    "pdm": _table(plain="-G --with --without -p --project -L --lockfile -k --skip --venv --config-setting", flag="--pre --prerelease --stable",
                  pkg="-e --editable"),
    # pipenv install and sync (pipenv.pypa.io/en/latest/cli.html, and its pipenv/cli/options.py on GitHub, read on 11 Nov 2026)
    "pipenv": _table(plain="--categories --extras --resolver", pip="--extra-pip-args"),
    # rye add, install and sync (rye.astral.sh/guide/commands/, read on 11 Nov 2026): -f is --force
    "rye": _table(plain="--features --optional --pin --pyproject --update --include-dep -p --python --tag --rev --branch",
                  flag="-f --force", pkg="--extra-requirement", remote="--git --url", files="--path"),
    # pixi add (pixi.prefix.dev/latest/reference/cli/pixi/add/, read on 11 Nov 2026): -f is --feature, -e --environment
    "pixi": _table(plain="-p --platform -f --feature -e --environment -m --manifest-path -w --workspace -s --script --branch --tag --rev "
                         "--subdirectory --auth-file --concurrent-downloads --concurrent-solves --pinning-strategy "
                         "--pypi-keyring-provider --tls-root-certs", flag="--pypi", remote="-g --git --index --config-file", files="--path"),
    # uv 0.8.17's pip install and pip sync (their --help, read on 11 Nov 2026), whole names only: the options whose value is not a
    # package (its sources and files are pip's names, above)
    "uv pip": _table(plain="-p --python -P --upgrade-package --extra --target --prefix --no-binary --only-binary --python-version "
                           "--python-platform --torch-backend --index-strategy --keyring-provider --resolution --prerelease --fork-strategy "
                           "--exclude-newer --exclude-newer-package --reinstall-package --link-mode -C --config-setting "
                           "--config-settings-package --no-build-isolation-package --cache-dir --refresh-package --color "
                           "--allow-insecure-host --directory --project", flag="-n --no-cache --no-build"),
}
# uv run (its --help, uv 0.8.17): -m is --module and -s --script, both flags, where uv add's -m (--marker) and --script take a value
_TOOL_OPTS["uv run"] = {**_TOOL_OPTS["uv"], **_table(flag="-m --module -s --script --gui-script")}
# Options that name extras of the packages a command adds, so that their packages are vetted too: uv add --extra socks requests
# installs requests[socks] (uv 0.8.17, tried offline on 11 Nov 2026: each package named gets the extra, on top of its own), poetry
# add -E socks requests (poetry 2.3.2's add command, which splits a value at spaces) and rye add or install --features socks
# requests (rye.astral.sh/guide/commands/add/ and /install/, read on 11 Nov 2026).  Values are split at spaces and commas.  uv pip
# install --extra, uv sync --extra, poetry install -E and pipenv --extras name extras of the project itself, which the guard
# cannot see in any case.
_EXTRAS_OPTION = {"uv add": ("--extra",), "poetry add": ("-E", "--extras"), "rye add": ("--features",), "rye install": ("--features",)}
# npm 11.5.1: every option that takes a value, as npm's own parser (nopt) reads npm's option definitions (read on 11 Nov 2026).
_NPM_VALUE = """-C -L -c -m -w --_auth --access --also --audit-level --auth-type --before --browser --ca --cache --cache-max
    --cache-min --cafile --call --cert --cidr --cpu --depth --diff --diff-dst-prefix --diff-src-prefix --diff-unified --editor
    --expect-result-count --fetch-retries --fetch-retry-factor --fetch-retry-maxtimeout --fetch-retry-mintimeout --fetch-timeout --git
    --globalconfig --heading --https-proxy --include --init-author-email --init-author-name --init-author-url --init-license
    --init-module --init-type --init-version --init.author.email --init.author.name --init.author.url --init.license --init.module
    --init.version --install-strategy --key --libc --local-address --location --lockfile-version --loglevel --logs-dir --logs-max
    --maxsockets --message --node-gyp --node-options --noproxy --omit --only --os --otp --pack-destination --prefix --preid
    --provenance-file --proxy --replace-registry-host --save-prefix --sbom-format --sbom-type --scope --script-shell
    --searchexclude --searchlimit --searchopts --searchstaleness --shell --tag --tag-version-prefix --umask --user-agent
    --userconfig --viewer --which --workspace"""
# pnpm 10.16.1's add, install and dlx (their --help): -w is --workspace-root and --workspace a flag, -c in dlx too
_PNPM_VALUE = ("-C --dir --child-concurrency --global-dir --hoist-pattern --lockfile-dir --loglevel --modules-dir --network-concurrency "
               "--package-import-method --public-hoist-pattern --store-dir --virtual-store-dir --reporter --filter -F --filter-prod "
               "--test-pattern --changed-files-ignore-pattern --allow-build --save-catalog-name")
# yarn classic and modern (classic.yarnpkg.com/en/docs/cli/, /cli/install, yarnpkg.com/cli/add, /install, /dlx, read on 11 Nov 2026),
# and every option yarn 1 takes with a value (its src/cli/index.js on GitHub, read on 12 Nov 2026).  --registry and --use-yarnrc, a
# configuration file that can name a registry, are another source (_YARN_REMOTE).  claude_code_hook.py keeps the same list.
_YARN_VALUE = ("--cwd --mutex --modules-folder --mode --link-folder --global-folder --preferred-cache-folder --cache-folder --proxy "
               "--https-proxy --network-concurrency --network-timeout --otp")
_YARN_REMOTE = "--registry --use-yarnrc"
# bun add and install (bun.sh/docs/cli/add and /install, read on 11 Nov 2026): -p is --production
_BUN_VALUE = ("--omit --catalog --filter -F --ca --cafile --network-concurrency --backend --concurrent-scripts --cache-dir --config -c "
              "--cwd --env-file --linker --cpu --os --libc --minimum-release-age --minimum-release-age-excludes")
# npm's options that name another registry, or a configuration file that can name one (npm reads --userconfig and --globalconfig as
# its own configuration).  npm takes its options before the verb as well as after it: npm --registry=URL install x.
_NPM_REMOTE = "--registry --userconfig --globalconfig"
_OPTS = {                        # the other ecosystems: whole names only.  Any --registry (npm's --@scope:registry too) is remote.
    "npm": _table(plain=_NPM_VALUE, remote=_NPM_REMOTE),
    "npm exec": _table(plain=_NPM_VALUE, remote=_NPM_REMOTE, pkg="--package"),
    "npx": _table(plain=_NPM_VALUE, remote=_NPM_REMOTE, pkg="-p --package"),      # npx alone reads -p as --package (npm's npx page)
    "pnpm": _table(plain=_PNPM_VALUE, remote="--registry"),
    "pnpm dlx": _table(plain=_PNPM_VALUE, flag="-c --shell-mode", remote="--registry", pkg="--package"),
    "yarn": _table(plain=_YARN_VALUE, remote=_YARN_REMOTE),
    "yarn dlx": _table(plain=_YARN_VALUE, remote=_YARN_REMOTE, pkg="-p --package"),
    "bun": _table(plain=_BUN_VALUE, remote="--registry"),
    "bunx": _table(plain="--cwd --env-file --minimum-release-age", remote="--registry", pkg="-p --package"),   # bun.sh/docs/cli/bunx
    # cargo add and cargo install (cargo-install.html, read on 11 Nov 2026); --config can set another registry, like a config file
    "cargo": _table(plain="--rename --features -F --package -p --branch --tag --rev --target --version --vers --bin --example --root "
                          "--target-dir --profile -j --jobs --color --message-format -Z -C",
                    remote="--git --registry --index --config", files="--path --manifest-path"),
    # go's build flags (pkg.go.dev/cmd/go, read on 11 Nov 2026); go reads --flag as -flag
    # go get -insecure: the checksum database is not consulted (go.dev/ref/mod, read on 12 Nov 2026), so what is fetched is not checked
    "go": _table(plain="-C -p -asmflags -buildmode -compiler -covermode -coverpkg -gccgoflags -gcflags -installsuffix -ldflags -mod "
                       "-pgo -pkgdir -tags -toolexec", files="-modfile -overlay"),
    # cargo-binstall (its crates/bin/src/args.rs on GitHub, read on 12 Nov 2026): it takes the crate from crates.io and the program
    # from the crate's own releases, or builds it as cargo install does.  --pkg-url names where the program is downloaded from.
    "cargo binstall": _table(plain="--version --targets --target --bin --bin-dir --pkg-fmt --rate-limit --strategies "
                                   "--disable-strategies --maximum-resolution-timeout --install-path --root --roots --features "
                                   "--min-tls-version --dns --root-certificates --github-token --log-level --completions",
                             remote="--git --index --registry --pkg-url --settings", files="--manifest-path"),
    # pnpm 10.16.1's create and update (their options, read from the installed pnpm on 12 Nov 2026)
    "pnpm create": _table(plain=_PNPM_VALUE + " --allow-build", remote="--registry"),
    "pnpm update": _table(plain=_PNPM_VALUE + " --depth", remote="--registry"),
    # yarn create (yarn 2 and later: -p names the package to run from, yarnpkg/berry's plugin-dlx create.ts, read on 12 Nov 2026)
    # and yarn upgrade (yarn 1: --scope and --pattern choose the packages, classic.yarnpkg.com/en/docs/cli/upgrade)
    "yarn create": _table(plain=_YARN_VALUE, remote=_YARN_REMOTE, pkg="-p --package"),
    "yarn upgrade": _table(plain=_YARN_VALUE + " --scope --pattern", remote=_YARN_REMOTE),
    # conda install, create, update, env create and env update (docs.conda.io/projects/conda/en/stable/commands/, read on 12 Nov
    # 2026), and micromamba's own options: -f is --file, a file of packages or an environment file; --channel-alias sets where every
    # channel name points.  --clone copies a local environment.
    "conda": _table(plain="-n --name -p --prefix --clone --repodata-fn --exclude-newer --solver --format --env-spec "
                          "--environment-specifier --console --shortcuts-only --subdir --platform --revision -r --root-prefix --rc-file "
                          "--log-level --channel-priority --relocate-prefix --category --repodata-ttl --cacert-path",
                    remote="--channel-alias", files="-f --file", channel="-c --channel"),
    # pixi global install, exec, install, update and upgrade (pixi.prefix.dev/latest/reference/cli/pixi/..., read on 12 Nov 2026);
    # pixi exec runs a command in a temporary environment: its package is guessed from the command, unless --spec names it (--with
    # adds packages to the one guessed).  A configuration file can name another channel, as for the other tools.
    "pixi global": _table(plain="--build-backend --package -p --platform -e --environment --expose --auth-file --concurrent-downloads "
                                "--concurrent-solves --pinning-strategy --pypi-keyring-provider --tls-root-certs --branch --tag --rev "
                                "--subdirectory", pkg="--with", remote="--git --config-file", files="--path", channel="-c --channel"),
    "pixi exec": _table(plain="-p --platform --auth-file --concurrent-downloads --concurrent-solves --pinning-strategy "
                              "--pypi-keyring-provider --tls-root-certs", pkg="-s --spec -w --with", remote="--config-file",
                        channel="-c --channel"),
    # conda-lock install: the environment, and the extras and categories of the lock file (from memory of conda-lock's --help, not
    # checked here; an option misread still gets a warn, as every conda package does)
    "conda-lock": _table(plain="-n --name -p --prefix --conda --log-level --auth --auth-file -e --extras --category", flag="--copy --dev"),
    "pixi project": _table(plain="-e --environment -p --platform --skip --skip-with-deps --only -m --manifest-path -w --workspace -s "
                                 "--script -f --feature --exclude --auth-file --concurrent-downloads --concurrent-solves "
                                 "--pinning-strategy --pypi-keyring-provider --tls-root-certs", remote="--config-file"),
}
_OPTS["go run"] = {**_OPTS["go"], **_table(plain="-exec")}        # go run -exec xprog
_OPTS["pixi"] = _TOOL_OPTS["pixi"]                                # pixi add of conda packages: the same options
# The interpreter itself, which uvx and uv tool run start instead of a package: uvx python, uvx python3.12, uvx pypy@3.10.
_PYTHON = re.compile(r"(?:c?python|pypy|graalpy|pyodide)(?:\d+(?:\.\d+)*t?)?(?:[@<>=!~].*)?", re.I)
_NPM_PACKAGE = re.compile(r"""(?:^|[ \t])--package(?:=|[ \t]+)("[^"\n]*"|'[^'\n]*'|[^\s"';&|]+)""")     # npm exec --package x
# An argument list in code, read as the command it runs: subprocess.run(["uv", "add", "x"]), Popen(("npm", "install", "x")),
# create_subprocess_exec("pip", "install", "x"), [sys.executable, "-m", "pip", "install", *pkgs], spawn("npm", ["install", "x"])
# (Node), exec.Command("go", "install", "x") (Go), and pip.main(["install", "x"]).  Its items are strings, and names whose value
# is known only when the code runs (pkg, sys.argv[1], *pkgs, ...pkgs, f(x)): those are read as $pkg, which cannot be vetted.
_ARGV_OPEN = re.compile(r"\bpip(?:\._internal(?:\.cli\.main)?)?\.main\s*\(\s*(?P<main>\[)|[\[(]")
_ARGV_ITEM = re.compile(r"""\s*(?:(?P<str>[rRbBuUfF]{0,2}(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'))"""
                        r"""|(?P<name>(?:\*{1,2}|\.\.\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\[[^\[\]\n]{0,200}\]|\([^()\n]{0,200}\))*))"""
                        r"""\s*(?P<comma>,)?""")
_ARGV_END = re.compile(r"\s*[\])]")                              # the list ends here ...
_ARGV_MORE = re.compile(r"\s*(?:\+|\.concat\b)")                  # ... and gets more items when the code runs: [...] + pkgs
_ARGV_NESTED = re.compile(r"\s*\[")
_ARGV_MAX = 256                  # items read of one argument list; past them, the install is blocked as a whole
_INSTALLER_WORD = re.compile(r"(?:-[A-Za-z]*m)?" + _TOOL, re.I)   # an item that names an installer: "pip", "/usr/bin/pip3", "-mpip", "-Impip"
# printf's format string, echo -e's quoted arguments and bash's $'...' turn \n into a new line: printf 'pip install flask\n' prints
# "pip install flask" and a new line, and installs flask when piped to sh.  (A plain echo is left alone: bash prints \n as it is.)
_PRINTF = re.compile(r"""(?<![\w.-])printf(?:[ \t]+--)?(?:[ \t]+-v[ \t]+\S+)?[ \t]+(?:'(?P<sq>[^'\n]*)'|"(?P<dq>(?:[^"\\\n]|\\.)*)")""")
_ECHO_E = re.compile(r"""(?<![\w.-])echo(?P<flags>(?:[ \t]+-[neE]+)+)(?P<args>(?:'[^'\n]*'|"(?:[^"\\\n]|\\.)*"|[^\n;&|'"])*)""")
_QUOTED = re.compile(r"""'(?P<sq>[^'\n]*)'|"(?P<dq>(?:[^"\\\n]|\\.)*)\"""")
_ANSI_C = re.compile(r"""\$'(?P<body>(?:[^'\\\n]|\\.)*)'""")
_ESCAPES = {"n": "\n", "r": "\n", "v": "\n", "f": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
# Variables that change where an install looks: an index (remote), --find-links (by its value), or a file of requirements.
# pip reads PIP_<option> for any option of its own, by the whole name only (checked with pip 24.3.1 and 26.2.1).
_ENV_REMOTE = ("PIP_INDEX_URL", "PIP_PYPI_URL", "PIP_EXTRA_INDEX_URL", "PIP_CONFIG_FILE", "UV_INDEX", "UV_DEFAULT_INDEX",
               "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_CONFIG_FILE", "PIPENV_PYPI_MIRROR", "PDM_PYPI_URL")
_ENV_LINKS = ("PIP_FIND_LINKS", "UV_FIND_LINKS")
_ENV_FILES = ("PIP_REQUIREMENT", "PIP_CONSTRAINT", "PIP_EDITABLE", "PIP_GROUP", "UV_CONSTRAINT", "UV_OVERRIDE", "UV_BUILD_CONSTRAINT")
_ENV_NAMES = "|".join(sorted(_ENV_REMOTE + _ENV_LINKS + _ENV_FILES, key=len, reverse=True))


def _env_pattern(names: str, flags: int = 0):
    """An assignment to one of the variables: PowerShell's $env:NAME = value, the shell's NAME=value (also NAME+=value, which
    appends and so changes where installs look too), and os.environ["NAME"] = value or env={"NAME": value} in code."""
    return re.compile(r"\$env:(" + names + r")[ \t]*\+?=[ \t]*([^\s;&|]+)|\b(" + names + r")\+?=([^\s;&|]+)"
                      r"|[\"'](" + names + r")[\"'][ \t]*(?:\][ \t]*=|:)[ \t]*[\"']([^\"'\s]+)", flags)


_ENV_INDEX = _env_pattern(_ENV_NAMES)
# npm reads npm_config_<option> in any case (so npm_config_registry and NPM_CONFIG_REGISTRY), and a configuration file named in one
# can set the registry; yarn 1 reads YARN_REGISTRY, yarn 2 and later YARN_NPM_REGISTRY_SERVER, and bun BUN_CONFIG_REGISTRY.
_NPM_ENV_INDEX = _env_pattern("npm_config_registry|npm_config_userconfig|npm_config_globalconfig|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER"
                              "|BUN_CONFIG_REGISTRY", re.I)
# go accepts a module without checking it against the checksum database when GOSUMDB is off, or the module is matched by GONOSUMDB
# or GOPRIVATE (go.dev/ref/mod, "Authenticating modules", read on 12 Nov 2026); go get -insecure does the same, also when GOFLAGS
# carries it.  Another GOPROXY alone is not flagged: with the database on, a proxy cannot serve a changed module.  GOINSECURE does
# not turn the check off (the same page).
_GO_ENV_INDEX = _env_pattern("GOSUMDB|GONOSUMDB|GOPRIVATE|GOFLAGS")
# Variables that let the installer pick a pre-release, in the same forms: PIP_PRE (true as pip reads a flag from the environment:
# 1, true, yes, on, y, t) for pip and pipx, which runs pip; UV_PRERELEASE=allow for uv and pipx, which runs uv where it is installed.
_ENV_PRE = re.compile(r"\$env:(PIP_PRE|UV_PRERELEASE)[ \t]*=[ \t]*([^\s;&|]+)|\b(PIP_PRE|UV_PRERELEASE)=([^\s;&|]+)"
                      r"|[\"'](PIP_PRE|UV_PRERELEASE)[\"'][ \t]*(?:\][ \t]*=|:)[ \t]*[\"']([^\"'\s]+)")
_ENV_PRE_FAMILIES = {"PIP_PRE": ("pip", "pip download", "pip wheel", "pip lock", "pipx"), "UV_PRERELEASE": ("uv", "uv run", "uv pip", "pipx")}
# Whose pre-release option lets in a pre-release of the package named only, not of what it pulls in: poetry add --allow-prereleases
# writes allow-prereleases on that one dependency (poetry 2.3.2's add command); pdm add --pre marks the requirement added; rye add
# --pre includes "pre-releases when finding a package version" (rye.astral.sh/guide/commands/add/, read on 11 Nov 2026).  pip's
# --pre, uv's --prerelease allow and pipenv's --pre ("Allow pre-releases", for the whole lock) apply to every package.
_PRE_FOR_THE_PACKAGE_ONLY = ("poetry", "pdm", "rye")
_REDIR = re.compile(r"^\d*(?:[<>]{1,2}[&|]?|&>>?)$")      # ">", "2>", ">>", "&>", "2>&": the target is the next token
_REDIR_ATTACHED = re.compile(r"^\d*(?:[<>]{1,2}[&|]?|&>>?)\S+$")     # ">out.txt", "2>/dev/null", "2>&1", "<&-", "&>log", ">|log"
_SUBST = re.compile(r"[$<>]\([^()\n]*\)|`[^`\n]*`")      # $(...), <(...), `...`: a command whose output becomes arguments
_HIDDEN = re.compile("\x00(\\d+)\x00")                  # where _scan_args put one of them aside
_STDIN = re.compile(r"^(?:-|/dev/stdin|/dev/fd/\d+|/proc/self/fd/\d+)$")
_NETWORK = re.compile(r"\b(?:curl|wget|aria2c|https?|xh|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|scp|rsync|ftp|nc|ncat|socat)\b"
                      r"|://|\bgit[ \t]+(?:clone|pull|fetch)\b", re.I)    # a command that fetches something, or a URL
_XARGS = re.compile(r"\bxargs\b[^\n;&|]*$")              # searched for just before an installer's name
_CONFIG_FILE = re.compile(r"""[ \t]--config-file(?:=|[ \t]+)("[^"\n]*"|'[^'\n]*'|\S+)""")   # uv --config-file F pip install ...
_URL_LIKE = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|[a-z][a-z0-9+.\-]*://|(?:github|gitlab|bitbucket|gist):)", re.I)
_PATH_LIKE = re.compile(r"^(?:\.{1,2}(?:[/\\]|$)|[/~])|\.(?:whl|zip|tar\.gz|tgz|tar\.bz2|tar\.xz)$", re.I)
_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?$")


def _unvettable(eco: str, what: str, kind: str, why: str, raw: str) -> InstallRequest:
    return InstallRequest(eco, what, None, "text", raw, unvettable=why, unvettable_kind=kind)


def _classify_source(eco: str, tok: str) -> str:
    """'' for an ordinary registry spec; 'remote' (URL / VCS / shorthand) or 'local' (file or path) for forms
    the guard cannot inspect."""
    if not tok or any(c.isspace() for c in tok):
        return ""
    if tok.lower().startswith("file:"):
        return "local"
    if _URL_LIKE.search(tok):
        return "remote"
    if _PATH_LIKE.search(tok):
        return "local"
    if eco == "npm" and "/" in tok and not tok.startswith("@"):
        return "remote"                                     # npm GitHub shorthand: user/repo
    return ""


def _pypi_request(tok: str, raw: str) -> Optional[InstallRequest]:
    try:
        r = Requirement(tok)
    except InvalidRequirement:
        return None
    if r.url:                                               # PEP 508 direct reference: pkg @ https://...
        return _unvettable("pypi", tok, "remote", f"direct URL requirement: {tok}", raw)
    sp = list(r.specifier)
    version, spec = None, ""
    if len(sp) == 1 and sp[0].operator in ("==", "===") and "*" not in sp[0].version:
        version = sp[0].version
    elif sp:
        spec = str(r.specifier)
    return InstallRequest("pypi", r.name, version, "text", raw, spec, extras=r.extras)


def _at_request(eco: str, tok: str, raw: str) -> InstallRequest:
    name, ver = tok, None
    i = tok.rfind("@")
    if i > 0:
        name, ver = tok[:i], tok[i + 1:]
    spec = ""
    if ver and not _EXACT.match(ver):
        if eco == "npm" and ver != "latest":    # a range or a tag: Guard._npm_range.  npm installs the same release for @latest as without
            spec = ver
        ver = None
    if ver and eco == "npm":
        ver = ver.lstrip("v")
    return InstallRequest(eco, name, ver, "text", raw, spec)


def _split(arg: str) -> list:
    try:
        return shlex.split(arg)
    except ValueError:                                      # unbalanced quote: the command sat inside a quoted string
        q = next((c for c in arg if c in "\"'"), "")
        i = arg.rfind(q) if q else len(arg)
        head = arg[:i]
        # a quote that opens a word, and does not close before the arguments end: what follows it is that word ('requests; x)
        word = arg[i + 1:].strip() if q and (i == 0 or arg[i - 1] in " \t") else ""
        try:
            toks = shlex.split(head)
        except ValueError:
            toks = head.split()
        return toks + ([word] if word else [])


def _source_group(name: str) -> str:
    return next((g for g, names in _PYPI_SOURCE.items() if name in names), "plain" if name in _PYPI_VALUE else "")


def _pypi_option(name: str, family: str) -> tuple:
    """(group, takes a value, the name pip gives it) for one option of a PyPI installer.  The group is "remote", "links",
    "files", "plain" (its value is not a package), "pkg" (its value is a package: uvx --from x) or "" (a flag, or an option
    the reader does not know).  family: whose options they are (the last field of _COMMANDS)."""
    own = _TOOL_OPTS.get(family, {})
    if name in own:
        return (*own[name], name)
    if family in _PROJECT_TOOLS and name in _PROJECT:
        return (*_PROJECT[name], name)
    group = _source_group(name)
    if group or name in _PIP_FLAG or family not in _PIP_ITSELF or not name.startswith("--") or len(name) < 3:
        return group, bool(group), name
    hits = [o for o in _PIP_LONG + tuple(o for o in own if o.startswith("--")) if o.startswith(name)]   # pip's own rule: an
    if len(hits) == 1:                                                                                # unambiguous prefix
        if hits[0] in own:
            return (*own[hits[0]], hits[0])
        group = _source_group(hits[0])
        return group, bool(group), hits[0]
    for want in ("remote", "links", "files"):     # several: pip refuses it, unless the pip that runs knows only one of them
        if any(_source_group(h) == want for h in hits):
            return want, False, " or ".join(hits[:4]) + (" ..." if len(hits) > 4 else "")
    return "", False, name


def _short_option(tok: str, family: str):
    """In a cluster of short options (-qr reqs.txt, -rreqs.txt, -Ur x), the one that takes a value, as (name, group, the rest
    of the token, or None when the value is the next token); None when every letter is a flag."""
    for k in range(1, len(tok)):
        group, takes, _ = _pypi_option("-" + tok[k], family)
        if takes:
            return "-" + tok[k], group, tok[k + 1:] or None
    return None


def _uv_tool(tok: str) -> Optional[str]:
    """The package that uvx and uv tool take: name@version is name==version (v0.6.0 is 0.6.0), and name@latest the newest
    release; after the @, anything else (LATEST, ^0.6, >=0.6) is a path to uv, a direct reference that cannot be vetted.  So uv
    reads them (uv 0.8.17, tried offline on 11 Nov 2026).  None for the interpreter itself, which uvx starts for python,
    python3.12, pypy@3.10 and the like instead of a package."""
    if _PYTHON.fullmatch(tok.strip("\"'")):
        return None
    name, at, ver = tok.partition("@")
    if at and re.fullmatch(r"[A-Za-z0-9][\w.-]*(?:\[[^\]]*\])?", name):
        if ver.strip() == "latest":
            return name
        try:
            return f"{name}=={Version(ver.strip())}"
        except InvalidVersion:
            pass
    return tok


# conda's match specs (docs.conda.io, "Package match specifications", read on 12 Nov 2026): [channel::]name, then a version.
_CONDA_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*")
_ENV_FILE_WHY = ("installs what the file lists (conda packages, and any pip packages an environment file names: they are not in the "
                 "command), which the guard cannot see")


def _conda_request(tok: str, raw: str) -> Optional[InstallRequest]:
    """A conda package as conda reads a match spec: [channel::]name and a version.  name==1.2.3, name=1.2.3=build and "name 1.2.3"
    name that version; anything else (name=1.2, which is the 1.2 series; name>=1.2; name[version='>=1.2']) is a range.  The name is
    in lower case, as conda keeps it.  None when no name can be read.  A channel given as a URL or a folder is flagged before this
    (package(): _classify_source); a channel name (conda-forge::numpy) changes nothing here."""
    spec = tok.rpartition("::")[2].strip()
    m = _CONDA_NAME.match(spec)
    if not m:
        return None
    rest = spec[m.end():].strip()
    if rest.startswith("["):                                # name[version='>=1.2', build=...]
        v = re.search(r"""version\s*=\s*["']?([^"',\]]+)""", rest)
        rest = v.group(1).strip() if v else ""
    pin = (re.fullmatch(r"==\s*([^\s=*,|<>!~]+)", rest) or re.fullmatch(r"=([^\s=*,|<>!~]+)=\S+", rest)
           or re.fullmatch(r"([0-9][^\s=*,|<>!~]*)(?:\s+\S+)?", rest))
    return InstallRequest("conda", m.group(0).lower(), pin.group(1) if pin else None, "text", raw, "" if pin else rest)


def _create_names(label: str, tok: str) -> list:
    """The package that npm init (npm create), pnpm create, yarn create and bun create fetch and run for the name they are given, by
    each tool's own rule.  npm (11.5.1's lib/commands/init.js, read on 12 Nov 2026): foo runs create-foo, @usr/foo runs
    @usr/create-foo, @usr runs @usr/create, and a version stays with it (@usr@2.0.0 runs @usr/create@2.0.0).  pnpm 10.16.1 (its create
    command) keeps a name that starts with create-, and yarn 2 and later (yarnpkg/berry's create.ts) one that is create or starts with
    create-; yarn 1 (its create.js) adds create- always, as npm does.  bun create runs create-<name> (bun.com/docs/runtime/templating/
    create, read on 12 Nov 2026; it does not say what it does with a scope, so npm's rule is used).  For yarn, whose version the command
    does not say, the names of both rules are read where they differ.  A path, a URL or a repository (npm init user/repo, bun create
    user/repo) is returned as it is, and package() flags it."""
    tok = tok.strip("\"'")
    if not tok or _classify_source("npm", tok) or any(c in tok for c in "$`\x00"):
        return [tok]
    if tok.startswith("@"):
        body, _, ver = tok[1:].partition("@")
        scope, _, name = body.partition("/")
        scope = f"@{scope}/"
    else:
        scope, (name, _, ver) = "", tok.partition("@")
    out: list = []
    for keep in {"pnpm": ["create-"], "yarn": [None, r"create(?:-|$)"]}.get(label.split()[0], [None]):
        made = scope + (name if keep and re.match(keep, name) else f"create-{name}" if name else "create") + (f"@{ver}" if ver else "")
        if made not in out:
            out.append(made)
    return out


# poetry add's own forms (poetry 2.3.2's RequirementsParser, and poetry-core 2.3.1's reading of a version constraint, run offline on
# 11 Nov 2026).  poetry drops "@latest" (in any case) first; a name with @ and then ^ ~ ! = < > or a digit, and name==V, name=V, name:V,
# name^V and name~V, carry a poetry constraint; anything else is read as PEP 508 first, as pip reads it.
_POETRY_SIMPLE = re.compile(r"^([^@=: ]+)(?:@|==|(?<![<>~!])=|:| )(.*)$")
_POETRY_BARE = re.compile(r"^([^><=!: ]+)((?:>=|<=|>|<|!=|~=|~|\^).*)$")
_POETRY_AND = re.compile(r"(?<!^)(?<![\^~=>< ,]) *(?<!-)[, ](?!-) *(?!,|$)")      # poetry-core's split of "a,b" and "a b"
_POETRY_ONE = [                  # one constraint; the version in it must be one packaging reads (Version), as poetry-core's must
    ("any", re.compile(r"^v?[xX*](?:\.[xX*])*$")),
    ("tilde", re.compile(r"^~(?!=)\s*(?P<v>[^\s,|]+)$")),                     # ~1.2: >=1.2,<1.3 (~1: <2)
    ("compatible", re.compile(r"^~=\s*(?P<v>[^\s,|]+)$")),                    # ~=1.2: >=1.2,<2.0 (~=1.2.3: <1.3.0)
    ("caret", re.compile(r"^\^\s*(?P<v>[^\s,|]+)$")),                         # ^1.2.3: <2.0.0, ^0.2.3: <0.3.0, ^0.0.3: <0.0.4
    ("wildcard", re.compile(r"^(?P<op>!=|==)?\s*v?(?P<v>\d+(?:\.\d+)?(?:\.\d+)?)(?:\.\*)+$")),
    ("basic", re.compile(r"^(?P<op><>|!=|>=?|<=?|==?)?\s*(?P<v>[^\s,|*]+?)(?P<star>\.\*)?$")),
]


def _poetry_next(v: Version, i: int) -> str:
    """poetry-core's next_major (i=0), next_minor (1) and next_patch (2) of a release: that number one up, the ones after it 0, at
    least i+1 numbers long (next_minor of 1 is 1.1)."""
    parts = list(v.release) + [0] * (i + 1 - len(v.release))
    parts[i] += 1
    parts[i + 1:] = [0] * (len(parts) - i - 1)
    return (f"{v.epoch}!" if v.epoch else "") + ".".join(map(str, parts))


def _poetry_constraint(text: str) -> Optional[str]:
    """A poetry version constraint as a PEP 440 specifier ("" for any version), the way poetry-core reads it; None when it cannot
    be written as one (a union: ^1.0 || ^2.0) or poetry itself refuses it."""
    text = text.strip()
    if text == "*":
        return ""
    if "|" in text:
        return None
    out = []
    for one in _POETRY_AND.split(text.rstrip(",").rstrip()):
        kind, m = next(((k, rx.match(one)) for k, rx in _POETRY_ONE if rx.match(one)), (None, None))
        if m is None:
            return None
        if kind == "any":
            continue
        if kind == "wildcard":
            out.append(f"{m.group('op') or '=='}{m.group('v')}.*")
            continue
        try:
            v = Version(m.group("v"))
        except InvalidVersion:
            return None
        n = len(v.release)
        if kind == "tilde":
            out += [f">={v}", f"<{_poetry_next(v, 0 if n == 1 else 1)}"]
        elif kind == "compatible":
            out += [f">={v}", f"<{_poetry_next(v, 0 if n == 2 else 1)}"]
        elif kind == "caret":
            out += [f">={v}", f"<{_poetry_next(v, 0 if v.release[0] > 0 or n == 1 else 1 if v.release[1] > 0 or n == 2 else 2)}"]
        else:                                               # poetry-core reads <> as == and drops a .* after < <= > >=
            op = {None: "==", "=": "==", "<>": "=="}.get(m.group("op"), m.group("op"))
            out.append(f"{op}{v}" + (".*" if m.group("star") and op in ("==", "!=") else ""))
    spec = ",".join(out)
    try:
        SpecifierSet(spec)
    except ValueError:                                      # packaging's InvalidSpecifier: >=1.0+local, for one
        return None
    return spec


def _poetry_request(tok: str, raw: str) -> Optional[InstallRequest]:
    """A package given to poetry add, as poetry reads it: pydantic@^2.0 is pydantic>=2.0,<3.0 and pydantic@latest the newest release.
    None when the name cannot be read; a constraint that cannot be translated is an install the guard cannot vet (local)."""
    tok = re.sub(r"@\s*latest$", "", tok.strip(), flags=re.I).strip()
    if " ; " in tok or not re.search(r"@[\^~!=<>\d]", tok):
        req = _pypi_request(tok, raw)
        if req is not None:
            return req
    pair = _POETRY_SIMPLE.sub(r"\1 \2", tok).strip()
    m = re.match(r"(\S+) (.*)$", pair) or _POETRY_BARE.match(tok)
    if not m:
        return None
    name, extras = re.match(r"(.*?)(\[[^\]]*\])?$", m.group(1)).groups()
    spec = _poetry_constraint(m.group(2))
    if spec is None:
        return _unvettable("pypi", tok, "local", f"a version constraint the guard cannot read: {tok}", raw)
    return _pypi_request(f"{name}{extras or ''}{spec}", raw)


def _comma_list(value: str) -> list:
    """uv's --with a,b: one package per comma outside brackets; a part that starts with a version operator belongs to the one
    before it (uv reads --with 'x>=1,<2' as one requirement and --with 'x[a,b]' as one, tried with uv 0.8.17 on 11 Nov 2026)."""
    parts, depth, start = [], 0, 0
    for k, c in enumerate(value):
        depth += (c == "[") - (c == "]" and depth > 0)
        if c == "," and depth == 0:
            parts.append(value[start:k])
            start = k + 1
    out: list = []
    for part in parts + [value[start:]]:
        if out and part.strip()[:1] in ("<", ">", "=", "!", "~"):
            out[-1] += "," + part
        elif part.strip():
            out.append(part.strip())
    return out


def _scan_args(eco: str, arg: str, raw: str, family: str = "pip", net: bool = False, mode: str = "packages", project: str = "",
               label: str = "", cut: bool = False, whole: str = "", pre: bool = False) -> list:
    """The install requests in the arguments of one install command.  family: whose options these are (the last field of
    _COMMANDS; for PyPI also "pip", pip itself, which takes abbreviations, and "exact", pip's option names whole: easy_install).
    mode and project: what its arguments that are not options are, and whether the project's own files are installed too (see
    _COMMANDS); label names the command in what is reported.  net: the text before the command fetches something from the
    network, so packages chosen at run time come from it.  cut: arg is only the start of the arguments of a command that runs a
    program (_RUN_PREFIX); whole: all of them, for npm exec, which reads --package after the program too.  An option that lets
    the installer pick a pre-release (pip --pre, uv --prerelease allow, poetry --allow-prereleases, pdm --pre), or pre (a variable
    set in the text: PIP_PRE=1), is recorded on each package the command names, so that the version vetted is the one it picks."""
    subs: list = []

    def aside(m) -> str:                                    # a $(...), <(...) or `...` becomes one token, put back when shown
        subs.append(m.group(0))
        return f"\x00{len(subs) - 1}\x00"

    def shown(s: str) -> str:
        return _HIDDEN.sub(lambda m: subs[int(m.group(1))], s)

    def run_time(s: str) -> str:
        return "remote" if net or _NETWORK.search(shown(s)) else "local"

    def package(tok: str) -> None:
        """One package the command names, or a path, a URL or a list made when it runs, none of which can be vetted."""
        if tok[:1] in "\"'" and tok[-1:] == tok[:1] or tok.count('"') % 2 or tok.count("'") % 2:
            tok = tok.strip("\"'")                          # quotes around it, or one left from the string it sat in (not a marker's)
        if not tok:
            return
        if "\x00" in tok or "$(" in tok or "`" in tok:      # pip install `cat reqs.txt`, "$(curl ...)": chosen when it runs
            kind = run_time(tok)
            out.append(_unvettable(eco, shown(tok), kind, f"packages chosen at run time{' from the network' if kind == 'remote' else ''}"
                                   f": {shown(tok)}", raw))
            return
        src = _classify_source(eco, tok) or ("local" if family == "pipx" and tok.lower().endswith(".py") else "")
        if src:                                             # (pipx run tool.py and pipx install tool.py: a script, which names its own packages)
            out.append(_unvettable(eco, tok, src, ("remote URL / VCS / shorthand: " if src == "remote"
                                                   else "local file or path: ") + tok, raw))
            return
        if eco == "conda":
            req = _conda_request(tok, raw)
        elif eco == "pypi":
            req = _poetry_request(tok, raw) if family == "poetry" else _pypi_request(tok, raw)
        else:
            req = _at_request(eco, tok, raw)
        out.append(req or _unvettable(eco, tok, "local", f"unparseable or shell-expanded package spec: {tok}", raw))

    toks = _split(_SUBST.sub(aside, arg.replace("\x00", "")))
    if cut:
        toks = toks[:-1]                                    # the last word may be cut short
    if mode == "pixi" and "--pypi" not in toks:
        eco = "conda"                                       # pixi add numpy: a conda package, which no backend vets (warn)
    opts = _OPTS.get(family, {})
    helping = bool({"--help", "-h"} & set(toks))
    if project and (helping or "--version" in toks) or mode == "bare" and {"-v", "-V"} & set(toks):
        project = ""                                        # poetry install --help, yarn -v: it prints something and installs nothing
    files_given = False             # mode "envfile": a file was named (-f), so environment.yml is not the one read
    out: list = []
    named = 0                       # arguments that are not options and were read: packages, paths, files
    program = None                  # mode "first": the first of them (the program run, which names the package unless an option did)
    by_option = False               # an option named the package: uvx --from x, npx --package x, pipx run --spec x
    ended = False                   # "--": the options of the installer end here (npx -- cowsay, uv run -- python)
    done = False                    # modes "first" and "options": what was needed has been read
    cargo_version = ""
    extras: list = []               # extras an option names for every package of the command (_EXTRAS_OPTION)
    # pipx install --spec x name (older pipx): pip installs x, and name only says which of its programs to expose
    spec_given = family == "pipx" and mode == "packages" and any(t == "--spec" or t.startswith("--spec=") for t in toks)
    if family == "npm exec":        # npm exec reads its options after the program as well, up to a "--" (npm's npx page)
        for value in _NPM_PACKAGE.findall(re.split(r"(?:^|[ \t])--(?=[ \t]|$)", whole, maxsplit=1)[0]):
            by_option = True
            package(value)
    i = 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if _REDIR.match(tok):                               # "pip install x > log.txt", "2>&1": not a package
            i += 1 if i < len(toks) and not tok.endswith("&") else 0
            continue
        if _REDIR_ATTACHED.match(tok):
            continue
        if tok == "--" and mode in ("first", "options", "create", "gorun"):
            ended = True
            continue
        if tok.startswith("-") and not ended and not (tok == "-" and mode == "files"):     # pip-sync -: the file is read from stdin
            if eco == "pypi":
                if tok.startswith("--"):
                    name, eq, val = tok.partition("=")
                    group, takes, canon = _pypi_option(name, family)
                    given = val if eq else None
                else:
                    hit = _short_option(tok, family)
                    name, group, given = hit or (tok, "", None)
                    takes, canon = bool(hit), name
                if not group:                               # a flag, or an option not known: its value may still be a source
                    pre = pre or canon in ("--pre", "--prerelease", "--allow-prereleases")   # pip/uv/pdm --pre, pdm --prerelease, poetry
                    if "://" in tok or (given and _URL_LIKE.search(given.strip("\"'"))):
                        out.append(_unvettable(eco, shown(tok), "remote", f"alternate package source: {shown(tok)}", raw))
                    continue
            else:
                name, eq, val = tok.partition("=") if tok.startswith("--") or eco in ("npm", "go") else (tok, "", "")
                name = name[1:] if eco == "go" and name.startswith("--") else name       # go reads --tags as -tags
                if eco == "go" and name == "-insecure":     # go get -insecure: no checksum check of what is fetched
                    out.append(_unvettable(eco, name, "remote", "modules fetched without the checksum database's check: go -insecure", raw))
                    continue
                group, takes = opts.get(name) or (("remote", True) if eco == "npm" and name.endswith(":registry") else ("", False))
                canon, given = name, (val if eq else None)
                if not group:
                    continue
            if given is None and takes:                     # the value is the next token
                given = toks[i] if i < len(toks) else ""
                i += 1
            val = given or ""
            what = f"{name} {shown(val)}".strip()
            also = "" if canon == name else f" (pip reads {name} as {canon})"
            if canon == "--config-file" and val.lower() in ("/dev/null", "nul"):
                continue                                    # no configuration file at all
            if group == "remote":
                out.append(_unvettable(eco, what, "remote", f"alternate package source: {what}{also}", raw))
            elif group == "links":                          # --find-links: a URL is remote, a folder is local
                kind = run_time(val) if "\x00" in val else ("remote" if _classify_source(eco, val) == "remote" else "local")
                out.append(_unvettable(eco, what, kind, f"alternate package source: {what}{also}" if kind == "remote" else
                                       f"{what}: its contents are not visible to the guard{also}", raw))
            elif group == "files":                          # a file read from a pipe or a command: remote if that fetches it
                kind = run_time(val) if "\x00" in val or _STDIN.match(val) else (_classify_source(eco, val) or "local")
                files_given = True
                if family == "conda":                       # conda install --file, conda env create -f: an environment file can
                    out.append(_unvettable(eco, what, kind, f"{what}: {_ENV_FILE_WHY}", raw))      # list pip packages too
                else:
                    out.append(_unvettable(eco, what, kind,
                                           f"{name} {shown(val)}: its contents are not visible to the guard".strip() + also, raw))
            elif group == "channel":                        # conda -c: a URL or a folder is another source, a name (conda-forge) is not
                kind = run_time(val) if "\x00" in val else _classify_source(eco, val)
                if kind:
                    out.append(_unvettable(eco, what, kind, f"alternate package source: {what}" if kind == "remote" else
                                           f"{what}: its contents are not visible to the guard", raw))
            elif group == "pkg":                            # uvx --from x, uv run --with x,y, npx --package x, pipx run --spec x
                by_option = by_option or canon in ("--from", "--spec", "--package", "-p", "-s")     # --with adds to the program's package
                for spec in _comma_list(val) if family in ("uv", "uv run") and canon != "--from" else [val]:
                    spec = _uv_tool(spec) if family == "uv" and canon == "--from" else spec
                    if spec is not None:
                        package(spec)
            elif group == "pip":                            # pipx --pip-args, pipenv --extra-pip-args: read as pip's own arguments
                out.extend(_scan_args(eco, shown(val), raw, "pip", net))
                pre = pre or "--pre" in _split(shown(val))
            elif canon == "--prerelease":                   # uv: allow; its other strategies keep pre-releases out unless needed
                pre = pre or val.strip().lower() == "allow"
            elif eco == "pypi" and canon in _EXTRAS_OPTION.get(label, ()):     # uv add --extra socks requests: requests[socks]
                if "\x00" in val or "$" in val or "`" in val:     # --extra "$EXTRA": what it adds is known only when it runs
                    out.append(_unvettable(eco, what, run_time(val), f"packages chosen at run time: extras named when the command "
                                           f"runs ({label} {what})", raw))
                else:
                    extras += re.split(r"[\s,]+", val)
            elif family in ("cargo", "cargo binstall") and canon in ("--version", "--vers"):
                cargo_version = val.lstrip("=")             # cargo install x --version 1.2.3: exactly that version
            continue
        # an argument that is not an option
        if mode == "bare":
            return []                                       # yarn build runs a script of the project
        if mode == "options":
            done = True
            break                                           # uv run x.py: the program, and its arguments after it
        if mode == "none":
            continue
        if mode == "envfile":                               # conda env create NAME: an environment fetched by its name
            what, files_given = f"{label} {shown(tok)}", True
            out.append(_unvettable(eco, what, "remote", f"{what}: an environment the command fetches by its name, which the guard "
                                   "cannot see", raw))
            continue
        if mode == "gorun":                                 # go run x@v1.2.3 fetches x; go run . and go run main.go build what is here
            done = True
            if "@" in tok[1:]:
                package(tok)
            break
        if mode == "create":                                # npm init vite: create-vite, fetched and run; what follows is its own
            done = True
            for spec in [] if by_option else _create_names(label, tok):
                package(spec)
            break
        if mode == "skip1" and program is None:
            program = tok                                   # pipx inject ENV pkg ...: the environment the packages go to
            continue
        named += 1
        if mode == "files":                                 # uv pip sync reqs.txt, pip-sync reqs.txt
            what = f"{label} {shown(tok)}"
            kind = run_time(tok) if "\x00" in tok or _STDIN.match(tok) else (_classify_source(eco, tok) or "local")
            out.append(_unvettable(eco, what, kind, f"{what}: its contents are not visible to the guard", raw))
            continue
        if mode == "first":                                 # the program: what follows it is its own
            done = True
            spec = None if by_option else _uv_tool(tok) if family == "uv" else tok
            if spec is not None:                            # (not when an option named the package, or it is uvx python)
                package(spec)
            break
        if not spec_given:
            package(tok)
    if cut and not done:                                    # the program was not in the part that was read
        out.append(_unvettable(eco, f"({label}: options too long)", "remote", f"{label} with more than {_RUN_PREFIX:,} "
                               "characters of options before the program it runs: not read", raw[:120]))
    if cargo_version and _EXACT.match(cargo_version):
        for req in out:
            if not req.unvettable and req.version is None:
                req.version = cargo_version
    if pre and eco == "pypi":
        for req in out:
            if not req.unvettable:
                req.prereleases = True
                req.dependency_prereleases = family not in _PRE_FOR_THE_PACKAGE_ONLY
    if extras:
        for req in out:
            if not req.unvettable:
                req.extras = normal_extras(req.extras + tuple(extras))
    if mode == "envfile" and not files_given and not helping:     # with no -f, conda reads environment.yml
        out.insert(0, _unvettable(eco, label, "local", f"{label}: installs what environment.yml lists (conda packages, and any pip "
                                  "packages it names: they are not in the command), which the guard cannot see", raw))
    if project == "always" or (project == "if none" and not named):
        out.insert(0, _unvettable(eco, label, "local", f"{label}: {_project_why(label)}", raw))
    return out


_WHY = {
    "pipx reinstall": "reinstalls it from the spec it was first installed with, which the guard cannot see",
    "pipx upgrade-all": "upgrades every package pipx installed, to versions the guard cannot see",
    "pipx reinstall-all": "reinstalls every package pipx installed, from the specs they were installed with, which the guard cannot see",
    "pipx upgrade-shared": "upgrades the packages pipx's environments share (pip and its build tools), to versions the guard cannot see",
    "uv tool upgrade": "upgrades every tool uv installed, to versions the guard cannot see",
    "poetry self install": "installs what poetry's own lock file lists (its plugins), which the guard cannot see",
    "poetry self update": "updates poetry itself and its plugins, to versions the guard cannot see",
    "pdm self update": "updates pdm itself, to a version the guard cannot see",
    "npm audit fix": "installs the versions npm audit picks for what the project lists, which the guard cannot see",
    "cargo install-update": "updates the crates cargo installed, to versions the guard cannot see",
    "conda-lock install": "installs what conda-lock.yml lists, which the guard cannot see",
    "pixi global update": "updates the environments pixi installed globally, to versions the guard cannot see",
    "pixi global upgrade": "updates the environments pixi installed globally, to versions the guard cannot see",
    "pixi global sync": "installs what pixi's global manifest lists, which the guard cannot see",
}


def _project_why(label: str) -> str:
    """What a command that is reported as an install of what the guard cannot see installs: what a project's own files list (its lock
    file or manifest), the newer versions those files allow (an update), what a setup.py asks for, or every package of a conda
    environment (conda update with no package named)."""
    tool, _, verb = label.rpartition(" ")
    if label in _WHY:
        return _WHY[label]
    if tool == "setup.py":
        return "installs the project in this folder and the packages its setup.py asks for, which the guard cannot see"
    if tool in ("conda", "mamba", "micromamba"):
        return "updates the packages the environment holds, to versions the guard cannot see"
    if verb in ("update", "upgrade"):
        return "updates the packages the project's own files list (its manifest and lock file), to versions the guard cannot see"
    return "installs what the project's own files list (its lock file or manifest), which the guard cannot see"


def _plain_tool_names(text: str) -> str:
    """The text with the folder in front of each installer's name blanked out and every other character where it was, so
    that the patterns above find .venv/bin/pip, /usr/bin/pip3, ~/.local/bin/uv, venv\\Scripts\\pip.exe and \\pip as they find
    pip.  What a command installs is still read from the text itself, so a path such as ./pip among the arguments stays a path."""
    chars = None
    for m in _IN_FOLDER.finditer(text):
        i = j = m.start()
        while j > 0 and text[j - 1] not in _WORD_END and i - j < 4096:
            j -= 1
        if chars is None:
            chars = list(text)
        chars[j:i + 1] = " " * (i + 1 - j)
    return text if chars is None else "".join(chars)


def _install_args(text: str, norm: str, start: int, end: int, ticks: list, cut: bool = False) -> tuple:
    """The arguments of one install command, taken from the text from start (the end of its verb: in norm a blanked folder looks
    like the blanks before the arguments) to end, and where they end.  A command in backticks that starts after them is taken in
    too, with what follows it (pip install `cat reqs.txt` flask), unless only a prefix was wanted (cut).  A backtick that has an
    odd number before it closes the backticks the install itself sits in (`pip install x`); ticks = [position, backticks before
    it], counted forward from one install to the next."""
    parts = [text[start:end].lstrip(" \t")]
    for _ in range(50):
        if cut or end >= len(norm) or norm[end] != "`":
            break
        ticks[1] = ticks[1] + norm.count("`", ticks[0], end) if end >= ticks[0] else norm.count("`", 0, end)
        ticks[0] = end
        if ticks[1] % 2:
            break
        close, eol = norm.find("`", end + 1), norm.find("\n", end + 1)
        if close == end + 1:                                # ``pip install x``: two backticks close reStructuredText's code
            break
        if close < 0 or 0 <= eol < close:                   # not closed on this line: the rest of the line is the command
            stop = eol if eol >= 0 else len(norm)
            parts.append(text[end:stop])
            end = stop
            break
        tail = _ARGS_TAIL.match(norm, close + 1).end()
        parts.append(text[end:tail])
        end = tail
    return "".join(parts), end


def _positional(toks: list, with_value: set) -> tuple:
    """The arguments of a command that are not options, and its options (one in with_value takes the next token)."""
    pos, opts, i = [], [], 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if tok.startswith("-") and len(tok) > 1:
            opts.append(tok)
            i += 1 if "=" not in tok and tok in with_value else 0
        else:
            pos.append(tok)
    return pos, opts


def _source_setting(cmd: str, toks: list, raw: str) -> Optional[InstallRequest]:
    """A command that changes where later installs come from: pip config set of an index or --find-links, pip config edit,
    poetry source add, pdm config pypi.url.  Later installs could come from there, so it is reported like an install from it."""
    if cmd == "pip":
        pos, _ = _positional(toks, _PIP_VALUE | {"--editor"})
        action = pos[0].lower() if pos else ""
        key = pos[1].rsplit(".", 1)[-1].lower().replace("_", "-") if action == "set" and len(pos) > 1 else ""
        if action == "edit":
            what, kind = "pip config edit", "remote"
        elif key in _PIP_CONFIG_KEYS:
            value = pos[2] if len(pos) > 2 else ""
            what = f"pip config set {pos[1]} {value}".strip()
            kind = "remote" if _PIP_CONFIG_KEYS[key] == "remote" or _classify_source("pypi", value) == "remote" else "local"
        else:
            return None
    elif cmd == "npm":
        pos, _ = _positional(toks, set(_NPM_VALUE.split()) | {"--location"})
        key, eq, value = (pos[0].partition("=") if pos else ("", "", ""))
        value = value if eq else (pos[1] if len(pos) > 1 else "")
        if not re.fullmatch(r"(?:@[^:\s]+:)?registry|npmRegistryServer|userconfig|globalconfig", key, re.I):
            return None
        tool = re.search(r"pnpm|npm|yarn", raw, re.I)
        what = f"{tool.group(0).lower() if tool else 'npm'} config set {key} {value}".strip()
        return _unvettable("npm", what, "remote", f"changes where later installs come from: {what}", raw)
    elif cmd == "poetry":
        pos, _ = _positional(toks, {"-p", "--priority", "-P", "--project", "-C", "--directory"})
        if not pos or (len(pos) == 1 and pos[0].lower() == "pypi"):       # "poetry source add pypi": PyPI itself
            return None
        what, kind = " ".join(["poetry source add", *pos[:2]]), "remote"
    else:
        pos, opts = _positional(toks, {"-p", "--project"})
        if len(pos) < 2 or not re.match(r"pypi\.(?:[^.\s]+\.)?url$", pos[0], re.I) or {"-d", "--delete"} & set(opts):
            return None
        what, kind = f"pdm config {pos[0]} {pos[1]}", "remote"
    return _unvettable("pypi", what, kind, f"changes where later installs come from: {what}", raw)


def _env_source(name: str, value: str, raw: str, eco: str = "pypi") -> Optional[InstallRequest]:
    what = f"{name}={value}"
    if eco == "npm":
        return _unvettable("npm", what, "remote", f"alternate package source set in the environment: {what}", raw)
    if eco == "go":
        if name == "GOSUMDB" and value.lower() != "off" or name == "GOFLAGS" and "-insecure" not in value:
            return None
        return _unvettable("go", what, "remote", f"modules fetched without the checksum database's check, set in the environment: {what}",
                           raw)
    if name in _ENV_REMOTE:
        if name.endswith("_CONFIG_FILE") and value.lower() in ("/dev/null", "nul"):
            return None                                     # no configuration file at all
        kind = "remote"
    elif name in _ENV_LINKS:
        kind = "remote" if _classify_source("pypi", value) == "remote" else "local"
    else:
        kind = _classify_source("pypi", value) or "local"
    return _unvettable("pypi", what, kind, f"alternate package source set in the environment: {what}" if kind == "remote" else
                       f"{what}: set in the environment, its contents are not visible to the guard", raw)


def _long_option_runs(norm: str, text: str) -> list:
    """A request the policy blocks for each installer followed by more options (or redirections) than the patterns read, and then a
    word that may be its verb (or that word as the value of the last option): pip -q -q ... -q install x has more than _MAX_OPTIONS,
    and its install is not read.  Each run of options is looked at once, so that this takes time linear in the length of the text."""
    out, covered = [], 0
    if norm.count("-") + norm.count(">") + norm.count("<") <= _MAX_OPTIONS:
        return out                                          # (most texts: too few options for a run that long)
    for t in _TOOL_AT.finditer(norm):
        if t.start() < covered:
            continue
        run = _ANY_RUN.match(norm, t.end())
        covered = run.end()
        if not _LONG_RUN.match(norm, t.end()):
            continue
        last = norm[max(t.end(), covered - 64):covered].split()[-1:]     # the value of the last option, which may be the verb
        if not any(_VERB_WORD.fullmatch(w) for w in [w for w in last if w[:1] != "-"] + norm[covered:covered + 64].split()[:1]):
            continue
        tool = re.sub(r"^-[A-Za-z]*m|\.exe$", "", t.group("tool").lower())
        if tool in _NO_VERB:
            continue                                        # uvx --with a ... x: its options are read with it (_scan_args)
        out.append(_unvettable(_TOOL_ECOSYSTEM.get(tool, "pypi"), f"({tool}: more than {_MAX_OPTIONS} options before its verb)", "remote",
                               f"{tool} with more than {_MAX_OPTIONS} options or redirections before its verb: not read",
                               text[t.start("tool"):t.start("tool") + 120]))
    return out


# A configuration file that the installers read, or a shell's start-up file, written to (>, >> or tee) with an index setting in what
# is written: the text before the write on its line (printf '[global]\nindex-url=URL\n' > pip.conf), or the here-document that
# starts on that line (cat >> pyproject.toml <<EOF [[tool.uv.index]] ...).  Later installs come from there, as after pip config
# set.  A file written by an editor, or by the Write and Edit tools of Claude Code, is not seen here.
_CONFIG_WRITE = re.compile(r"""(?:>>?|\btee(?:[ \t]+-a)?)[ \t]*["']?(?P<file>[^\s;&|"'<>]*?(?P<name>pip\.conf|pip\.ini|uv\.toml|pyproject\.toml"""
                           r"""|pdm\.toml|\.npmrc|\.yarnrc(?:\.yml)?|\.condarc|\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.zshenv"""
                           r"""|\.envrc|\.env))(?=["'\s;&|)]|$)""")
_INDEX_KEY = re.compile(r"""(?:extra[-_])?index[-_]url|find[-_]links|\[\[(?:tool\.uv\.)?index\]\]|\[\[tool\.(?:poetry|pdm)\.source\]\]"""
                        r"""|(?<![\w-])(?:@[\w.-]+:)?registry[ \t]*[=:]|npmRegistryServer|\bPIP_(?:EXTRA_)?INDEX_URL|\bUV_(?:DEFAULT_|EXTRA_)?INDEX"""
                        r"""|\bPIP_CONFIG_FILE|\bnpm_config_registry|channel_alias|(?<![\w-])channels[ \t]*:""", re.I)


def _config_writes(text: str) -> list:
    """A request the policy blocks for each configuration file written with an index setting (see _CONFIG_WRITE)."""
    out: list = []
    if ">" not in text and "tee" not in text:
        return out
    start, end, key, doc = -1, -1, None, None       # the line of the last write: where it starts and ends, its first key, its
    for w in _CONFIG_WRITE.finditer(text):          # here-document's first key (each line is looked at once: linear time)
        if w.start() > end:
            start = text.rfind("\n", max(end, 0), w.start()) + 1 if end >= 0 else text.rfind("\n", 0, w.start()) + 1
            end = text.find("\n", w.end())
            end = len(text) if end < 0 else end
            key = _INDEX_KEY.search(text, start, end)
            doc = _INDEX_KEY.search(text, end, end + 4096) if "<<" in text[start:end] else None
        hit = key if key is not None and key.start() < w.start() else doc
        if hit is None:
            continue
        key_text = hit.group(0)
        name = w.group("name").lower()
        eco = ("npm" if name in (".npmrc", ".yarnrc", ".yarnrc.yml") or key_text.lower().startswith(("npm", "registry", "@"))
               else "conda" if name == ".condarc" or key_text.lower().startswith("channel") else "pypi")
        what = f"writes {key_text.strip(' =:')} into {w.group('file')}"
        out.append(_unvettable(eco, what, "remote", f"changes where later installs come from: {what}", text[start:end][:160]))
    return out


def _too_long(eco: str, raw: str) -> InstallRequest:
    return _unvettable(eco, "(install command too long)", "remote",
                       f"install command with more than {MAX_COMMAND_CHARS:,} characters of arguments: not read", raw[:120])


def _command(eco: str, m) -> Optional[tuple]:
    """(label, mode, project, family) for the command that m matched, as _COMMANDS gives them, the label being the installer and
    its verb as their makers name them (npm i is "npm install"); None when the words name no install (poetry run, yarn i)."""
    groups = m.groupdict()
    row = next(k for k in ("uvpip", "pip", "pipx", "runpip", "uvtool", "hatch", "pixi", "project", "setup", "js", "npmaudit", "alone",
                           "cargo", "go", "conda", "condalock") if groups.get(k) is not None)
    tool = _INSTALLER.get(row) or groups[row].lower()
    if groups.get(row + "_sub"):                            # conda env create, pixi global install
        tool += " " + groups[row + "_sub"].lower()
    verb = groups.get(row + "_v") or groups.get(row + "_v2") or ""
    if row == "js":
        word = verb.lower() if (tool, verb.lower()) in _JS_VERB else re.sub(r"[A-Z]", lambda c: "-" + c.group(0).lower(), verb)
        verb = _JS_VERB.get((tool, word), "?")              # npm reads installTest as install-test
    how = _COMMANDS.get((tool, verb.lower()))
    return None if how is None else (f"{tool} {verb.lower()}".strip(), *how)


# The escapes printf's format string and $'...' take: \n and the other letters (_ESCAPES), \xHH, \NNN (octal), \uHHHH and \UHHHHHHHH;
# echo -e takes \0NNN for octal instead (bash's printf and echo builtins, and $'...', in bash's manual).
_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|.)", re.S)
_ECHO_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0[0-7]{0,3}|.)", re.S)


def _escaped(e) -> str:
    code = e.group(1)
    if code[0] in "xuU01234567" and len(code) > 1 or code[0] in ("0" if e.re is _ECHO_ESCAPE else "01234567"):
        try:
            return chr(int(code[1:], 16) if code[0] in "xuU" else int(code, 8))
        except (ValueError, OverflowError):
            return e.group(0)
    return _ESCAPES.get(code, e.group(0))


def _printed(text: str) -> str:
    """The text with what printf's format string, echo -e's quoted arguments and $'...' turn into new lines and tabs turned into
    them, so that a command they print is read as they print it: printf 'pip install flask\\n' prints, and installs when piped to
    sh, flask, not flaskn.  Characters written as escapes (\\x70, \\160, \\u0070 are p) are read as the characters they are.  A
    double-quoted string gets the shell's own \\\\ \\" \\$ \\` first, as it does before printf sees it."""
    if "\\" not in text:
        return text

    def unescape(s: str, echo: bool = False) -> str:
        return (_ECHO_ESCAPE if echo else _ESCAPE).sub(_escaped, s)

    def quoted(m, echo: bool = False) -> str:
        if m.group("sq") is not None:
            return "'" + unescape(m.group("sq"), echo) + "'"
        return '"' + unescape(re.sub(r'\\([\\"$`])', r"\1", m.group("dq")), echo) + '"'

    def echo(m) -> str:
        flags = re.sub(r"[\s-]", "", m.group("flags"))
        if flags.rfind("e") < flags.rfind("E") or "e" not in flags:      # echo -E, or -e and then -E: no escapes
            return m.group(0)
        return m.group(0)[:m.start("args") - m.start()] + _QUOTED.sub(lambda q: quoted(q, True), m.group("args"))

    text = _ANSI_C.sub(lambda m: unescape(m.group("body")), text)
    text = _PRINTF.sub(lambda m: m.group(0)[:(m.start("sq") if m.group("sq") is not None else m.start("dq")) - 1 - m.start()]
                       + quoted(m), text)
    return _ECHO_E.sub(echo, text)


def _argv_items(text: str, pos: int) -> tuple:
    """The items of an argument list from pos, just after its opening bracket: (their matches, at most _ARGV_MAX + 1 of them, where
    they end, whether the last one is followed by a comma)."""
    items, comma = [], True
    while len(items) <= _ARGV_MAX:
        m = _ARGV_ITEM.match(text, pos)
        if m is None:
            break
        items.append(m)
        pos, comma = m.end(), m.group("comma") is not None
        if not comma:
            break
    return items, pos, comma


def _argv_word(m) -> tuple:
    """One item of an argument list as a word of a command, and whether it was a string: a string's text (\\\\ \\" \\' read as in the
    code; an f-string keeps its {...}, which cannot be vetted); a name as $name, a value known only when the code runs."""
    if m.group("str") is None:
        return "$" + m.group("name").lstrip("*."), False
    s = m.group("str")
    prefix = s[:len(s) - len(s.lstrip("rRbBuUfF"))].lower()
    body = s[len(prefix) + 1:-1]
    return (body if "r" in prefix else re.sub(r"""\\([\\'"])""", r"\1", body)), True


def _runs_install(command: str, within: int) -> Optional[str]:
    """The ecosystem of the install command (or the pip config set and the like) whose installer is named in the first `within`
    characters of command, or None: ["npm", "yarn"] is a list of names, not a yarn install."""
    norm = _plain_tool_names(command)
    for eco, rx in _CMD:
        m = rx.search(norm)
        if m and m.end("sep") < within and _command(eco, m) is not None:
            return eco
    for _, rx in _SOURCE_CMD:
        m = rx.search(norm)
        if m and m.end("sep") < within:
            return "pypi"
    return None


# pip's main() reached under another name: from pip._internal.cli.main import main [as m], then main([...]); __import__("pip").main
# and importlib.import_module("pip._internal.cli.main").main.  IPython's run_line_magic("pip", "install x") runs %pip install x.
_PIP_MAIN_IMPORT = re.compile(r"\bfrom[ \t]+pip(?:\.[\w.]+)?[ \t]+import[ \t]+main\b(?:[ \t]+as[ \t]+([A-Za-z_]\w*))?")
_PIP_MODULE_MAIN = re.compile(r"""\b(?:__import__|import_module)\(\s*['"]pip(?:\.[\w.]+)?['"]\s*\)\.main\s*\(""")
_LINE_MAGIC = re.compile(r"""\brun_line_magic\(\s*(['"])(pip|conda|mamba|micromamba|uv)\1\s*,\s*(?:'([^'\n]*)'|"([^"\n]*)")\s*\)""")
# PowerShell's Start-Process (and its alias saps) runs the program named by -FilePath, or by its first word that is not a parameter,
# with -ArgumentList (alias -Args), or its second such word, as its arguments: one string, or strings parted by commas.  The command
# it runs is put on a line of its own, so that it is read like any other.  Its parameters can be shortened as far as they stay
# unambiguous (-F is -FilePath, -A -ArgumentList); its others take a value or none (learn.microsoft.com, Start-Process, read on
# 12 Nov 2026).
_START_PROCESS = re.compile(r"(?<![\w-])(?:Start-Process|saps)\b(?P<rest>[^\n;|&]*)", re.I)
_PS_WORD = r"""(?:'[^'\n]*'|"[^"\n]*"|[^\s,'"`]+)"""
_PS_FILE = re.compile(r"(?:^|\s)-(?:F\w*|(?:PS)?Path)(?:[ \t]+|:)(" + _PS_WORD + ")", re.I)
_PS_ARGS = re.compile(r"(?:^|\s)-A\w*(?:[ \t]+|:)(@\(\s*)?(" + _PS_WORD + r"(?:\s*,\s*" + _PS_WORD + r")*)\)?", re.I)
_PS_VALUED = re.compile(r"(?:^|\s)-(?:C\w*|R\w*|V\w*|WindowS\w*|Wo\w*|E\w*)(?:[ \t]+|:)" + _PS_WORD + r"|(?:^|\s)-\w+", re.I)


def _started(m) -> str:
    """Start-Process pip -ArgumentList 'install x': the text, and pip install x on a line of its own (see _START_PROCESS)."""
    rest = m.group("rest")
    file, args = _PS_FILE.search(rest), _PS_ARGS.search(rest)
    words = re.findall(_PS_WORD, _PS_VALUED.sub(" ", _PS_ARGS.sub(" ", _PS_FILE.sub(" ", rest))))
    program = file.group(1) if file else (words.pop(0) if words else "")
    listed = args.group(2) if args else (words[0] if words else "")
    parts = [w.strip("'\"") for w in re.findall(_PS_WORD, listed)]
    return m.group(0) + ("\n" + " ".join([program.strip("'\"")] + parts) + "\n" if program else "")


# Text that no shell runs: the message of git commit, tag, notes and stash (-m, --message, -am), and the patterns of git log
# (--grep, --author, -S, -G), git grep, grep, egrep, fgrep, rg, ag and ack.  An install named in a quoted one is not read (git
# commit -m "docs: the pip install steps", grep -rn "pip install" README.md), unless the string holds a substitution, which the
# shell runs: "$(pip install x)".  The values of options with which rg, ag and ack run a program (--pre, --hostname-bin, --pager)
# are read as always.  (echo and printf are not among them: what they print can be piped to a shell.)
_NOT_RUN = re.compile(r"""(?<![\w./-])(?:git(?:[ \t]+-[Cc][ \t]+[^\s;&|]+)*[ \t]+(?P<git>commit|tag|notes|stash|log|shortlog|grep)"""
                      r"""|(?P<grep>e?grep|fgrep|rg|ag|ack))(?=[ \t])(?P<rest>(?:'[^'\n]*'|"(?:[^"\\\n]|\\.)*"|[^\n;&|'"])*)""")
_QUOTED_ARG = re.compile(r"""(?P<before>(?:^|[ \t=])(?P<opt>-[\w-]*)?(?:[ \t]+|=)?)(?P<q>'[^'\n]*'|"(?:[^"\\\n]|\\.)*")""")
_MESSAGE_OPTION = re.compile(r"-[A-Za-z]*m|--message|--grep|--author|--committer|-S|-G|-e|--regexp")
_RUNS_A_PROGRAM = ("--pre", "--hostname-bin", "--pager")


def _not_run(text: str) -> str:
    """The text with the quoted strings that no shell runs (see _NOT_RUN) emptied."""
    if not any(w in text for w in ("git", "grep", "rg", "ag", "ack")):
        return text

    def empty(m) -> str:
        rest, git = m.group("rest"), m.group("git")
        messages = git in ("commit", "tag", "notes", "stash", "log", "shortlog")     # only an option's value is the text

        def one(q) -> str:
            body, opt = q.group("q"), q.group("opt") or ""
            if "$(" in body or "`" in body or "<(" in body or ">(" in body or opt in _RUNS_A_PROGRAM:
                return q.group(0)
            if messages and not _MESSAGE_OPTION.fullmatch(opt):
                return q.group(0)                           # git commit -F file, git log -- path: not a message
            return q.group("before") + body[0] * 2
        return m.group(0)[:m.start("rest") - m.start()] + _QUOTED_ARG.sub(one, rest)
    return _NOT_RUN.sub(empty, text)


def _other_callers(text: str) -> str:
    """The text with pip's main() under another name written as pip.main (_PIP_MAIN_IMPORT, _PIP_MODULE_MAIN), and the command that
    IPython's run_line_magic and PowerShell's Start-Process run put on a line of its own, so that each is read like any other.
    (Before the words the shell builds are read: those take the quotes off __import__("pip").)"""
    if "run_line_magic" in text:
        text = _LINE_MAGIC.sub(lambda m: f"{m.group(0)}\n{m.group(2)} {m.group(3) if m.group(3) is not None else m.group(4)}\n", text)
    if "rocess" in text or "saps" in text.lower():
        text = _START_PROCESS.sub(_started, text)
    if "pip" in text and "main" in text:
        text = _PIP_MODULE_MAIN.sub("pip.main(", text)
        for name in {i.group(1) or "main" for i in _PIP_MAIN_IMPORT.finditer(text)}:
            text = re.sub(r"(?<![\w.])" + re.escape(name) + r"\s*\(\s*(?=\[)", "pip.main(", text)
    return text


def _code_commands(text: str) -> tuple:
    """The text with each argument list in code that runs an install (subprocess.run(["uv", "add", "x"]), pip.main(["install",
    "x"])) written as that command on a line of its own, so that it is read like any other; and a request the policy answers for
    what such a list gets when the code runs ([...] + pkgs, "a" + x) or holds past _ARGV_MAX items, none of which is read."""
    if "[" not in text and "(" not in text:
        return text, []
    parts, extra, done = [], [], 0
    for o in _ARGV_OPEN.finditer(text):
        if o.start() < done:
            continue
        start = o.start("main") if o.group("main") else o.start()
        items, pos, comma = _argv_items(text, start + 1)
        if not items:
            continue
        over = len(items) > _ARGV_MAX
        nested = _ARGV_NESTED.match(text, pos) if text[start] == "(" and comma and not over else None
        if nested:                                                    # spawn("npm", ["install", "x"]): the call's last argument
            more_items, pos, comma = _argv_items(text, nested.end())
            over = len(more_items) > _ARGV_MAX
            items += more_items
        close = None if over else _ARGV_END.match(text, pos)
        if close is None and not comma and not over:
            items, pos = items[:-1], items[-1].start()                # "a" + suffix: the last item is more than the reader reads
        words = [("pip", True)] * bool(o.group("main")) + [_argv_word(m) for m in items[:_ARGV_MAX]]
        k = next((i for i, (w, s) in enumerate(words) if s and _INSTALLER_WORD.fullmatch(re.split(r"[/\\]", w)[-1])), None)
        if k is None:
            continue
        command = " ".join(shlex.quote(w) for w, _ in words)
        lead = len(" ".join(shlex.quote(w) for w, _ in words[:k]))
        eco = _runs_install(command[lead:].lstrip(), len(shlex.quote(words[k][0])))
        if eco is None:
            continue
        end = close.end() if close else pos
        code = text[o.start():end + 40].split("\n")[0].strip()[:160]
        if over:
            extra.append(_unvettable(eco, "(argument list in code too long)", "remote", f"an argument list in code with more than "
                                     f"{_ARGV_MAX} items: not read", code))
        elif close is None or _ARGV_MORE.match(text, end):
            extra.append(_unvettable(eco, "(argument list in code, read in part)", "local", "packages chosen at run time: an argument "
                                     f"list in code goes on past what the guard can read: {code}", code))
        parts += [text[done:start], "\n", command, "\n"]
        done = end
    return "".join(parts) + text[done:], extra


# A word the shell builds when the command runs: letters, quoted pieces, and $(...), `...` and ${...} next to them.  When the word it
# builds is an installer's name or one of the verbs (_JOINED_WORD), the command is read with that word: pip "install" x, p$(true)ip
# install x, ${PIP:-pip} install x, pip $(echo install) x.  ${X:-word} is read as its default, $(echo word) and $(printf word) as
# what they print, and any other $(...), `...` and ${...} as nothing; a word built from those (not from quotes alone) is also
# reported as an install the guard cannot vet, because what it is becomes known only when the command runs.  {pip,install,x} is
# read as bash expands it, and $IFS as the blank it is by default.
_BUILT_PIECE = r"""(?:[\w.-]|'[\w.-]*'|"[\w.-]*"|\$\((?:[^()\n]|\([^()\n]*\))*\)|`[^`\n]*`|\$\{[^{}\n]*\})"""
_BUILT = re.compile(r"(?<![^\s;&|(])" + _BUILT_PIECE + r"+(?=[\s;&|)<>]|$)")
_EXPANSION = re.compile(r"""\$\((?:[^()\n]|\([^()\n]*\))*\)|`[^`\n]*`|\$\{[^{}\n]*\}""")
_ECHOED = re.compile(r"""(?:\$\(|`)[ \t]*(?:echo(?:[ \t]+-[nE]+)*|printf(?:[ \t]+--)?)[ \t]+(?:'([^'%\\\n]*)'|"([^"%\\$`\n]*)"|([^\s'"%\\$`()]*))"""
                     r"""[ \t]*[)`]""")
_DEFAULT = re.compile(r"\$\{[A-Za-z_]\w*:?[-=]([^{}\n]*)\}")
_BRACES = re.compile(r"(?<![^\s;&|(])\{([\w.-]+(?:,[\w.-]*)+)\}(?=[\s;&|)<>]|$)")
_IFS = re.compile(r"\$\{IFS\}|\$IFS(?!\w)")


def _built_words(text: str) -> tuple:
    """The text with each installer's name and verb that the shell builds when the command runs written as it builds it (see
    _BUILT above), and the words built from what is known only then: (text, those words as they were written)."""
    made: list = []
    if "IFS" in text:
        text = _IFS.sub(" ", text)
    if "{" in text and "," in text:
        text = _BRACES.sub(lambda b: " ".join(b.group(1).split(",")) if any(_JOINED_WORD.fullmatch(w) for w in b.group(1).split(","))
                           else b.group(0), text)
    if not any(c in text for c in "'\"`$"):
        return text, made

    def build(m) -> str:
        seen = m.group(0)
        if len(seen) > 200 or not any(c in seen for c in "'\"`$"):
            return seen                                     # (most words: nothing is built)
        word = _DEFAULT.sub(lambda d: d.group(1), seen)
        word = _ECHOED.sub(lambda e: next(g for g in e.groups() if g is not None), word)
        word = _EXPANSION.sub("", word).replace("'", "").replace('"', "")
        if word == seen or not _JOINED_WORD.fullmatch(word):
            return seen
        if any(e.group(0) not in ("``", "$()") for e in _EXPANSION.finditer(seen)):    # (an empty one runs nothing: ``pip``)
            made.append(seen)
        return word
    return _BUILT.sub(build, text), made


def _joined_words(text: str) -> str:
    """The text with each installer's name and verb that shell quoting splits (pi''p, ins''tall) joined, as the shell joins them."""
    if not any(c in text for c in "'\"`\\"):
        return text

    def join(m) -> str:
        seen = m.group(0)
        if len(seen) > 64 or not any(c in seen for c in "'\"`\\"):
            return seen                                     # (most words: nothing to join)
        word = _JOINS.sub("", seen)
        return word if _JOINED_WORD.fullmatch(word) else seen
    return _JOINED.sub(join, text)


def _continued_lines(text: str) -> str:
    """The text with PowerShell's and cmd's line continuations joined, as bash's are below: a backtick (PowerShell) or a caret (cmd)
    after a blank at the end of a line, so that pip install ` and requests on the next line are pip install requests.  A backtick
    whose next line closes it (a bash substitution: pip install `<new line>cat r.txt`) is left alone."""
    if "\n" not in text or ("`" not in text and "^" not in text):
        return text

    def join(m) -> str:
        if m.group(1) == "`":
            end = text.find("\n", m.end())
            line = text[m.end():end if end >= 0 else len(text)]
            if "`" in line.rstrip(" \t`") or re.search(r"\S`", line):
                return m.group(0)                           # a backtick closes on the next line: bash's substitution
        return " "
    return _CONTINUED.sub(join, text)


_CONTINUED = re.compile(r"(?<=[ \t])([`^])\r?\n[ \t]*")
_LINE_JOIN = re.compile(r"(?<!\\)((?:\\\\)*)\\\r?\n")     # a backslash before a new line, unless a backslash before it escapes it
_WINDOWS_FOLDER = re.compile(r"^(?:[A-Za-z]:|.*\\)")      # a word with a drive letter or a backslash before the last one: C:\project\


def _joined_lines(text: str) -> str:
    """The text with each backslash at the end of a line taken out with the new line, and nothing put in their place, as bash does:
    pip install bad\\<new line>lib==1.0 installs badlib==1.0, and the blanks that start the next line still part the words.  After a
    Windows folder (cd C:\\project\\) the backslash and the line break stay: PowerShell and cmd do not continue a line with a
    backslash, so the next line is a command of its own, and is read as one."""
    if "\\\n" not in text and "\\\r\n" not in text:
        return text

    def join(m) -> str:
        before = text[max(0, m.start() - 512):m.start()]
        word = before.split()[-1] if before[-1:] and not before[-1].isspace() else ""
        return m.group(0) if word and _WINDOWS_FOLDER.match(word) else m.group(1)
    return _LINE_JOIN.sub(join, text)
# What can change how bash reads the characters after it: a quote, a backslash, $( ${ $' $", a backtick, parentheses and braces
# (inside $( and ${), a new line (here-documents start after it), << (a here-document), # (a comment), and the words case and esac
# (inside $(...), a case pattern ends in a ")" that does not close it).
_SHELL_MARK = re.compile(r"""[\\'"`$(){}#\n<]|(?<![^\s;&|(])(?:case|esac)(?=[\s;&|)]|$)""")
_ANSI_END = re.compile(r"\\.|'", re.S)
_HEREDOC = re.compile(r"""<<(-?)[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([A-Za-z_][^\s;&|<>()'"`]*))""")
# A comment that is safe to drop wherever it is: nothing after the '#' can close a quote, a substitution or a brace, so whatever
# the '#' sits in, the rest of the line runs nothing (used in here-documents, whose lines may be data or a script).
_PLAIN_COMMENT = re.compile(r"(?<=\s)#[^'\"`$\\)}\n]*$", re.M)
# A shell given its script in single quotes, which reach it as they are: bash -c '...', sh -lc '...'
_SCRIPT_ARG = re.compile(r"(?:^|[\s;&|(`])(?:ba|z|da|k|mk|fi)?sh(?:\.exe)?(?:[ \t]+-[A-Za-z]+)*?[ \t]+-[A-Za-z]*c[A-Za-z]*[ \t]+$")


def _is_script(text: str, start: int, i: int) -> bool:
    """Whether the quote at i opens the script given to a shell: bash -c '...', sh -lc "..."."""
    return i > start and text[i - 1] in " \t" and "c" in text[max(start, i - 12):i] and \
        _SCRIPT_ARG.search(text, max(start, i - 80), i) is not None


def _comment_spans(text: str, start: int, end: int, script: bool = False) -> list:
    """(start, end) of each shell comment in text[start:end]: a '#' after a blank or a new line, outside quotes, to the end of its
    line.  Quotes are followed as bash follows them, so that a '#' inside a string is not taken for a comment (git commit -m "Fix
    #12" && pip install x: the install is read): '...', "..." (in which \\ escapes), $'...' (in which \\' does not close it), a
    backslash outside quotes, $(...), ${...} and `...` with their own quotes inside them (also inside "..."), and case ... esac
    inside $(...), whose patterns end in ")".  A script in single quotes given to a shell (bash -c '...') is read as that shell
    reads it.  The lines of a here-document are data, or a script fed to a shell: there only a comment with no quote, backslash,
    $, ) or } after the '#' is dropped (_PLAIN_COMMENT), whatever the '#' sits in.  After a quote that is not closed, nothing is
    taken for a comment.  script: text[start:end] is a whole script, so a '#' at its start is a comment too."""
    spans: list = []
    stack: list = [["top", 0, 0]]   # [kind, depth of parentheses (sub), case ... esac open (sub)]
    docs: list = []                 # here-documents announced on this line: (delimiter, tabs stripped)
    i = start
    while i < end:
        top = stack[-1]
        kind = top[0]
        if kind == "sq":
            j = text.find("'", i, end)
            if j < 0:
                break
            stack.pop()
            i = j + 1
            continue
        if kind == "ansi":
            m = _ANSI_END.search(text, i, end)
            if m is None:
                break
            i = m.end()
            if m.group(0) == "'":
                stack.pop()
            continue
        m = _SHELL_MARK.search(text, i, end)
        if m is None:
            break
        i, c = m.start(), m.group(0)
        nxt = text[i + 1:i + 2] if i + 1 < end else ""
        if c == "\\":
            i += 2
            continue
        if len(c) > 1:                                      # case or esac
            if kind == "sub":
                top[2] += 1 if c == "case" else -1 if top[2] else 0
            i = m.end()
            continue
        if kind == "dq":
            if c == '"':
                stack.pop()
            elif c == "$" and nxt in ("(", "{"):
                stack.append(["sub", 1, 0] if nxt == "(" else ["brace", 0, 0])
                i += 1
            elif c == "`":
                stack.append(["bt", 0, 0])
            i += 1
            continue
        # unquoted: the top level, $(...), `...` and ${...}
        if c in "'\"" and kind == "top" and _is_script(text, start, i):
            close = text.find(c, i + 1, end)
            if close >= 0 and (c == "'" or not any(x in text[i + 1:close] for x in "\\$`")):
                spans += _comment_spans(text, i + 1, close, True)        # bash -c '...', and "..." with nothing in it that bash
                i = close + 1                                            # changes: the script's own comments
                continue
        if c == "'":
            stack.append(["sq", 0, 0])
        elif c == '"':
            stack.append(["dq", 0, 0])
        elif c == "$" and nxt in ("'", '"', "(", "{"):
            stack.append({"'": ["ansi", 0, 0], '"': ["dq", 0, 0], "(": ["sub", 1, 0], "{": ["brace", 0, 0]}[nxt])
            i += 1
        elif c == "`":
            if kind == "bt":
                stack.pop()
            else:
                stack.append(["bt", 0, 0])
        elif kind == "sub" and c == "(":
            top[1] += 1
        elif kind == "sub" and c == ")":
            if top[2] == 0:
                top[1] -= 1
                if top[1] == 0:
                    stack.pop()
        elif kind == "brace" and c == "}":
            stack.pop()
        elif kind == "brace" and c == "{":
            stack.append(["brace", 0, 0])
        elif c == "#" and kind != "brace" and (text[i - 1] in " \t\r\n" if i > start else script):
            stop = text.find("\n", i, end)
            stop = end if stop < 0 else stop
            spans.append((i, stop))
            i = stop
            continue
        elif c == "<" and kind != "brace" and text.startswith("<<", i) and not text.startswith("<<<", i):
            h = _HEREDOC.match(text, i, end)
            if h:
                docs.append(((h.group(2) if h.group(2) is not None else h.group(3) if h.group(3) is not None
                              else h.group(4).replace("\\", "")), bool(h.group(1))))
                i = h.end()
                continue
            i += 2
            continue
        elif c == "\n" and docs:                            # the here-documents' lines follow this one
            line_start = i + 1
            for delimiter, tabs in docs:
                while line_start < end:
                    stop = text.find("\n", line_start, end)
                    stop = end if stop < 0 else stop
                    line = text[line_start:stop].rstrip("\r")
                    spans += [p.span() for p in _PLAIN_COMMENT.finditer(text, line_start, stop)]
                    line_start = stop + 1
                    if (line.lstrip("\t") if tabs else line) == delimiter:
                        break
            docs = []
            i = line_start
            continue
        i += 1
    return spans


def _without_comments(text: str) -> str:
    """The text without its shell comments (_comment_spans), which go before lines are joined: bash does not continue a comment onto
    the next line when a backslash ends it, so pip install x  # note \\ and an install on the next line are two commands."""
    if "#" not in text:
        return text
    out, done = [], 0
    for start, end in _comment_spans(text, 0, len(text)):
        out.append(text[done:start])
        done = end
    return "".join(out) + text[done:]


def requests_from_text(text: str) -> list:
    text = _without_comments(text or "")                    # "pip install x  # needed for the client", before lines are joined
    text = _not_run(text)                                   # git commit -m "the pip install steps": a message, which nothing runs
    text = _other_callers(text)                             # from pip._internal import main; main([...]), Start-Process pip ...
    text, made = _built_words(text)                         # pip "install" x, p$(true)ip install x, ${PIP:-pip} install x
    text = _joined_words(text)                              # pi''p install x is pip install x
    text = _continued_lines(text)                           # PowerShell's ` and cmd's ^ at the end of a line
    text = _joined_lines(text)                              # shell line continuations: pip install bad\<new line>lib is badlib
    written = text                                          # (as written: printf '[global]\nindex-url=...' > pip.conf is one line)
    text = _printed(text)                                   # printf 'pip install flask\n': flask, then a new line
    text, coded = _code_commands(text)                      # subprocess.run(["uv", "add", "x"]) is read as uv add x
    norm = _plain_tool_names(text)                          # the same text, with .venv/bin/pip written as pip
    fetch = _NETWORK.search(text)
    fetch_at = fetch.start() if fetch else len(text)        # where the text first fetches something from the network
    xargs = "xargs" in norm
    pre_env = set()                                         # the families that PIP_PRE=1 and UV_PRERELEASE=allow, set in the text, apply to
    for e in _ENV_PRE.finditer(text):
        name, value = e.group(1) or e.group(3) or e.group(5), (e.group(2) or e.group(4) or e.group(6)).strip("\"'").lower()
        if value in (("1", "true", "yes", "on", "y", "t") if name == "PIP_PRE" else ("allow",)):
            pre_env.update(_ENV_PRE_FAMILIES[name])
    out, seen = [], set()
    saw_pypi = False

    def add(req: InstallRequest) -> None:
        key = (req.ecosystem, req.name.lower(), req.version, req.specifier, req.extras, req.prereleases,
               req.dependency_prereleases)                  # pip install --pre x is another x than pip install x
        if key not in seen:
            seen.add(key)
            out.append(req)

    nested = _MAX_NESTED                                    # commands inside the arguments of a command that runs a program
    for eco, rx in _CMD:
        ticks, covered, run_end = [0, 0], 0, 0
        for m in rx.finditer(norm):
            if m.start() < covered:                         # inside the arguments of the one before: `...` took it in
                continue
            cmd, at = _command(eco, m), m.end()
            if cmd is None and eco == "npm" and (m.group("js") or "").lower() == "yarn":
                cmd, at = ("yarn", *_COMMANDS[("yarn", "")]), m.end("js")    # yarn --modules-folder x: no verb of yarn's (x is
            if cmd is None:                                 # npm's), so a bare yarn with options.  poetry run, npm init: no install
                continue
            label, mode, project, family = cmd
            runs = mode in ("first", "options", "create", "gorun")      # uvx, npx, uv run, npm create, go run x@v: what the
                                                                         # program they run installs is read too
            if m.start() < run_end:                         # uvx pip install x: inside the arguments of such a command
                if nested <= 0:
                    add(_unvettable(eco, "(too many nested commands)", "remote", f"more than {_MAX_NESTED} commands inside the "
                                    "arguments of commands that run another command: not read", text[m.start():m.start() + 120]))
                    covered = run_end
                    continue
                nested -= 1
            elif runs:
                run_end = _ARGS_TAIL.match(norm, at).end()
            saw_pypi = saw_pypi or eco == "pypi" or mode == "envfile"     # an environment file's pip packages: pip's variables apply
            first = _BLANKS.match(norm, at).end()
            stop = _ARGS_TAIL.match(norm, first, first + _RUN_PREFIX + 1 if runs else len(norm)).end()
            if stop - first > MAX_COMMAND_CHARS:            # too long to read, and nothing inside it is read either
                covered = stop
                add(_too_long(eco, text[m.start():m.start() + 200].strip()))
                continue
            raw = text[m.start():stop].strip()
            cut = runs and stop > first + _RUN_PREFIX       # only the start of it was taken: its options and the program
            arg, end = _install_args(text, norm, at, stop, ticks, cut)
            covered = at if runs else end
            if len(arg) > MAX_COMMAND_CHARS:
                add(_too_long(eco, raw))
                continue
            begin = m.end("sep")
            x = _XARGS.search(norm, max(0, begin - 400), begin) if xargs else None
            if x and project == "if none":
                project = ""                                # cat pkgs.txt | xargs npm install: xargs names the packages
            whole = text[at:_ARGS_TAIL.match(norm, at).end()] if family == "npm exec" else ""
            for req in _scan_args(eco, arg, raw, family, fetch_at < m.start(), mode, project, label, cut, whole, family in pre_env):
                add(req)
            if eco == "npm" and m.group("js") is not None and m.group("js_v") is not None and at == m.end():   # npm --registry=URL
                for req in _scan_args(eco, text[m.end("js"):m.start("js_v")], raw, family, mode="none"):
                    if req.unvettable_kind == "remote":
                        add(req)
            if eco == "pypi":                               # the options between the installer and its verb
                for c in _CONFIG_FILE.finditer(text, m.end("sep"), m.end()):
                    value = c.group(1).strip("\"'")
                    if value.lower() not in ("/dev/null", "nul"):
                        add(_unvettable(eco, f"--config-file {value}", "remote", f"alternate package source: --config-file {value}", raw))
            if x:                                           # cat reqs.txt | xargs pip install: the packages come from its input
                what = " ".join(text[x.start():m.end()].split())
                kind = "remote" if fetch_at < x.start() else "local"
                add(_unvettable(eco, what, kind, f"packages chosen at run time{' from the network' if kind == 'remote' else ''}: "
                                                 f"xargs adds them to {what[5:].strip()}", raw))
    for req in coded:                                       # what an argument list in code gets past what is read
        add(req)
    for req in _long_option_runs(norm, text):               # pip -q -q ... -q install x: more options than are read
        add(req)
    for req in _config_writes(written):                     # printf 'index-url=...' > pip.conf: an index for later installs
        add(req)
    for cmd, rx in _SOURCE_CMD:                             # pip config set global.index-url ..., poetry source add ...
        covered = 0
        for m in rx.finditer(norm):
            if m.start() < covered:
                continue
            covered = _ARGS_TAIL.match(norm, _BLANKS.match(norm, m.end()).end()).end()
            raw = text[m.start():covered].strip()
            arg = text[m.end():covered].lstrip(" \t")
            if len(arg) > MAX_COMMAND_CHARS:
                add(_too_long("pypi", raw))
                continue
            req = _source_setting(cmd, _split(arg), raw)
            if req:
                add(req)
    for word in made if out else ():                        # an installer's name or verb known only when the command runs
        tool = _TOOL_ECOSYSTEM.get(re.sub(r"^-[A-Za-z]*m|\.exe$", "", _EXPANSION.sub("", word).strip("'\"").lower()))
        add(_unvettable(tool or out[0].ecosystem, word, "local", f"an installer's name or verb made when the command runs: {word}", word))
    seen_eco = {r.ecosystem for r in out}
    for eco, rx in (("pypi", _ENV_INDEX), ("npm", _NPM_ENV_INDEX), ("go", _GO_ENV_INDEX)):
        if not (saw_pypi if eco == "pypi" else eco in seen_eco):
            continue                                        # PIP_INDEX_URL=https://... pip install x, also exported before it
        for source in (text, text.replace("'", "").replace('"', "")) if "'" in text or '"' in text else (text,):
            for m in rx.finditer(source):                   # (and export PIP_'INDEX_URL'=..., in the text without its quotes)
                name = m.group(1) or m.group(3) or m.group(5)
                req = _env_source(name, (m.group(2) or m.group(4) or m.group(6)).strip("\"'"), m.group(0), eco)
                if req:
                    add(req)
    return out


_EXTRA_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")    # an extra's name (PEP 508): "x,y", "x y" and "x]" are none


def requests_from_struct(obj: dict) -> list:
    """The requests of a structured message: {"ecosystem", "name", "version", "extras"} or {"requests": [...]} of them.  "extras"
    is a name or a list of names (["socks"] for requests[socks]); a value of any other form is refused, because what it would
    add cannot be known: the request is one the guard cannot vet, and the policy blocks it (as for a remote source).  So is a name
    that is no extra's name ("x,y" would be two extras to an installer, and as one name it adds nothing here)."""
    items = obj["requests"] if isinstance(obj.get("requests"), list) else [obj]
    out = []
    for it in items:
        if isinstance(it, dict) and it.get("name") and it.get("ecosystem"):      # "PyPI" and "pypi " are pypi; any other stays unsupported
            eco, name = str(it["ecosystem"]).strip().lower(), str(it["name"])
            extras = it.get("extras")
            names = [extras] if isinstance(extras, str) else extras if isinstance(extras, (list, tuple)) else None
            if extras is None or (names is not None and all(isinstance(e, str) and _EXTRA_NAME.fullmatch(e.strip()) for e in names)):
                out.append(InstallRequest(eco, name, str(it["version"]) if it.get("version") else None, "structured", extras=extras))
            else:
                out.append(InstallRequest(eco, name, None, "structured", unvettable="extras that are not a name or a list of names: "
                                          + json.dumps(extras, default=str)[:120], unvettable_kind="remote"))
    return out


MAX_REQUESTS = 50                # install requests looked up for one message; a message that names more is blocked as a whole


def cap_requests(reqs: list, limit: int = MAX_REQUESTS) -> list:
    """At most `limit` requests.  The others are not dropped (that would let them through unvetted) but replaced by one that
    the policy blocks, so a message cannot get packages past the guard by naming more of them than it will look up."""
    if len(reqs) <= limit:
        return reqs
    extra = len(reqs) - limit
    return reqs[:limit] + [_unvettable(reqs[limit].ecosystem, f"({extra:,} more install requests)", "remote",
                                       f"{len(reqs):,} install requests in one message: the first {limit} were vetted, "
                                       f"the other {extra:,} were not looked at", "")]


def requests_from_message(msg) -> list:
    """Duck-typed on nlip_sdk.NLIP_Message: structured JSON parts first, then install commands in text.  At most MAX_REQUESTS
    (see cap_requests)."""
    return cap_requests(_requests_from_message(msg))


def _requests_from_message(msg) -> list:
    out = []
    for obj in msg.extract_field_list("structured", "JSON"):
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                continue
        if isinstance(obj, dict):
            out.extend(requests_from_struct(obj))
    if not out:
        text = msg.extract_text()
        if text:
            out.extend(requests_from_text(text))
    return out
