"""
test_resolver_gaps.py - gaps below the command reader that the review of 10 Nov 2026 found, each with the test that shows it
closed.  No network: fake registries, and the shipped snapshot where a test says so.

  * Releases tried for the requested package.  Only the 8 newest were tried.  When none of them installed on Python 3.12, an
    existing package was blocked as "not found in registry (possibly hallucinated ...)".  Now up to 100 are tried, newest first,
    and when none installs the answer says so, and fails closed.  A dependency keeps its window of 16; its note now says why.
  * A request started early (to make the walk quicker) that fails because the registry could not be reached no longer decides
    anything: a walk that was waiting for that answer asks again itself.  So timing cannot turn an allow into a block.
  * The decision cache and the cache of unknown names drop what has expired and hold at most Guard.CACHE_MAX verdicts each.
  * Guard.stats, which nothing read, is gone.
  * A range bound in the snapshot that is not PEP 440 ("4.1.0-NA", "2.6.0-cu124") made its range match nothing: 28 records
    could never match.  Lookups now read such a bound as a PEP 440 version; building the snapshot is unchanged.
  * The deps.dev + OSV backend answers for PyPI and npm only: cargo and Go were never run, not even against a mock.
  * The Package-URL of a request the guard did not vet keeps the version that was asked for.

    python -m pytest -q tests/test_resolver_gaps.py
"""
import asyncio
import gzip
import json

import httpx
import pytest
from packaging.version import Version

from nlip_depsguard import guard
from nlip_depsguard import sbom
from nlip_depsguard import snapshot
from nlip_depsguard.guard import DepsDevOsvIntel, Guard, InstallRequest, IntelError, NotFound, Policy, PyPIIntel, summarize
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel, match_state, version_affected
from test_live_fixes import WHEEL, make_pypi, run_sync
from test_resolver_ahead import intel

E = lambda *pairs: [list(p) for p in pairs]                     # noqa: E731  events, as in test_snapshot.py


def registry(reg: dict, seen: list = None):
    """Fake pypi.org whose releases can need another Python or be yanked.  reg: name -> version -> (requires_dist,
    requires_python, yanked)."""
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.url.path)
        parts = request.url.path.strip("/").split("/")
        if parts[0] == "simple" and len(parts) >= 2 and parts[1] in reg:
            return httpx.Response(200, json={"versions": sorted(reg[parts[1]], key=Version)})
        if parts[0] == "pypi" and len(parts) == 4 and parts[1] in reg:
            for v, (rd, rp, yanked) in reg[parts[1]].items():
                if Version(v) == Version(parts[2]):
                    return httpx.Response(200, json={"info": {"requires_dist": rd, "requires_python": rp, "yanked": yanked},
                                                     "urls": WHEEL, "vulnerabilities": []})
        return httpx.Response(404, json={})
    return handler


NEW = ">=3.13"                                                   # a release that does not install on the guard's Python 3.12
REG = {
    "newpy": {"1.0": ([], None, False), **{f"2.{i}": ([], NEW, False) for i in range(8)}},     # the 8 newest need 3.13
    "nopy": {"1.0": ([], None, True), **{f"2.{i}": ([], NEW, False) for i in range(8)}},       # ... and 1.0 is yanked
    "many": {f"1.{i}": ([], NEW, False) for i in range(150)},
    "app": {"1.0": (["dep"], None, False)},
    "dep": {**{f"1.{i}": ([], None, False) for i in range(4)}, **{f"2.{i}": ([], NEW, False) for i in range(16)}},
}


def vet(req: InstallRequest, reg: dict = REG, policy: Policy = None, seen: list = None):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry(reg, seen))) as c:
            g = Guard(PyPIIntel(c), policy)
            return await g.vet(req), g
    return run_sync(go())


# ---- releases tried for the requested package ------------------------------------------------------------------------

def test_a_package_whose_newest_releases_need_a_newer_python_is_vetted_at_the_newest_that_installs():
    seen = []
    v, _ = vet(InstallRequest("pypi", "newpy"), seen=seen)
    assert v["decision"] == "allow" and v["reasons"] == [], v["reasons"]          # it was "not found ... possibly hallucinated"
    assert v["request"]["version_resolved"] == "1.0" and v["closure"] == ["newpy==1.0"]
    assert seen.count("/simple/newpy/") == 1 and sum(p.startswith("/pypi/newpy/") for p in seen) == 9, "one request per release"


def test_when_no_release_installs_the_reason_says_so_and_the_answer_fails_closed():
    v, g = vet(InstallRequest("pypi", "nopy"))
    assert v["decision"] == "block", v
    assert v["reasons"] == ["no release to vet (fail-closed): the name is on the registry, but no release of nopy installs on "
                            "Python 3.12, the guard's fixed environment: 8 need another Python version, 1 is yanked"], v["reasons"]
    assert not any("not found" in r or "hallucinated" in r for r in v["reasons"])
    assert v["request"]["version_resolved"] is None and v["request"]["purl"] == "pkg:pypi/nopy"
    assert not g._neg, "not an unknown name: nothing goes into the cache of unknown names"
    # R6: under a fail-open policy this was a warn, and guarded_tool then ran the install with no version, so that pip on another
    # Python picked a release the guard never looked at.  It is a definite answer, not an outage: block_not_found decides it.
    soft, _ = vet(InstallRequest("pypi", "nopy"), policy=Policy(fail_closed=False))
    assert soft["decision"] == "block" and soft["reasons"][0].startswith("no release to vet (blocked as not found): the name is on the")
    softer, _ = vet(InstallRequest("pypi", "nopy"), policy=Policy(fail_closed=False, block_not_found=False))
    assert softer["decision"] == "warn" and softer["reasons"][0].startswith("no release to vet (fail-open): the name is on the registry")
    ranged, _ = vet(InstallRequest("pypi", "nopy", specifier=">=2"))
    assert ranged["reasons"] == ["no release to vet (fail-closed): the name is on the registry, but no release of nopy that "
                                 "satisfies '>=2' installs on Python 3.12, the guard's fixed environment: 8 need another Python version"]


def test_at_most_max_tried_releases_are_looked_at_and_the_reason_says_how_many():
    assert PyPIIntel.MAX_TRIED == 100
    seen = []
    v, _ = vet(InstallRequest("pypi", "many"), seen=seen)
    assert v["decision"] == "block" and v["reasons"] == [
        "no release to vet (fail-closed): the name is on the registry, but none of the 100 newest of the 150 releases of many "
        "installs on Python 3.12, the guard's fixed environment: 100 need another Python version"], v["reasons"]
    assert sum(p.startswith("/pypi/many/") for p in seen) == 100 and "/pypi/many/1.49/json" not in seen, "the 100 newest, no more"


def test_a_range_no_release_satisfies_keeps_its_not_found_reason():
    """The stored results hold this reason word for word (6 rows of results/cases.jsonl.gz, for dependencies)."""
    v, _ = vet(InstallRequest("pypi", "newpy", specifier=">=9"))
    assert v["decision"] == "block"
    assert v["reasons"] == ["not found in registry (possibly hallucinated, removed or mistyped): no installable version of newpy "
                            "satisfies '>=9'"], v["reasons"]


@pytest.mark.parametrize("look_ahead", [True, False])
def test_a_dependency_keeps_its_window_of_16_and_its_note_says_why_it_was_not_resolved(look_ahead):
    seen = []

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry(REG, seen))) as c:
            return await Guard(intel(look_ahead)(c)).vet(InstallRequest("pypi", "app", "1.0"))
    v = run_sync(go())
    assert v["decision"] == "warn" and v["closure_complete"] is False and v["closure"] == ["app==1.0"]
    note = ("app==1.0 requires dep: not resolvable (none of the 16 newest of the 20 releases of dep installs on Python 3.12, "
            "the guard's fixed environment: 16 need another Python version)")
    assert v["notes"] == [note] and v["reasons"] == ["closure may be incomplete: " + note], v
    assert sum(p.startswith("/pypi/dep/") for p in seen) == 16, "a dependency costs at most 16 release lookups, as before"


# ---- a request started early that fails ----------------------------------------------------------------------------

def walk_with_a_brief_outage(look_ahead: bool, missing: bool = False, lasting: bool = False):
    """root 1.0 needs a and b.  The registry cannot be reached for b's version list until a's release record has been served
    (or never, when lasting), and saying so takes 0.2 s.  a's version list is served once b's has been asked for (at most
    0.2 s later), so that with early requests the one for b is under way while the walk is still busy with a.  missing: b is
    not on the registry at all (404) instead, and its 404 takes 0.2 s the first time."""
    reg = {"root": {"1.0": ["a", "b"]}, "a": {"1.0": []}, **({} if missing else {"b": {"1.0": []}})}
    base, asked = make_pypi(reg), []

    async def go():
        b_asked, a_served = asyncio.Event(), asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            asked.append(path)
            if path == "/simple/a/":
                try:
                    await asyncio.wait_for(b_asked.wait(), 0.2)
                except asyncio.TimeoutError:
                    pass
            if path == "/simple/b/":
                b_asked.set()
                if missing:
                    if asked.count(path) == 1:
                        await asyncio.sleep(0.2)            # the first 404 takes a while: the walk is waiting for it by then
                elif lasting or not a_served.is_set():
                    if not lasting:
                        await a_served.wait()
                    await asyncio.sleep(0.2)
                    raise httpx.ConnectError("registry briefly unreachable", request=request)
            response = base(request)
            if path == "/pypi/a/1.0/json":
                a_served.set()
            return response
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await Guard(intel(look_ahead)(c)).vet(InstallRequest("pypi", "root", "1.0"))
    return run_sync(go()), asked


def test_a_request_started_early_that_cannot_reach_the_registry_does_not_decide_the_walk():
    """REVIEW C-20 (probe work-design-limits/p7_timing.py): the walk used to take the failure of the early request for b, which
    it was waiting for, and block; the walk that starts nothing early asked later, got an answer and allowed."""
    early, asked_early = walk_with_a_brief_outage(look_ahead=True)
    plain, asked_plain = walk_with_a_brief_outage(look_ahead=False)
    assert plain["decision"] == "allow" and asked_plain.count("/simple/b/") == 1
    assert early["decision"] == "allow", early["reasons"]
    assert early["closure"] == plain["closure"] == ["root==1.0", "a==1.0", "b==1.0"]
    assert asked_early.count("/simple/b/") == 2, "the early request failed while the walk waited; the walk asked again itself"


def test_when_the_registry_stays_unreachable_both_walks_block():
    for look_ahead in (True, False):
        v, _ = walk_with_a_brief_outage(look_ahead, lasting=True)
        assert v["decision"] == "block" and v["reasons"][0].startswith("intel backend unavailable (fail-closed)"), (look_ahead, v)


def test_a_not_found_from_an_early_request_is_an_answer_and_is_not_asked_again():
    """Only a failure to reach the registry is asked again: a 404 is the registry's answer, so the walk takes it, and the
    early walk makes exactly the requests the sequential one makes (the replay compares their number on every case)."""
    early, asked_early = walk_with_a_brief_outage(look_ahead=True, missing=True)
    plain, asked_plain = walk_with_a_brief_outage(look_ahead=False, missing=True)
    assert early["decision"] == plain["decision"] == "warn" and early["notes"] == plain["notes"], (early, plain)
    assert "root==1.0 requires b: not resolvable" in early["notes"][0]
    assert asked_early.count("/simple/b/") == asked_plain.count("/simple/b/") == 1
    assert sorted(asked_early) == sorted(asked_plain)


def test_once_hands_a_waiter_every_failure_except_a_request_that_could_not_reach_the_registry():
    async def go(error, early: bool):
        cache, calls = {}, []

        async def factory():
            calls.append(len(calls))
            if len(calls) == 1:
                await asyncio.sleep(0.05)
                raise error
            return "fetched again"

        ctx = guard.contextvars.copy_context()
        if early:
            ctx.run(guard._EARLY.set, True)
        owner = ctx.run(asyncio.ensure_future, guard._once(cache, "k", factory))
        await asyncio.sleep(0.01)
        waiter = asyncio.ensure_future(guard._once(cache, "k", factory))
        results = await asyncio.gather(owner, waiter, return_exceptions=True)
        kept = {k: (e[1] if isinstance(e, tuple) else type(e).__name__) for k, e in cache.items()}
        return [r if isinstance(r, str) else type(r).__name__ for r in results], len(calls), kept
    assert run_sync(go(IntelError("down"), early=True)) == (["IntelError", "fetched again"], 2, {"k": "fetched again"})
    assert run_sync(go(IntelError("down"), early=False)) == (["IntelError", "fetched again"], 2, {"k": "fetched again"}), \
        "R4: another decision's failure to reach the registry is not shared either: the waiter asks itself"
    assert run_sync(go(NotFound("404"), early=True)) == (["NotFound", "NotFound"], 1, {}), "a 404 is an answer"
    assert run_sync(go(ValueError("bug"), early=True)) == (["ValueError", "ValueError"], 1, {})


# ---- the two caches of verdicts ---------------------------------------------------------------------------------------

def test_the_caches_hold_at_most_cache_max_verdicts_and_a_dropped_one_is_decided_again_the_same_way():
    reg = {f"p{i}": {"1.0": []} for i in range(12)}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg))) as c:
            g = Guard(PyPIIntel(c))
            g.CACHE_MAX = 5
            first = [await g.vet(InstallRequest("pypi", f"p{i}", "1.0")) for i in range(12)]
            unknown = [await g.vet(InstallRequest("pypi", f"ghost{i}")) for i in range(12)]
            sizes = (len(g._cache), len(g._neg), [k[1] for k in g._cache])
            again_old, again_new = await g.vet(InstallRequest("pypi", "p0", "1.0")), await g.vet(InstallRequest("pypi", "p11", "1.0"))
            ghost_old, ghost_new = await g.vet(InstallRequest("pypi", "ghost0")), await g.vet(InstallRequest("pypi", "ghost11"))
            return first, unknown, sizes, (again_old, again_new, ghost_old, ghost_new)
    first, unknown, (n_cache, n_neg, kept), (again_old, again_new, ghost_old, ghost_new) = run_sync(go())
    assert n_cache == 5 and n_neg == 5, (n_cache, n_neg)                 # it was 12 and 12, and grew with every new name
    assert kept == ["p7", "p8", "p9", "p10", "p11"], "the oldest go first"
    assert again_old["cache"] == "miss" and again_new["cache"] == "hit" and ghost_old["cache"] == "miss" and ghost_new["cache"] == "hit"
    assert again_old["decision"] == first[0]["decision"] == "allow" and again_old["closure"] == first[0]["closure"]
    assert ghost_old["decision"] == unknown[0]["decision"] == "block" and ghost_old["reasons"] == unknown[0]["reasons"]


def test_expired_verdicts_do_not_pile_up():
    """REVIEW (claims-design, missed item 7): 3,001 distinct unknown names with a TTL of 1 ms left 3,001 entries behind."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi({"p": {"1.0": []}}))) as c:
            g = Guard(PyPIIntel(c), cache_ttl=0.0, neg_ttl=0.0)                       # nothing may be kept at all
            for i in range(50):
                await g.vet(InstallRequest("pypi", f"ghost{i}"))
            await g.vet(InstallRequest("pypi", "p", "1.0"))
            empty = (len(g._neg), len(g._cache))
            g2 = Guard(PyPIIntel(c), neg_ttl=0.2)
            for i in range(3):
                await g2.vet(InstallRequest("pypi", f"ghost{i}"))
            await asyncio.sleep(0.25)
            await g2.vet(InstallRequest("pypi", "ghost-late"))
            return empty, list(k[1] for k in g2._neg)
    empty, left = run_sync(go())
    assert empty == (0, 0), empty
    assert left == ["ghost-late"], left


def test_guard_stats_is_gone():
    """It was written on every request and never read."""
    assert not hasattr(Guard(PyPIIntel(None)), "stats")


# ---- snapshot range bounds that are not PEP 440 ---------------------------------------------------------------------

def test_a_record_with_a_date_for_a_bound_matches_releases_numbered_by_date_only():
    """R1: "2018-04-22b" was read as 20180422, above every release of a package numbered 1.x or 2.x, so every release of dokuwiki,
    a Python client, was blocked under a record about the PHP wiki of that name.  chuanhuchatgpt numbers its releases by date, and
    its dated records still match."""
    sn = Snapshot.load(DEFAULT_DIR)
    assert sn.lookup("dokuwiki", "1.3.3") == [] and sn.lookup("dokuwiki", "2.0.0") == []
    assert "PYSEC-2025-93" in [a.id for a in sn.lookup("chuanhuchatgpt", "20240918")]

def test_a_range_bound_that_is_not_pep_440_is_read_as_the_version_it_stands_for():
    na = [E(("introduced", "0"), ("last_affected", "4.1.0-NA"))]            # pynetbox PYSEC-2024-325
    assert version_affected("4.1.0", na, []) and version_affected("3.0", na, []) and not version_affected("4.1.1", na, [])
    cuda = [E(("introduced", "0"), ("last_affected", "2.6.0-cu124"))]       # torch PYSEC-2025-189
    assert version_affected("2.6.0", cuda, []) and not version_affected("2.6.1", cuda, [])
    patch = [E(("introduced", "0.7.6"), ("fixed", "0.7.11p3"))]             # buildbot GHSA-jqqh-999x-w26w
    assert version_affected("0.7.11", patch, []) and not version_affected("0.7.12", patch, []) and not version_affected("0.7.5", patch, [])
    cpe = [E(("introduced", "0"), ("last_affected", "0.2.0-alpha\\.33"))]   # evm-py PYSEC-2018-155: a backslash from a CPE name
    assert version_affected("0.2.0a33", cpe, []) and not version_affected("0.2.0", cpe, [])
    debian = [E(("introduced", "0"), ("fixed", "7.2.0-12.1")), E(("introduced", "8.0.0"), ("fixed", "8.3.0-11.1"))]
    assert [version_affected(v, debian, []) for v in ("7.1", "7.2.0", "7.3", "8.3.0", "8.4")] == [True, True, False, True, False]
    dated = [E(("introduced", "0"), ("last_affected", "2024-09-25"))]       # chuanhuchatgpt PYSEC-2025-93; its other records say 20240918
    assert version_affected("20240918", dated, []) and not version_affected("20241001", dated, []) and version_affected("2024.9.18", dated, [])
    # R1: a date bound says nothing about a release numbered otherwise (it was read as 20240925, above every such release)
    assert not any(version_affected(v, dated, []) for v in ("3.2.5", "99.0", "2030.1.1", "1.3.3"))
    assert snapshot._readable("2018-04-22b") == "20180422+b" and snapshot._readable("2.9.0-beta1") == "2.9.0-beta1"
    # a bound that cannot be read even so still disables its range (test_snapshot.py pins the same case)
    odd = [E(("introduced", "0"), ("fixed", "1.0-weird-tag!"))]
    assert not version_affected("0.5", odd, []) and version_affected("0.5", odd, ["0.5"])
    # building keeps reading bounds as before, so the data and the snapshot id do not change
    assert snapshot._range_hit(Version("4.1.0"), na[0]) is None and not snapshot._covered("4.1.0", na)
    assert match_state("4.1.0", na, [], None) is False, "a confirmed match, not an extrapolation"


def test_in_the_shipped_snapshot_the_28_records_that_could_never_match_now_match():
    data = json.loads(gzip.decompress((DEFAULT_DIR / "pypi.json.gz").read_bytes()))
    sn = Snapshot.load(DEFAULT_DIR)                       # also checks the data against its manifest
    assert sn.manifest["snapshot_id"] == "8fd3fbe55c23"

    def unreadable(ev):
        return any(snapshot._pv(v) is None and not (k == "introduced" and snapshot._is_zero(v)) for k, v in ev)
    never = [(pkg, e) for pkg, es in data["packages"].items() for e in es
             if e["ranges"] and all(unreadable(ev) for ev in e["ranges"]) and not e["versions"]]
    assert len(never) == 28
    tried = ("0.1", "1.0", "2.0", "2.6.0", "3.0", "4.1.0", "0.7.10", "1.5.0", "20180101", "20240101")     # (a date bound: a dated release)
    assert all(any(match_state(v, e["ranges"], e["versions"], e.get("horizon")) is not None for v in tried) for _, e in never)
    # one of the 14 that no twin record reported: the record names the server, NetBox, but it is filed under this package
    assert [a.id for a in sn.lookup("pynetbox", "4.1.0")] == ["PYSEC-2024-325"] and not sn.lookup("pynetbox", "4.1.1")
    # one of the 14 with a twin: the GHSA record now joins its PYSEC twin, and its fix is named as the advisory writes it
    fixed = {a.id: (a.fixed_in, a.aliases) for a in sn.lookup("buildbot", "0.7.10")}
    assert fixed["PYSEC-2009-1"] == (["0.7.11p3", "0.7.12"], ["CVE-2009-2959", "GHSA-jqqh-999x-w26w"]), fixed


# ---- the deps.dev + OSV backend: PyPI and npm only --------------------------------------------------------------------

def test_the_deps_dev_backend_answers_cargo_and_go_as_unsupported_without_asking_anyone():
    assert DepsDevOsvIntel.ecosystems == ("pypi", "npm") and set(DepsDevOsvIntel.SYSTEM) == set(DepsDevOsvIntel.OSV_ECO) == {"pypi", "npm"}
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(404, json={})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            g = Guard(DepsDevOsvIntel(c, registry=PyPIIntel(c)))
            return [await g.vet(InstallRequest(eco, name, ver)) for eco, name, ver in
                    (("cargo", "serde", "1.0.100"), ("go", "github.com/gin-gonic/gin", "v1.9.1"))]
    cargo, go_ = run_sync(go())
    assert cargo["decision"] == go_["decision"] == "warn" and seen == [], seen
    assert cargo["reasons"] == ["ecosystem 'cargo' is not supported by backend deps.dev+osv"]
    assert go_["reasons"] == ["ecosystem 'go' is not supported by backend deps.dev+osv"]
    assert "production target" not in guard.__doc__ and "optional route to compare against" in guard.__doc__


def test_rust_and_go_advisory_ids_are_no_longer_named_as_their_own_databases():
    assert sbom._source("RUSTSEC-2020-0001") == {"name": "OSV", "url": "https://osv.dev/vulnerability/RUSTSEC-2020-0001"}
    assert sbom._source("GO-2022-0001")["name"] == "OSV" and sbom._source("GHSA-aaaa-bbbb-cccc")["name"] == "GitHub Advisory Database"
    assert set(guard._ID_RANK) == {"PYSEC", "GHSA", "MAL"}


# ---- the Package-URL of a request the guard did not vet -------------------------------------------------------------

def test_a_request_the_guard_does_not_vet_keeps_the_version_asked_for_in_its_package_url():
    """REVIEW B-27 and E3: npm install lodash@4.17.21 was recorded as pkg:npm/lodash.  The version goes into the purl only:
    version_resolved stays empty, because nothing was vetted, and the one-line summary does not name a version."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry(REG))) as c:
            return await Guard(SnapshotIntel(c, Snapshot.load(DEFAULT_DIR))).vet(InstallRequest("npm", "lodash", "4.17.21"))
    v = run_sync(go())
    assert v["decision"] == "warn" and v["reasons"] == ["ecosystem 'npm' is not supported by backend snapshot+pypi-json"]
    assert v["request"]["purl"] == "pkg:npm/lodash@4.17.21" and v["request"]["version_resolved"] is None
    assert v["request"]["version_requested"] == "4.17.21" and summarize(v).startswith("WARN npm:lodash - ecosystem 'npm'")
    bom = sbom.cyclonedx(v)
    assert bom["metadata"]["component"] == {"type": "library", "bom-ref": "pkg:npm/lodash@4.17.21", "name": "lodash",
                                            "purl": "pkg:npm/lodash@4.17.21", "version": "4.17.21"}
    assert sbom.structural_problems(bom) == []


def test_a_decision_that_runs_out_of_time_keeps_the_version_asked_for_in_its_package_url():
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(404, json={})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as c:
            return await Guard(PyPIIntel(c), deadline=0.2).vet(InstallRequest("pypi", "App", "1.0"))
    v = run_sync(go())
    assert v["decision"] == "block" and v["reasons"] == ["intel backend unavailable (fail-closed): vetting did not finish within 0.2 s"]
    assert v["request"]["purl"] == "pkg:pypi/app@1.0" and v["request"]["version_resolved"] is None


@pytest.mark.parametrize("look_ahead", [False, True])
def test_a_failed_request_that_another_decision_was_waiting_for_does_not_decide_that_one(look_ahead):
    """R4: two decisions in one message (pip install a b) share the request for d.  It failed once, briefly: a, which made it,
    blocked (fail-closed), and so did b, which was only waiting for that answer, although its own request a moment later is
    answered.  One after the other, b was allowed: timing decided.  Now b asks itself, in both orders."""
    reg, asked = {"a": {"1.0": ["d"]}, "b": {"1.0": ["d"]}, "d": {"1.0": []}}, []
    base = make_pypi(reg)

    class Intel(PyPIIntel):
        LOOK_AHEAD = look_ahead

    async def handler(request):
        asked.append(request.url.path)
        if request.url.path == "/simple/d/" and asked.count("/simple/d/") == 1:
            await asyncio.sleep(0.2)
            raise httpx.ConnectError("blip", request=request)
        if request.url.path == "/pypi/b/1.0/json":
            await asyncio.sleep(0.05)                       # b reaches d while a's request for d is under way
        return base(request)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            g = Guard(Intel(c))
            return await asyncio.gather(g.vet(InstallRequest("pypi", "a", "1.0")), g.vet(InstallRequest("pypi", "b", "1.0")))
    a, b = run_sync(go())
    assert a["decision"] == "block" and a["reasons"][0].startswith("intel backend unavailable (fail-closed)"), a
    assert b["decision"] == "allow", b
    assert asked.count("/simple/d/") == 2


def test_the_registry_caches_drop_what_has_expired_and_hold_at_most_cache_max_entries(monkeypatch):
    """R5: the version lists and release records PyPIIntel looked up stayed in memory for good (only the verdict caches were
    bounded), so a long-running service grew with every package it was asked about."""
    reg = {f"p{i}": {"1.0": []} for i in range(120)}
    monkeypatch.setattr(PyPIIntel, "CACHE_MAX", 50)

    async def go(ttl):
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg))) as c:
            intel = PyPIIntel(c, ttl=ttl)
            g = Guard(intel)
            for name in reg:
                assert (await g.vet(InstallRequest("pypi", name, None)))["decision"] == "allow"
            return len(intel._versions), len(intel._releases)
    assert run_sync(go(600.0)) == (50, 50), "at most CACHE_MAX each"
    versions, releases = run_sync(go(0.0001))
    assert versions <= 2 and releases <= 2, "what has expired goes"


@pytest.mark.parametrize("marker", ['extra ~= "a"', 'python_version ~= "x"'])
def test_a_requirement_whose_marker_cannot_be_evaluated_is_a_gap_not_an_error(marker):
    """R8: packaging raises UndefinedComparison for such a marker, and it came out of Guard.vet: no verdict, no audit line, and in the
    service the whole message failed.  Now the requirement is a gap of the walk: a note, and an incomplete tree (warn)."""
    reg = {"odd": {"1.0": [f"dep; {marker}"]}, "dep": {"1.0": []}}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg))) as c:
            return await Guard(PyPIIntel(c)).vet(InstallRequest("pypi", "odd", "1.0"))
    v = run_sync(go())
    assert v["decision"] == "warn" and v["closure_complete"] is False, v
    assert any("has a marker that cannot be evaluated" in n for n in v["notes"]), v["notes"]


def test_a_verdict_from_the_cache_names_the_request_that_was_made_in_the_answer_and_in_the_audit_log(tmp_path):
    """R9: a cache hit handed back the first request's fields, and the audit log recorded them: six, Six==1.17.0 and SIX>=1.16 gave
    three verdicts and three audit lines that all said {"name": "six", "version_requested": null}."""
    from nlip_depsguard.auditlog import AuditLog
    path = tmp_path / "audit.jsonl"

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi({"six": {"1.17.0": []}}))) as c:
            g = Guard(PyPIIntel(c), audit=AuditLog(path))
            return [await g.vet(r) for r in (InstallRequest("pypi", "six"), InstallRequest("pypi", "Six", "1.17.0"),
                                             InstallRequest("pypi", "SIX", specifier=">=1.16"))]
    verdicts = run_sync(go())
    want = [("six", None), ("Six", "1.17.0"), ("SIX", None)]
    assert [(v["request"]["name"], v["request"]["version_requested"]) for v in verdicts] == want
    assert [v["cache"] for v in verdicts] == ["miss", "hit", "hit"] and {v["decision"] for v in verdicts} == {"allow"}
    logged = [json.loads(line) for line in path.read_text().splitlines()]
    assert [(r["request"]["name"], r["request"]["version_requested"]) for r in logged if r["event"] == "decision"] == want
