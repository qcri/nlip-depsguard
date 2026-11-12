"""
test_live_fixes.py - regression tests for what the first real run (4 Nov 2026, recorded in fixtures/live) revealed.
All registry, deps.dev and OSV traffic is mocked here; test_live_replay.py replays the real recorded responses.

  1. PyPI resolver: sphinx==1.8.0 was vetted as sphinx==9.1.1.  The newest sphinxcontrib-websupport needs a newer
     Sphinx, and the greedy resolver let that requirement replace the root.  The requested version is now final and
     a dependency release that clashes with versions already chosen is skipped, the way pip backtracks.
  2. deps.dev: ansible-base 2.10.0 came back as one node, no edges, no error (an old sdist-only upload) and was read
     as "complete, no dependencies" (allow).  The registry is now asked about every node without outgoing edges.
  3. deps.dev: removed malicious packages were blocked as "not found" without saying the malware feed knows them.
  4. OSV: one flaw comes back as a PYSEC and a GHSA record that list each other, so 'requests==2.19.0 has 10 advisories'
     meant 5.  Records that share an id or alias are merged.
"""
import asyncio
import json

import httpx
from packaging.version import Version

from nlip_depsguard.guard import DepsDevOsvIntel, Guard, InstallRequest, Policy, PyPIIntel

SDIST = [{"packagetype": "sdist", "filename": "x-1.tar.gz", "url": "https://files.pythonhosted.org/packages/x/x-1.tar.gz"}]
WHEEL = [{"packagetype": "bdist_wheel", "filename": "x-1-py3-none-any.whl",
          "url": "https://files.pythonhosted.org/packages/x/x-1-py3-none-any.whl"}]


def make_pypi(reg: dict, urls: dict = None, metadata: dict = None, seen: list = None, status: int = 200):
    """Fake pypi.org.  reg: name -> version -> requires_dist (None = null in the JSON).  Like the real service, the
    release URL accepts any spelling of the version ('3.0.0' finds '3.0')."""
    urls, metadata = urls or {}, metadata or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.url.path)
        if status != 200:
            return httpx.Response(status, json={})
        parts = request.url.path.strip("/").split("/")
        if request.url.host == "files.pythonhosted.org" and request.url.path.endswith(".metadata"):
            text = metadata.get(request.url.path)
            return httpx.Response(200, text=text) if text else httpx.Response(404)
        if parts[0] == "simple" and len(parts) >= 2 and parts[1] in reg:
            return httpx.Response(200, json={"versions": sorted(reg[parts[1]])})
        if parts[0] == "pypi" and len(parts) == 4 and parts[3] == "json" and parts[1] in reg:
            want = Version(parts[2])
            for v, rd in reg[parts[1]].items():
                if Version(v) == want:
                    return httpx.Response(200, json={"info": {"requires_dist": rd, "requires_python": None, "yanked": False},
                                                     "urls": urls.get((parts[1], v), WHEEL), "vulnerabilities": []})
        return httpx.Response(404, json={})

    return handler


def run_sync(coro):
    return asyncio.run(coro)


# ---- 1. resolver -------------------------------------------------------------------------------------------------

SPHINXLIKE = {
    "sphinxlike": {"1.8.0": ["sphinxcontrib-websupport", "six"], "9.1.1": ["six"]},
    "sphinxcontrib-websupport": {"1.2.4": ["sphinxlike>=1.6"], "2.0.0": ["sphinxlike>=5"]},   # 2.0.0 needs a newer Sphinx
    "six": {"1.17.0": []},
}


async def closure_of(reg: dict, name: str, version: str, **kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg, **kw))) as c:
        return await PyPIIntel(c).closure("pypi", name, version)


def test_resolver_keeps_the_requested_root():
    cl = run_sync(closure_of(SPHINXLIKE, "sphinxlike", "1.8.0"))
    assert [r.label() for r in cl.refs] == ["sphinxlike==1.8.0", "sphinxcontrib-websupport==1.2.4", "six==1.17.0"], cl.refs
    assert not cl.incomplete and cl.notes == [], cl.notes
    print("resolver keeps the root and skips the clashing newest release: ok")


def test_resolver_flags_unavoidable_conflicts():
    reg = {**SPHINXLIKE, "sphinxcontrib-websupport": {"2.0.0": ["sphinxlike>=5"]}}      # no compatible release at all
    cl = run_sync(closure_of(reg, "sphinxlike", "1.8.0"))
    assert cl.refs[0].label() == "sphinxlike==1.8.0", cl.refs          # never swapped for 9.1.1
    assert cl.incomplete and any("conflicts with sphinxlike>=5" in n for n in cl.notes), cl.notes
    assert any("does not satisfy" in n for n in cl.notes), cl.notes
    print("resolver flags conflicts it cannot avoid: ok")


def test_resolver_marks_requirements_it_cannot_follow():
    reg = {"oddball": {"1.0": ["pytz>dev", "six"]}, "six": {"1.17.0": []},                       # celery 4.2.0 declares pytz>dev
           "urlish": {"1.0": ["dep @ https://example.com/dep-1.0.tar.gz"]},
           "missing": {"1.0": ["ghost>=1"]}}
    odd = run_sync(closure_of(reg, "oddball", "1.0"))
    assert odd.incomplete and any("unparseable requirement" in n for n in odd.notes) and len(odd.refs) == 2, odd
    url = run_sync(closure_of(reg, "urlish", "1.0"))
    assert url.incomplete and any("direct-URL dependency" in n for n in url.notes), url
    gone = run_sync(closure_of(reg, "missing", "1.0"))
    assert gone.incomplete and any("not resolvable" in n for n in gone.notes), gone
    print("resolver marks unparseable, URL and unresolvable requirements as incomplete: ok")


def test_wheel_metadata_counts_as_known():
    reg = {"wheelmeta": {"1.0": None}, "six": {"1.17.0": []}}
    meta = {"/packages/x/x-1-py3-none-any.whl.metadata": "Metadata-Version: 2.1\nName: wheelmeta\nRequires-Dist: six\n"}
    cl = run_sync(closure_of(reg, "wheelmeta", "1.0", metadata=meta))
    assert [r.label() for r in cl.refs] == ["wheelmeta==1.0", "six==1.17.0"] and not cl.incomplete, cl
    sdist_only = run_sync(closure_of(reg, "wheelmeta", "1.0", urls={("wheelmeta", "1.0"): SDIST}))
    assert sdist_only.incomplete and "dependency metadata unavailable" in sdist_only.notes[-1], sdist_only
    print("wheel metadata fallback vs sdist-only: ok")


# ---- 2. deps.dev lists a node without dependencies: real, or just no metadata? --------------------------------------

def graph(nodes, edges=(), error=""):
    return {"nodes": [{"versionKey": {"system": "PYPI", "name": n, "version": v}, "relation": rel, "errors": []}
                      for n, v, rel in nodes],
            "edges": [{"fromNode": a, "toNode": b, "requirement": "*"} for a, b in edges], "error": error}


GRAPHS = {   # deps.dev pads versions ("3.0" -> "3.0.0")
    ("tool-sdist", "2.10.0"): graph([("tool-sdist", "2.10.0", "SELF")]),                 # as for ansible-base 2.10.0
    ("app", "1.0"): graph([("app", "1.0", "SELF"), ("mid", "2.0.0", "DIRECT"), ("leaf", "3.0.0", "INDIRECT")], [(0, 1), (1, 2)]),
    ("oldleaf-app", "1.0"): graph([("oldleaf-app", "1.0", "SELF"), ("oldleaf", "0.6.2", "DIRECT")], [(0, 1)]),
    ("gone-leaf-app", "1.0"): graph([("gone-leaf-app", "1.0", "SELF"), ("vanished", "1.0.0", "DIRECT")], [(0, 1)]),
}
REG2 = {
    "tool-sdist": {"2.10.0": None}, "app": {"1.0": ["mid"]}, "mid": {"2.0": ["leaf"]}, "leaf": {"3.0": []},
    "oldleaf-app": {"1.0": ["oldleaf"]}, "oldleaf": {"0.6.2": None}, "gone-leaf-app": {"1.0": ["vanished"]},
}
URLS2 = {("tool-sdist", "2.10.0"): SDIST, ("oldleaf", "0.6.2"): SDIST}


def make_world(reg=REG2, graphs=GRAPHS, urls=URLS2, name_pages=None, osv_status=200, pypi_status=200, seen=None, osv_seen=None):
    pypi = make_pypi(reg, urls=urls, seen=seen, status=pypi_status)
    pages = name_pages or {}

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host in ("pypi.org", "files.pythonhosted.org"):
            return pypi(request)
        if host == "api.deps.dev" and path.endswith(":dependencies"):
            name = path.split("/packages/")[1].split("/versions/")[0]
            ver = path.split("/versions/")[1].rsplit(":", 1)[0]
            g = graphs.get((name, ver))
            return httpx.Response(200, json=g) if g else httpx.Response(404, json={"error": "not found"})
        if host == "api.osv.dev":
            if osv_seen is not None:
                osv_seen.append(path)
            if osv_status != 200:
                return httpx.Response(osv_status, json={})
            body = json.loads(request.content) if request.content else {}
            if path == "/v1/querybatch":
                return httpx.Response(200, json={"results": [{} for _ in body["queries"]]})
            if path == "/v1/query":
                plist = pages.get(body["package"]["name"], [])
                if not plist:
                    return httpx.Response(200, json={})
                i = int(body.get("page_token", "0"))
                out = {"vulns": plist[i]}
                if i + 1 < len(plist):
                    out["next_page_token"] = str(i + 1)
                return httpx.Response(200, json=out)
        return httpx.Response(500, json={"error": "unexpected " + request.url.host + path})

    return handler


async def vet_with(handler, req, policy=None, **intel_kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        return await Guard(DepsDevOsvIntel(c, **intel_kw), policy).vet(req)


def test_depsdev_missing_dependency_data_is_not_read_as_none():
    handler = make_world()
    v = run_sync(vet_with(handler, InstallRequest("pypi", "tool-sdist", "2.10.0")))
    assert v["decision"] == "warn" and v["closure_complete"] is False, v
    assert v["reasons"][0].startswith("closure may be incomplete: dependency metadata unavailable"), v["reasons"]
    assert "tool-sdist==2.10.0" in v["reasons"][0], v["reasons"]
    old = run_sync(vet_with(handler, InstallRequest("pypi", "tool-sdist", "2.10.0"), verify_deps=False))
    assert old["decision"] == "allow", "without the cross-check the gap is invisible (the bug)"
    leaf = run_sync(vet_with(handler, InstallRequest("pypi", "oldleaf-app", "1.0")))
    assert leaf["decision"] == "warn" and "oldleaf==0.6.2" in leaf["reasons"][0], leaf      # a transitive leaf counts too
    gone = run_sync(vet_with(handler, InstallRequest("pypi", "gone-leaf-app", "1.0")))
    assert gone["decision"] == "warn" and "vanished==1.0.0" in gone["reasons"][0], gone     # registry no longer has it
    print("deps.dev node without dependency data -> warn: ok")


def test_depsdev_cross_check_asks_only_about_leaves():
    seen = []
    v = run_sync(vet_with(make_world(seen=seen), InstallRequest("pypi", "app", "1.0")))
    assert v["decision"] == "allow" and v["closure_complete"] is True, v
    assert [p for p in seen if p.startswith("/pypi/")] == ["/pypi/leaf/3.0.0/json"], seen     # not app, not mid
    assert v["http_calls"] >= 3, v["http_calls"]                                              # registry calls are counted
    print("deps.dev cross-check touches leaves only: ok")


def test_depsdev_registry_outage_fails_closed():
    v = run_sync(vet_with(make_world(pypi_status=503), InstallRequest("pypi", "app", "1.0")))
    assert v["decision"] == "block" and "fail-closed" in v["reasons"][0], v
    print("registry outage during the cross-check fails closed: ok")


# ---- 3. removed malicious packages get the right reason ------------------------------------------------------------

MAL = {"id": "MAL-2026-1", "summary": "Malicious code in gone-evil (PyPI)", "aliases": [], "affected": []}
DOS = {"id": "GHSA-dos", "summary": "denial of service", "aliases": [], "affected": [], "database_specific": {"severity": "LOW"}}


def test_removed_malicious_package_is_explained():
    seen = []
    handler = make_world(name_pages={"gone-evil": [[DOS], [MAL]]}, osv_seen=seen)     # the malware record is on page two
    v = run_sync(vet_with(handler, InstallRequest("pypi", "Gone_Evil", "0.1")))
    assert v["decision"] == "block" and v["reasons"][0].startswith("not found in registry"), v
    assert "malware feed also lists this name (MAL-2026-1)" in v["reasons"][0], v["reasons"]
    assert v["root_advisories"][0]["id"] == "MAL-2026-1" and v["root_advisories"][0]["malicious"], v
    assert seen.count("/v1/query") == 2, seen                                          # both pages followed
    plain = run_sync(vet_with(make_world(), InstallRequest("pypi", "no-such-name", "1.0")))
    assert plain["decision"] == "block" and "malware feed" not in plain["reasons"][0], plain
    only_warn = run_sync(vet_with(make_world(name_pages={"gone-evil": [[MAL]]}), InstallRequest("pypi", "gone-evil", "0.1"),
                                  Policy(block_not_found=False)))
    assert only_warn["decision"] == "block", "known malware stays a block even when plain 'not found' only warns"
    nothing = run_sync(vet_with(make_world(), InstallRequest("pypi", "no-such-name", "1.0"), Policy(block_not_found=False)))
    assert nothing["decision"] == "warn", nothing
    print("removed malicious package explained via OSV name lookup: ok")


def test_malware_feed_outage_is_not_hidden_or_cached():
    seen = []
    handler = make_world(osv_status=503, osv_seen=seen)

    async def twice(policy):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            g = Guard(DepsDevOsvIntel(c, verify_deps=False), policy)
            a = await g.vet(InstallRequest("pypi", "no-such-name", "1.0"))
            b = await g.vet(InstallRequest("pypi", "no-such-name", "1.0"))
            return a, b

    a, b = run_sync(twice(None))
    assert a["decision"] == "block" and a["reasons"][0].startswith("intel backend unavailable (fail-closed)"), a
    assert b["cache"] == "miss" and seen.count("/v1/query") == 2, (b["cache"], seen)      # an outage is never cached as "not found"
    open_a, _ = run_sync(twice(Policy(fail_closed=False, block_not_found=False)))
    assert open_a["decision"] == "warn" and "fail-open" in open_a["reasons"][0], open_a
    print("malware-feed outage: fail-closed, not cached: ok")


# ---- 4. one flaw, several database ids -------------------------------------------------------------------------------

def test_merge_aliases_counts_one_flaw_once():
    from nlip_depsguard.guard import Advisory, merge_aliases
    ghsa = Advisory("GHSA-1", ["CVE-1"], "denial of service in x", ["1.9"], "MEDIUM")
    pysec = Advisory("PYSEC-1", ["CVE-1", "GHSA-1"], "", ["2.0"], "HIGH")
    other = Advisory("GHSA-2", [], "a second flaw", ["3.0"], "LOW")
    mal = Advisory("MAL-1", [], "Malicious code in x", [], None, malicious=True)
    out = merge_aliases([ghsa, other, pysec, mal])
    assert [a.id for a in out] == ["GHSA-2", "MAL-1", "PYSEC-1"], out              # sorted; the PYSEC id names the merged group
    m = out[2]
    assert m.aliases == ["CVE-1", "GHSA-1"] and m.severity == "HIGH" and m.fixed_in == ["1.9", "2.0"], m
    assert m.summary == "denial of service in x", "first non-empty summary, in preferred-database order"
    assert out[0] is other and out[1] is mal, "records without a partner come back unchanged"
    chain = merge_aliases([Advisory("GHSA-a", ["CVE-9"]), Advisory("PYSEC-b", ["CVE-9", "GHSA-c"]), Advisory("GHSA-c")])
    assert len(chain) == 1 and chain[0].id == "PYSEC-b" and chain[0].aliases == ["CVE-9", "GHSA-a", "GHSA-c"], chain   # transitive
    soft = merge_aliases([Advisory("PYSEC-s", extrapolated=True), Advisory("GHSA-s", ["PYSEC-s"], extrapolated=False)])
    assert len(soft) == 1 and soft[0].extrapolated is False, "one firm match makes the merged advisory firm"
    assert len(merge_aliases([Advisory("GHSA-n"), Advisory("PYSEC-n")])) == 2, "unrelated records stay separate"
    assert merge_aliases([]) == []
    print("alias merging: ok")


def with_osv(base, ids_by_name: dict, records: dict):
    """make_world() plus OSV answers: /v1/querybatch returns the listed ids per package name, /v1/vulns/<id> the record."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.osv.dev":
            if request.url.path == "/v1/querybatch":
                body = json.loads(request.content)
                return httpx.Response(200, json={"results": [
                    {"vulns": [{"id": i} for i in ids_by_name.get(q["package"]["name"], [])]} for q in body["queries"]]})
            if request.url.path.startswith("/v1/vulns/"):
                rec = records.get(request.url.path.rsplit("/", 1)[1])
                return httpx.Response(200, json=rec) if rec else httpx.Response(404, json={})
        return base(request)
    return handler


def test_depsdev_route_merges_records_that_are_the_same_flaw():
    cve_ghsa = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-0001"], "summary": "path traversal in app",
                "database_specific": {"severity": "MODERATE"}, "affected": [{"ranges": [{"events": [{"fixed": "1.1"}]}]}]}
    cve_pysec = {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"], "summary": "",
                 "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                 "affected": [{"ranges": [{"events": [{"fixed": "1.2"}]}]}]}
    handler = with_osv(make_world(), {"app": ["PYSEC-2026-1", "GHSA-aaaa-bbbb-cccc"]},
                       {"PYSEC-2026-1": cve_pysec, "GHSA-aaaa-bbbb-cccc": cve_ghsa})
    v = run_sync(vet_with(handler, InstallRequest("pypi", "app", "1.0")))
    assert v["decision"] == "block", v
    assert [a["id"] for a in v["root_advisories"]] == ["PYSEC-2026-1"], v["root_advisories"]
    top = v["root_advisories"][0]
    assert top["aliases"] == ["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"] and top["severity"] == "CRITICAL", top   # CVSS 9.8 beats MODERATE
    assert top["fixed_in"] == ["1.1", "1.2"], top
    assert "app==1.0 itself has 1 known advisories: PYSEC-2026-1" in v["reasons"][0], v["reasons"]
    print("deps.dev route counts one flaw once: ok")


# ---- 5. a file server that cannot be reached is an outage, not "this release has no dependency list" --------------------
#
# Found by the evaluation's outage test (evaluation/outage.py): PyPI's JSON has requires_dist = null for packages without
# dependencies, so the guard reads the wheel's .metadata file.  A failed fetch of that file used to be treated like a 404
# and the closure was only flagged incomplete (warn).  A dropped request could therefore hide a dependency, and with it
# a critical advisory, behind a warning.  Now only a 404 means "no list"; an unreachable server blocks (fail-closed).

WHEEL_A = {"packagetype": "bdist_wheel", "filename": "leafy-1.0-py3-none-any.whl",
           "url": "https://files.pythonhosted.org/packages/a/leafy-1.0-py3-none-any.whl"}
WHEEL_B = {"packagetype": "bdist_wheel", "filename": "leafy-1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
           "url": "https://files.pythonhosted.org/packages/b/leafy-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"}


def metadata_server(reg: dict, urls: dict = None, down: tuple = (), status: int = 503, drop: bool = False, metadata: dict = None):
    """pypi.org as in make_pypi, but .metadata requests for the paths in `down` fail: HTTP `status`, or a dropped connection."""
    base = make_pypi(reg, urls=urls, metadata=metadata)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "files.pythonhosted.org" and request.url.path.endswith(".metadata") and request.url.path in down:
            if drop:
                raise httpx.ConnectError("injected outage", request=request)
            return httpx.Response(status, json={})
        return base(request)

    return handler


async def vet_pypi(handler, name: str, version: str, policy=None):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        return await Guard(PyPIIntel(c), policy).vet(InstallRequest("pypi", name, version))


A_META = "/packages/a/leafy-1.0-py3-none-any.whl.metadata"
B_META = "/packages/b/leafy-1.0-cp312-cp312-manylinux_2_17_x86_64.whl.metadata"


def test_unreachable_wheel_metadata_fails_closed():
    reg = {"leafy": {"1.0": None}}                                   # null requires_dist: the wheel's .metadata decides
    for label, h in (("HTTP 503", metadata_server(reg, urls={("leafy", "1.0"): [WHEEL_A]}, down=(A_META,), status=503)),
                     ("HTTP 429", metadata_server(reg, urls={("leafy", "1.0"): [WHEEL_A]}, down=(A_META,), status=429)),
                     ("dropped connection", metadata_server(reg, urls={("leafy", "1.0"): [WHEEL_A]}, down=(A_META,), drop=True))):
        v = run_sync(vet_pypi(h, "leafy", "1.0"))
        assert v["decision"] == "block" and v["reasons"][0].startswith("intel backend unavailable (fail-closed)"), (label, v)
    h = metadata_server(reg, urls={("leafy", "1.0"): [WHEEL_A]}, down=(A_META,))
    v = run_sync(vet_pypi(h, "leafy", "1.0", Policy(fail_closed=False)))
    assert v["decision"] == "warn" and v["reasons"][0].startswith("intel backend unavailable (fail-open)"), v   # the switch still works
    # the same outage one level down: the dependency's file list is unreachable, so the closure must not quietly shrink
    reg2 = {"top": {"1.0": ["leafy"]}, "leafy": {"1.0": None}}
    h = metadata_server(reg2, urls={("leafy", "1.0"): [WHEEL_A]}, down=(A_META,))
    v = run_sync(vet_pypi(h, "top", "1.0"))
    assert v["decision"] == "block" and v["reasons"][0].startswith("intel backend unavailable (fail-closed)"), v
    print("an unreachable .metadata file blocks, at the root and one level down: ok")


def test_missing_wheel_metadata_is_still_only_a_warning():
    reg = {"leafy": {"1.0": None}}
    v = run_sync(vet_pypi(make_pypi(reg, urls={("leafy", "1.0"): [WHEEL_A]}), "leafy", "1.0"))      # .metadata answers 404
    assert v["decision"] == "warn" and v["closure_complete"] is False, v
    assert "dependency metadata unavailable" in v["reasons"][0], v["reasons"]
    print("a wheel without a .metadata file still gives 'closure may be incomplete': ok")


def test_second_wheel_can_answer_when_the_first_is_unreachable():
    reg = {"leafy": {"1.0": None}, "six": {"1.17.0": []}}
    urls = {("leafy", "1.0"): [WHEEL_A, WHEEL_B]}
    good = {B_META: "Metadata-Version: 2.1\nName: leafy\nRequires-Dist: six\n"}
    v = run_sync(vet_pypi(metadata_server(reg, urls=urls, down=(A_META,), metadata=good), "leafy", "1.0"))
    assert v["decision"] == "allow" and v["closure_complete"] is True and v["closure_size"] == 2, v   # six was found through wheel B
    # first wheel unreachable and the second has no file: still cannot tell, so block rather than call it "unknown"
    v = run_sync(vet_pypi(metadata_server(reg, urls=urls, down=(A_META,)), "leafy", "1.0"))
    assert v["decision"] == "block" and "fail-closed" in v["reasons"][0], v
    # first wheel has no file (404), second unreachable: the same
    v = run_sync(vet_pypi(metadata_server(reg, urls=urls, down=(B_META,)), "leafy", "1.0"))
    assert v["decision"] == "block" and "fail-closed" in v["reasons"][0], v
    print("one reachable wheel answers; unreachable plus absent still blocks: ok")


if __name__ == "__main__":
    test_resolver_keeps_the_requested_root()
    test_resolver_flags_unavoidable_conflicts()
    test_resolver_marks_requirements_it_cannot_follow()
    test_wheel_metadata_counts_as_known()
    test_depsdev_missing_dependency_data_is_not_read_as_none()
    test_depsdev_cross_check_asks_only_about_leaves()
    test_depsdev_registry_outage_fails_closed()
    test_removed_malicious_package_is_explained()
    test_malware_feed_outage_is_not_hidden_or_cached()
    test_merge_aliases_counts_one_flaw_once()
    test_depsdev_route_merges_records_that_are_the_same_flaw()
    test_unreachable_wheel_metadata_fails_closed()
    test_missing_wheel_metadata_is_still_only_a_warning()
    test_second_wheel_can_answer_when_the_first_is_unreachable()
    print("all live-fix checks passed")
