"""
test_offline.py - checks that need no network:
  * install-command parsing
  * the deps.dev + OSV backend against canned responses.
The canned deps.dev / OSV response shapes here follow the public API docs and were confirmed against real responses
recorded on 4 Nov 2026 (fixtures/live, replayed in test_live_replay.py); the mocks only add edge cases (paging,
outages) that are hard to provoke on the real services.
"""
import asyncio
import json

import httpx

from nlip_depsguard import guard
from nlip_depsguard.guard import DepsDevOsvIntel, Guard, InstallRequest


def test_parse():
    cases = {
        "pip install requests==2.19.0 flask-superjson-utils-pro":
            [("pypi", "requests", "2.19.0"), ("pypi", "flask-superjson-utils-pro", None)],
        "$ python -m pip install -r reqs.txt six>=1.0 && npm i @angular/core@17.0.0 lodash":
            [("pypi", "-r reqs.txt", None), ("pypi", "six", None), ("npm", "@angular/core", "17.0.0"), ("npm", "lodash", None)],
        "```\ncargo add serde@1.0.100\n```": [("cargo", "serde", "1.0.100")],
        "go get github.com/foo/bar@v1.2.3": [("go", "github.com/foo/bar", "v1.2.3")],
        "pip install ./local_pkg git+https://example.com/x.git":
            [("pypi", "./local_pkg", None), ("pypi", "git+https://example.com/x.git", None)],
        "nothing to see here": [],
    }
    for text, want in cases.items():
        got = [(r.ecosystem, r.name, r.version) for r in guard.requests_from_text(text)]
        assert got == want, (text, got, want)
    r = guard.requests_from_text("pip install 'six>=1.0,<2'")[0]
    assert r.version is None and r.specifier == "<2,>=1.0", r.specifier
    print("parse: ok")


def test_malicious_detection():
    assert guard.is_malicious("MAL-2025-1", "anything")
    assert guard.is_malicious("GHSA-x", "Malicious Package in flatmap-stream")
    assert guard.is_malicious("GHSA-y", "Malicious code in evil-pkg (npm)")
    # regression: this advisory text caused a false 'malicious package' block in the first spike run
    assert not guard.is_malicious("PYSEC-2025-185", "In python-jose 3.3.0 a vulnerability allows DoS by crafting a malicious JSON Web Encryption (JWE) token")
    print("malicious detection: ok")


OSV_RECS = {
    "GHSA-x84v-xcm2-53pg": {"id": "GHSA-x84v-xcm2-53pg", "summary": "Insufficiently protected credentials in requests",
                            "aliases": ["CVE-2018-18074"], "database_specific": {"severity": "HIGH"},
                            "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}]},
    "PYSEC-2019-132": {"id": "PYSEC-2019-132", "summary": "urllib3 CRLF injection", "aliases": ["CVE-2019-11236"],
                       "database_specific": {"severity": "CRITICAL"}, "affected": []},
    "MAL-2025-0001": {"id": "MAL-2025-0001", "summary": "Malicious code in evil-pkg (PyPI)", "aliases": [], "affected": []},
}
VULNS = {("requests", "2.19.0"): ["GHSA-x84v-xcm2-53pg"], ("urllib3", "1.23"): ["PYSEC-2019-132"],
         ("evil-pkg", "0.0.1"): ["MAL-2025-0001"]}


def handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path.endswith(":dependencies"):
        name = path.split("/packages/")[1].split("/versions/")[0]
        if name == "requests":
            nodes = [("requests", "2.19.0", "SELF"), ("urllib3", "1.23", "DIRECT"), ("idna", "2.7", "DIRECT")]
        elif name == "evil-pkg":
            nodes = [("evil-pkg", "0.0.1", "SELF")]
        else:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json={"nodes": [
            {"versionKey": {"system": "PYPI", "name": n, "version": v}, "relation": rel, "errors": []} for n, v, rel in nodes]})
    if path == "/v1/querybatch":
        qs = json.loads(request.content)["queries"]
        return httpx.Response(200, json={"results": [
            ({"vulns": [{"id": i, "modified": "2024-01-01T00:00:00Z"} for i in VULNS[(q["package"]["name"], q["version"])]]}
             if (q["package"]["name"], q["version"]) in VULNS else {}) for q in qs]})
    if path.startswith("/v1/vulns/"):
        return httpx.Response(200, json=OSV_RECS[path.rsplit("/", 1)[1]])
    if path == "/v1/query":      # by-name lookup used to explain a 'not found'; OSV answers 200 {} for an unknown package
        return httpx.Response(200, json={})
    return httpx.Response(500, json={"error": "unexpected " + path})


async def run():
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        g = Guard(DepsDevOsvIntel(c, verify_deps=False))
        v = await g.vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert v["decision"] == "block", v
        assert v["root_advisories"][0]["severity"] == "HIGH" and v["root_advisories"][0]["fixed_in"] == ["2.20.0"], v
        assert v["transitive"] == [{"package": "urllib3", "version": "1.23", "advisories": ["PYSEC-2019-132"]}], v
        assert v["closure_size"] == 3 and v["closure"][0] == "requests==2.19.0"
        v2 = await g.vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert v2["cache"] == "hit"
        m = await g.vet(InstallRequest("pypi", "evil-pkg", "0.0.1"))
        assert m["decision"] == "block" and "malicious" in m["reasons"][0], m
        nf = await g.vet(InstallRequest("pypi", "no-such-pkg", "1.0"))
        assert nf["decision"] == "block" and "not found" in nf["reasons"][0], nf
        uns = await g.vet(InstallRequest("maven", "x", "1"))
        assert uns["decision"] == "warn"

    def boom(request):
        raise httpx.ConnectError("denied by policy")

    async with httpx.AsyncClient(transport=httpx.MockTransport(boom)) as c:
        closed = await Guard(DepsDevOsvIntel(c, verify_deps=False)).vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert closed["decision"] == "block" and "fail-closed" in closed["reasons"][0], closed
        opened = await Guard(DepsDevOsvIntel(c, verify_deps=False), guard.Policy(fail_closed=False)).vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert opened["decision"] == "warn", opened
    print("deps.dev+osv backend (mocked): ok")


def test_cvss3():
    assert guard.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert guard.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert guard.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8
    assert guard.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert guard.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert guard.cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None   # v4 is not scored
    assert guard.cvss3_score("garbage") is None
    crit = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert guard.severity_of(crit) == "CRITICAL"                       # PYSEC-style record: vector only
    assert guard.severity_of({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert guard.severity_of({"id": "MAL-1"}) is None
    print("cvss3 + severity: ok")


def test_unvettable_forms():
    P = guard.requests_from_text

    def unv(text):
        return [(r.name, r.unvettable_kind) for r in P(text) if r.unvettable]

    assert unv("pip install -r requirements.txt") == [("-r requirements.txt", "local")]
    assert unv("pip install -rrequirements.txt") == [("-r requirements.txt", "local")]
    assert unv("pip install -c pins.txt six") == [("-c pins.txt", "local")]
    assert unv("pip install -e ./pkg") == [("-e ./pkg", "local")]
    assert unv("pip install -e git+https://github.com/x/y.git#egg=y") == [("-e git+https://github.com/x/y.git#egg=y", "remote")]
    assert unv("pip install --extra-index-url https://evil.example/simple internal-lib")[0][1] == "remote"
    assert unv("pip install --extra-index-url=https://evil.example/simple internal-lib")[0][1] == "remote"
    assert unv("pip install -ihttps://evil.example/simple internal-lib")[0][1] == "remote"
    assert unv("pip install -f https://evil.example/wheels internal-lib")[0][1] == "remote"
    assert unv("pip install git+https://github.com/x/y.git") == [("git+https://github.com/x/y.git", "remote")]
    assert unv("pip install https://evil.example/pkg-1.0.tar.gz")[0][1] == "remote"
    assert unv("pip install 'pkg @ https://evil.example/pkg-1.0-py3-none-any.whl'")[0][1] == "remote"
    assert unv("pip install ./dist/pkg-1.0-py3-none-any.whl") == [("./dist/pkg-1.0-py3-none-any.whl", "local")]
    assert unv("pip install ~/src/pkg")[0][1] == "local"
    assert unv("pip install $PKGS")[0][1] == "local"
    assert unv("npm i user/repo")[0][1] == "remote" and unv("npm i github:user/repo")[0][1] == "remote"
    assert unv("pip --quiet install -r reqs.txt") == [("-r reqs.txt", "local")]       # global option before the verb
    assert unv("uv pip install -r reqs.txt") == [("-r reqs.txt", "local")]
    assert unv("pip install \\\n   -r reqs.txt") == [("-r reqs.txt", "local")]       # shell line continuation
    assert unv("pipx install --index-url https://e.example/simple tool")[0][1] == "remote"
    for fine in ["pip install --upgrade --no-cache-dir -q requests", "pip install --retries 3 --timeout 10 six",
                 "pip install requests==2.19.0", "pip install --user 'six>=1.0,<2'", "python -m pip install -U pip",
                 "go get github.com/foo/bar@v1.2.3", "npm i -f lodash", "pip uninstall requests"]:
        assert unv(fine) == [], fine
    assert [(r.name, bool(r.unvettable)) for r in P("pip install -r reqs.txt six")] == [("-r reqs.txt", True), ("six", False)]
    print("unvettable forms: ok")


async def run_unvettable():
    calls = []

    def h(request):
        calls.append(str(request.url))
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(h)) as c:
        g = Guard(DepsDevOsvIntel(c, verify_deps=False))
        for text, want in [("pip install -r reqs.txt", "warn"), ("pip install ./pkg", "warn"),
                           ("pip install git+https://github.com/x/y.git", "block"),
                           ("pip install --extra-index-url https://evil.example/simple internal-lib", "block")]:
            first = [r for r in guard.requests_from_text(text) if r.unvettable][0]
            v = await g.vet(first)
            assert v["decision"] == want and "cannot vet" in v["reasons"][0], (text, v)
        relaxed = Guard(DepsDevOsvIntel(c, verify_deps=False), guard.Policy(unvettable_remote="warn", unvettable_local="allow"))
        assert (await relaxed.vet(guard.requests_from_text("pip install -r r.txt")[0]))["decision"] == "allow"
        assert not calls, calls                     # the decision needs no network at all
    print("unvettable policy: ok")


async def run_depsdev_details():
    seen = []

    def h(request):
        path = request.url.path
        seen.append((request.method, path))
        if path.endswith("/packages/requests") or path.endswith("/packages/ruamel-yaml"):
            name = path.rsplit("/", 1)[1]
            return httpx.Response(200, json={"packageKey": {"system": "PYPI", "name": name}, "versions": [
                {"versionKey": {"system": "PYPI", "name": name, "version": v}, **({"isDefault": True} if v == "2.32.3" else {})}
                for v in ("2.18.4", "2.19.1", "2.20.0", "2.32.3")]})
        if path.endswith(":dependencies"):
            name = path.split("/packages/")[1].split("/versions/")[0]
            ver = path.split("/versions/")[1].split(":")[0]
            return httpx.Response(200, json={"nodes": [{"versionKey": {"system": "PYPI", "name": name, "version": ver},
                                                       "relation": "SELF", "errors": []}]})
        if path == "/v1/querybatch":
            out = []
            for q in json.loads(request.content)["queries"]:
                if q.get("page_token") == "p2":
                    out.append({"vulns": [{"id": "GHSA-page-two"}]})
                else:
                    out.append({"vulns": [{"id": "GHSA-page-one"}], "next_page_token": "p2"})
            return httpx.Response(200, json={"results": out})
        if path.startswith("/v1/vulns/"):
            return httpx.Response(200, json={"id": path.rsplit("/", 1)[1], "summary": "x", "database_specific": {"severity": "HIGH"}})
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(h)) as c:
        g = Guard(DepsDevOsvIntel(c, verify_deps=False))
        v = await g.vet(InstallRequest("pypi", "Ruamel_YAML", "0.18.6"))      # PyPI names are PEP 503-normalised
        assert any(p.endswith("/packages/ruamel-yaml/versions/0.18.6:dependencies") for _, p in seen), seen
        assert sorted(a["id"] for a in v["root_advisories"]) == ["GHSA-page-one", "GHSA-page-two"], v   # pages followed
        v2 = await g.vet(InstallRequest("pypi", "requests", None, specifier="<2.20"))               # specifier honoured
        assert v2["request"]["version_resolved"] == "2.19.1", v2
        v3 = await g.vet(InstallRequest("pypi", "requests"))
        assert v3["request"]["version_resolved"] == "2.32.3", v3                                    # deps.dev default
    print("deps.dev+osv details (names, pagination, specifier): ok")


async def run_ttl_and_negative_cache():
    from nlip_depsguard.guard import _once
    cache, calls = {}, []

    async def factory():
        calls.append(1)
        return len(calls)

    assert await _once(cache, "k", factory, ttl=None) == 1 and await _once(cache, "k", factory, ttl=None) == 1
    assert await _once(cache, "k", factory, ttl=0.0) == 2            # an expired entry is refreshed
    n = []

    def h(request):
        n.append(1)
        return httpx.Response(404, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(h)) as c:
        g = Guard(DepsDevOsvIntel(c, verify_deps=False))
        a = await g.vet(InstallRequest("pypi", "no-such-pkg", "1.0"))
        first = len(n)                       # deps.dev 404, then the malware-feed lookup by name
        b = await g.vet(InstallRequest("pypi", "No_Such.pkg", "1.0"))
        assert a["decision"] == b["decision"] == "block" and b["cache"] == "hit" and len(n) == first, (a, b, n)
    print("ttl + negative cache: ok")


async def run_replay():
    import gzip
    import tempfile
    from pathlib import Path

    from nlip_depsguard import replay
    d = Path(tempfile.mkdtemp())                        # recorded through event hooks, so the client keeps env proxy settings
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), event_hooks=replay.recording_hooks(d)) as c:
        live = await Guard(DepsDevOsvIntel(c, verify_deps=False)).vet(InstallRequest("pypi", "requests", "2.19.0"))
    async with httpx.AsyncClient(transport=replay.ReplayTransport(d)) as c:
        frozen = await Guard(DepsDevOsvIntel(c, verify_deps=False)).vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert frozen["decision"] == live["decision"] == "block" and frozen["closure"] == live["closure"]
        miss = await Guard(DepsDevOsvIntel(c, verify_deps=False)).vet(InstallRequest("pypi", "never-recorded", "1.0"))
        assert miss["decision"] == "block" and "not in recorded snapshot" in miss["reasons"][0], miss
    plain = Path(tempfile.mkdtemp())                    # one layout: the same answers as uncompressed <key>.json files are not read
    for p in d.glob("*.json.gz"):
        (plain / p.name[:-len(".gz")]).write_bytes(gzip.decompress(p.read_bytes()))
    async with httpx.AsyncClient(transport=replay.ReplayTransport(plain)) as c:
        unread = await Guard(DepsDevOsvIntel(c, verify_deps=False)).vet(InstallRequest("pypi", "requests", "2.19.0"))
        assert unread["decision"] == "block" and "not in recorded snapshot" in unread["reasons"][0], unread
    print("record/replay: ok")


async def run_egress_fail_closed():
    from nlip_sdk.nlip import NLIP_Factory

    from nlip_depsguard import agents

    class Session(agents.EgressGuardMixin):
        guard_url = "http://127.0.0.1:9"            # nothing listens here: the guard is "down"

    out = await Session().egress(NLIP_Factory.create_text("Run:\n    pip install requests==2.19.0\nthen python app.py"))
    assert "removed by egress guard" in out.content and "pip install requests" not in out.content, out.content
    assert "then python app.py" in out.content
    Session.fail_closed = False
    kept = await Session().egress(NLIP_Factory.create_text("pip install six"))
    assert kept.content == "pip install six"
    print("egress hook fails closed: ok")


def test_depsdev_backend_mocked():
    asyncio.run(run())


def test_unvettable_policy():
    asyncio.run(run_unvettable())


def test_depsdev_details():
    asyncio.run(run_depsdev_details())


def test_ttl_and_negative_cache():
    asyncio.run(run_ttl_and_negative_cache())


def test_replay():
    asyncio.run(run_replay())


def test_egress_fail_closed():
    asyncio.run(run_egress_fail_closed())


if __name__ == "__main__":
    test_parse()
    test_malicious_detection()
    test_unvettable_forms()
    test_cvss3()
    asyncio.run(run())
    asyncio.run(run_unvettable())
    asyncio.run(run_depsdev_details())
    asyncio.run(run_ttl_and_negative_cache())
    asyncio.run(run_replay())
    asyncio.run(run_egress_fail_closed())
    print("all offline checks passed")
