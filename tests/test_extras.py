"""
test_extras.py - the packages that an extra adds are part of the tree the guard vets.  No network: a fake registry and a
small snapshot built from made-up records (test_snapshot.make_sources); one test reads the shipped snapshot.

`pip install "requests[socks]==2.31.0"` installs requests, its dependencies and PySocks, which only the extra "socks" asks
for.  The guard used to read that command as requests==2.31.0 alone: what the extra adds was never looked at, and the verdict
still said closure_complete true.  So a package the malware feed lists, reached only through an extra, was allowed (the
first tests below show it, on made-up records and on the shipped snapshot).  Now:

  * a request keeps its extras, normalised the way pip compares them (PEP 685), and the verdict shows them ("extras");
  * the walk follows the requirements that the requested extras switch on, as it already did for an extra asked for further
    down the tree;
  * the caches and the de-duplication of requests tell "app" and "app[x]" apart;
  * an extra that no requirement depends on adds nothing.  pip does the same: it warns that the release "does not provide
    the extra" and installs the release without it (pip 24.3.1, resolution/resolvelib/candidates.py, ExtrasCandidate);
  * the deps.dev backend, which resolves a release without extras, marks such a tree incomplete, so the answer is a warn.

    python -m pytest -q tests/test_extras.py
"""
import json
import sys
from pathlib import Path

import httpx
import pytest

from nlip_depsguard import sbom
from nlip_depsguard.auditlog import AuditLog
from nlip_depsguard.guard import Guard, InstallRequest, PyPIIntel, normal_extras, requests_from_struct, requests_from_text, summarize
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel, build
from test_live_fixes import SDIST, graph, make_pypi, make_world, run_sync, vet_with
from test_snapshot import PINS, make_sources

ROOT = Path(__file__).resolve().parent.parent

# The made-up records (test_snapshot.make_sources): evil 0.1 is malware (MAL-2099-1), lib 1.1 has a medium advisory
# (PYSEC-2099-2) and doomed 3.0 a critical one (PYSEC-2099-1).  six, requests and the rest have none.
REG = {
    "app": {"1.0": ["six", "evil==0.1; extra == 'x'", "lib>=1,<2; extra == 'tls'", "doomed==3.0; extra == 'all'",
                    "winonly; extra == 'win' and sys_platform == 'win32'", "app[tls]; extra == 'both'"]},   # "both" asks app for "tls"
    "wrapper": {"1.0": ["app[x]==1.0", "app[tls]==1.0; extra == 'more'"]},
    "broken": {"1.0": ["ghost>=1"]},                                           # ghost is not on the registry
    "nometa": {"1.0": None},                                                   # no dependency data anywhere (sdist only)
    "requests": {"2.31.0": ["charset-normalizer<4,>=2", "idna<4,>=2.5", "urllib3<3,>=1.21.1", "certifi>=2017.4.17",
                            'PySocks!=1.5.7,>=1.5.6; extra == "socks"', 'chardet<6,>=3.0.2; extra == "use_chardet_on_py3"']},
    "six": {"1.17.0": []}, "evil": {"0.1": []}, "lib": {"1.1": []}, "doomed": {"3.0": []}, "winonly": {"1.0": []},
    "charset-normalizer": {"3.3.2": []}, "idna": {"3.6": []}, "urllib3": {"2.2.0": []}, "certifi": {"2024.2.2": []},
    "pysocks": {"1.7.1": []}, "chardet": {"5.2.0": []},
}
URLS = {("nometa", "1.0"): SDIST}
REQUESTS_TREE = ["requests==2.31.0", "charset-normalizer==3.3.2", "idna==3.6", "urllib3==2.2.0", "certifi==2024.2.2"]


@pytest.fixture(scope="module")
def snap(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("snapshot")
    build(*make_sources(tmp), tmp / "out", commits=PINS)
    return Snapshot.load(tmp / "out")


def vet_all(snap, reqs: list, reg: dict = REG, audit=None) -> list:
    """Vet the requests one after another with one guard (so one cache) against the fake registry."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg, urls=URLS))) as c:
            g = Guard(SnapshotIntel(c, snap), audit=audit)
            return [await g.vet(r) for r in reqs]
    return run_sync(go())


def vet(snap, what, reg: dict = REG) -> dict:
    """The verdict for one install command (text) or one request."""
    reqs = requests_from_text(what) if isinstance(what, str) else [what]
    assert len(reqs) == 1, reqs
    return vet_all(snap, reqs, reg)[0]


# ---- the request ----------------------------------------------------------------------------------------------------------

def test_a_request_keeps_its_extras_sorted_and_normalised_the_way_pip_compares_them():
    assert requests_from_text("pip install 'Requests[SOCKS, Security,socks]==2.31.0'")[0].extras == ("security", "socks")
    assert requests_from_text("pip install requests==2.31.0")[0].extras == ()
    assert requests_from_text("pip install 'requests[]==2.31.0'")[0].extras == (), "empty brackets ask for no extra"
    assert InstallRequest("pypi", "app", "1.0", extras=["X", "x", " Y_z ", ""]).extras == ("x", "y-z")
    assert InstallRequest("pypi", "app", extras="socks").extras == ("socks",), "a single string is one name, not five letters"
    assert InstallRequest("pypi", "app").extras == () and normal_extras(None) == () and normal_extras(7) == ("7",), "never raises"


@pytest.mark.parametrize("text, want", [
    ("uv add --extra socks requests", [("requests", ("socks",))]),
    ("uv add --extra=socks --extra Security requests 'httpx[http2]'", [("requests", ("security", "socks")), ("httpx", ("http2", "security", "socks"))]),
    ("poetry add -E socks requests", [("requests", ("socks",))]), ("poetry add -Esocks requests", [("requests", ("socks",))]),
    ("poetry add --extras 'socks security' requests@^2.31", [("requests", ("security", "socks"))]),
    ("poetry add requests --extras=socks", [("requests", ("socks",))]),
    ("rye add --features socks requests", [("requests", ("socks",))]), ("rye install --features d black", [("black", ("d",))]),
    ('subprocess.run(["uv", "add", "--extra", "socks", "requests"])', [("requests", ("socks",))]),
    # extras of the project itself, not of the package named: the guard cannot see what they add in any case
    ("uv pip install --extra socks requests", [("requests", ())]), ("pipenv install --extras socks requests", [("requests", ())]),
    ("uv add --optional socks requests", [("requests", ())]),
])
def test_an_option_that_names_extras_gives_them_to_each_package_the_command_adds(text, want):
    """uv add --extra socks requests installs requests[socks]: uv 0.8.17 (tried offline, editing pyproject.toml only) writes the
    extra on every package named, on top of the package's own; poetry add -E and rye add --features name extras the same way."""
    assert [(r.name, r.extras) for r in requests_from_text(text)] == want


def test_extras_named_by_an_option_are_vetted(snap):
    for text in ("uv add --extra x app==1.0", "poetry add -E x app==1.0", "rye add --features x app==1.0"):
        v = vet(snap, text)
        assert v["decision"] == "block" and v["reasons"][0] == "malicious-package advisory: MAL-2099-1 (evil==0.1)", (text, v["reasons"])
        assert v["request"]["extras"] == ["x"]
    assert vet(snap, "uv pip install --extra x app==1.0")["decision"] == "allow", "a project's own extra adds nothing to app"


def test_an_extra_named_only_when_the_command_runs_cannot_be_vetted():
    for text in ("uv add --extra $EXTRA requests", "uv add --extra $(cat extras.txt) requests", "poetry add -E `cat x` requests"):
        reqs = requests_from_text(text)
        assert [r.unvettable_kind for r in reqs] == ["local", ""] and reqs[1].extras == (), (text, reqs)
        assert reqs[0].unvettable.startswith("packages chosen at run time: extras named when the command runs"), reqs[0].unvettable


def test_a_structured_request_can_name_extras_and_one_in_a_form_that_cannot_be_read_is_refused(snap):
    v = vet(snap, requests_from_struct({"ecosystem": "pypi", "name": "app", "version": "1.0", "extras": ["X"]})[0])
    assert v["decision"] == "block" and v["request"]["extras"] == ["x"] and "evil==0.1" in v["closure"], v
    one = requests_from_struct({"requests": [{"ecosystem": "pypi", "name": "app", "version": "1.0", "extras": "x"},
                                             {"ecosystem": "pypi", "name": "app", "version": "1.0"}]})
    assert [r.extras for r in one] == [("x",), ()], "a single name is one extra; no field is no extra"
    for bad in ({"x": True}, [1], 7, [["x"]]):
        [req] = requests_from_struct({"ecosystem": "pypi", "name": "app", "version": "1.0", "extras": bad})
        v = vet(snap, req)
        assert v["decision"] == "block" and v["reasons"][0].startswith("cannot vet this install form: extras that are not a name or a list"), (bad, v)
        assert v["request"]["purl"] is None and v["closure"] == []


@pytest.mark.parametrize("bad", ["x,y", "x y", "x]", ["x", "y]"], ["x,evil"]])
def test_a_structured_extra_that_is_no_extras_name_is_refused_not_taken_as_one_name(snap, bad):
    """R3: "x,y" was kept as one extra, which no requirement names, so the guard allowed app==1.0 alone, while an installer given
    app[x,y] installs what both extras add."""
    [req] = requests_from_struct({"ecosystem": "pypi", "name": "app", "version": "1.0", "extras": bad})
    v = vet(snap, req)
    assert v["decision"] == "block" and v["reasons"][0].startswith("cannot vet this install form: extras that are not a name or a list"), (bad, v)


# ---- what the extras add is vetted ---------------------------------------------------------------------------------------

def test_an_extra_that_pulls_in_known_malware_is_blocked_with_a_reason_that_names_it(snap):
    v = vet(snap, 'pip install "app[x]==1.0"')
    assert v["decision"] == "block", v["reasons"]
    assert v["reasons"][0] == "malicious-package advisory: MAL-2099-1 (evil==0.1)", v["reasons"]
    assert v["closure"] == ["app==1.0", "six==1.17.0", "evil==0.1"] and v["closure_complete"] is True, v
    plain = vet(snap, "pip install app==1.0")
    assert plain["decision"] == "allow" and plain["closure"] == ["app==1.0", "six==1.17.0"], "without the extra, evil is not installed"


def test_with_the_shipped_snapshot_known_malware_behind_an_extra_is_blocked():
    """The reviewers' case on the real data: in the shipped snapshot MAL-2023-1574 marks every release of aaiohttp."""
    reg = {"extras-demo-app": {"1.0": ["six", "aaiohttp; extra == 'x'"]}, "six": {"1.17.0": []}, "aaiohttp": {"1.0": []}}
    shipped = Snapshot.load(DEFAULT_DIR)
    v = vet(shipped, 'pip install "extras-demo-app[x]==1.0"', reg)
    assert v["decision"] == "block" and v["reasons"][0] == "malicious-package advisory: MAL-2023-1574 (aaiohttp==1.0)", v["reasons"]
    assert vet(shipped, "pip install extras-demo-app==1.0", reg)["decision"] == "allow"


def test_an_extra_that_pulls_in_a_vulnerable_dependency_reports_it(snap):
    v = vet(snap, 'pip install "app[tls]==1.0"')
    assert v["decision"] == "warn" and v["reasons"] == ["1 transitive dependencies carry known advisories: lib==1.1"], v["reasons"]
    assert v["transitive"] == [{"package": "lib", "version": "1.1", "advisories": ["PYSEC-2099-2"]}]
    crit = vet(snap, 'pip install "app[all]==1.0"')
    assert crit["decision"] == "block", crit["reasons"]
    assert crit["reasons"] == ["critical advisory in transitive dependency: PYSEC-2099-1 (doomed==3.0)"], crit["reasons"]


def test_the_closure_lists_the_packages_of_the_extra(snap):
    v = vet(snap, "pip install 'requests[socks]==2.31.0'")
    assert v["decision"] == "allow" and v["closure_complete"] is True and v["notes"] == [], v
    assert v["closure"] == REQUESTS_TREE + ["pysocks==1.7.1"], v["closure"]
    assert v["request"]["extras"] == ["socks"] and v["request"]["purl"] == "pkg:pypi/requests@2.31.0", "a purl names the package only"
    root = v["components"][0]
    assert v["components"][root["depends_on"][-1]]["name"] == "pysocks", "the edge from requests to the package of its extra"
    plain = vet(snap, "pip install requests==2.31.0")
    assert plain["closure"] == REQUESTS_TREE and "extras" not in plain["request"], "no extras: the verdict is as it always was"


def test_an_extra_asked_for_one_level_down_still_works_and_adds_to_the_extras_of_the_request(snap):
    v = vet(snap, InstallRequest("pypi", "wrapper", "1.0"))
    assert v["decision"] == "block" and v["reasons"][0] == "malicious-package advisory: MAL-2099-1 (evil==0.1)", v["reasons"]
    assert v["closure"] == ["wrapper==1.0", "app==1.0", "six==1.17.0", "evil==0.1"], v["closure"]
    both = vet(snap, 'pip install "wrapper[more]==1.0"')      # wrapper's "more" asks app for "tls", on top of the "x" it always asks for
    assert both["closure"] == ["wrapper==1.0", "app==1.0", "six==1.17.0", "evil==0.1", "lib==1.1"], both["closure"]
    assert both["decision"] == "block" and both["reasons"][1] == "2 transitive dependencies carry known advisories: evil==0.1, lib==1.1"
    itself = vet(snap, 'pip install "app[both]==1.0"')          # an extra that asks the package itself for another extra
    assert itself["closure"] == ["app==1.0", "six==1.17.0", "lib==1.1"] and itself["notes"] == [], itself


@pytest.mark.parametrize("extras", [("x",), ("all", "tls", "x"), ("typo",), ("win",), ("both",)])
def test_starting_requests_early_gives_the_same_tree_and_the_same_requests_with_extras(extras):
    class Sequential(PyPIIntel):
        LOOK_AHEAD = False

    async def walk(intel):
        seen: list = []
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REG, seen=seen))) as c:
            cl = await intel(c).closure("pypi", "app", "1.0", extras=extras)
        return [r.label() for r in cl.refs], cl.notes, cl.incomplete, cl.edges, sorted(seen)

    early, plain = run_sync(walk(PyPIIntel)), run_sync(walk(Sequential))
    assert early == plain, (early, plain)


# ---- two requests for one package ------------------------------------------------------------------------------------------

def test_two_requests_for_one_package_with_and_without_an_extra_are_both_vetted(snap):
    reqs = requests_from_text('pip install "app[x]==1.0" app==1.0 "App[X]==1.0"')
    assert [(r.name.lower(), r.version, r.extras) for r in reqs] == [("app", "1.0", ("x",)), ("app", "1.0", ())], "App[X] is app[x]"
    with_extra, plain = vet_all(snap, reqs)
    assert (with_extra["decision"], plain["decision"]) == ("block", "allow"), (with_extra["reasons"], plain["reasons"])
    # one guard, the plain request first: the request with the extra is not answered from the plain one's cache entry
    plain, with_extra, again = vet_all(snap, [reqs[1], reqs[0], reqs[0]])
    assert [(x["decision"], x["cache"]) for x in (plain, with_extra, again)] == [("allow", "miss"), ("block", "miss"), ("block", "hit")]
    # the same for a name the registry does not know: the verdict for ghost[x] is not the one remembered for ghost
    gone, gone_x = vet_all(snap, [InstallRequest("pypi", "ghost", "1.0"), InstallRequest("pypi", "ghost", "1.0", extras=("x",))])
    assert gone["decision"] == gone_x["decision"] == "block" and gone_x["cache"] == "miss" and gone_x["request"]["extras"] == ["x"]


# ---- an extra that adds nothing ---------------------------------------------------------------------------------------------

def test_an_unknown_extra_is_handled_as_pip_handles_it(snap):
    """pip warns that the release does not provide the extra and installs the release without it.  That is the tree the
    guard vets, so the decision does not change and the tree is complete; a note says what pip's warning says."""
    v = vet(snap, 'pip install "app[typo]==1.0"')
    assert v["decision"] == "allow" and v["closure_complete"] is True and v["reasons"] == [], v
    assert v["closure"] == ["app==1.0", "six==1.17.0"], v["closure"]
    assert v["notes"] == ["no requirement of app==1.0 depends on the extra 'typo', so it adds no packages"], v["notes"]
    # an extra whose only requirement is for another platform is a real extra: no note, and nothing more on Linux
    win = vet(snap, 'pip install "app[win]==1.0"')
    assert win["notes"] == [] and win["closure"] == ["app==1.0", "six==1.17.0"], win
    # a tree with a gap: the reason still quotes the note about the gap, not the one about the extra
    gap = vet(snap, 'pip install "broken[typo]==1.0"')
    assert gap["decision"] == "warn" and gap["notes"][0] == "no requirement of broken==1.0 depends on the extra 'typo', so it adds no packages"
    assert gap["notes"][1].startswith("broken==1.0 requires ghost>=1: not resolvable") and gap["reasons"] == ["closure may be incomplete: " + gap["notes"][1]]
    # no dependency data at all: the guard cannot tell what the extra adds, so it says nothing about it (the tree is incomplete anyway)
    blind = vet(snap, 'pip install "nometa[typo]==1.0"')
    assert blind["decision"] == "warn" and blind["notes"] == ["dependency metadata unavailable (no JSON requires_dist, no wheel metadata) for: nometa==1.0"]
    # a marker that cannot be evaluated, on a requirement the walk skips (a direct URL): no claim about the extra, and no error
    odd = vet(snap, 'pip install "urlish[typo]==1.0"', {**REG, "urlish": {"1.0": ['dep @ https://example.invalid/dep-1.0.tar.gz ; extra ~= "a"']}})
    assert odd["decision"] == "warn" and odd["notes"] == ["urlish==1.0: direct-URL dependency dep skipped"], odd


# ---- the deps.dev backend ---------------------------------------------------------------------------------------------------

def test_the_deps_dev_backend_marks_a_tree_with_extras_incomplete():
    reg = {"app": {"1.0": ["six", "evil==0.1; extra == 'x'"]}, "six": {"1.17.0": []}, "evil": {"0.1": []}}
    graphs = {("app", "1.0"): graph([("app", "1.0", "SELF"), ("six", "1.17.0", "DIRECT")], [(0, 1)])}     # deps.dev: no extras
    handler = make_world(reg=reg, graphs=graphs, urls={})
    v = run_sync(vet_with(handler, requests_from_text('pip install "app[x]==1.0"')[0]))
    assert v["decision"] == "warn" and v["closure_complete"] is False and v["closure"] == ["app==1.0", "six==1.17.0"], v
    assert v["reasons"] == ["closure may be incomplete: deps.dev resolves app 1.0 without extras, so the packages that the extra 'x' "
                            "may add were not vetted"], v["reasons"]
    two = run_sync(vet_with(handler, InstallRequest("pypi", "app", "1.0", extras=("x", "All"))))
    assert two["notes"][-1].endswith("the packages that the extras 'all', 'x' may add were not vetted"), two["notes"]
    plain = run_sync(vet_with(handler, InstallRequest("pypi", "app", "1.0")))
    assert plain["decision"] == "allow" and plain["closure_complete"] is True and plain["notes"] == [], plain


# ---- the evaluation's own backends ---------------------------------------------------------------------------------------

def test_the_evaluation_backends_take_extras_too(snap):
    if str(ROOT / "evaluation") not in sys.path:
        sys.path.insert(0, str(ROOT / "evaluation"))
    import run_eval

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REG))) as c:
            req = InstallRequest("pypi", "app", "1.0", extras=("x",))
            return (await Guard(run_eval.RootOnlyIntel(c, snap)).vet(req),
                    await Guard(run_eval.OracleIntel(c, snap, {"app": "1.0", "six": "1.17.0"})).vet(req))

    root_only, oracle = run_sync(go())
    assert root_only["decision"] == "allow" and root_only["closure"] == ["app==1.0"], "the baseline looks at the root alone, by design"
    assert oracle["decision"] == "warn" and oracle["closure_complete"] is False, oracle
    assert oracle["reasons"] == ["closure may be incomplete: the uv closure of app 1.0 was resolved without the extras x"]


def test_the_evaluation_backends_take_the_pre_release_flag_too(snap):
    """pip install --pre: the guard passes the flag to the backend's closure, so the evaluation's own backends take it as well."""
    if str(ROOT / "evaluation") not in sys.path:
        sys.path.insert(0, str(ROOT / "evaluation"))
    import run_eval

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REG))) as c:
            [req] = requests_from_text("pip install --pre app==1.0")
            return (await Guard(run_eval.RootOnlyIntel(c, snap)).vet(req),
                    await Guard(run_eval.OracleIntel(c, snap, {"app": "1.0", "six": "1.17.0"})).vet(req))

    root_only, oracle = run_sync(go())
    assert root_only["decision"] == "allow" and root_only["closure"] == ["app==1.0"]
    assert oracle["decision"] == "warn" and oracle["reasons"] == ["closure may be incomplete: the uv closure of app 1.0 was resolved without "
                                                                  "pre-releases"], oracle["reasons"]


# ---- what a caller sees ------------------------------------------------------------------------------------------------------

def test_the_summary_line_the_bill_of_materials_and_the_audit_line_name_the_extras(snap, tmp_path):
    path = tmp_path / "audit.jsonl"
    v, plain = vet_all(snap, requests_from_text("pip install 'requests[socks]==2.31.0' requests==2.31.0"), audit=AuditLog(path))
    assert summarize(v).startswith("ALLOW pypi:requests[socks]==2.31.0 - no known advisories"), summarize(v)
    assert summarize(plain).startswith("ALLOW pypi:requests==2.31.0 - no known advisories"), summarize(plain)
    bom = sbom.cyclonedx(v)
    assert sbom.structural_problems(bom) == []
    assert {"name": "depsguard:extras", "value": "socks"} in bom["metadata"]["properties"]
    assert bom["metadata"]["component"]["purl"] == "pkg:pypi/requests@2.31.0"
    assert "pkg:pypi/pysocks@1.7.1" in [c["purl"] for c in bom["components"]]
    assert "depsguard:extras" not in [p["name"] for p in sbom.cyclonedx(plain)["metadata"]["properties"]]
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    with_extra, without = [r for r in lines if r["event"] == "decision"]
    assert with_extra["request"]["extras"] == ["socks"] and "extras" not in without["request"]
    assert with_extra["closure_size"] == 6 and without["closure_size"] == 5 and with_extra["closure_sha256"] != without["closure_sha256"]
