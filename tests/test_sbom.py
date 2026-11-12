"""
test_sbom.py - package identifiers (Package-URL, ECMA-427), the dependency edges the guard records, and the CycloneDX
(ECMA-424) bill of materials built from a verdict.  No network: registries are mocked, advisories come from the tiny
synthetic snapshot of test_snapshot.py.

  * PURL: the type rules and the percent-encoding; agreement with the reference implementation (packageurl-python,
    skipped when it is not installed)
  * edges: who requires whom, for the PyPI resolver and for the deps.dev route; a requirement that does not apply
    on the fixed platform leaves no edge; a dependency dropped when its parent is re-resolved leaves none either
  * the BOM: components, dependencies, vulnerabilities, decision and reasons; blocked names with no closure; stable bytes;
    valid against the official CycloneDX 1.6 and 1.7 JSON schemas (cyclonedx-python-lib, skipped when not installed)
  * the NLIP service: a "cyclonedx" submessage per vetted package, only when asked

    python -m pytest -q tests/test_sbom.py
"""
import asyncio
import json
import re
import tempfile
from pathlib import Path

import httpx
import pytest
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from nlip_depsguard import guard_server
from nlip_depsguard import sbom
from nlip_depsguard import snapshot
from nlip_depsguard.guard import Guard, InstallRequest
from nlip_depsguard.nlip_clients import json_part, json_parts, vet_message
from nlip_depsguard.snapshot import Snapshot, SnapshotIntel
from test_live_fixes import closure_of, make_world, run_sync, vet_with
from test_snapshot import PINS, make_sources, registry

# ---- Package-URL ---------------------------------------------------------------------------------------------------

PURL_CASES = [
    # (ecosystem, name, version, expected)
    ("pypi", "requests", "2.19.0", "pkg:pypi/requests@2.19.0"),
    ("PyPI", "Flask_Cors", "3.0.10", "pkg:pypi/flask-cors@3.0.10"),
    ("pypi", "zope.interface", "5.0", "pkg:pypi/zope-interface@5.0"),           # PEP 503 name, see sbom.py
    ("pypi", "A__b..c--d", "1", "pkg:pypi/a-b-c-d@1"),
    ("pypi", "x", "1.0+local.1", "pkg:pypi/x@1.0%2Blocal.1"),                   # "+" is outside the permitted characters
    ("pypi", "x", "1!2.0", "pkg:pypi/x@1%212.0"),
    ("pypi", "x", "2.0.0rc1.post3.dev4", "pkg:pypi/x@2.0.0rc1.post3.dev4"),
    ("pypi", "x", None, "pkg:pypi/x"),
    ("npm", "foobar", "12.3.1", "pkg:npm/foobar@12.3.1"),                       # the example printed in ECMA-427 clause 5
    ("npm", "@angular/animation", "12.3.1", "pkg:npm/%40angular/animation@12.3.1"),
    ("npm", "LeftPad", "1.3.0", "pkg:npm/leftpad@1.3.0"),
    ("npm", "@scope/pkg", "1.0.0-beta.1+build.5", "pkg:npm/%40scope/pkg@1.0.0-beta.1%2Bbuild.5"),
    ("npm", "pkg", "1:2", "pkg:npm/pkg@1:2"),                                   # the colon is never encoded (clause 5.4)
    ("cargo", "rand", "0.7.2", "pkg:cargo/rand@0.7.2"),
    ("go", "github.com/gorilla/mux", "v1.8.0", "pkg:golang/github.com/gorilla/mux@v1.8.0"),
    ("go", "golang.org/x/text", "v0.3.0", "pkg:golang/golang.org/x/text@v0.3.0"),
]


def test_purl_follows_the_type_rules():
    for eco, name, version, want in PURL_CASES:
        assert sbom.purl(eco, name, version) == want, (eco, name, version)
    for eco, name in (("maven", "a"), ("rubygems", "rails"), ("", "x"), ("pypi", ""), (None, "x")):
        assert sbom.purl(eco, name, "1") is None, (eco, name)
    assert sbom.canonical_name("pypi", "Foo_Bar.baz") == "foo-bar-baz" and sbom.canonical_name("npm", "@S/Pkg") == "@S/pkg"


def test_purl_agrees_with_the_reference_implementation():
    packageurl = pytest.importorskip("packageurl")
    for eco, name, version, want in PURL_CASES:
        ref = packageurl.PackageURL.from_string(want)
        assert ref.to_string() == want, f"the reference implementation re-writes {want} as {ref.to_string()}"
        assert ref.version == version, (want, ref.version)       # decoded: what the identifier says is what we meant
    for eco, ptype, ns, name, version in [
            ("pypi", "pypi", None, "requests", "2.31.0"), ("npm", "npm", "@angular", "animation", "12.3.1"),
            ("npm", "npm", None, "left-pad", "1.3.0"), ("cargo", "cargo", None, "serde", "1.0.0"),
            ("go", "golang", "github.com/gorilla", "mux", "v1.8.0")]:
        full = f"{ns}/{name}" if ns and eco in ("npm", "go") else name
        assert sbom.purl(eco, full, version) == packageurl.PackageURL(ptype, ns, name, version).to_string()


# ---- the dependency edges ------------------------------------------------------------------------------------------

def test_closure_records_who_requires_whom():
    reg = {"app": {"1.0": ["lib>=1", "six", "winonly; sys_platform == 'win32'"]}, "lib": {"1.5": ["six", "doomed==3.0"]},
           "six": {"1.17.0": []}, "doomed": {"3.0": []}, "winonly": {"1.0": []}}
    cl = run_sync(closure_of(reg, "app", "1.0"))
    assert [r.label() for r in cl.refs] == ["app==1.0", "lib==1.5", "six==1.17.0", "doomed==3.0"]
    assert cl.edges == [(0, 1), (0, 2), (1, 2), (1, 3)], "six is needed by two packages; the Windows-only dependency is not in the closure"
    cl = run_sync(closure_of({"app": {"1.0": ["lib"]}, "lib": {"1.0": ["app"]}}, "app", "1.0"))
    assert cl.edges == [(0, 1), (1, 0)], "a cycle keeps both edges and never swaps the root"
    cl = run_sync(closure_of({"app": {"1.0": ["lib[fast]"]}, "lib": {"1.0": ["fastlib; extra == 'fast'"]}, "fastlib": {"2.0": []}}, "app", "1.0"))
    assert cl.edges == [(0, 1), (1, 2)], "a dependency that comes with a requested extra is an edge of the package that asked"
    cl = run_sync(closure_of({"app": {"1.0": []}}, "app", "1.0"))
    assert cl.edges == [] and len(cl.refs) == 1, "known to have no dependencies, which is not the same as unknown (None)"


def test_edges_of_a_superseded_expansion_are_dropped():
    # x 2.0 needs z, but y needs x<2, so x is settled on 1.0.  z stays in the closure (the resolver never prunes: it vets
    # more rather than less) but nothing requires it any more, so no edge may claim that x needs it.
    reg = {"app": {"1.0": ["x", "y"]}, "x": {"1.0": [], "2.0": ["z"]}, "y": {"1.0": ["x<2"]}, "z": {"1.0": []}}
    cl = run_sync(closure_of(reg, "app", "1.0"))
    assert [r.label() for r in cl.refs] == ["app==1.0", "x==1.0", "y==1.0", "z==1.0"]
    assert (1, 3) not in cl.edges and not any(j == 3 for _, j in cl.edges), cl.edges
    assert cl.edges == [(0, 1), (0, 2), (2, 1)]


def test_depsdev_route_records_the_edges_of_the_graph_it_was_given():
    v = run_sync(vet_with(make_world(), InstallRequest("pypi", "app", "1.0")))
    comps = v["components"]
    assert [(c["name"], c["version"]) for c in comps] == [("app", "1.0"), ("mid", "2.0.0"), ("leaf", "3.0.0")]
    assert [c["depends_on"] for c in comps] == [[1], [2], []]
    assert [c["purl"] for c in comps] == ["pkg:pypi/app@1.0", "pkg:pypi/mid@2.0.0", "pkg:pypi/leaf@3.0.0"]


# ---- the verdict ---------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def world():
    """A guard on the miniature snapshot of test_snapshot.py: app 1.0 -> lib 1.5 -> doomed 3.0 (critical, two records)."""
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    snapshot.build(*make_sources(root), root / "out", commits=PINS)
    yield Snapshot.load(root / "out")
    tmp.cleanup()


def vet(world, name, version=None, **kw):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry)) as c:
            return await Guard(SnapshotIntel(c, world)).vet(InstallRequest("pypi", name, version, **kw))
    return asyncio.run(go())


def test_verdict_carries_identifiers_edges_policy_and_advisories(world):
    v = vet(world, "app", "1.0")
    assert v["decision"] == "block" and v["request"]["purl"] == "pkg:pypi/app@1.0"
    assert [c["purl"] for c in v["components"]] == ["pkg:pypi/app@1.0", "pkg:pypi/lib@1.5", "pkg:pypi/doomed@3.0"]
    assert [c["depends_on"] for c in v["components"]] == [[1], [2], []]
    doomed = v["components"][2]["advisories"]
    assert [a["id"] for a in doomed] == ["PYSEC-2099-1"] and doomed[0]["severity"] == "CRITICAL"
    assert "GHSA-aaaa-bbbb-cccc" in doomed[0]["aliases"] and "CVE-2099-0001" in doomed[0]["aliases"] and doomed[0]["fixed_in"] == ["3.1"]
    assert v["components"][0]["advisories"] == [] and v["policy"]["fail_closed"] is True
    assert v["closure"] == ["app==1.0", "lib==1.5", "doomed==3.0"]
    assert v["transitive"] == [{"package": "doomed", "version": "3.0", "advisories": ["PYSEC-2099-1"]}], "lib 1.5 is past its fix"


def test_verdicts_that_stop_early_still_name_the_package(world):
    evil = vet(world, "Evil", "0.1")                                   # known malware: stopped before any registry lookup
    assert evil["decision"] == "block" and evil["request"]["purl"] == "pkg:pypi/evil@0.1" and evil["components"] == []
    unknown = vet(world, "No_Such.Package")                           # not in the registry: no version to put in the identifier
    assert unknown["decision"] == "block" and unknown["request"]["purl"] == "pkg:pypi/no-such-package"
    form = vet(world, "-r requirements.txt", unvettable="a requirements file", unvettable_kind="local")
    assert form["request"]["purl"] is None and sbom.cyclonedx(form) is None, "an install form that names no package has no BOM"
    other = Guard(SnapshotIntel(httpx.AsyncClient(transport=httpx.MockTransport(registry)), world))
    v = asyncio.run(other.vet(InstallRequest("rubygems", "rails", "7.0")))
    assert v["decision"] == "warn" and v["request"]["purl"] is None and sbom.cyclonedx(v) is None


# ---- the bill of materials -----------------------------------------------------------------------------------------

def test_cyclonedx_describes_the_closure_the_advisories_and_the_decision(world):
    v = vet(world, "app", "1.0")
    bom = sbom.cyclonedx(v)
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.7", 1)
    root = bom["metadata"]["component"]
    assert root == {"type": "library", "bom-ref": "pkg:pypi/app@1.0", "name": "app", "purl": "pkg:pypi/app@1.0", "version": "1.0"}
    assert [c["bom-ref"] for c in bom["components"]] == ["pkg:pypi/doomed@3.0", "pkg:pypi/lib@1.5"], "sorted, root not repeated"
    deps = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    assert deps == {"pkg:pypi/app@1.0": ["pkg:pypi/lib@1.5"], "pkg:pypi/lib@1.5": ["pkg:pypi/doomed@3.0"], "pkg:pypi/doomed@3.0": []}
    vuln = next(x for x in bom["vulnerabilities"] if x["id"] == "PYSEC-2099-1")
    assert vuln["affects"] == [{"ref": "pkg:pypi/doomed@3.0", "versions": [{"version": "3.0", "status": "affected"}]}]
    assert vuln["ratings"] == [{"severity": "critical", "method": "other"}] and "3.1" in vuln["recommendation"]
    assert {r["id"] for r in vuln["references"]} == {"CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"}
    assert vuln["source"] == {"name": "PyPI Advisory Database", "url": "https://osv.dev/vulnerability/PYSEC-2099-1"}
    ghsa = next(r for r in vuln["references"] if r["id"].startswith("GHSA"))
    assert ghsa["source"]["url"] == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    props = [(p["name"], p["value"]) for p in bom["metadata"]["properties"]]
    assert ("depsguard:decision", "block") in props and ("depsguard:closure-complete", "true") in props
    assert [val for name, val in props if name == "depsguard:reason"] == v["reasons"]
    data = json.loads(next(val for name, val in props if name == "depsguard:advisory-data"))
    assert data["snapshot_id"] == world.manifest["snapshot_id"], "the BOM says which advisory data the decision rests on"
    assert json.loads(next(val for name, val in props if name == "depsguard:policy"))["fail_closed"] is True
    assert sbom.structural_problems(bom) == []


def test_the_bom_names_the_list_of_popular_names_when_the_look_alike_rule_was_asked_and_not_otherwise(world):
    v = vet(world, "evil", "0.1")
    assert v["lookalike_data"] is None, "this guard has no list"
    names = lambda bom: [p["name"] for p in bom["metadata"]["properties"]]
    assert "depsguard:lookalike-data" not in names(sbom.cyclonedx(v))
    v["lookalike_data"] = {"popular_names_id": "abc123def456"}
    bom = sbom.cyclonedx(v)
    assert names(bom).count("depsguard:lookalike-data") == 1
    assert json.loads(next(p["value"] for p in bom["metadata"]["properties"] if p["name"] == "depsguard:lookalike-data")) == {"popular_names_id": "abc123def456"}
    assert sbom.structural_problems(bom) == [] and sbom.dumps(bom) == sbom.dumps(sbom.cyclonedx(v)), "and the bytes still depend on the verdict only"


def test_cyclonedx_for_names_that_were_stopped_before_a_closure_existed(world):
    mal = sbom.cyclonedx(vet(world, "evil", "0.1"))
    assert mal["metadata"]["component"]["purl"] == "pkg:pypi/evil@0.1" and "components" not in mal and "dependencies" not in mal
    assert [v["id"] for v in mal["vulnerabilities"]] == ["MAL-2099-1"]
    assert mal["vulnerabilities"][0]["source"]["name"] == "OpenSSF Malicious Packages"
    assert {"name": "depsguard:malicious", "value": "true"} in mal["vulnerabilities"][0]["properties"]
    assert {"name": "depsguard:dependency-graph", "value": "not recorded"} in mal["metadata"]["properties"]
    gone = sbom.cyclonedx(vet(world, "does-not-exist", "1.0"))
    assert "vulnerabilities" not in gone and gone["metadata"]["component"]["purl"] == "pkg:pypi/does-not-exist@1.0"
    assert ("depsguard:decision", "block") in [(p["name"], p["value"]) for p in gone["metadata"]["properties"]]
    assert sbom.structural_problems(mal) == sbom.structural_problems(gone) == []


def test_cyclonedx_extrapolated_matches_are_not_called_affected(world):
    v = vet(world, "oldtool", "2.17.0")                                # matched only by an open-ended old range
    bom = sbom.cyclonedx(v)
    st = [a["versions"][0]["status"] for x in bom["vulnerabilities"] for a in x["affects"]]
    assert st == ["unknown"] and v["decision"] == "warn", (st, v["reasons"])


def test_cyclonedx_is_the_same_every_time(world):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry)) as c:
            g = Guard(SnapshotIntel(c, world))
            first, again = await g.vet(InstallRequest("pypi", "app", "1.0")), await g.vet(InstallRequest("pypi", "app", "1.0"))
            return first, again
    first, again = asyncio.run(go())
    fresh = vet(world, "app", "1.0")
    assert first["cache"] == "miss" and again["cache"] == "hit"
    texts = {sbom.dumps(sbom.cyclonedx(v)) for v in (first, again, fresh)}
    assert len(texts) == 1, "timings, cache state and call counts do not enter the document"
    bom = sbom.cyclonedx(first)
    assert "timestamp" not in bom["metadata"] and re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", bom["serialNumber"])
    old = sbom.cyclonedx(first, "1.6")
    assert old["specVersion"] == "1.6" and {k: v for k, v in old.items() if k not in ("specVersion", "serialNumber")} == \
        {k: v for k, v in bom.items() if k not in ("specVersion", "serialNumber")}
    with pytest.raises(ValueError):
        sbom.cyclonedx(first, "1.4")
    assert sbom.dumps(bom, indent=2) == json.dumps(json.loads(sbom.dumps(bom)), sort_keys=True, indent=2, ensure_ascii=False)


def test_cyclonedx_validates_against_the_official_schemas(world):
    pytest.importorskip("cyclonedx")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    verdicts = [vet(world, "app", "1.0"), vet(world, "evil", "0.1"), vet(world, "does-not-exist", "1.0"),
                vet(world, "oldtool", "2.17.0"), vet(world, "mid", "1.0"), vet(world, "clean", "2.0"),
                run_sync(vet_with(make_world(), InstallRequest("pypi", "app", "1.0")))]
    for spec, version in (("1.7", SchemaVersion.V1_7), ("1.6", SchemaVersion.V1_6)):
        validator = JsonStrictValidator(version)
        for v in verdicts:
            err = validator.validate_str(sbom.dumps(sbom.cyclonedx(v, spec)))
            assert err is None, f"{v['request']['name']} is not valid CycloneDX {spec}: {err}"


def test_structural_problems_finds_what_a_schema_cannot():
    good = {"bomFormat": "CycloneDX", "metadata": {"component": {"bom-ref": "a", "purl": "a", "name": "a"}},
            "components": [{"bom-ref": "b", "purl": "b", "name": "b"}],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b"}],
            "vulnerabilities": [{"id": "X-1", "affects": [{"ref": "b"}]}]}
    assert sbom.structural_problems(good) == []
    bad = json.loads(json.dumps(good))
    bad["components"].append({"bom-ref": "b", "purl": "other", "name": "b2"})
    bad["dependencies"] = [{"ref": "a", "dependsOn": ["zzz"]}]
    bad["vulnerabilities"][0]["affects"] = [{"ref": "ghost"}]
    found = " | ".join(sbom.structural_problems(bad))
    for needle in ("used by more than one component", "is not its bom-ref", "'zzz' is not a component", "no entry for component b",
                   "affects 'ghost', which is not a component"):
        assert needle in found, (needle, found)


# ---- the NLIP service ----------------------------------------------------------------------------------------------

def session(world):
    app = guard_server.GuardApplication("snapshot")
    client = httpx.AsyncClient(transport=httpx.MockTransport(registry))
    app.guard = Guard(SnapshotIntel(client, world))
    return guard_server.GuardSession(app)


def over_the_wire(msg: NLIP_Message) -> NLIP_Message:
    """What the HTTP clients do: to_dict() on one side, model_validate() on the other."""
    return NLIP_Message.model_validate(json.loads(json.dumps(msg.to_dict())))


def test_service_returns_a_bom_only_when_asked(world):
    async def go():
        s = session(world)
        plain = await s.execute(over_the_wire(vet_message("pypi", "app", "1.0")))
        asked = await s.execute(over_the_wire(vet_message("pypi", "app", "1.0", include=["cyclonedx"])))
        text = NLIP_Factory.create_text("pip install app==1.0 && pip install evil==0.1")      # free text + an options part
        text.add_json({"include": ["cyclonedx"], "cyclonedx_version": "1.6"}, label="options")
        both = await s.execute(over_the_wire(text))
        typo = NLIP_Factory.create_text("pip install clean==2.0")
        typo.add_json({"include": ["cyclonedx", "sbom"]}, label="options")
        odd = await s.execute(over_the_wire(typo))
        forms = NLIP_Factory.create_text("pip install -r requirements.txt")
        forms.add_json({"include": ["cyclonedx"]}, label="options")
        unread = await s.execute(over_the_wire(forms))
        return plain, asked, both, odd, unread
    plain, asked, both, odd, unread = asyncio.run(go())
    assert json_parts(plain, "cyclonedx") == [] and json_part(plain, "verdict")["decision"] == "block"
    boms = json_parts(asked, "cyclonedx")
    wire = json_part(asked, "verdict")["verdicts"][0]
    assert len(boms) == 1 and boms[0]["metadata"]["component"]["purl"] == wire["request"]["purl"] == "pkg:pypi/app@1.0"
    assert "components" not in wire and "components" not in json_part(plain, "verdict")["verdicts"][0], \
        "the verdict stays a short summary; the per-package detail is the bill of materials"
    assert boms[0] == sbom.cyclonedx(vet(world, "app", "1.0")), "the service sends exactly what sbom.cyclonedx makes"
    verdicts = json_part(both, "verdict")["verdicts"]
    got = json_parts(both, "cyclonedx")
    assert [b["metadata"]["component"]["purl"] for b in got] == [v["request"]["purl"] for v in verdicts] == ["pkg:pypi/app@1.0", "pkg:pypi/evil@0.1"]
    assert {b["specVersion"] for b in got} == {"1.6"}
    assert json_part(odd, "verdict")["options_ignored"] == ["sbom"] and len(json_parts(odd, "cyclonedx")) == 1
    v = json_part(unread, "verdict")
    assert v["verdicts"][0]["decision"] == "warn" and json_parts(unread, "cyclonedx") == [], "no package named, no BOM"


def test_client_helpers_keep_the_labels_apart():
    msg = vet_message("pypi", "requests", "2.19.0", include=["cyclonedx"])
    wire = over_the_wire(msg)
    assert json_part(wire, "install_request") == {"ecosystem": "pypi", "name": "requests", "version": "2.19.0"}
    assert json_part(wire, "options") == {"include": ["cyclonedx"]} and json_part(wire, "verdict") is None
    assert json_parts(wire, "nothing") == [] and json_part(vet_message("npm", "left-pad"), "options") is None
    wire.add_json({"a": 1}, label="x")
    wire.add_json({"a": 2}, label="x")
    assert json_parts(wire, "x") == [{"a": 1}, {"a": 2}] and json_part(wire, "x") == {"a": 1}
