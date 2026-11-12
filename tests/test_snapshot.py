"""
test_snapshot.py - checks for the pinned snapshot (snapshot.py); no network needed.

  * version matching: OSV range semantics over PEP 440
  * building from small synthetic source trees (merging, severity, withdrawn, determinism, tamper detection)
  * the guard deciding from a snapshot while a fake registry supplies package metadata
  * a few facts about the shipped snapshot_data/ (skipped when it has not been built)

    python -m pytest -q tests/test_snapshot.py        or        python test_snapshot.py
"""
import asyncio
import contextlib
import gzip
import io
import json
import sys
import tempfile
from pathlib import Path

import httpx

from nlip_depsguard import snapshot
from nlip_depsguard.guard import Guard, InstallRequest, Policy
from nlip_depsguard.snapshot import Snapshot, SnapshotError, SnapshotIntel, match_state, version_affected

E = lambda *pairs: [list(p) for p in pairs]                     # noqa: E731  events: E(("introduced", "0"), ("fixed", "2.0"))


def test_version_matching():
    zero_to_2 = [E(("introduced", "0"), ("fixed", "2.0"))]
    assert version_affected("1.9", zero_to_2, []) and not version_affected("2.0", zero_to_2, [])
    assert version_affected("0.dev1", zero_to_2, []), "introduced 0 means 'from the very beginning', even below 0"
    assert version_affected("2.0rc1", zero_to_2, []) and not version_affected("2.0.post1", zero_to_2, [])
    two = [E(("introduced", "0"), ("fixed", "1.5"), ("introduced", "2.0"), ("last_affected", "2.5"))]
    assert [version_affected(v, two, []) for v in ("1.4", "1.5", "1.9", "2.0", "2.5", "2.5.1")] == \
        [True, False, False, True, True, False]
    assert version_affected("1!0.5", [E(("introduced", "1!0"), ("fixed", "1!1"))], []), "epochs compare first"
    assert not version_affected("5.0", [E(("introduced", "1!0"), ("fixed", "1!1"))], [])
    # events listed out of order are sorted before evaluation
    assert version_affected("1.2", [E(("fixed", "1.5"), ("introduced", "1.0"))], [])
    # an unparseable event version disables that range, the explicit list still works
    odd = [E(("introduced", "0"), ("fixed", "1.0-weird-tag!"))]
    assert not version_affected("0.5", odd, []) and version_affected("0.5", odd, ["0.5"])
    # explicit versions: spelling differences are equal in PEP 440; an invalid candidate matches only exactly
    assert version_affected("1.0.0", [], ["1.0"])
    assert version_affected("not-a-version", [], ["not-a-version"]) and not version_affected("not-a-version", zero_to_2, [])
    print("version matching: ok")


def _write(p: Path, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj) if isinstance(obj, (dict, list)) else obj)


def make_sources(root: Path):
    """Three tiny source trees in the real layouts.  Package names: doomed (critical flaw, two records for it), lib,
    mid, evil / evilall / gone (malware), ghost (withdrawn)."""
    pypa, ghsa, mal = root / "pypa", root / "ghsa", root / "mal"
    vulns = pypa / "vulns"
    _write(vulns / "doomed" / "PYSEC-2099-1.json", {
        "id": "PYSEC-2099-1", "details": "doomed lets anyone run code.\nSecond line.", "aliases": ["CVE-2099-0001"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"ecosystem": "PyPI", "name": "doomed"},
                      "ranges": [{"type": "GIT", "repo": "https://example.invalid/doomed",
                                  "events": [{"introduced": "0"}, {"fixed": "abcdef0"}]},
                                 {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1"}]}],
                      "versions": ["2.0", "3.0", "9.9"]}]})                   # 9.9 is outside the range: kept as listed
    _write(vulns / "lib" / "PYSEC-2099-2.json", {                              # no severity of its own
        "id": "PYSEC-2099-2", "summary": "lib leaks a token", "aliases": ["CVE-2099-0002"],
        "affected": [{"package": {"ecosystem": "PyPI", "name": "lib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.2"}]}]}]})
    _write(vulns / "ghost" / "PYSEC-2099-9.json", {
        "id": "PYSEC-2099-9", "summary": "retracted", "withdrawn": "2099-02-02T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "ghost"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]})
    g = ghsa / "advisories" / "github-reviewed" / "2099" / "01"
    _write(g / "GHSA-aaaa-bbbb-cccc" / "GHSA-aaaa-bbbb-cccc.json", {          # twin of PYSEC-2099-1, lower label
        "id": "GHSA-aaaa-bbbb-cccc", "summary": "doomed: remote code execution", "aliases": ["CVE-2099-0001"],
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "doomed"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1"}]}]}]})
    _write(g / "GHSA-dddd-eeee-ffff" / "GHSA-dddd-eeee-ffff.json", {          # twin of PYSEC-2099-2, other range
        "id": "GHSA-dddd-eeee-ffff", "summary": "lib token leak", "aliases": ["CVE-2099-0002"],
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "lib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.5"}, {"fixed": "1.1"}]}]}]})
    _write(g / "GHSA-gggg-hhhh-iiii" / "GHSA-gggg-hhhh-iiii.json", {
        "id": "GHSA-gggg-hhhh-iiii", "summary": "mid is slow", "database_specific": {"severity": "MODERATE"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "Mid"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]})
    _write(g / "GHSA-npm0-npm0-npm0" / "GHSA-npm0-npm0-npm0.json", {          # other ecosystem, mentions PyPI in text
        "id": "GHSA-npm0-npm0-npm0", "summary": "also relevant to PyPI users", "database_specific": {"severity": "LOW"},
        "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]})
    _write(g / "GHSA-brok-en00-0000" / "broken.json", '{"PyPI": ')              # unparsable on purpose
    m = mal / "osv" / "malicious" / "pypi"
    _write(m / "evil" / "MAL-2099-1.json", {"id": "MAL-2099-1", "summary": "Malicious code in evil (PyPI)",
           "affected": [{"package": {"ecosystem": "PyPI", "name": "evil"}, "versions": ["0.1"]}]})
    _write(m / "evilall" / "MAL-2099-2.json", {"id": "MAL-2099-2", "summary": "Malicious code in evilall (PyPI)",
           "affected": [{"package": {"ecosystem": "PyPI", "name": "evilall"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]})
    _write(m / "gone" / "MAL-2099-3.json", {"id": "MAL-2099-3", "summary": "Malicious code in gone (PyPI)",
           "affected": [{"package": {"ecosystem": "PyPI", "name": "gone"}, "versions": ["0.0.1"]}]})
    _write(vulns / "oldtool" / "PYSEC-2099-5.json", {                          # open-ended, with an enumeration up to 2.6.2
        "id": "PYSEC-2099-5", "summary": "old advisory, no fix recorded",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "oldtool"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.7"}]}],
                      "versions": ["0.7", "1.0", "2.6.2"]}]})
    _write(vulns / "pydiolike" / "PYSEC-2099-6.json", {                         # closed range, enumeration stops at 0.4.1
        "id": "PYSEC-2099-6", "summary": "wrong-project record",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "pydiolike"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "8.2.2"}]}],
                      "versions": ["0.1.0rc3", "0.4.1"]}]})
    _write(g / "GHSA-nofx-nofx-nofx" / "GHSA-nofx-nofx-nofx.json", {            # genuinely unfixed: no enumeration
        "id": "GHSA-nofx-nofx-nofx", "summary": "unfixed", "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "unfixed"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]}]}]})
    return pypa, ghsa, mal


PINS = {k: {"commit": "0" * 40, "commit_date": "2099-01-01T00:00:00+00:00"} for k in ("pypa", "ghsa", "mal")}


def test_build_merge_and_severity():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        srcs = make_sources(tmp)
        man = snapshot.build(*srcs, tmp / "out", commits=PINS)
        c = man["counts"]
        assert c["withdrawn_skipped"] == 1 and c["unparsable_files"] == 1, c
        assert c["malware"] == 3 and c["malware_whole_package"] == 1 and c["vuln"] == 8, c
        sn = Snapshot.load(tmp / "out")
        # one vulnerability described by two records -> one advisory; the PyPA id leads, aliases are merged
        (a,) = sn.lookup("Doomed", "3.0")
        assert a.id == "PYSEC-2099-1" and set(a.aliases) == {"CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"}, a
        assert a.severity == "CRITICAL", "the higher of CVSS-derived CRITICAL and the GHSA label HIGH"
        assert a.fixed_in == ["3.1"] and a.summary == "doomed lets anyone run code."
        assert sn.lookup("doomed", "3.1") == [] and [x.id for x in sn.lookup("doomed", "9.9")] == ["PYSEC-2099-1"]
        # listed versions the range already covers are dropped, the rest kept
        (e,) = [e for e in sn._pkgs["doomed"] if e["id"] == "PYSEC-2099-1"]
        assert e["versions"] == ["9.9"], e["versions"]
        # a record without any severity borrows its twin's label even though the twin's range differs
        (lib,) = sn.lookup("lib", "1.1")
        assert lib.id == "PYSEC-2099-2" and lib.severity == "MEDIUM", lib
        (le,) = [e for e in sn._pkgs["lib"] if e["id"] == "PYSEC-2099-2"]
        assert le["severity_source"] == "alias:GHSA-dddd-eeee-ffff"
        assert [x.severity for x in sn.lookup("mid", "1.0")] == ["MEDIUM"]       # "Mid" is normalized to "mid"
        assert sn.lookup("ghost", "1.0") == [] and sn.lookup("left-pad", "1.0") == []
        # malware
        assert [x.id for x in sn.malware_for("evil", "0.1")] == ["MAL-2099-1"] and sn.malware_for("evil") == []
        assert sn.lookup("evil", "0.1")[0].malicious
        assert [x.id for x in sn.malware_for("evilall")] == ["MAL-2099-2"]
        assert [x.id for x in sn.malware_any("gone")] == ["MAL-2099-3"] and sn.malware_any("nothing-here") == []
        print("build, merge and severity: ok")


def test_extrapolation():
    """A range that reaches a release newer than anything the record itself lists is an extrapolation (the record may
    never have been updated); inside the listed span, or with no list at all, a range match is firm."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        snapshot.build(*make_sources(tmp), tmp / "out", commits=PINS)
        sn = Snapshot.load(tmp / "out")

        def state(name, v):
            r = sn.lookup(name, v)
            return None if not r else r[0].extrapolated

        assert [state("oldtool", v) for v in ("0.5", "0.7", "1.5", "2.6.2", "2.6.3", "2.17.0")] == \
            [None, False, False, False, True, True], "open range + list: firm up to the newest listed version, then extrapolated"
        assert [state("pydiolike", v) for v in ("0.4.1", "0.5.0", "9.0")] == [False, True, None]
        assert state("unfixed", "99.0") is False and state("unfixed", "0.9") is None, "no list: the range is all there is"
        assert match_state("2.0", [E(("introduced", "1.0"), ("fixed", "3.0"))], [], "1.5") is True
        assert match_state("2.0", [E(("introduced", "1.0"), ("fixed", "3.0"))], ["2.0"], "1.5") is False, "named in the list"
    print("extrapolation: ok")


def test_determinism_and_tamper_detection():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        srcs = make_sources(tmp)
        m1 = snapshot.build(*srcs, tmp / "a", commits=PINS)
        m2 = snapshot.build(*srcs, tmp / "b", commits=PINS)
        assert m1["data_sha256"] == m2["data_sha256"] and m1 == m2
        assert (tmp / "a" / "pypi.json.gz").read_bytes() == (tmp / "b" / "pypi.json.gz").read_bytes()
        assert "0" * 12 in (tmp / "a" / "ATTRIBUTION.md").read_text() or "0" * 40 in (tmp / "a" / "ATTRIBUTION.md").read_text()
        snapshot.verify(tmp / "a")
        raw = json.loads(gzip.decompress((tmp / "a" / "pypi.json.gz").read_bytes()))
        raw["packages"]["doomed"][0]["ranges"] = []                        # quietly remove a vulnerability
        (tmp / "a" / "pypi.json.gz").write_bytes(gzip.compress(json.dumps(raw).encode()))
        for bad in (tmp / "a", tmp / "missing"):
            try:
                Snapshot.load(bad)
            except SnapshotError:
                pass
            else:
                raise AssertionError(f"{bad} should have been rejected")
        # the command line wiring
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert snapshot._cli(["query", "doomed", "3.0", "--dir", str(tmp / "b")]) == 0
            assert snapshot._cli(["verify", str(tmp / "b")]) == 0
        assert "PYSEC-2099-1" in out.getvalue() and "matches its manifest" in out.getvalue()
        print("determinism and tamper detection: ok")


# a fake registry: package -> version -> requires_dist.  Its JSON carries a bogus advisory the snapshot must ignore.
REG = {"app": {"1.0": ["lib>=1,<2"]}, "app2": {"1.0": ["mid==1.0"]}, "lib": {"1.0": [], "1.5": ["doomed==3.0"]},
       "mid": {"1.0": []}, "doomed": {"3.0": []}, "clean": {"2.0": []}, "evil": {"0.1": []},
       "oldtool": {"1.5": [], "2.17.0": []}, "unfixed": {"99.0": []}}


def registry(request: httpx.Request) -> httpx.Response:
    parts = request.url.path.strip("/").split("/")
    if parts[0] == "simple" and parts[1] in REG:
        return httpx.Response(200, json={"versions": sorted(REG[parts[1]])})
    if parts[0] == "pypi" and len(parts) == 4 and parts[1] in REG and parts[2] in REG[parts[1]]:
        bogus = [{"id": "PYSEC-BOGUS-1", "summary": "registry says so", "aliases": []}] if parts[1] == "clean" else []
        return httpx.Response(200, json={"info": {"requires_dist": REG[parts[1]][parts[2]], "requires_python": None,
                                                  "yanked": False}, "vulnerabilities": bogus, "urls": []})
    return httpx.Response(404, json={})


async def run_guard_on_snapshot():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        snapshot.build(*make_sources(tmp), tmp / "out", commits=PINS)
        sn = Snapshot.load(tmp / "out")
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry)) as c:
            intel = SnapshotIntel(c, sn)
            g = Guard(intel, Policy())
            v = await g.vet(InstallRequest("pypi", "app", "1.0"))
            assert v["decision"] == "block" and v["reasons"][0].startswith("critical advisory in transitive dependency: PYSEC-2099-1"), v
            assert v["closure"] == ["app==1.0", "lib==1.5", "doomed==3.0"], v["closure"]
            assert v["intel"] == "snapshot+pypi-json" and v["intel_data"]["snapshot_id"] == sn.manifest["snapshot_id"], v
            v = await g.vet(InstallRequest("pypi", "lib", "1.0"))
            assert v["decision"] == "block" and "itself has 1 known advisories: PYSEC-2099-2" in v["reasons"][0], v
            assert v["root_advisories"][0]["severity"] == "MEDIUM"
            v = await g.vet(InstallRequest("pypi", "app2", "1.0"))
            assert v["decision"] == "warn" and "1 transitive dependencies carry known advisories" in v["reasons"][0], v
            v = await g.vet(InstallRequest("pypi", "clean", "2.0"))
            assert v["decision"] == "allow" and v["root_advisories"] == [], "the registry's own advisory list is ignored"
            # known malware is stopped before any registry lookup
            calls = intel.http_calls
            for req in (InstallRequest("pypi", "evil", "0.1"), InstallRequest("pypi", "EvilAll"),
                        InstallRequest("pypi", "evilall", None, specifier=">=1")):
                v = await g.vet(req)
                assert v["decision"] == "block" and v["reasons"][0].startswith("known malicious package: MAL-2099-"), v
                assert v["root_advisories"][0]["malicious"] and v["timing_ms"]["total"] < 50, v
            assert intel.http_calls == calls, "no registry call for known malware"
            warn = await Guard(intel, Policy(block_malicious=False)).vet(InstallRequest("pypi", "evil", "0.1"))
            assert warn["decision"] == "warn", warn
            # unpinned 'evil': only version 0.1 is flagged and the registry lists 0.1 -> resolved, then matched by version
            v = await g.vet(InstallRequest("pypi", "evil"))
            assert v["decision"] == "block" and "malicious-package advisory: MAL-2099-1 (evil==0.1)" in v["reasons"][0], v
            # removed from the registry but known to the feed: better reason than "possibly hallucinated"
            v = await g.vet(InstallRequest("pypi", "gone"))
            assert v["decision"] == "block" and v["reasons"][0].startswith("not found in registry"), v
            assert "malware feed also lists this name (MAL-2099-3)" in v["reasons"][0], v
            v = await g.vet(InstallRequest("pypi", "no-such-package"))
            assert v["decision"] == "block" and "malware feed" not in v["reasons"][0], v
            # extrapolated matches warn, firm ones block, strict policy blocks both
            v = await g.vet(InstallRequest("pypi", "oldtool", "2.17.0"))
            assert v["decision"] == "warn" and "only by extrapolation" in v["reasons"][0], v
            assert v["root_advisories"][0]["extrapolated"] is True
            assert (await g.vet(InstallRequest("pypi", "oldtool", "1.5")))["decision"] == "block"
            assert (await g.vet(InstallRequest("pypi", "unfixed", "99.0")))["decision"] == "block"
            strict = await Guard(intel, Policy(block_extrapolated=True)).vet(InstallRequest("pypi", "oldtool", "2.17.0"))
            assert strict["decision"] == "block", strict
            # warm path: a second identical request is a cache hit and makes no registry call
            calls = intel.http_calls
            v = await g.vet(InstallRequest("pypi", "app", "1.0"))
            assert v["cache"] == "hit" and intel.http_calls == calls
    print("guard on snapshot: ok")


def test_guard_on_snapshot():
    asyncio.run(run_guard_on_snapshot())


def test_shipped_snapshot():
    if not (snapshot.DEFAULT_DIR / "manifest.json").exists():
        print("shipped snapshot: skipped (not built)")
        return
    sn = Snapshot.load(snapshot.DEFAULT_DIR)               # also verifies the hash
    for k, s in sn.manifest["sources"].items():
        assert len(s["commit"]) == 40 and s["records_read"] > 0, (k, s)
    a = next(x for x in sn.lookup("requests", "2.19.0") if x.id == "PYSEC-2018-28")
    assert "CVE-2018-18074" in a.aliases and a.fixed_in == ["2.20.0"] and a.severity == "HIGH", a
    assert any(x.severity == "CRITICAL" for x in sn.lookup("PyYAML", "3.13"))
    assert [x.id for x in sn.malware_for("htps1", "0.2.3")] == ["MAL-2024-5207"]
    assert [x.id for x in sn.malware_for("dial-xl", "0.0.1")] == ["MAL-2025-3741"]
    assert sn.lookup("requests", "2.19.0") and not [x for x in sn.lookup("six", "1.16.0") if x.severity == "CRITICAL"]
    print("shipped snapshot: ok")


def test_agreement_with_saved_pypi_answers():
    """PyPI's own per-release advisory lists, asked once and saved (validate_snapshot.py), against the shipped snapshot.
    If the snapshot is rebuilt from newer commits, re-run validate_snapshot.py and save fresh answers."""
    truth_path = Path(__file__).resolve().parent.parent / "validation" / "pypi_answers.json.gz"
    if not truth_path.exists() or not (snapshot.DEFAULT_DIR / "manifest.json").exists():
        print("agreement with saved PyPI answers: skipped")
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import validate_snapshot
    rep = validate_snapshot.compare(Snapshot.load(snapshot.DEFAULT_DIR), json.loads(gzip.decompress(truth_path.read_bytes())))
    assert rep["pairs"] > 1000 and rep["flag_agreement_pct"] >= 98.5, {k: v for k, v in rep.items() if k != "disagreements"}
    assert rep["pypi_only_source_gap"] == 0, "everything PyPI lists must be known to the snapshot's sources"
    print(f"agreement with saved PyPI answers: ok ({rep['flag_agreement_pct']}% of {rep['pairs']} versions)")


def test_osv_comparison_and_paging():
    """The OSV side of validate_snapshot.py, with a fake api.osv.dev that pages one query's results."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import validate_snapshot as vs
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        snapshot.build(*make_sources(tmp), tmp / "out", commits=PINS)
        sn = Snapshot.load(tmp / "out")
        pairs = [{"name": "doomed", "version": "3.0"}, {"name": "doomed", "version": "3.1"}, {"name": "lib", "version": "1.1"}]
        truth = {"doomed@3.0": ["GHSA-aaaa-bbbb-cccc", "PYSEC-2099-1"], "lib@1.1": ["PYSEC-2099-2", "OSV-ONLY-1"]}
        calls = []

        def api(request):
            body = json.loads(request.content)
            calls.append(body)
            res = []
            for q in body["queries"]:
                ids = truth.get(f"{q['package']['name']}@{q['version']}", [])
                if len(ids) > 1 and not q.get("page_token"):           # first page holds one id, a token points to the rest
                    res.append({"vulns": [{"id": ids[0]}], "next_page_token": "p2"})
                elif q.get("page_token"):
                    res.append({"vulns": [{"id": i} for i in ids[1:]]})
                else:
                    res.append({"vulns": [{"id": i} for i in ids]})
            return httpx.Response(200, json={"results": res})

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as c:
                return await vs.fetch_osv(pairs, c, batch=2)

        osv = asyncio.run(go())
        assert {(a["name"], a["version"]): a["ids"] for a in osv["answers"]}[("doomed", "3.0")] == ["GHSA-aaaa-bbbb-cccc", "PYSEC-2099-1"]
        assert len(calls) >= 3, "batches of 2 plus a follow-up page"
        rep = vs.compare_osv(sn, osv)
        assert rep["pairs"] == 3 and rep["pairs_identical_advisory_sets"] == 2, rep      # doomed 3.0 and 3.1 agree
        assert rep["osv_only_source_gap"] == 1 and rep["snapshot_only_range_difference"] == 0, rep
        assert rep["flag_agreement_pct"] == 100.0 and rep["pairs_snapshot_flags_any"] == 2
    print("osv comparison and paging: ok")


if __name__ == "__main__":
    test_version_matching()
    test_build_merge_and_severity()
    test_extrapolation()
    test_determinism_and_tamper_detection()
    test_guard_on_snapshot()
    test_shipped_snapshot()
    test_agreement_with_saved_pypi_answers()
    test_osv_comparison_and_paging()
    print("all snapshot checks passed")
