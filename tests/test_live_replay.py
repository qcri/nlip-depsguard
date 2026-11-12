"""
test_live_replay.py - replay the REAL deps.dev / OSV / PyPI responses recorded by live_check.py (fixtures/live, slimmed
to the fields the guard reads) through the current code, with no network.  Four kinds of check:
  * the replay reproduces replay_baseline.json: what the current code made of the recordings when the baseline was last
    refreshed (python scripts/live_check.py --replay fixtures/live --update-baseline, after reading the diff);
  * the facts the recording itself proves - decisions, closure sizes and completeness, resolved versions, malware found -
    equal those in the verbatim report of the live run (wording and alias merging may change; these may not);
  * the decisions that matter are what they should be on real data;
  * the recordings keep only the fields the guard reads, and no e-mail address.
Skipped when fixtures/live is missing or was recorded by an older live_check.py (re-run it to re-record).
"""
import asyncio
import gzip
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import live_check      # noqa: E402
from nlip_depsguard import replay

FX = Path(__file__).resolve().parent.parent / "fixtures" / "live"
REPORT = FX / "live_check_report.json"            # verbatim output of the live run
BASELINE = FX / "replay_baseline.json"            # reviewed output of the current code on the same recordings

FACTS = ("pypi", "pypi_closure", "pypi_complete", "snap", "snap_closure", "snap_complete", "dd", "dd_closure",
         "dd_complete", "dd_version", "closure_only_in_pypi", "closure_only_in_dd", "version_diffs")
MAL_FACTS = ("package", "expected", "found", "guard_decision")


def _recorded():
    if not REPORT.exists():
        pytest.skip("fixtures/live not present: run live_check.py once on a machine that can reach deps.dev and OSV")
    rec = json.loads(REPORT.read_text())
    if rec.get("format") != live_check.FORMAT:
        pytest.skip(f"fixtures/live has format {rec.get('format')}, live_check.py writes {live_check.FORMAT}: re-run it live")
    return rec


@pytest.fixture(scope="module")
def replayed():
    _recorded()
    return asyncio.run(live_check.collect(SimpleNamespace(replay=str(FX), out=None)))


def test_replay_reproduces_the_baseline(replayed):
    if not BASELINE.exists():
        pytest.skip("no replay_baseline.json: python scripts/live_check.py --replay fixtures/live --update-baseline")
    base = json.loads(BASELINE.read_text())
    assert base.get("format") == live_check.FORMAT, "baseline is from an older live_check.py: refresh it"
    diff = live_check.differences(base, replayed)
    assert diff == [], "\n".join(diff) + "\n(if the change is intended: python scripts/live_check.py --replay fixtures/live --update-baseline)"
    assert replayed["unreachable"] == []


def test_replay_keeps_the_facts_of_the_live_run(replayed):
    rec = _recorded()
    problems = []
    assert [r["case"] for r in rec["cases"]] == [r["case"] for r in replayed["cases"]]
    for a, b in zip(rec["cases"], replayed["cases"]):
        problems += [f"{a['case']}: {k}: live {a[k]!r} != replay {b[k]!r}" for k in FACTS if a[k] != b[k]]
    assert len(rec["malicious"]) == len(replayed["malicious"])
    for a, b in zip(rec["malicious"], replayed["malicious"]):
        problems += [f"{a['package']}: {k}: live {a.get(k)!r} != replay {b.get(k)!r}" for k in MAL_FACTS if a.get(k) != b.get(k)]
    assert problems == [], "\n".join(problems)


def _row(report, case):
    return next(r for r in report["cases"] if r["case"] == case)


def test_decisions_on_real_data(replayed):
    r = lambda c: _row(replayed, c)                                                 # noqa: E731
    assert r("requests==2.19.0")["pypi"] == r("requests==2.19.0")["dd"] == "block"
    assert r("flask-superjson-utils-pro")["pypi"] == r("flask-superjson-utils-pro")["dd"] == "block"   # made-up name
    assert r("docker-compose==1.23.2")["dd"] == "block", "critical advisory in a transitive dependency (pyyaml 3.13)"
    ab = r("ansible-base==2.10.0")                  # no dependency metadata: neither route may call it clean
    assert ab["pypi"] == ab["dd"] == "warn" and ab["dd_complete"] is False
    assert not any(d["package"] == "sphinx" for d in r("sphinx==1.8.0")["version_diffs"])   # root stays 1.8.0 on both routes
    assert r("sphinx==1.8.0")["closure_only_in_pypi"] == [] and r("sphinx==1.8.0")["closure_only_in_dd"] == []


def test_real_advisories_are_counted_once_per_vulnerability(replayed):
    """requests==2.19.0: OSV returns each flaw as a PYSEC and a GHSA record that list each other; ten records, five flaws."""
    ids = _row(replayed, "requests==2.19.0")["root_adv_dd"]
    assert len(ids) == 5 and len(set(ids)) == 5 and all(i.startswith("PYSEC-") for i in ids), ids
    reason = _row(replayed, "requests==2.19.0")["dd_reasons"][0]
    assert "itself has 5 known advisories" in reason, reason
    for r in replayed["cases"]:                                                      # no id twice, anywhere
        for k in ("root_adv_pypi", "root_adv_dd"):
            assert r[k] is None or len(r[k]) == len(set(r[k])), (r["case"], k, r[k])


def test_known_malicious_releases_are_blocked_with_the_right_reason(replayed):
    assert replayed["malicious"], "no malicious cases recorded"
    for m in replayed["malicious"]:
        assert "error" not in m, m
        assert m["found"] and m["expected"] in m["osv_ids"], m                       # OSV knows the release
        assert m["guard_decision"] == "block", m
        assert "malware feed" in m["guard_reason"] or "malicious-package advisory" in m["guard_reason"], m


def test_slimmed_pypi_recordings_replay_identically(replayed, tmp_path):
    """The evaluation keeps slimmed PyPI answers (replay.slim_body).  Slimming the real recordings of the live run must not
    change a decision, a closure, a version or a reason."""
    import shutil

    files, before, after = replay.slim(FX / "pypi", tmp_path / "pypi")
    assert files >= 100 and after <= before, (files, before, after)
    shutil.copytree(FX / "depsdev_osv", tmp_path / "depsdev_osv")
    again = asyncio.run(live_check.collect(SimpleNamespace(replay=str(tmp_path), out=None)))
    assert live_check.differences(replayed, again) == []
    assert again["unreachable"] == []
    print(f"slimmed {files} recordings: {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB, same decisions")


# The keys the guard looks up in each deps.dev and OSV answer it parses (DepsDevOsvIntel in guard.py); "[]" stands for any
# item of a list.  The recordings in fixtures/live/depsdev_osv keep these keys and no others.
ADVISORY_KEYS = {                                                                   # severity_of, _osv_to_advisory
    "id", "aliases", "summary", "details", "withdrawn", "database_specific", "database_specific.severity",
    "severity", "severity[].type", "severity[].score",
    "affected", "affected[].ranges", "affected[].ranges[].events", "affected[].ranges[].events[].fixed"}
READ = {
    "deps.dev package": {"versions", "versions[].versionKey", "versions[].versionKey.version",       # resolve_version
                         "versions[].isDefault"},
    "deps.dev dependencies": {"nodes", "nodes[].relation", "nodes[].versionKey", "nodes[].versionKey.name",   # closure
                              "nodes[].versionKey.version", "nodes[].errors", "edges", "edges[].fromNode", "edges[].toNode",
                              "error"},
    "OSV querybatch": {"results", "results[].vulns", "results[].vulns[].id", "results[].next_page_token"},   # _query_ids
    "OSV query": {"vulns", "next_page_token"} | {"vulns[]." + k for k in ADVISORY_KEYS},                    # name_malware
    "OSV vulns": ADVISORY_KEYS,                                                                              # advisories
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _recordings(folder: Path) -> list:
    files = sorted(folder.glob("*.json.gz"))
    if not files:
        pytest.skip(f"no recordings in {folder}")
    return [(p.name, json.loads(gzip.decompress(p.read_bytes()))) for p in files]


def _answer_kind(url: str):
    """Which request of DepsDevOsvIntel a recorded URL answers, or None."""
    u = urlsplit(url)
    p = u.path.split("/")                                  # ['', 'v3', 'systems', system, 'packages', name, ...]
    if u.netloc == "api.deps.dev" and p[1:3] == ["v3", "systems"] and p[4:5] == ["packages"]:
        if len(p) == 6:
            return "deps.dev package"
        if len(p) == 8 and p[6] == "versions" and p[7].endswith(":dependencies"):
            return "deps.dev dependencies"
    if u.netloc == "api.osv.dev":
        if u.path in ("/v1/querybatch", "/v1/query"):
            return "OSV " + u.path[len("/v1/"):]
        if len(p) == 4 and p[1:3] == ["v1", "vulns"]:
            return "OSV vulns"
    return None


def _keys(value, at: str = ""):
    """The path of every key in a JSON value: {"a": [{"b": 1}]} has the keys a and a[].b."""
    if isinstance(value, dict):
        for k, v in value.items():
            path = f"{at}.{k}" if at else k
            yield path
            yield from _keys(v, path)
    elif isinstance(value, list):
        for v in value:
            yield from _keys(v, at + "[]")


def test_depsdev_and_osv_answers_keep_only_what_the_guard_reads():
    """README.md says the recordings keep only the fields the guard reads.  Each deps.dev and OSV answer the guard parses
    (status 200) has only the keys in READ.  An advisory keeps `details` only when it has no summary, and then only what
    _osv_to_advisory reads: the first line, up to 160 characters, plus at most the spaces after the cut and one more
    character, so that strip() leaves the cut as the guard read it from the whole text.  The 404 answers are kept as they
    came: the guard raises NotFound without reading them."""
    extra, long_details = {}, []
    for name, rec in _recordings(FX / "depsdev_osv"):
        if rec["status"] != 200:
            continue
        kind = _answer_kind(rec["url"])
        assert kind, f"{name}: {rec['method']} {rec['url']} is not a request DepsDevOsvIntel makes"
        body = json.loads(replay._body(rec))
        for key in set(_keys(body)) - READ[kind]:
            extra.setdefault(f"{kind}: {key}", name)
        for adv in {"OSV vulns": [body], "OSV query": body.get("vulns") or []}.get(kind, []):
            details = adv.get("details")
            if details is None:
                continue
            read = details.strip().split("\n")[0][:160]
            if adv.get("summary") or not details.startswith(read) or len(details[len(read):].lstrip()) > 1:
                long_details.append(f"{name}: {adv.get('id')}: {len(details)} characters of details, more than the guard reads")
    problems = [f"{k}: a key the guard does not read (in {n})" for k, n in sorted(extra.items())] + long_details
    assert not problems, "\n".join(problems)


def test_live_recordings_hold_no_email_address():
    """The recordings are published with the code, so no e-mail address of an author, a reporter or a mailing list may be
    in them (the OSV advisories held five before they were slimmed)."""
    found = {}
    for name, rec in _recordings(FX / "pypi") + _recordings(FX / "depsdev_osv"):
        text = " ".join((rec["url"], json.dumps(rec["headers"]), replay._body(rec).decode("utf-8", "replace")))
        for address in EMAIL.findall(text):
            found.setdefault(address, name)
    assert not found, found


def test_slim_body_leaves_every_committed_recording_as_it_is():
    """SR-2: the committed deps.dev and OSV answers were slimmed by a script outside the repository.  slim_body now does the same, so
    every committed recording (fixtures/live and evaluation/recordings) is already what it would store."""
    import gzip
    from nlip_depsguard import replay
    seen = 0
    for folder in ("fixtures/live/depsdev_osv", "fixtures/live/pypi", "evaluation/recordings/pypi"):
        for path in sorted((Path(__file__).resolve().parent.parent / folder).glob("*.json.gz")):
            rec = json.loads(gzip.decompress(path.read_bytes()))
            body = replay._body(rec)
            assert replay.slim_body(rec["url"], rec["status"], body) == body, path
            seen += 1
    assert seen > 2000, seen


def test_a_new_live_recording_of_deps_dev_and_osv_keeps_only_what_the_guard_reads(monkeypatch, tmp_path):
    """SR-2: live_check.py recorded whole answers (slim was off), and slim_body passed deps.dev and OSV answers through, so a new live
    run would have stored author e-mail addresses and long advisory texts again."""
    import argparse
    import live_check
    from nlip_depsguard import replay
    asked = []
    monkeypatch.setattr(live_check, "recording_hooks", lambda directory, slim=False: asked.append(slim) or {})
    live_check.client(argparse.Namespace(replay=None, out=str(tmp_path)), "depsdev_osv")
    assert asked == [True]
    package = {"versions": [{"versionKey": {"system": "PYPI", "name": "x", "version": "1.0"}, "isDefault": True, "publishedAt": "2020",
                             "links": [{"label": "HOMEPAGE", "url": "https://x.example"}]}]}
    assert json.loads(replay.slim_body("https://api.deps.dev/v3/systems/pypi/packages/x", 200, json.dumps(package).encode())) == {
        "versions": [{"versionKey": {"version": "1.0"}, "isDefault": True}]}
    record = {"id": "GHSA-1", "summary": "a flaw", "details": "long text", "aliases": ["CVE-1"], "modified": "2024",
              "credits": [{"name": "A Person", "contact": ["mailto:a@example.com"]}], "references": [{"url": "https://x"}],
              "affected": [{"package": {"name": "x"}, "versions": ["1.0"], "ranges": [{"type": "ECOSYSTEM",
                                                                                        "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}
    slim = json.loads(replay.slim_body("https://api.osv.dev/v1/vulns/GHSA-1", 200, json.dumps(record).encode()))
    assert slim == {"id": "GHSA-1", "summary": "a flaw", "aliases": ["CVE-1"], "affected": [{"ranges": [{"events": [{"fixed": "1.1"}]}]}]}
    assert "a@example.com" not in json.dumps(slim)
