"""
test_evaluation.py - the evaluation can be reproduced, and its checks cannot pass by accident.

  * replaying the recorded registry answers gives exactly the decisions in evaluation/results/cases.jsonl.gz
    (timings are the only thing allowed to differ)
  * the comparison itself notices a changed decision, a changed closure and a row it has never seen
  * every case of every set has a decision on every route it is meant for, and the committed summary, install-command
    table and outage results are what the code produces now (nothing stale)
  * registry outage: with the guard fail-closed no decision gets weaker and none changes without saying the registry was
    unavailable; with that one switch off decisions do get weaker, so the test is able to fail
  * the recordings are slimmed (replay.slim_body) without losing anything the guard reads
"""
import asyncio
import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
RESULTS = EVAL / "results"
sys.path.insert(0, str(EVAL))

import analyze          # noqa: E402
import install_forms    # noqa: E402
import outage           # noqa: E402
import run_eval         # noqa: E402
from nlip_depsguard import replay           # noqa: E402
from nlip_depsguard.guard import Policy                        # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot      # noqa: E402


def committed() -> list:
    if not (RESULTS / "cases.jsonl.gz").exists():
        pytest.skip("evaluation/results is missing: python evaluation/run_eval.py")
    return run_eval.load_committed()


# ---- reproduction ----------------------------------------------------------------------------------------------------

def test_replay_reproduces_every_committed_decision(capsys):
    committed()
    args = SimpleNamespace(record=False, check=True, budget=0, workers=1, sets=None, limit=0)
    rc = asyncio.run(run_eval.main(args))
    out = capsys.readouterr().out
    assert rc == 0 and " 0 differ" in out, out


def test_the_comparison_notices_what_it_should():
    rows = committed()[:40]
    assert run_eval.differences(rows, rows) == []
    slower = copy.deepcopy(rows)
    slower[0]["ms"] += 500.0                               # timings differ between machines and must not count
    assert run_eval.differences(slower, rows) == []
    flipped = copy.deepcopy(rows)
    flipped[7]["decision"] = "allow" if flipped[7]["decision"] != "allow" else "block"
    d = run_eval.differences(flipped, rows)
    assert [x["key"] for x in d] == [(rows[7]["set"], rows[7]["id"], rows[7]["route"])] and "decision" in d[0]["problem"], d
    other = copy.deepcopy(rows)
    victim = next(r for r in other if r.get("closure"))
    victim["closure"] = victim["closure"][:-1] + ["zzz==9"]
    assert len(run_eval.differences(other, rows)) == 1
    stranger = copy.deepcopy(rows) + [{"set": "made_up", "id": "made:not-in-the-set", "route": "guard", "decision": "allow"}]
    assert [x["problem"] for x in run_eval.differences(stranger, rows)] == ["not in the committed results"]


def test_every_reason_the_guard_gives_has_a_kind_in_the_results():
    """A row's "kinds" say why it got its decision.  The guard's newest reason, for a name on the registry with no release that
    installs on the guard's Python, had none: a row with it would have said nothing about why it was blocked."""
    reasons = {"no-release": "no release to vet (fail-closed): the name is on the registry, but no release of x installs on Python 3.12",
               "not-found": "not found in registry (possibly hallucinated, removed or mistyped): x",
               "unvettable": "cannot vet this install form: extras that are not a name or a list of names: 7",
               "unsupported": "ecosystem 'npm' is not supported by backend snapshot+pypi-json",
               "incomplete": "closure may be incomplete: deps.dev resolves the dependencies of x 1.0 to final releases, so pre-releases "
                             "that the installer may pick for them were not vetted"}
    for kind, reason in reasons.items():
        assert run_eval.kinds([reason]) == [kind], (kind, reason)


def test_every_case_has_a_decision_on_every_route_it_is_meant_for():
    rows = committed()
    have: dict = {}
    for r in rows:
        have.setdefault((r["set"], r["route"]), set()).add(r["id"])
    oracle = json.loads((EVAL / "sets" / "oracle_uv.json").read_text())["cases"]
    for set_name, file, routes, _registry in run_eval.PLAN:
        data = json.loads((EVAL / "sets" / f"{file}.json").read_text())
        ids = [c["id"] for c in data["cases"]]
        assert len(ids) == len(set(ids)) == data["count"], f"{file}: duplicate ids or a wrong count"
        for route in routes:
            want = {i for i in ids if oracle.get(i, {}).get("status") == "ok"} if route == "oracle" else set(ids)
            assert have.get((set_name, route), set()) == want, (set_name, route)


# ---- nothing committed is stale ---------------------------------------------------------------------------------------

def test_committed_summary_is_current():
    a = analyze.analyze(committed())
    saved = json.loads((RESULTS / "summary.json").read_text())
    assert json.loads(json.dumps(a, sort_keys=True)) == saved, "results/summary.json is stale: python evaluation/analyze.py"
    assert analyze.render(a) == (RESULTS / "summary.md").read_text(), "results/summary.md is stale: python evaluation/analyze.py"


def test_committed_install_forms_are_current():
    committed()
    saved = json.loads((RESULTS / "install_forms.json").read_text())
    assert json.loads(json.dumps(install_forms.score(), sort_keys=True)) == saved, \
        "results/install_forms.json is stale: python evaluation/install_forms.py"


def test_wilson_interval_matches_known_values():
    lo, hi = analyze.wilson(50, 100)
    assert abs(lo - 0.4038) < 1e-3 and abs(hi - 0.5962) < 1e-3
    lo, hi = analyze.wilson(0, 300)
    assert abs(lo) < 1e-9 and abs(hi - 3.8416 / 303.8416) < 1e-4
    lo, hi = analyze.wilson(300, 300)
    assert abs(hi - 1.0) < 1e-9 and abs(lo - (1 - 3.8416 / 303.8416)) < 1e-4
    assert analyze.wilson(0, 0) == (0.0, 0.0)


# ---- outage -----------------------------------------------------------------------------------------------------------

def _subset(step: int = 14) -> list:
    cases = []
    for s in outage.SETS:
        cases += [(s, c) for c in json.loads((EVAL / "sets" / f"{s}.json").read_text())["cases"]]
    return cases[::step]


def test_dropped_requests_are_the_same_every_run():
    reqs = [httpx.Request("GET", f"https://pypi.org/pypi/p{i}/1.0/json") for i in range(400)]
    inner = httpx.MockTransport(lambda r: httpx.Response(200, json={}))

    async def pattern(rate, seed):
        t, out = outage.FlakyTransport(inner, rate, seed), []
        for r in reqs:
            try:
                await t.handle_async_request(r)
                out.append(0)
            except httpx.ConnectError:
                out.append(1)
        return out

    a = asyncio.run(pattern(0.2, 1))
    assert a == asyncio.run(pattern(0.2, 1)), "the same requests must be dropped on every run"
    assert 0.12 < sum(a) / len(a) < 0.28
    assert asyncio.run(pattern(0.2, 2)) != a, "another seed drops other requests"
    assert sum(asyncio.run(pattern(0.0, 1))) == 0 and sum(asyncio.run(pattern(1.0, 1))) == len(reqs)


def test_outage_never_weakens_a_decision_when_fail_closed():
    committed()
    snap, base, cases = Snapshot.load(DEFAULT_DIR), outage.baseline(), _subset()
    for rate in (0.2, 1.0):
        s = asyncio.run(outage.run(rate, Policy(), cases, base, snap))
        assert s["more_permissive"] == 0 and s["other_stronger"] == 0 and s["other_weaker"] == 0, s
        assert s["allowed_while_unavailable"] == 0 and s["feed_blocked"] == s["feed_cases"], s
        assert s["unchanged"] + s["unavailable"] == s["cases"], s
    assert s["unavailable"] > 0, "a total outage must be reported as one"
    off = asyncio.run(outage.run(1.0, Policy(fail_closed=False), cases, base, snap))
    assert off["more_permissive"] > 0, "with fail-closed off blocks must turn into warnings, or this test proves nothing"


def test_committed_outage_results_are_current():
    committed()
    saved = json.loads((outage.HERE / "results" / "outage.json").read_text())
    snap, base = Snapshot.load(DEFAULT_DIR), outage.baseline()
    cases = [(s, c) for s in outage.SETS for c in json.loads((EVAL / "sets" / f"{s}.json").read_text())["cases"]]
    for label, policy, rate in (("fail-closed", Policy(), 0.05), ("fail-open", Policy(fail_closed=False), 0.2)):
        now = asyncio.run(outage.run(rate, policy, cases, base, snap))
        now.update(policy=label, drop_rate=rate)
        was = next(r for r in saved["runs"] if r["policy"] == label and r["drop_rate"] == rate)
        assert json.loads(json.dumps(now, sort_keys=True)) == was, f"results/outage.json is stale: python evaluation/outage.py ({label}, {rate})"


# ---- slim recordings --------------------------------------------------------------------------------------------------

RELEASE = {"info": {"name": "x", "version": "1.0", "requires_dist": ["a>=1"], "requires_python": ">=3.8", "yanked": False,
                    "description": "long " * 2000, "classifiers": ["c"] * 60, "project_urls": {"Home": "https://example.org"}},
           "urls": [{"packagetype": "bdist_wheel", "filename": "x-1.0-py3-none-any.whl", "python_version": "py3",
                     "url": "https://files.pythonhosted.org/packages/x/x-1.0-py3-none-any.whl", "size": 12345,
                     "digests": {"sha256": "ff" * 32}, "upload_time_iso_8601": "2020-01-01T00:00:00.000000Z", "yanked": False}],
           "vulnerabilities": [{"id": "PYSEC-1", "aliases": ["CVE-1"], "summary": "s", "fixed_in": ["1.1"]},
                               {"id": "GHSA-2", "aliases": [], "summary": "", "fixed_in": [],
                                "details": "  First line of the details.\nSecond line, with jane@example.org and `@app.route(\"/\")`.\n" + "x" * 500}],
           "last_serial": 7}


def test_slim_body_keeps_what_the_guard_reads():
    url = "https://pypi.org/pypi/x/1.0/json"
    raw = json.dumps(RELEASE).encode()
    slim = replay.slim_body(url, 200, raw)
    out = json.loads(slim)
    assert len(slim) < len(raw) / 10
    assert out["info"] == {"name": "x", "version": "1.0", "requires_dist": ["a>=1"], "requires_python": ">=3.8", "yanked": False}
    assert out["urls"] == [{"packagetype": "bdist_wheel", "filename": "x-1.0-py3-none-any.whl", "python_version": "py3",
                            "url": "https://files.pythonhosted.org/packages/x/x-1.0-py3-none-any.whl",
                            "upload_time_iso_8601": "2020-01-01T00:00:00.000000Z", "yanked": False}]
    assert out["vulnerabilities"][0] == RELEASE["vulnerabilities"][0]
    assert out["vulnerabilities"][1] == {**RELEASE["vulnerabilities"][1], "details": "First line of the details."}, \
        "only the first line of the details is kept: it is all the guard reads, and the rest can carry names and emails"
    assert replay.slim_body(url, 200, slim) == slim, "slimming twice changes nothing"
    nulls = json.loads(replay.slim_body(url, 200, json.dumps({"info": {"name": "y", "requires_dist": None}, "urls": []}).encode()))
    assert nulls["info"]["requires_dist"] is None and nulls["vulnerabilities"] == [], "null requires_dist must stay null (it means 'ask the wheel')"
    meta = (b"Metadata-Version: 2.1\nName: x\nVersion: 1.0\nSummary: a summary\nAuthor: Jane Doe\nAuthor-email: Jane <jane@example.org>\n"
            b"Requires-Python: >=3.8\nRequires-Dist: a\nRequires-Dist: b>=1; python_version < '3.9' and\n  extra == 'test'\nProvides-Extra: test\n"
            b"Classifier: License :: OSI Approved\n\nA very long description by jane@example.org.\n")
    kept = (b"Metadata-Version: 2.1\nName: x\nVersion: 1.0\nRequires-Python: >=3.8\nRequires-Dist: a\n"
            b"Requires-Dist: b>=1; python_version < '3.9' and\n  extra == 'test'\nProvides-Extra: test\n\n")
    murl = "https://files.pythonhosted.org/packages/x/x-1.0-py3-none-any.whl.metadata"
    assert replay.slim_body(murl, 200, meta) == kept, "dependency headers stay (folded lines too); authors, summary and body go"
    assert replay.slim_body(murl, 200, kept) == kept and replay.slim_body(murl, 200, meta.replace(b"\n", b"\r\n")) == kept
    simple = {"meta": {"api-version": "1.1"}, "name": "x", "versions": ["1.0"], "files": [{"filename": "x-1.0.whl", "hashes": {"sha256": "ff"}}]}
    assert json.loads(replay.slim_body("https://pypi.org/simple/x/", 200, json.dumps(simple).encode())) == \
        {"meta": {"api-version": "1.1"}, "name": "x", "versions": ["1.0"]}
    listing = json.loads(replay.slim_body("https://pypi.org/pypi/x/json", 200, json.dumps({"info": {"name": "x", "version": "2", "summary": "s"}, "releases": {"1.0": [{"a": 1}], "2": []}}).encode()))
    assert listing == {"info": {"name": "x", "version": "2"}, "releases": {"1.0": [], "2": []}}


def test_slim_body_leaves_everything_else_alone():
    raw = json.dumps(RELEASE).encode()
    for url, status in (("https://api.osv.dev/v1/vulns", 200), ("https://api.deps.dev/v3/query", 200),      # not asked by the guard
                        ("https://api.osv.dev/v1/querybatch", 404), ("https://pypi.org/pypi/x/1.0/json", 404),
                        ("https://pypi.org/pypi/x/1.0/json", 503), ("https://example.org/pypi/x/1.0/json", 200)):
        assert replay.slim_body(url, status, raw) == raw, (url, status)
    for url in ("https://pypi.org/pypi/x/1.0/json", "https://pypi.org/simple/x/", "https://files.pythonhosted.org/p/x.whl.metadata"):
        assert replay.slim_body(url, 200, b"\xff\xfe not what was expected") == b"\xff\xfe not what was expected", url


def test_slimming_does_not_change_what_the_guard_makes_of_a_release():
    """The same release served in full and slimmed gives the same dependency list, advisories and summaries."""
    from nlip_depsguard import guard

    full = json.loads(json.dumps(RELEASE))
    full["info"]["requires_dist"] = None                                     # the guard falls back to the wheel's .metadata
    meta_full = ("Metadata-Version: 2.1\nName: x\nAuthor-email: Jane <jane@example.org>\nRequires-Python: >=3.8\n"
                 "Requires-Dist: a>=1\n\nlong description\n")

    def serve(slim: bool):
        def handler(request: httpx.Request) -> httpx.Response:
            raw = json.dumps(full).encode() if request.url.host == "pypi.org" else meta_full.encode()
            return httpx.Response(200, content=replay.slim_body(str(request.url), 200, raw) if slim else raw)
        return handler

    async def release(slim: bool):
        async with httpx.AsyncClient(transport=httpx.MockTransport(serve(slim))) as c:
            return await guard.PyPIIntel(c).release("x", "1.0")

    whole, slimmed = asyncio.run(release(False)), asyncio.run(release(True))
    assert whole == slimmed, (whole, slimmed)
    assert whole["requires_dist"] == ["a>=1"] and whole["deps_source"] == "wheel-metadata" and len(whole["advisories"]) == 2
    assert sorted(a.summary for a in whole["advisories"]) == ["First line of the details.", "s"]


def test_the_top_list_header_says_what_its_source_counts(monkeypatch):
    """At the pinned commit, hugovk/top-pypi-packages counts the downloads of one calendar month, the month before its update,
    in the public ClickHouse PyPI dataset (its clickhouse.py: `WHERE month = '{last_month}'` and "source": "ClickHouse";
    read on GitHub on 11 Nov 2026).  build_sets.py writes that into the header of sets/top_pypi.json.  Here the download and
    the write are both replaced, so nothing is fetched and nothing is written."""
    import contextlib

    import build_sets
    source = {"last_update": "2026-11-01 06:41:05", "source": "ClickHouse", "total_rows": 3,
              "rows": [{"download_count": 3, "project": "boto3"}, {"download_count": 2, "project": "urllib3"},
                       {"download_count": 1, "project": "botocore"}]}
    written = {}
    monkeypatch.setattr(build_sets, "client", contextlib.nullcontext)
    monkeypatch.setattr(build_sets, "fetch", lambda c, url, headers=None: (200, source))
    monkeypatch.setattr(build_sets, "write", lambda path, obj: written.setdefault(path.name, obj))
    build_sets.cmd_top(None)
    head = written["top_pypi.json"]
    assert head["commit"] == build_sets.TOP_COMMIT and head["last_update"] == source["last_update"] and head["rows"] == source["rows"]
    assert "calendar month" in head["what"] and "ClickHouse" in head["what"] and "BigQuery" not in head["what"], head["what"]
