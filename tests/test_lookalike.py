"""
test_lookalike.py - the look-alike rule: a name one slip from a very popular one gets a warning, and never a block.

  * one_apart, PopularNames.near   what counts as a slip, which names are protected, which are never doubted
  * the list on disk               a list that is missing, cut short, reordered or edited stops the service
  * the guard                      the decision, the reason, the finding in the verdict, the policy switch, no extra request
  * the service                    NLIP_GUARD_LOOKALIKE and NLIP_GUARD_POPULAR
  * the evaluation                 evaluation/lookalike_eval.py and lookalike_index.py come out as committed

Nothing here touches the network (the registry is a fake one).

    python -m pytest -q tests/test_lookalike.py
"""
import gzip
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from nlip_depsguard import auditlog
from nlip_depsguard import guard
from nlip_depsguard import guard_server
from nlip_depsguard import lookalike
from nlip_depsguard.guard import Guard, InstallRequest, Policy, PyPIIntel
from nlip_depsguard.lookalike import PopularError, PopularNames, one_apart
from nlip_depsguard.snapshot import Snapshot
from test_access import say, service, verdict_of
from test_auditlog import records
from test_live_fixes import make_pypi, run_sync

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "evaluation"))
import lookalike_eval      # noqa: E402
import lookalike_index     # noqa: E402

SHIPPED = PopularNames.load()


# ---- what counts as one slip --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("a, b, kind", [
    ("reqeusts", "requests", "transposition"),         # two letters side by side swapped
    ("requesta", "requests", "substitution"),          # one letter different
    ("aequests", "requests", "substitution"),          # ... at the start
    ("requets", "requests", "deletion"),               # `a` has one letter fewer than `b`
    ("equests", "requests", "deletion"),               # ... at the start
    ("requestss", "requests", "insertion"),            # `a` has one letter more than `b`
    ("rrequests", "requests", "insertion"),            # ... at the start
    ("requests", "requests", None),                    # the same name is not a slip of itself
    ("sandap", "pandas", None),                        # two letters swapped, but not side by side: two slips
    ("pandaz", "pandas", "substitution"),
    ("xandaz", "pandas", None),                        # two letters different
    ("pand", "pandas", None),                          # two letters fewer
    ("pandasxx", "pandas", None),                      # two letters more
    ("reqeuestsx", "requests", None),
    ("xbcde", "abcd", None),                           # a letter more at the start, and the rest is not the same either
    ("abcd", "xbcde", None),                           # the same, the other way round
    ("xandass", "pandas", None),                       # a letter different at the start, and one more at the end
    ("panxdaz", "pandas", None),                       # one more in the middle, and a different last letter
    ("pandxs", "pandass", None),                       # one fewer, and one different
])
def test_one_apart_says_how_two_names_differ_when_it_is_by_exactly_one_edit(a, b, kind):
    assert one_apart(a, b) == kind


def test_the_five_kinds_are_the_ones_the_guard_and_the_hook_have_words_for():
    from nlip_depsguard import claude_code_hook
    assert set(lookalike.KINDS) == set(guard.LOOKALIKE_KINDS), "guard.py needs a phrase for every kind"
    assert claude_code_hook.KIND_WORDS == guard.LOOKALIKE_KINDS, "the hook cannot import guard.py, so the two tables are kept equal here"
    assert {one_apart("ab", "ac"), one_apart("ab", "abc"), one_apart("abc", "ab"), one_apart("ab", "ba")} == {"substitution", "insertion", "deletion", "transposition"}


# ---- which names are protected, which are never doubted ---------------------------------------------------------------------

SMALL = ["boto3", "requests", "urllib3", "python-dateutil", "djangorestframework", "pandas", "numpy", "pytest"]
SMALL_POP = PopularNames(SMALL)


def test_a_slip_of_a_protected_name_is_found_with_its_rank_and_kind():
    assert SMALL_POP.near("reqeusts") == ("requests", 2, "transposition")
    assert SMALL_POP.near("pandsa") == ("pandas", 6, "transposition")
    assert SMALL_POP.near("pytes") == ("pytest", 8, "deletion")
    assert SMALL_POP.near("urllib33") == ("urllib3", 3, "insertion")
    assert SMALL_POP.near("requestz") == ("requests", 2, "substitution")
    assert SMALL_POP.near("requests-client") is None, "a made-up name that merely sounds right is not a slip of anything"
    assert SMALL_POP.near("something-else-entirely") is None


def test_names_are_compared_after_pep_503_normalisation():
    assert SMALL_POP.near("Reqeusts") == ("requests", 2, "transposition")
    assert SMALL_POP.near("REQEUSTS") == ("requests", 2, "transposition")
    assert SMALL_POP.near("python_dateutl") == ("python-dateutil", 4, "deletion"), "`_` and `.` are `-`"
    assert SMALL_POP.near("python.dateutl") == ("python-dateutil", 4, "deletion")
    assert SMALL_POP.rank("Requests") == 2 and SMALL_POP.rank("no-such") is None


def test_the_places_of_the_hyphens_are_a_slip_of_their_own():
    assert SMALL_POP.near("django-rest-framework") == ("djangorestframework", 5, "separator"), "two hyphens: more than one edit, still one name"
    assert SMALL_POP.near("django-restframework") == ("djangorestframework", 5, "insertion"), "one hyphen more is one edit, and the kind says so"
    assert SMALL_POP.near("pythondateutil") == ("python-dateutil", 4, "deletion"), "one hyphen fewer is one deletion"
    assert SMALL_POP.near("python-date-util") == ("python-dateutil", 4, "insertion")
    assert SMALL_POP.near("py-thon-dateutil") == ("python-dateutil", 4, "insertion")
    assert SMALL_POP.near("pyth-on-date-util") == ("python-dateutil", 4, "separator"), "two hyphens more"
    assert SMALL_POP.near("pythondate-util") == ("python-dateutil", 4, "separator"), "a hyphen moved: five letters differ place by place, the letters are the same"
    assert SMALL_POP.near("pythondate-until") is None, "a hyphen moved and a letter added as well"


def test_extra_hyphens_are_found_even_when_the_name_is_longer_than_any_protected_name():
    longest = max(SHIPPED.names[:1000], key=len)
    assert longest == "opentelemetry-instrumentation-aiohttp-client"
    spread = "open-telemetry-instrumentation-aio-http-client"
    assert len(spread) > len(longest) + 1, "past the length at which a name cannot be one edit from a protected name"
    assert SHIPPED.near(spread) == (longest, SHIPPED.rank(longest), "separator")
    assert SHIPPED.near(spread + "x") is None, "the hyphens alone are not the only difference any more"


def test_a_name_in_the_list_is_never_flagged_whatever_it_looks_like():
    both = PopularNames(["requests", "requestss", "pandas"])
    assert both.near("requestss") is None, "an established project is not a squat of the one it resembles"
    assert both.near("requestsss") == ("requestss", 2, "insertion"), "two slips of `requests`, one of `requestss`, which is protected like any other name of the list"
    assert PopularNames(["requests", "pandas"]).near("requestsss") is None, "two slips of the only name it resembles"
    # "established" is the whole list; "protected" is its first `top` names
    assert both.near("requestss", top=1) is None
    assert both.near("pandsa", top=1) is None, "`pandas` is at rank 3: established, but beyond the protected names"
    assert both.near("pandsa", top=3) == ("pandas", 3, "transposition")


def test_only_the_first_names_of_the_list_are_protected_and_only_long_enough_ones():
    assert SMALL_POP.near("nupmy") is None, "`numpy` has 5 characters: a short name is one slip from too many other names"
    assert SMALL_POP.near("nupmy", min_length=5) == ("numpy", 7, "transposition")
    assert SMALL_POP.near("nupmy", min_length=6) is None
    assert SMALL_POP.near("pytes", top=7) is None, "`pytest` is the 8th name"
    assert SMALL_POP.near("pytes", top=8) == ("pytest", 8, "deletion")
    assert SMALL_POP.near("pytes", top=8, min_length=7) is None, "`pytest` has 6 characters"
    assert SMALL_POP.near("bota3", min_length=5) == ("boto3", 1, "substitution")


def test_when_two_protected_names_are_one_slip_away_the_more_popular_one_is_named():
    pop = PopularNames(["abcdef", "abcdeg", "zzzzzz"])
    assert pop.near("abcdex") == ("abcdef", 1, "substitution")
    assert PopularNames(["abcdeg", "abcdef"]).near("abcdex") == ("abcdeg", 1, "substitution")


def test_a_name_far_longer_than_any_protected_name_is_not_looked_at():
    started = time.perf_counter()
    assert SHIPPED.near("a" * 200_000) is None and SHIPPED.near("-" * 5000) is None
    assert time.perf_counter() - started < 1.0, "the rule must not be a way to make the guard work for a long time"
    longest = max(len(n) for n in SHIPPED.names[:1000])
    assert SHIPPED.near("x" * (longest + 2)) is None


def test_the_answer_depends_on_the_list_and_the_name_only():
    again = PopularNames(list(SMALL))
    probes = ["reqeusts", "pandsa", "pytes", "nupmy", "django-rest-framework", "Python_Dateutl", "unknown", "boto4"]
    assert [SMALL_POP.near(p) for p in probes] == [again.near(p) for p in probes] == [SMALL_POP.near(p) for p in probes]
    assert SMALL_POP.id == again.id and SMALL_POP.id != PopularNames(SMALL[::-1]).id, "the id depends on the names and their order"


# ---- the documented examples, against the shipped list ------------------------------------------------------------------------------

@pytest.mark.parametrize("name, target, rank, kind", [
    ("reqeusts", "requests", 8, "transposition"),
    ("aiohhttp", "aiohttp", 58, "insertion"),
    ("python-dateutl", "python-dateutil", 15, "deletion"),
    ("pandsa", "pandas", 38, "transposition"),
    ("pnadas", "pandas", 38, "transposition"),
    ("xml-to-dict", "xmltodict", 279, "separator"),
    ("py-ms-sql", "pymssql", 550, "separator"),
    ("crytography", "cryptography", 9, "deletion"),
])
def test_the_examples_in_the_documents_are_what_the_shipped_list_says(name, target, rank, kind):
    assert SHIPPED.near(name) == (target, rank, kind)


def test_a_project_the_list_knows_is_not_flagged_even_though_only_its_hyphens_differ_from_a_protected_name():
    assert SHIPPED.rank("django-rest-framework") == 12288 and SHIPPED.rank("djangorestframework") == 678
    assert SHIPPED.near("django-rest-framework") is None, "established: it is in the list"
    held_out = PopularNames(SHIPPED.names[:10000])       # the list as the leave-out measurement sees it: it stops at rank 10,000
    assert held_out.near("django-rest-framework") == ("djangorestframework", 678, "separator"), "one of the 24 false alarms that measurement counts"


def test_the_names_the_documents_call_not_slips_are_not():
    assert SHIPPED.near("requests-client") is None and SHIPPED.near("flask-superjson-utils-pro") is None
    assert SHIPPED.near("nupmy") is None and SHIPPED.near("flsak") is None, "slips of names shorter than 6 characters are not looked at"
    assert SHIPPED.near("requests") is None and SHIPPED.near("Requests") is None


def test_every_popular_name_is_established_and_none_is_flagged():
    flagged = [n for n in SHIPPED.names if SHIPPED.near(n)]
    assert flagged == [], flagged[:5]


# ---- the list on disk ------------------------------------------------------------------------------------------------------------

def doc_of(names, **over):
    d = {"schema": lookalike.SCHEMA, "id": lookalike.list_id(names), "count": len(names), "names": names, "source": "test"}
    d.update(over)
    return d


def stored(tmp_path, doc, name="list.json.gz"):
    path = tmp_path / name
    path.write_bytes(gzip.compress(json.dumps(doc).encode()))
    return path


def test_a_list_that_was_written_is_read_back_and_the_bytes_do_not_depend_on_the_run(tmp_path, monkeypatch):
    doc = doc_of(["requests", "pandas", "python-dateutil"])
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    monkeypatch.setattr(time, "time", lambda: 1_000_000_000.0)
    pa = lookalike.write(doc, a)
    monkeypatch.setattr(time, "time", lambda: 2_000_000_000.0)           # gzip writes the time into its header unless told not to
    pb = lookalike.write(doc, b)
    assert pa.name == lookalike.DATA_FILE and pa.read_bytes() == pb.read_bytes(), "gzip with mtime 0: the same bytes on every run"
    for where in (a, pa):                                 # a directory or the file itself
        pop = PopularNames.load(where)
        assert pop.names == ["requests", "pandas", "python-dateutil"] and pop.id == doc["id"] and pop.info()["count"] == 3
        assert pop.info()["source"] == "test", "what the file says about itself is carried along"


@pytest.mark.parametrize("damage", ["missing", "not gzip", "not json", "a json list", "other schema", "names not a list", "no names",
                                    "a name that is not text", "wrong count", "edited name", "reordered", "a name twice", "not in normal form"])
def test_a_list_that_is_missing_cut_short_reordered_or_edited_stops_the_service(tmp_path, damage):
    names = ["requests", "pandas", "python-dateutil", "numpy"]
    good = doc_of(names)
    if damage == "missing":
        path = tmp_path / "nothing-here"
    elif damage == "not gzip":
        path = tmp_path / "x.gz"
        path.write_bytes(b"this is not a gzip file")
    elif damage == "not json":
        path = tmp_path / "x.gz"
        path.write_bytes(gzip.compress(b"{not json"))
    elif damage == "a json list":
        path = tmp_path / "x.gz"
        path.write_bytes(gzip.compress(b'["requests"]'))
    elif damage == "other schema":
        path = stored(tmp_path, doc_of(names, schema=lookalike.SCHEMA + 1))
    elif damage == "names not a list":
        path = stored(tmp_path, {**good, "names": "requests"})
    elif damage == "no names":
        path = stored(tmp_path, doc_of([]))
    elif damage == "a name that is not text":
        path = stored(tmp_path, {**good, "names": names[:3] + [4]})
    elif damage == "wrong count":
        path = stored(tmp_path, {**good, "count": 5})
    elif damage == "edited name":
        path = stored(tmp_path, {**good, "names": ["requestz"] + names[1:]})             # the id still says what it was
    elif damage == "reordered":
        path = stored(tmp_path, {**good, "names": names[::-1]})
    elif damage == "a name twice":
        path = stored(tmp_path, doc_of(names + ["numpy"]))                               # id and count fit: only the repeat is wrong
    else:
        path = stored(tmp_path, doc_of(["Requests", "pandas"]))                          # id and count fit: only the spelling is wrong
    with pytest.raises(PopularError):
        PopularNames.load(path)


def test_a_cut_short_file_is_refused_too(tmp_path):
    whole = lookalike.write(doc_of(["requests", "pandas", "numpy"] * 1 + [f"name-{i}" for i in range(500)]), tmp_path)
    data = whole.read_bytes()
    short = tmp_path / "short.gz"
    short.write_bytes(data[:len(data) // 2])
    with pytest.raises(PopularError):
        PopularNames.load(short)


def test_the_shipped_list_is_intact_and_is_the_one_the_documents_name():
    assert len(SHIPPED.names) == lookalike.KEEP == 15000 and SHIPPED.id == "511773fcf8af"
    info = SHIPPED.info()
    assert info["commit"] == lookalike.SOURCE["commit"] and info["source"] == lookalike.SOURCE["repo"]
    assert "511773fcf8af" in (ROOT / "docs" / "nlip-interface.md").read_text() and lookalike.SOURCE["commit"] in (ROOT / "snapshot_data" / "ATTRIBUTION.md").read_text()
    assert all(isinstance(n, str) and n == n.lower() and "_" not in n and "." not in n for n in SHIPPED.names)


def test_the_list_is_made_from_the_source_by_name_and_order_only():
    source = {"last_update": "2026-11-01 00:00:00", "rows": [{"project": "Requests", "download_count": 9}, {"project": "requests", "download_count": 8},
                                                             {"project": "Foo_Bar", "download_count": 7}, {"project": "foo.bar", "download_count": 6}, {"project": "x"}]}
    doc = lookalike.build_from(source)
    assert doc["names"] == ["requests", "foo-bar", "x"] and doc["count"] == 3 and doc["id"] == lookalike.list_id(doc["names"])
    assert "download_count" not in json.dumps(doc), "no download counts are kept"
    many = lookalike.build_from({"rows": [{"project": f"p{i}"} for i in range(lookalike.KEEP + 10)]})
    assert many["count"] == lookalike.KEEP and many["names"][-1] == f"p{lookalike.KEEP - 1}"


def run_cli(*args):
    p = subprocess.run([sys.executable, "-I", str(ROOT / "nlip_depsguard" / "lookalike.py"), *args], capture_output=True, text=True, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def test_the_command_line_answers_about_a_name_and_about_the_list():
    code, out, _ = run_cli("query", "reqeusts")
    assert code == 0 and out.strip() == "reqeusts: not in the list; looks like requests (rank 8, transposition)"
    code, out, _ = run_cli("query", "requests")
    assert code == 0 and out.strip() == "requests: in the list at rank 8; looks like no popular project"
    code, out, _ = run_cli("query", "nupmy", "--min-length", "5")
    assert code == 0 and "looks like numpy (rank 21, transposition)" in out
    code, out, _ = run_cli("verify")
    assert code == 0 and out.strip() == "ok: 15000 names, id 511773fcf8af"
    assert json.loads(run_cli("info")[1])["popular_names_id"] == "511773fcf8af"


# ---- the guard ----------------------------------------------------------------------------------------------------------------

REGISTRY = {"reqeusts": {"1.0.0": []}, "pandsa": {"2.0.0": []}, "requests-client": {"1.0.0": []}, "clean-thing": {"1.0.0": []},
            "incomplete": {"1.0.0": None}, "zzz-other-package": {"1.0.0": []}}
REASON = ("the name reqeusts looks like requests, the 8th most downloaded PyPI project (two letters swapped), and is not widely downloaded itself: "
          "check that it is the package you mean")


def vet(name, popular=SHIPPED, policy=None, registry=None, version=None):
    async def go():
        seen = []
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REGISTRY if registry is None else registry, seen=seen))) as c:
            g = Guard(PyPIIntel(c), policy, popular=popular)
            return await g.vet(InstallRequest("pypi", name, version)), seen, g
    return run_sync(go())


def test_a_registered_name_one_slip_from_a_popular_one_is_a_warning_with_the_reason_and_the_finding():
    v, _, _ = vet("reqeusts")
    assert v["decision"] == "warn" and v["reasons"] == [REASON]
    assert v["lookalike"] == {"of": "requests", "rank": 8, "kind": "transposition"} and v["lookalike_data"] == {"popular_names_id": SHIPPED.id}
    assert v["request"]["purl"] == "pkg:pypi/reqeusts@1.0.0"
    v, _, _ = vet("pandsa")
    assert v["decision"] == "warn" and "the 38th most downloaded PyPI project (two letters swapped)" in v["reasons"][0]


def test_the_rule_adds_no_registry_request():
    with_rule, seen_with, _ = vet("reqeusts")
    without, seen_without, _ = vet("reqeusts", popular=None)
    assert with_rule["http_calls"] == without["http_calls"] and seen_with == seen_without and with_rule["closure"] == without["closure"]


def test_the_same_name_gets_the_same_answer_from_the_cache():
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REGISTRY))) as c:
            g = Guard(PyPIIntel(c), popular=SHIPPED)
            return await g.vet(InstallRequest("pypi", "reqeusts")), await g.vet(InstallRequest("pypi", "Reqeusts"))
    first, second = run_sync(go())
    assert first["cache"] == "miss" and second["cache"] == "hit"
    assert first["decision"] == second["decision"] == "warn" and first["lookalike"] == second["lookalike"] and first["reasons"][0].startswith("the name reqeusts")


def test_without_a_list_no_name_is_ever_called_a_look_alike_and_the_verdict_says_the_rule_did_not_run():
    v, _, _ = vet("reqeusts", popular=None)
    assert v["decision"] == "allow" and v["reasons"] == [] and v["lookalike"] is None and v["lookalike_data"] is None


def test_with_the_switch_off_the_decision_is_unchanged_but_the_finding_is_still_reported():
    v, _, _ = vet("reqeusts", policy=Policy(warn_lookalike=False))
    assert v["decision"] == "allow" and v["reasons"] == [] and v["policy"]["warn_lookalike"] is False
    assert v["lookalike"]["of"] == "requests", "a caller can still say 'did you mean ...?'"


def test_a_name_that_is_not_registered_is_still_a_block_for_that_reason_and_carries_the_finding():
    v, _, _ = vet("requestz")
    assert v["decision"] == "block" and len(v["reasons"]) == 1 and v["reasons"][0].startswith("not found in registry")
    assert v["lookalike"] == {"of": "requests", "rank": 8, "kind": "substitution"}
    said = guard.summarize(v)
    assert said.startswith("BLOCK pypi:requestz - not found in registry") and "; did you mean requests? (one letter differs) [" in said
    v, _, _ = vet("completely-unknown-name")
    assert v["decision"] == "block" and v["lookalike"] is None and "did you mean" not in guard.summarize(v)


def test_a_warning_says_what_it_looks_like_in_its_reason_and_not_a_second_time_in_the_text():
    v, _, _ = vet("reqeusts")
    assert guard.summarize(v).count("requests") == 1 and "did you mean" not in guard.summarize(v)


def test_the_rule_never_blocks_whatever_the_policy_blocks_on():
    strict = Policy(block_not_found=True, block_malicious=True, block_root_advisories=True, block_extrapolated=True, fail_closed=True,
                    unvettable_remote="block", unvettable_local="block", block_transitive_severities=("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    v, _, _ = vet("reqeusts", policy=strict)
    assert v["decision"] == "warn"


def test_a_look_alike_with_another_problem_keeps_both_reasons_and_the_stronger_decision():
    v, _, _ = vet("incomplete")                                         # not a slip of anything: closure unknown, a warning of its own
    assert v["decision"] == "warn" and v["lookalike"] is None and v["reasons"][0].startswith("closure may be incomplete")
    both = dict(REGISTRY, **{"reqeusts": {"1.0.0": None}})              # a slip, and its dependencies cannot be read
    v, _, _ = vet("reqeusts", registry=both)
    assert v["decision"] == "warn" and len(v["reasons"]) == 2
    assert v["reasons"][0].startswith("closure may be incomplete") and v["reasons"][1] == REASON


def test_only_pypi_names_are_asked_and_only_installable_forms():
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi({}))) as c:
            g = Guard(PyPIIntel(c), popular=SHIPPED)
            files = guard.requests_from_text("pip install -r reqeusts.txt")[0]
            return (g._lookalike("npm", InstallRequest("npm", "reqeusts")), g._lookalike("cargo", InstallRequest("cargo", "reqeusts")),
                    g._lookalike("pypi", files), files.unvettable, g._lookalike("pypi", InstallRequest("pypi", "reqeusts")))
    npm, cargo, files, why, pypi = run_sync(go())
    assert npm is None and cargo is None, "the list is of PyPI projects"
    assert why and files is None, "an install form the guard cannot read has no name to compare"
    assert pypi == {"of": "requests", "rank": 8, "kind": "transposition"}
    url = InstallRequest("pypi", "reqeusts", unvettable="direct URL requirement: https://example.com/reqeusts.whl", unvettable_kind="remote")
    assert Guard(PyPIIntel(httpx.AsyncClient()), popular=SHIPPED)._lookalike("pypi", url) is None, "whatever the name says, the form is not the registry's"


def test_the_verdict_names_the_list_only_when_the_rule_was_asked():
    v, _, _ = vet("reqeusts")
    assert v["lookalike_data"] == {"popular_names_id": SHIPPED.id}
    v, _, _ = vet("clean-thing")
    assert v["lookalike"] is None and v["lookalike_data"] == {"popular_names_id": SHIPPED.id}, "asked, and the name is not a slip of anything"
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(REGISTRY))) as c:
            g = Guard(PyPIIntel(c), popular=SHIPPED)
            form = guard.requests_from_text("pip install https://example.com/reqeusts-1.0.tar.gz")[0]
            return await g.vet(InstallRequest("npm", "reqeusts")), await g.vet(form), form
    npm, url, form = run_sync(go())
    assert form.unvettable and url["lookalike"] is None and url["lookalike_data"] is None, "a name taken from a URL is not what the registry knows"
    assert npm["lookalike"] is None and npm["lookalike_data"] is None, "the list is of PyPI names"


def test_a_name_in_the_list_is_established_and_not_flagged_even_when_it_is_a_slip_of_a_protected_one():
    pop = PopularNames(["requests", "reqeusts"])
    v, _, _ = vet("reqeusts", popular=pop, policy=Policy(lookalike_top=1))
    assert v["decision"] == "allow" and v["lookalike"] is None and v["lookalike_data"] == {"popular_names_id": pop.id}


def test_the_policy_settings_choose_how_many_names_are_protected_and_how_short_they_may_be():
    reg = {"nupmy": {"1.0.0": []}}
    assert vet("nupmy", registry=reg)[0]["decision"] == "allow", "numpy has 5 characters"
    v, _, _ = vet("nupmy", registry=reg, policy=Policy(lookalike_min_length=5))
    assert v["decision"] == "warn" and "looks like numpy, the 21st most downloaded PyPI project (two letters swapped)" in v["reasons"][0]
    assert vet("reqeusts", policy=Policy(lookalike_top=5))[0]["decision"] == "allow", "requests is the 8th"
    assert vet("reqeusts", policy=Policy(lookalike_top=8))[0]["decision"] == "warn"


@pytest.mark.parametrize("n, text", [(1, "1st"), (2, "2nd"), (3, "3rd"), (4, "4th"), (8, "8th"), (11, "11th"), (12, "12th"), (13, "13th"),
                                     (21, "21st"), (22, "22nd"), (23, "23rd"), (101, "101st"), (111, "111th"), (112, "112th"), (1000, "1000th")])
def test_ordinals(n, text):
    assert guard._ordinal(n) == text


def test_the_reason_names_the_name_the_caller_gave_cut_to_eighty_characters():
    v, _, _ = vet("Reqeusts")
    assert v["reasons"][0].startswith("the name Reqeusts looks like requests"), "as the caller wrote it; the finding is about the normalised name"
    assert v["lookalike"]["of"] == "requests"
    spread = "-".join("opentelemetryinstrumentationaiohttpclient")             # 81 characters: only its hyphens differ from a protected name
    assert len(spread) == 81 and len(spread[:80]) == 80
    v, _, _ = vet(spread, registry={spread: {"1.0.0": []}})
    assert v["decision"] == "warn" and v["lookalike"] == {"of": "opentelemetry-instrumentation-aiohttp-client", "rank": SHIPPED.rank("opentelemetry-instrumentation-aiohttp-client"), "kind": "separator"}
    assert v["reasons"][0].startswith(f"the name {spread[:80]} looks like opentelemetry-instrumentation-aiohttp-client, the ") and spread[:81] not in v["reasons"][0]


def test_the_audit_log_names_the_list_in_its_first_line_when_there_is_one(tmp_path):
    with_list, without = tmp_path / "with.jsonl", tmp_path / "without.jsonl"
    Guard(PyPIIntel(httpx.AsyncClient()), audit=auditlog.AuditLog(with_list), popular=SHIPPED)
    Guard(PyPIIntel(httpx.AsyncClient()), audit=auditlog.AuditLog(without))
    start = records(with_list)[0]
    assert start["event"] == "start" and start["lookalike_data"]["popular_names_id"] == SHIPPED.id and start["lookalike_data"]["count"] == 15000
    assert start["policy"]["warn_lookalike"] is True and "lookalike_data" not in records(without)[0]
    assert auditlog.verify(with_list)["ok"] and auditlog.verify(without)["ok"]


# ---- the service --------------------------------------------------------------------------------------------------------------------

def test_the_service_reads_the_shipped_list_unless_told_otherwise_and_can_be_told_to_leave_the_rule_out():
    assert guard_server.GuardApplication("pypi", {}).popular.id == SHIPPED.id
    assert guard_server.GuardApplication("pypi", {"NLIP_GUARD_LOOKALIKE": "warn"}).popular.id == SHIPPED.id
    for off in ("off", "OFF", "  Off  "):
        assert guard_server.GuardApplication("pypi", {"NLIP_GUARD_LOOKALIKE": off}).popular is None


@pytest.mark.parametrize("value", ["on", "no", "false", "0", "block", "maybe"])
def test_a_setting_that_is_neither_warn_nor_off_stops_the_service(value):
    with pytest.raises(ValueError, match="NLIP_GUARD_LOOKALIKE"):
        guard_server.GuardApplication("pypi", {"NLIP_GUARD_LOOKALIKE": value})
    with pytest.raises(ValueError):
        guard_server.build_app({"NLIP_GUARD_BACKEND": "pypi", "NLIP_GUARD_LOOKALIKE": value})


def test_another_list_can_be_given_as_a_directory_or_a_file_and_a_damaged_one_stops_the_service(tmp_path):
    names = ["requests", "pandas", "reqeusts-demo"]
    path = lookalike.write(doc_of(names), tmp_path)
    for where in (tmp_path, path):
        app = guard_server.GuardApplication("pypi", {"NLIP_GUARD_POPULAR": str(where)})
        assert app.popular.names == names and app.popular.id != SHIPPED.id
    damaged = tmp_path / "damaged"
    damaged.mkdir()
    (damaged / lookalike.DATA_FILE).write_bytes(path.read_bytes()[:-7])
    with pytest.raises(PopularError):
        guard_server.GuardApplication("pypi", {"NLIP_GUARD_POPULAR": str(damaged)})
    with pytest.raises(PopularError):
        guard_server.GuardApplication("pypi", {"NLIP_GUARD_POPULAR": str(tmp_path / "nowhere")})
    with pytest.raises(PopularError):
        guard_server.build_app({"NLIP_GUARD_BACKEND": "pypi", "NLIP_GUARD_POPULAR": str(tmp_path / "nowhere")})
    assert guard_server.GuardApplication("pypi", {"NLIP_GUARD_LOOKALIKE": "off", "NLIP_GUARD_POPULAR": str(tmp_path / "nowhere")}).popular is None, \
        "with the rule off the list is not read"


def test_the_running_service_warns_about_a_slip_and_says_which_list_it_used(monkeypatch):
    registry = make_pypi(REGISTRY)
    with service(monkeypatch, {}, registry=registry) as c:
        v = verdict_of(c.post("/nlip/", json=say("pip install reqeusts")))
        assert v["decision"] == "warn" and v["verdicts"][0]["reasons"] == [REASON]
        assert v["verdicts"][0]["lookalike"]["of"] == "requests" and v["verdicts"][0]["lookalike_data"] == {"popular_names_id": SHIPPED.id}
        clean = verdict_of(c.post("/nlip/", json=say("pip install clean-thing")))
        assert clean["decision"] == "allow" and clean["verdicts"][0]["lookalike"] is None
        missing = verdict_of(c.post("/nlip/", json=say("pip install requestz")))
        assert missing["decision"] == "block" and missing["verdicts"][0]["lookalike"]["of"] == "requests"
    with service(monkeypatch, {"NLIP_GUARD_LOOKALIKE": "off"}, registry=registry) as c:
        v = verdict_of(c.post("/nlip/", json=say("pip install reqeusts")))
        assert v["decision"] == "allow" and v["verdicts"][0]["lookalike"] is None and v["verdicts"][0]["lookalike_data"] is None
        assert v["verdicts"][0]["policy"]["warn_lookalike"] is False


def test_the_service_text_for_a_blocked_slip_says_what_it_may_have_meant(monkeypatch):
    with service(monkeypatch, {}, registry=make_pypi(REGISTRY)) as c:
        text = c.post("/nlip/", json=say("pip install requestz")).json()["content"]
    assert text.startswith("BLOCK pypi:requestz") and "did you mean requests? (one letter differs)" in text


# ---- the evaluation ------------------------------------------------------------------------------------------------------------------

def test_the_committed_look_alike_measurements_come_out_again(capsys):
    assert lookalike_eval.main(["--check"]) == 0, capsys.readouterr().out


def test_the_measurement_run_by_hand_on_a_small_index():
    pop = PopularNames(["requests", "pandas", "python-dateutil"])
    index = {"meta": {"_last-serial": 7}, "projects": [{"name": n} for n in
                                                       ("Requests", "reqeusts", "requestss", "Pandsa", "unrelated_thing", "pandas", "zzzzzz", "python.dateutl")]}
    out = lookalike_index.measure(index, pop, feed={"reqeusts", "zzzzzz"})
    assert out["index_serial"] == 7 and out["projects_in_index"] == 8 and out["in_popular_list"] == 2 and out["asked"] == 6
    assert out["flagged"] == 4 and out["share"] == round(4 / 6, 5) and out["one_in"] == 2           # reqeusts, requestss, pandsa, python-dateutl
    assert out["by_kind"] == {"deletion": 1, "insertion": 1, "transposition": 2}
    assert out["flagged_names_in_malware_feed"] == 1 and out["registered_names_in_malware_feed"] == 2
    assert [x["name"] for x in out["flagged_names"]] == ["pandsa", "python-dateutl", "reqeusts", "requestss"]
    assert out["most_imitated"][0] == ["requests", 2] and out["settings"] == {"protected_names": 1000, "shortest_protected_name": 6}
    assert out["settings_table"][0]["protected"] == 1000 and out["settings_table"][0]["min_length"] == 6 and "_hits" not in out["settings_table"][0]
    empty = lookalike_index.measure({"meta": {"_last-serial": 1}, "projects": []}, pop, set())
    assert empty["asked"] == 0 and empty["flagged"] == 0 and empty["share"] is None and empty["one_in"] is None


def test_the_malware_names_of_the_snapshot_are_the_names_with_a_malware_record():
    snap = Snapshot.load()
    names = snap.malware_names()
    assert names == sorted(set(names)) and names, "sorted, each once"
    assert all(snap.malware_any(n) for n in names[:200]) and snap.malware_any("requests") == [] and "requests" not in names
    assert len(names) == json.loads((ROOT / "evaluation" / "results" / "lookalike.json").read_text())["malware_names"]["names_in_feed"]


def test_the_evaluation_gives_the_look_alike_rule_to_the_guard_routes_only():
    import run_eval
    popular = SHIPPED
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi({}))) as c:
            snap = Snapshot.load()
            return {r: run_eval.make_guard(r, c, snap, {}, popular).popular is popular for r in ("guard", "pypi_adv", "root_only", "oracle")}
    assert run_sync(go()) == {"guard": True, "pypi_adv": False, "root_only": True, "oracle": True}


def test_the_list_of_popular_names_and_the_evaluations_top_list_say_the_same_of_their_source():
    """R10: build_sets.py was corrected to "the calendar month before last_update" (what hugovk/top-pypi-packages counts), and
    lookalike.py, which builds the list the guard reads from the same source, still said "the last 30 days"."""
    import inspect
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "evaluation"))
    import build_sets
    said = lookalike.build_from({"rows": [{"project": "boto3"}], "last_update": "2026-11-01 06:41:05"})["ranked_by"]
    assert said.startswith("downloads in the calendar month before last_update, from the public ClickHouse PyPI dataset")
    assert "downloads in the calendar month before last_update, from the public ClickHouse PyPI dataset" in inspect.getsource(build_sets)
