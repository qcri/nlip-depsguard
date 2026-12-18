# A copy of tests/test_auditlog.py of the nlip-depsguard repository, adapted to the plugin's copy of the code;
# claude-code-plugin/tests/README.md says what was left out and why.
"""
test_auditlog.py - the audit log: what a line holds, what a change to the file does, and what the guard does when it cannot write.

The log is the guard's own record of every decision (auditlog.py).  Nothing here touches the network: the registry is a fake.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest
from nlip_sdk.nlip import NLIP_Factory

from depsguard import auditlog
from depsguard import guard
from depsguard import guard_server
from depsguard.auditlog import AuditError, AuditLog
from depsguard.guard import Guard, InstallRequest, PyPIIntel
from test_live_fixes import make_pypi, run_sync

ROOT = Path(__file__).resolve().parent.parent
KEY = b"k" * 32
NOON = lambda: 1_793_880_000.0          # noqa: E731  2026-11-05T12:00:00Z, so that timestamps are the same every run


def records(path) -> list:
    return [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]


def store(path, recs: list) -> None:
    Path(path).write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in recs))


def seal(rec: dict) -> dict:
    """What someone who rewrites a line and recomputes its hash (but cannot compute the MAC) produces."""
    rec = {k: v for k, v in rec.items() if k not in ("hash",)}
    rec["hash"] = auditlog.digest({k: v for k, v in rec.items() if k != "mac"})
    return rec


def filled(path, n: int = 6, key=None, **kw) -> AuditLog:
    log = AuditLog(path, key=key, clock=NOON, **kw)
    for i in range(n):
        log.write("decision", decision=("block", "allow", "warn")[i % 3], request={"name": f"pkg{i}", "version_resolved": "1.0"},
                  reasons=[f"reason {i}"])
    return log


def problems_of(path, **kw) -> str:
    res = auditlog.verify(path, **kw)
    assert res["ok"] is (not res["problems"])
    return " | ".join(res["problems"])


# ---- a line --------------------------------------------------------------------------------------------------------------

def test_every_line_chains_to_the_one_before_and_the_hash_can_be_recomputed_by_hand(tmp_path):
    path = tmp_path / "audit.jsonl"
    filled(path, 3)
    recs = records(path)
    assert [r["seq"] for r in recs] == [1, 2, 3] and recs[0]["prev"] == auditlog.GENESIS
    assert [r["prev"] for r in recs[1:]] == [r["hash"] for r in recs[:-1]]
    for r in recs:                      # the definition in auditlog.py, written out again here: sorted keys, no spaces, no hash or mac
        body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        assert hashlib.sha256(text.encode("ascii")).hexdigest() == r["hash"]
        assert r["ts"] == "2026-11-05T12:00:00.000Z" and r["v"] == 1 and "mac" not in r
    raw = path.read_bytes()
    assert raw.isascii() and raw.endswith(b"\n") and raw.count(b"\n") == 3, "one ASCII line per record"
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600, "the log is created readable by its owner only"


def test_an_intact_log_verifies_and_says_what_it_holds(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = filled(path, 6)
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 6 and res["last_seq"] == 6 and res["key_checked"] is False
    assert res["decisions"] == {"block": 2, "allow": 2, "warn": 2} and res["events"] == {"decision": 6}
    assert res["first_ts"] == res["last_ts"] == "2026-11-05T12:00:00.000Z"
    h = log.head()
    assert res["head"] == f"{h['seq']}:{h['hash']}" and h["seq"] == 6 and h["hash"] == records(path)[-1]["hash"]
    assert auditlog.head(tmp_path / "nothing-here") is None


def test_an_empty_log_is_intact_and_has_no_head(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("")
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 0 and res["head"] is None and auditlog.head(path) is None


# ---- a change to the file ------------------------------------------------------------------------------------------------

def edited(recs):
    recs[2] = {**recs[2], "decision": "allow"}                       # a block that was allowed afterwards; the hash is left as it was
    return recs


def edited_and_rehashed(recs):
    recs[2] = seal({**recs[2], "decision": "allow"})                 # the line is consistent with itself, the next one no longer chains to it
    return recs


MUTATIONS = {
    "edit":                (edited, "line 3 (seq 3): the line does not match its own hash"),
    "edit and rehash":     (edited_and_rehashed, "line 4 (seq 4): follows seq 3 but does not chain to it"),
    "remove a line":       (lambda r: r[:2] + r[3:], "line 3 (seq 4): follows seq 2 but does not chain to it"),
    "repeat a line":       (lambda r: r[:3] + [r[2]] + r[3:], "line 4 (seq 3): follows seq 3"),
    "swap two lines":      (lambda r: r[:2] + [r[3], r[2]] + r[4:], "line 3 (seq 4): follows seq 2"),
    "remove the first":    (lambda r: r[1:], "line 1 (seq 2): follows seq 0 but does not chain to it"),
    "insert a made-up line": (lambda r: r[:3] + [seal({**r[2], "seq": 4, "prev": r[2]["hash"], "decision": "allow"})] + r[3:],
                              "line 5 (seq 4): follows seq 4"),
}


@pytest.mark.parametrize("how", sorted(MUTATIONS))
def test_editing_removing_inserting_or_reordering_a_line_is_found(tmp_path, how):
    path = tmp_path / "audit.jsonl"
    filled(path, 6)
    change, expected = MUTATIONS[how]
    store(path, change(records(path)))
    found = problems_of(path)
    assert expected in found, found


def test_a_rewrite_of_the_whole_chain_passes_without_a_key_and_fails_with_one(tmp_path):
    """The limit of a bare hash chain, pinned: whoever can write the file can rewrite all of it.  The key is what stops that."""
    path = tmp_path / "audit.jsonl"
    filled(path, 6, key=KEY)
    assert auditlog.verify(path, key=KEY)["ok"] and auditlog.verify(path, key=KEY)["key_checked"]
    recs = records(path)
    out, prev = [], auditlog.GENESIS
    for i, r in enumerate(recs):                                       # change line 3, then recompute every hash and prev after it
        r = {**r, "prev": prev, **({"decision": "allow"} if i == 2 else {})}
        r = seal(r)
        out.append(r)
        prev = r["hash"]
    store(path, out)
    bare = auditlog.verify(path)
    assert bare["ok"], "without the key nothing is wrong with this chain"
    assert any("MAC that was not checked" in n for n in bare["notes"]), "but the verifier says that it did not check the MACs"
    keyed = problems_of(path, key=KEY)
    assert "line 3 (seq 3): the MAC is missing or wrong" in keyed and "line 6 (seq 6): the MAC is missing or wrong" in keyed, keyed
    assert "line 1 " not in keyed and "line 2 " not in keyed
    store(path, [{k: v for k, v in r.items() if k != "mac"} for r in out])      # the same rewrite with the MACs stripped
    assert "the MAC is missing or wrong" in problems_of(path, key=KEY)


def test_lines_written_without_the_key_are_not_accepted_in_a_keyed_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    filled(path, 3, key=KEY)
    AuditLog(path, clock=NOON).write("decision", decision="allow", request={"name": "sneaked-in"})      # a writer that does not have the key
    assert auditlog.verify(path)["ok"], "the chain itself is fine"
    assert "line 4 (seq 4): the MAC is missing or wrong" in problems_of(path, key=KEY)
    assert "wrong" in problems_of(path, key=b"another-key-of-32-bytes-or-more!!")


def test_removed_last_lines_are_found_only_against_a_head_noted_elsewhere(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = filled(path, 6)
    noted = log.head()
    full = records(path)
    store(path, full[:4])                                                # the last two lines are gone; what is left is a valid chain
    assert auditlog.verify(path)["ok"], "a bare chain cannot show that its end was cut off"
    cut = problems_of(path, anchors=[(noted["seq"], noted["hash"])])
    assert "ends at seq 4, before the noted seq 6" in cut, cut
    store(path, full)
    log.write("decision", decision="allow", request={"name": "later"})
    assert auditlog.verify(path, anchors=[(6, noted["hash"])])["ok"], "a log that grew since the head was noted still contains it"
    assert auditlog.verify(path, anchors=[(6, noted["hash"][:10].upper())])["ok"], "an abbreviated hash is enough, in either case"
    assert "the line at seq 6 is not the one that was noted" in problems_of(path, anchors=[(6, "0" * 64)])


def test_the_wrong_format_version_is_reported_not_guessed_at(tmp_path):
    path = tmp_path / "audit.jsonl"
    filled(path, 2)
    recs = records(path)
    recs[1] = seal({**recs[1], "v": 2})
    store(path, recs)
    assert "format version 2" in problems_of(path)


# ---- a crash in the middle of a write ------------------------------------------------------------------------------------

def records_ok(path) -> list:
    """The lines that are records, skipping the ones that are not (an interrupted write)."""
    out = []
    for x in Path(path).read_bytes().splitlines():
        try:
            out.append(json.loads(x))
        except ValueError:
            pass
    return out


def test_an_interrupted_write_is_noted_and_the_log_carries_on(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = filled(path, 3)
    with open(path, "ab") as f:
        f.write(b'{"v":1,"seq":4,"ts":"2026-11-05T12:00:00.000Z","event":"decision","dec')        # the process died here
    assert auditlog.head(path)["seq"] == 3, "the head is the last complete line"
    last = log.write("decision", decision="allow", request={"name": "after-the-crash"})
    assert last["seq"] == 4 and last["prev"] == records_ok(path)[2]["hash"]
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 4, res
    assert any("line 4: an interrupted write" in n for n in res["notes"]), res["notes"]
    with open(path, "ab") as f:
        f.write(b'{"v":1,"seq":5')                                   # and the same at the very end
    res = auditlog.verify(path)
    assert res["ok"] and any("the last line is an interrupted write" in n for n in res["notes"]), res


def test_a_line_destroyed_in_the_middle_is_a_problem_not_an_interrupted_write(tmp_path):
    path = tmp_path / "audit.jsonl"
    filled(path, 6)
    lines = path.read_text().splitlines()
    lines[2] = '{"v":1,"seq":3'
    path.write_text("\n".join(lines) + "\n")
    found = problems_of(path)
    assert "line 3: not a record, and the chain does not continue past it" in found, found


def test_the_writer_finds_the_last_line_in_a_log_longer_than_its_window(tmp_path, monkeypatch):
    monkeypatch.setattr(auditlog, "TAIL_BYTES", 1500)                # the window cuts through the middle of a line at every write
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(30):
        log.write("decision", decision="allow", request={"name": f"p{i}"}, reasons=["r" * 300])
    assert path.stat().st_size > 5 * auditlog.TAIL_BYTES
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 30 and auditlog.head(path)["seq"] == 30, res


def test_a_log_with_nothing_readable_at_its_end_is_reported_by_the_writer(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"x" * (auditlog.TAIL_BYTES + 10) + b"\n")
    with pytest.raises(AuditError, match="damaged"):
        AuditLog(path).write("decision", decision="allow")
    assert path.stat().st_size == auditlog.TAIL_BYTES + 11, "nothing was appended to a log the writer cannot continue"


# ---- several writers ---------------------------------------------------------------------------------------------------

def test_threads_with_their_own_handles_make_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    errors = []

    def work(who):
        try:
            log = AuditLog(path)                                    # a handle of its own: only the file lock keeps them apart
            for i in range(25):
                log.write("decision", decision="allow", request={"name": f"t{who}-{i}"})
        except Exception as e:                                       # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors, errors
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 100 and [r["seq"] for r in records(path)] == list(range(1, 101))


@pytest.mark.skipif(auditlog.fcntl is None, reason="several writing processes need POSIX file locks")
def test_processes_writing_the_same_file_make_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    code = (f"import sys; sys.path.insert(0, {str(ROOT / 'plugin')!r})\nfrom depsguard import auditlog\nlog = auditlog.AuditLog({str(path)!r})\n"
            "for i in range(20):\n    log.write('decision', decision='allow', request={'name': 'p%d' % i})\n")
    procs = [subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}) for _ in range(3)]
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0]
    res = auditlog.verify(path)
    assert res["ok"] and res["records"] == 60 and [r["seq"] for r in records(path)] == list(range(1, 61)), res


# ---- what is kept out of a line ----------------------------------------------------------------------------------------

# Made-up credentials in the shapes the filter knows.  Each is written in two pieces so that the source never holds one whole, which a
# scanner for leaked keys (the one that checks every push to a public repository) would take for a real one.
SECRETS = {
    "https://user:s3cr3tpass@example.org/simple/": "s3cr3tpass",
    "git+https://ghp_" "abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r.git": "ghp_" "abcdefghijklmnopqrstuvwxyz0123456789",
    "https://example.org/simple?token=abc123def456&x=1": "abc123def456",
    "pip install --index-url=https://example.org/s?api_key=Zk3j9QwErTy&v=2 pkg": "Zk3j9QwErTy",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl": "eyJhbGciOiJIUzI1NiJ9",
    "upload with pypi-" "AgEIcHlwaS5vcmcCJGFiY2RlZmdoaWprbG1ub3Bx": "AgEIcHlwaS5vcmcCJGFiY2RlZmdoaWprbG1ub3Bx",
    "key AKIA" "IOSFODNN7EXAMPLE in the command": "AKIA" "IOSFODNN7EXAMPLE",
}


@pytest.mark.parametrize("text", sorted(SECRETS))
def test_credentials_do_not_reach_the_file(tmp_path, text):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).write("decision", decision="block", reasons=[f"cannot vet this install form: {text}"],
                         request={"name": text, "version_requested": None}, context={"via": text})
    on_disk = path.read_text()
    assert SECRETS[text] not in on_disk, on_disk
    assert "***" in on_disk


def test_a_password_written_in_an_install_command_never_reaches_the_file_whatever_the_form(tmp_path):
    secret = "hunter2-SECRET"
    commands = [f"pip install --index-url https://user:{secret}@private.example/simple clean",
                f"pip install --extra-index-url https://user:{secret}@private.example/simple clean",
                f"PIP_INDEX_URL=https://user:{secret}@private.example/simple pip install clean",
                f"pip install git+https://user:{secret}@github.com/org/repo.git",
                f"pip install https://user:{secret}@example.com/pkg-1.0.tar.gz",
                f"pip install clean==1.0 --trusted-host private.example --index-url=https://tok:{secret}@private.example/simple",
                f"pip install 'clean @ https://user:{secret}@example.com/clean-1.0.whl'",
                f"pip install clean --find-links https://u:{secret}@files.example/wheels"]
    path = tmp_path / "audit.jsonl"
    _, verdicts = vet_all([r for c in commands for r in guard.requests_from_text(c)], audit=AuditLog(path))
    assert len(verdicts) >= len(commands) and {v["decision"] for v in verdicts} >= {"allow", "block"}, "the commands were vetted, not skipped"
    assert any(secret in json.dumps(v) for v in verdicts), "the caller gets back what it sent; only the file is filtered"
    assert secret not in path.read_text() and "***" in path.read_text()
    assert auditlog.verify(path)["ok"]


def test_the_filter_leaves_ordinary_text_alone():
    for text in ("a malicious JWE token handling flaw", "basic authentication bypass in the admin view",
                 "https://example.org/simple/requests/", "install requests==2.19.0 from https://pypi.org/simple",
                 "user@example.org wrote this", "see the token bucket in rate limiting (key-value store)"):
        assert auditlog.redact(text) == text, text
    assert auditlog.redact("https://u:p@h.example/x") == "https://***@h.example/x"


def test_what_goes_into_a_line_is_bounded_and_plain(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.write("decision", reasons=["x" * 5000] * 500, nested={"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}}, ratio=0.5, bad=float("nan"),
              unusual=("this", {"set"}), text="café → \U0001f600")
    rec = records(path)[0]
    assert len(rec["reasons"]) == auditlog.MAX_ITEMS and all(len(s) == auditlog.MAX_STRING and s.endswith("...") for s in rec["reasons"])
    assert rec["ratio"] == "0.5" and rec["bad"] is None, "floats are written as text: one spelling for every verifier"
    assert rec["unusual"] == ["this", ["set"]] and rec["text"] == "café → \U0001f600"
    assert path.read_bytes().isascii() and auditlog.verify(path)["ok"]
    with pytest.raises(ValueError, match="reserved"):
        log.write("decision", seq=99)
    with pytest.raises(ValueError, match="reserved"):
        log.write("decision", hash="0" * 64)


def test_an_unwritable_log_raises_and_is_counted(tmp_path):
    log = AuditLog(tmp_path / "no-such-directory" / "audit.jsonl")
    with pytest.raises(AuditError):
        log.write("decision", decision="allow")
    assert (log.written, log.errors) == (0, 1)
    with pytest.raises(ValueError, match="at least 16 bytes"):
        AuditLog(tmp_path / "x", key=b"short")


# ---- the guard writes it ------------------------------------------------------------------------------------------------

REG = {"clean": {"1.0": []}, "badlib": {"1.0": [], "1.1": []}, "app": {"1.0": ["badlib==1.0"]}}
VULNS = {("badlib", "1.0"): [{"id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001"], "details": "a flaw", "fixed_in": ["1.1"]}]}


def fake_pypi():
    base = make_pypi(REG)

    def handler(request: httpx.Request) -> httpx.Response:
        r = base(request)
        parts = request.url.path.strip("/").split("/")
        if r.status_code == 200 and parts[0] == "pypi" and len(parts) == 4 and (parts[1], parts[2]) in VULNS:
            d = json.loads(r.content)
            d["vulnerabilities"] = VULNS[(parts[1], parts[2])]
            return httpx.Response(200, json=d)
        return r

    return handler


def vet_all(reqs, audit=None, policy=None, context=None):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake_pypi())) as c:
            g = Guard(PyPIIntel(c), policy, audit=audit)
            return g, [await g.vet(r, context) for r in reqs]
    return run_sync(go())


REQS = [InstallRequest("pypi", "clean", "1.0"), InstallRequest("pypi", "badlib", "1.0"), InstallRequest("pypi", "app", "1.0"),
        InstallRequest("pypi", "No_Such.Package", "1.0"), InstallRequest("pypi", "-r requirements.txt", unvettable="a requirements file",
                                                                           unvettable_kind="local")]


def test_the_guard_writes_a_start_line_and_one_line_per_decision(tmp_path):
    path = tmp_path / "audit.jsonl"
    g, verdicts = vet_all(REQS + [REQS[0]], audit=AuditLog(path), context={"via": "test"})
    recs = records(path)
    assert [r["event"] for r in recs] == ["start"] + ["decision"] * 6 and auditlog.verify(path)["ok"]
    start = recs[0]
    assert start["intel"] == "pypi-json" and start["policy"] == json.loads(json.dumps(guard.asdict(guard.Policy()))) and start["pid"] == os.getpid()
    assert [r["decision"] for r in recs[1:]] == ["allow", "block", "warn", "block", "warn", "allow"]
    assert [v["decision"] for v in verdicts] == [r["decision"] for r in recs[1:]]
    for v, r in zip(verdicts, recs[1:]):                              # the verdict carries the receipt of its own line
        assert v["audit"] == {"seq": r["seq"], "hash": r["hash"]}
        assert r["context"] == {"via": "test"} and r["intel"] == "pypi-json"
        assert r["request"]["name"] == v["request"]["name"] and r["request"]["purl"] == v["request"]["purl"]
        assert r["reasons"] == v["reasons"][:10] and r["closure_size"] == v["closure_size"]
    clean, bad, app, unknown, form, again = recs[1:]
    assert clean["closure_sha256"] == hashlib.sha256(b"pkg:pypi/clean@1.0").hexdigest() and clean["advisories"] == [] and clean["cache"] == "miss"
    assert bad["advisories"] == ["PYSEC-2099-1"] and bad["advisories_total"] == 1 and bad["request"]["purl"] == "pkg:pypi/badlib@1.0"
    assert app["advisories"] == ["PYSEC-2099-1"] and app["closure_size"] == 2 and app["closure_complete"] is True
    assert app["closure_sha256"] == hashlib.sha256("\n".join(sorted(["pkg:pypi/app@1.0", "pkg:pypi/badlib@1.0"])).encode()).hexdigest()
    assert unknown["reasons"][0].startswith("not found in registry") and unknown["closure_sha256"] is None
    assert form["request"]["purl"] is None and form["decision"] == "warn" and "requirements file" in form["reasons"][0]
    assert again["cache"] == "hit" and again["http_calls"] == 0 and again["seq"] > clean["seq"], "a repeated request is a decision too"
    assert len({r["policy_sha256"] for r in recs[1:]}) == 1 and recs[1]["policy_sha256"] == hashlib.sha256(
        auditlog.canonical(verdicts[0]["policy"]).encode()).hexdigest()
    assert all("audit" not in cached for _, cached in g._cache.values()), "the cache holds verdicts without a receipt"
    assert verdicts[0]["audit"]["seq"] != verdicts[5]["audit"]["seq"], "a cache hit gets a receipt of its own"


def test_the_audit_log_changes_no_decision(tmp_path):
    def comparable(v):
        return {k: x for k, x in v.items() if k not in ("audit", "timing_ms")}
    _, plain = vet_all(REQS)
    _, logged = vet_all(REQS, audit=AuditLog(tmp_path / "audit.jsonl"), context={"via": "test"})
    assert all("audit" not in v for v in plain), "no log, no receipt: the verdicts of every committed result are unchanged"
    assert [comparable(v) for v in plain] == [comparable(v) for v in logged]


def test_an_unwritable_log_that_is_not_required_costs_no_decision(tmp_path):
    gone = tmp_path / "gone"
    gone.mkdir()
    log = AuditLog(gone / "audit.jsonl")                              # the directory exists while the guard starts: the start line is written

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake_pypi())) as c:
            g = Guard(PyPIIntel(c), audit=log)
            first = await g.vet(REQS[0])
            shutil.rmtree(gone)
            return first, [await g.vet(r) for r in REQS[:3]]

    first, after = run_sync(go())
    assert first["audit"]["seq"] == 2
    assert [v["decision"] for v in after] == ["allow", "block", "warn"], "the decisions are the ones they would have been"
    assert all(v["audit"] == {"written": False, "error": "AuditError"} for v in after), "but the caller can see that the line is missing"
    assert str(tmp_path) not in json.dumps(after), "and is not told where the file is"
    assert (log.written, log.errors) == (2, 3)


def test_a_required_log_that_cannot_be_written_stops_everything_but_a_block(tmp_path):
    gone = tmp_path / "gone"
    gone.mkdir()
    log = AuditLog(gone / "audit.jsonl", required=True)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake_pypi())) as c:
            g = Guard(PyPIIntel(c), audit=log)
            first = await g.vet(REQS[0])                              # written: the line after the start line
            shutil.rmtree(gone)
            return first, await g.vet(REQS[0]), await g.vet(REQS[2]), await g.vet(REQS[1])

    first, allowed, warned, blocked = run_sync(go())
    failed = {"written": False, "error": "AuditError"}
    assert first["decision"] == "allow" and first["audit"]["seq"] == 2
    assert allowed["decision"] == "block" and allowed["audit"] == failed
    assert allowed["reasons"] == ["the audit log cannot be written (fail-closed)", *first["reasons"]]
    assert warned["decision"] == "block" and warned["audit"] == failed and len(warned["reasons"]) >= 2
    assert warned["reasons"][0] == "the audit log cannot be written (fail-closed)", "the transitive advisory that made it a warn is still listed"
    assert blocked["decision"] == "block" and blocked["audit"] == failed and "audit log" not in blocked["reasons"][0]
    assert "itself has 1 known advisories" in blocked["reasons"][0], "a block stays the block it was, with its own reason first"
    assert str(tmp_path) not in json.dumps([allowed, warned, blocked]), "the verdict does not say where the file is"


def test_a_required_log_that_cannot_be_written_stops_the_guard_from_starting(tmp_path):
    log = AuditLog(tmp_path / "no-such-directory" / "audit.jsonl", required=True)
    with pytest.raises(AuditError):
        vet_all([], audit=log)
    quiet = AuditLog(tmp_path / "no-such-directory" / "audit.jsonl")
    assert vet_all(REQS[:1], audit=quiet)[1][0]["decision"] == "allow", "without `required`, the guard starts and says so in its own log"


def test_the_cache_is_not_poisoned_by_a_failed_write(tmp_path):
    gone = tmp_path / "gone"
    gone.mkdir()
    log = AuditLog(gone / "audit.jsonl", required=True)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake_pypi())) as c:
            g = Guard(PyPIIntel(c), audit=log)
            shutil.rmtree(gone)
            refused = await g.vet(REQS[0])
            gone.mkdir()
            return refused, await g.vet(REQS[0])

    refused, recovered = run_sync(go())
    assert refused["decision"] == "block" and recovered["decision"] == "allow", "the refusal was for this write, not for the package"
    assert recovered["cache"] == "hit" and recovered["audit"].get("seq") == 1 and auditlog.verify(gone / "audit.jsonl")["ok"]


# ---- settings ------------------------------------------------------------------------------------------------------------

def test_the_environment_settings(tmp_path):
    keyfile = tmp_path / "audit.key"
    keyfile.write_bytes(KEY + b"\n")
    assert auditlog.from_env({}) is None and auditlog.from_env({"NLIP_GUARD_AUDIT": "  "}) is None
    log = auditlog.from_env({"NLIP_GUARD_AUDIT": str(tmp_path / "a.jsonl"), "NLIP_GUARD_AUDIT_KEY_FILE": str(keyfile),
                             "NLIP_GUARD_AUDIT_REQUIRED": "1", "NLIP_GUARD_AUDIT_FSYNC": "yes"})
    assert log.required and log.fsync and log.key == KEY and log.path == tmp_path / "a.jsonl"
    plain = auditlog.from_env({"NLIP_GUARD_AUDIT": str(tmp_path / "b.jsonl")})
    assert not plain.required and not plain.fsync and plain.key is None
    for stray in ({"NLIP_GUARD_AUDIT_REQUIRED": "1"}, {"NLIP_GUARD_AUDIT_KEY_FILE": str(keyfile)}, {"NLIP_GUARD_AUDIT_FSYNC": "true"}):
        with pytest.raises(ValueError, match="NLIP_GUARD_AUDIT .* is not"):
            auditlog.from_env(stray)                                  # a misspelt NLIP_GUARD_AUDIT must not quietly mean "no log"
    (tmp_path / "short.key").write_bytes(b"too short")
    with pytest.raises(ValueError, match="at least 16 bytes"):
        auditlog.from_env({"NLIP_GUARD_AUDIT": str(tmp_path / "c.jsonl"), "NLIP_GUARD_AUDIT_KEY_FILE": str(tmp_path / "short.key")})
    with pytest.raises(OSError):
        auditlog.from_env({"NLIP_GUARD_AUDIT": str(tmp_path / "c.jsonl"), "NLIP_GUARD_AUDIT_KEY_FILE": str(tmp_path / "no.key")})


def test_the_service_starts_with_its_log_and_records_who_asked(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("NLIP_GUARD_AUDIT", str(path))
    real = httpx.AsyncClient
    monkeypatch.setattr(guard_server.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(fake_pypi()), **kw))   # a fake registry

    async def go():
        app = guard_server.GuardApplication("pypi")
        await app.startup()
        try:
            return await guard_server.GuardSession(app).execute(NLIP_Factory.create_text("pip install clean==1.0 && pip install badlib==1.0"))
        finally:
            await app.shutdown()

    rsp = run_sync(go())
    recs = records(path)
    assert [r["event"] for r in recs] == ["start", "decision", "decision"] and auditlog.verify(path)["ok"]
    assert {r["context"]["via"] for r in recs[1:]} == {"nlip"}
    wire = next(s.content for s in rsp.submessages if s.label == "verdict")
    assert [v["audit"]["seq"] for v in wire["verdicts"]] == [2, 3] and wire["verdicts"][1]["decision"] == "block"


def test_the_service_does_not_start_when_a_required_log_cannot_be_written(tmp_path, monkeypatch):
    monkeypatch.setenv("NLIP_GUARD_AUDIT", str(tmp_path / "no-such-directory" / "audit.jsonl"))
    monkeypatch.setenv("NLIP_GUARD_AUDIT_REQUIRED", "1")
    with pytest.raises(AuditError):
        run_sync(guard_server.GuardApplication("pypi").startup())


# ---- the command line ----------------------------------------------------------------------------------------------------

def cli(*args):
    p = subprocess.run([sys.executable, str(ROOT / "plugin" / "depsguard" / "auditlog.py"), *map(str, args)], capture_output=True, text=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    return p.returncode, p.stdout, p.stderr


def test_the_command_line_verifies_shows_and_prints_the_head(tmp_path):
    path, keyfile = tmp_path / "audit.jsonl", tmp_path / "audit.key"
    keyfile.write_bytes(KEY)
    log = filled(path, 4, key=KEY)
    head = log.head()
    code, out, _ = cli("verify", path, "--key-file", keyfile, "--anchor", f"{head['seq']}:{head['hash']}")
    assert code == 0 and "4 records" in out and "MACs checked" in out and out.strip().endswith("intact")
    code, out, _ = cli("verify", path, "--json")
    assert code == 0 and json.loads(out)["ok"] and json.loads(out)["key_checked"] is False
    assert cli("head", path)[1].strip() == f"{head['seq']}:{head['hash']}"
    code, out, _ = cli("show", path, "-n", 2)
    assert code == 0 and len(out.strip().splitlines()) == 2 and "WARN" in out and "BLOCK" in out and "pkg3" in out and "pkg1" not in out
    store(path, MUTATIONS["edit"][0](records(path)))
    code, out, _ = cli("verify", path)
    assert code == 1 and "PROBLEM: line 3 (seq 3)" in out and out.strip().endswith("NOT INTACT")
    code, _, err = cli("verify", tmp_path / "missing.jsonl")
    assert code == 2 and "auditlog:" in err
    code, _, err = cli("verify", path, "--anchor", "garbage")
    assert code == 2 and "--anchor wants SEQ:HASH" in err
