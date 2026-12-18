# A copy of tests/test_limits.py of the nlip-depsguard repository, adapted to the plugin's copy of the code;
# claude-code-plugin/tests/README.md says what was left out and why.
"""
test_limits.py - the guard under hostile input: what it does when a message, a dependency tree or a registry is made as large or
as slow as it can be.

Whoever can send the guard a message can make it parse text, fetch from the registry and write to its log, so each of those is
bounded (access.py bounds the size of the message itself):

  * install requests per message         guard.MAX_REQUESTS        the rest are replaced by one request the policy blocks
  * the length of one install command    guard.MAX_COMMAND_CHARS   the command is not read; the policy blocks it
  * packages in one dependency tree      Intel.MAX_CLOSURE         the tree is cut there and flagged incomplete (warn)
  * time for one decision                Guard.deadline            the answer is "intel backend unavailable" (block)

None of these may turn into an allow, and none may take longer than it says.  Nothing here touches the network.

    python -m pytest -q tests/test_limits.py
"""
import asyncio
import time

import httpx
import pytest
from nlip_sdk.nlip import NLIP_Factory

from depsguard import auditlog
from depsguard import guard
from depsguard.guard import DepsDevOsvIntel, Guard, InstallRequest, PyPIIntel
from test_live_fixes import make_pypi, run_sync


# ---- install requests per message -------------------------------------------------------------------------------------------

def test_requests_beyond_the_cap_are_replaced_by_one_the_policy_blocks():
    reqs = [InstallRequest("pypi", f"p{i}") for i in range(7)]
    assert guard.cap_requests(reqs, 7) is reqs and guard.cap_requests(reqs[:3], 7) == reqs[:3]
    out = guard.cap_requests(reqs, 5)
    assert out[:5] == reqs[:5] and len(out) == 6, "the first five are kept, in order, and the others do not vanish"
    extra = out[5]
    assert extra.unvettable_kind == "remote" and extra.name == "(2 more install requests)"
    assert extra.unvettable == "7 install requests in one message: the first 5 were vetted, the other 2 were not looked at"
    mixed = [InstallRequest("pypi", "a"), InstallRequest("npm", "b"), InstallRequest("cargo", "c")]
    assert guard.cap_requests(mixed, 1)[1].ecosystem == "npm", "named after the first request that was cut off"

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi({}, seen=(seen := [])))) as c:
            return await Guard(PyPIIntel(c)).vet(extra), seen
    verdict, seen = run_sync(go())
    assert verdict["decision"] == "block" and verdict["reasons"] == [f"cannot vet this install form: {extra.unvettable}"] and seen == []


def test_a_message_is_cut_at_the_cap_whatever_form_the_requests_take():
    def message(n):
        msg = NLIP_Factory.create_text("vet these")
        msg.add_json({"requests": [{"ecosystem": "pypi", "name": f"p{i}"} for i in range(n)]}, label="install_request")
        return msg
    assert len(guard.requests_from_message(message(guard.MAX_REQUESTS))) == guard.MAX_REQUESTS, "at the cap: nothing replaced"
    over = guard.requests_from_message(message(guard.MAX_REQUESTS + 1))
    assert len(over) == guard.MAX_REQUESTS + 1 and over[-1].unvettable and not any(r.unvettable for r in over[:-1])
    as_text = NLIP_Factory.create_text("\n".join(f"pip install p{i}" for i in range(guard.MAX_REQUESTS + 1)))
    over = guard.requests_from_message(as_text)
    assert len(over) == guard.MAX_REQUESTS + 1 and over[-1].unvettable and over[-1].name == "(1 more install requests)"
    start = time.perf_counter()                                       # about the most that fits in the largest message the door lets in
    flood = guard.requests_from_message(message(7000))
    assert len(flood) == guard.MAX_REQUESTS + 1 and flood[-1].name == "(6,950 more install requests)" and time.perf_counter() - start < 2


# ---- the length of one install command --------------------------------------------------------------------------------------

def test_an_install_command_with_more_arguments_than_the_cap_is_not_read_and_is_blocked():
    n = guard.MAX_COMMAND_CHARS
    at_the_limit = guard.requests_from_text("pip install " + "a" * n)
    assert len(at_the_limit) == 1 and at_the_limit[0].name == "a" * n and not at_the_limit[0].unvettable
    for text in ("pip install " + "a" * (n + 1), f"subprocess.run(['pip', 'install', '{'a' * (n + 1)}'])", "npm install " + "a" * (n + 1),
                 "pip install " + "a" * 262_000):
        start = time.perf_counter()
        reqs = guard.requests_from_text(text)
        assert time.perf_counter() - start < 2, "linear in the length, whatever the argument holds"
        assert len(reqs) == 1 and reqs[0].unvettable_kind == "remote" and f"more than {n:,} characters" in reqs[0].unvettable, text[:30]
        assert len(reqs[0].name) < 40 and len(reqs[0].unvettable) < 200, "and what is said about it is short"


@pytest.mark.parametrize("text", [
    "pip install " + "'" * 262_000,                                   # an unbalanced quote, as long as it can be
    "pip install " + "a b " * 60_000,                                 # a great many arguments
    "pip install " + "-r " * 80_000,
    "pip" + " -q" * 100_000 + " install x",                           # options without end between the tool and its verb
    "(" * 120_000 + "pip install x",
    "pip install a;" * 15_000,                                        # many commands in a row, the same package
    "\n".join(f"pip install p{i}" for i in range(15_000)),            # many commands in a row, a package each
    "$(" * 100_000 + "pip install x", "pip install " + "\\\n" * 100_000 + "x", "pip install " + "#" * 200_000,
])
def test_text_made_to_make_the_parser_slow_is_read_in_the_time_it_takes_to_read_it(text):
    start = time.perf_counter()
    guard.requests_from_text(text)
    assert time.perf_counter() - start < 3


# ---- packages in one dependency tree ----------------------------------------------------------------------------------------

def fan(n: int) -> dict:
    return {"root": {"1.0": [f"d{i:04d}" for i in range(n)]}, **{f"d{i:04d}": {"1.0": []} for i in range(n)}}


def names_asked(seen: list) -> set:
    return {p.strip("/").split("/")[1] for p in seen if p.startswith(("/simple/", "/pypi/"))}


def capped(cap: int, look_ahead: bool = True) -> type:
    class Capped(PyPIIntel):
        MAX_CLOSURE = cap
        LOOK_AHEAD = look_ahead
    return Capped


async def closure_of(reg: dict, name: str, version: str, intel=PyPIIntel):
    seen: list = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(reg, seen=seen))) as c:
        return await intel(c).closure("pypi", name, version), seen


def test_a_tree_wider_than_the_cap_is_cut_there_flagged_incomplete_and_only_that_many_packages_are_asked_about():
    for look_ahead in (True, False):                                  # starting requests early must not get past the cap either
        cl, seen = run_sync(closure_of(fan(30), "root", "1.0", capped(10, look_ahead)))
        assert [r.name for r in cl.refs] == ["root"] + [f"d{i:04d}" for i in range(9)], look_ahead
        assert cl.incomplete and cl.notes == ["dependency expansion stopped at 10 packages; the closure is truncated"]
        assert names_asked(seen) <= {r.name for r in cl.refs}, "no package outside the closure was fetched"
        assert [(a, b) for a, b in cl.edges] == [(0, i) for i in range(1, 10)]


def test_the_walk_that_starts_requests_early_and_the_one_that_does_not_cut_a_tree_at_the_same_place():
    reg = {"root": {"1.0": ["a", "b", "c", "d"]}, "a": {"1.0": ["e", "f"]}, "b": {"1.0": ["f", "g"]}, "c": {"1.0": ["h"]},
           "d": {"1.0": []}, "e": {"1.0": ["i"]}, "f": {"1.0": []}, "g": {"1.0": ["h"]}, "h": {"1.0": []}, "i": {"1.0": []}}
    for cap in range(2, 11):
        early, _ = run_sync(closure_of(reg, "root", "1.0", capped(cap, True)))
        plain, _ = run_sync(closure_of(reg, "root", "1.0", capped(cap, False)))
        assert (early.refs, early.notes, early.edges, early.incomplete) == (plain.refs, plain.notes, plain.edges, plain.incomplete), cap
        assert len(early.refs) == min(cap, 10) and early.incomplete is (cap < 10)


def test_a_dependency_list_of_a_thousand_names_is_followed_for_five_hundred_of_them_and_no_more():
    reg = fan(1200)
    cl, seen = run_sync(closure_of(reg, "root", "1.0"))
    assert PyPIIntel.MAX_CLOSURE == 500 and len(cl.refs) == 500 and cl.incomplete and "stopped at 500 packages" in cl.notes[0]
    assert len(names_asked(seen)) <= 500, "the registry was asked about no more packages than the closure holds"


def test_a_chain_longer_than_the_walk_will_follow_is_cut_and_flagged():
    reg = {f"p{i}": {"1.0": [f"p{i + 1}"]} for i in range(700)} | {"p700": {"1.0": []}}
    cl, seen = run_sync(closure_of(reg, "p0", "1.0"))
    assert cl.incomplete and "stopped after 400 steps" in cl.notes[-1] and len(cl.refs) < 500
    assert len(names_asked(seen)) <= len(cl.refs) + 1


def test_a_cut_tree_is_a_warn_and_never_an_allow():
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_pypi(fan(30)))) as c:
            return await Guard(capped(10)(c)).vet(InstallRequest("pypi", "root", "1.0"))
    v = run_sync(go())
    assert v["decision"] == "warn" and v["closure_complete"] is False and v["closure_size"] == 10
    assert v["reasons"] == ["closure may be incomplete: dependency expansion stopped at 10 packages; the closure is truncated"]


def test_a_deps_dev_answer_with_too_many_packages_is_cut_and_flagged():
    nodes = [{"versionKey": {"system": "PYPI", "name": f"d{i:04d}", "version": "1.0"}, "relation": "INDIRECT"} for i in range(599)]
    nodes.append({"versionKey": {"system": "PYPI", "name": "root", "version": "1.0"}, "relation": "SELF"})      # the root comes last in the list

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/packages/root/versions/1.0:dependencies"), request.url
        return httpx.Response(200, json={"nodes": nodes, "edges": []})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await DepsDevOsvIntel(c, verify_deps=False).closure("pypi", "root", "1.0")
    cl = run_sync(go())
    assert len(cl.refs) == 500 and cl.refs[0].name == "root", "the root is kept whatever its place in the list"
    assert cl.incomplete and cl.notes[0] == "deps.dev lists 600 packages; only the first 500 are vetted, the closure is truncated"


# ---- time -------------------------------------------------------------------------------------------------------------------

APP = {"app": {"1.0": [f"lib{i}" for i in range(8)]}, **{f"lib{i}": {"1.0": []} for i in range(8)}}


def slow_registry(state: dict, seconds: float = 3.0):
    base = make_pypi(APP)

    async def handler(request: httpx.Request) -> httpx.Response:
        if state["slow"] and "lib" in request.url.path:               # the requests the walk starts early: a registry that has stopped answering
            await asyncio.sleep(seconds)
        return base(request)
    return handler


def test_a_decision_that_runs_out_of_time_is_answered_in_time_as_unavailable_and_leaves_nothing_running():
    state = {"slow": True}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow_registry(state))) as c:
            g = Guard(PyPIIntel(c), deadline=0.3)
            start = time.perf_counter()
            late = await g.vet(InstallRequest("pypi", "app", "1.0"))
            took = time.perf_counter() - start
            state["slow"] = False
            return late, took, await g.vet(InstallRequest("pypi", "app", "1.0")), len(asyncio.all_tasks())
    late, took, recovered, tasks = run_sync(go())
    assert late["decision"] == "block" and late["closure_size"] == 0 and late["cache"] == "miss"
    assert late["reasons"] == ["intel backend unavailable (fail-closed): vetting did not finish within 0.3 s"]
    assert took < 1.5, "the answer comes at the deadline, not when the requests the walk had started have finished (3 s each)"
    assert tasks == 1, "nothing started for the decision is still running"
    assert recovered["decision"] == "allow" and recovered["cache"] == "miss", "an answer that was given up on is not remembered"


def test_a_decision_that_runs_out_of_time_follows_the_policy_for_an_unreachable_registry():
    state = {"slow": True}

    async def go(policy, deadline):
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow_registry(state, 0.4))) as c:
            return await Guard(PyPIIntel(c), policy, deadline=deadline).vet(InstallRequest("pypi", "app", "1.0"))
    open_ = run_sync(go(guard.Policy(fail_closed=False), 0.2))
    assert open_["decision"] == "warn" and open_["reasons"] == ["intel backend unavailable (fail-open): vetting did not finish within 0.2 s"]
    unlimited = run_sync(go(guard.Policy(), None))
    assert unlimited["decision"] == "allow", "no deadline: it waits for the answer"


def test_a_decision_that_ran_out_of_time_is_in_the_audit_log_as_the_block_it_was(tmp_path):
    state = {"slow": True}
    path = tmp_path / "audit.jsonl"

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow_registry(state))) as c:
            return await Guard(PyPIIntel(c), deadline=0.2, audit=auditlog.AuditLog(path)).vet(InstallRequest("pypi", "app", "1.0"))
    v = run_sync(go())
    line = [x for x in path.read_text().splitlines()][-1]
    assert v["audit"]["seq"] == 2 and '"decision":"block"' in line and "did not finish within 0.2 s" in line and auditlog.verify(path)["ok"]


def test_fifty_requests_at_once_never_put_more_than_eight_requests_in_flight():
    reg = {}
    for i in range(50):
        reg[f"top{i}"] = {"1.0": [f"top{i}-dep{j}" for j in range(3)]}
        reg.update({f"top{i}-dep{j}": {"1.0": []} for j in range(3)})
    base, live = make_pypi(reg), {"now": 0, "max": 0, "total": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        live["now"] += 1
        live["total"] += 1
        live["max"] = max(live["max"], live["now"])
        try:
            await asyncio.sleep(0.005)
            return base(request)
        finally:
            live["now"] -= 1

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            g = Guard(PyPIIntel(c))
            return await asyncio.gather(*(g.vet(InstallRequest("pypi", f"top{i}", "1.0")) for i in range(50)))
    verdicts = run_sync(go())
    assert {v["decision"] for v in verdicts} == {"allow"} and live["total"] >= 200, live
    assert live["max"] <= 8, live


# ---- the cache that shares a fetch between callers ---------------------------------------------------------------------------

def no_futures_left(cache: dict) -> bool:
    return not any(isinstance(e, asyncio.Future) for e in cache.values())


def test_many_callers_for_one_key_make_one_fetch_and_all_get_it():
    cache, calls = {}, []

    async def factory():
        calls.append(1)
        await asyncio.sleep(0.05)
        return "answer"

    async def go():
        return await asyncio.gather(*(guard._once(cache, "k", factory) for _ in range(10)))
    assert run_sync(go()) == ["answer"] * 10 and len(calls) == 1 and no_futures_left(cache)


def test_an_answer_is_forgotten_after_its_ttl_and_never_when_it_has_none():
    cache, calls = {}, []

    async def factory():
        calls.append(len(calls))
        return len(calls)

    async def go():
        a = [await guard._once(cache, "k", factory, ttl=0.05), await guard._once(cache, "k", factory, ttl=0.05)]
        await asyncio.sleep(0.1)
        a.append(await guard._once(cache, "k", factory, ttl=0.05))
        b = [await guard._once(cache, "forever", factory), await guard._once(cache, "forever", factory)]
        await asyncio.sleep(0.1)
        return a, b + [await guard._once(cache, "forever", factory)]
    assert run_sync(go()) == ([1, 1, 2], [3, 3, 3])


def test_a_failed_fetch_goes_to_everyone_waiting_for_it_and_is_not_remembered():
    cache, calls = {}, []

    async def broken():
        calls.append("broken")
        await asyncio.sleep(0.03)
        raise ValueError("registry down")

    async def fine():
        calls.append("fine")
        return "ok"

    async def go():
        failed = await asyncio.gather(*(guard._once(cache, "k", broken) for _ in range(3)), return_exceptions=True)
        return failed, await guard._once(cache, "k", fine)
    failed, after = run_sync(go())
    assert [type(f) for f in failed] == [ValueError] * 3 and after == "ok" and calls == ["broken", "fine"] and no_futures_left(cache)


def test_when_the_caller_that_was_fetching_is_cancelled_a_waiter_does_the_fetch_instead():
    cache, calls = {}, []

    async def go():
        started = asyncio.Event()

        async def factory():
            calls.append(len(calls) + 1)
            if len(calls) == 1:                                       # the first fetch never finishes
                started.set()
                await asyncio.sleep(30)
            return f"fetch {len(calls)}"
        owner = asyncio.ensure_future(guard._once(cache, "k", factory))
        await started.wait()
        waiter = asyncio.ensure_future(guard._once(cache, "k", factory))
        await asyncio.sleep(0.02)
        owner.cancel()
        with pytest.raises(asyncio.CancelledError):
            await owner
        return await asyncio.wait_for(waiter, 5)
    assert run_sync(go()) == "fetch 2" and calls == [1, 2] and cache["k"][1] == "fetch 2" and no_futures_left(cache)


def test_a_waiter_that_is_cancelled_does_not_stop_the_fetch_for_the_others():
    cache, calls = {}, []

    async def factory():
        calls.append(1)
        await asyncio.sleep(0.1)
        return "answer"

    async def go():
        first = asyncio.ensure_future(guard._once(cache, "k", factory))
        await asyncio.sleep(0.01)
        quitter = asyncio.ensure_future(guard._once(cache, "k", factory))
        stayer = asyncio.ensure_future(guard._once(cache, "k", factory))
        await asyncio.sleep(0.02)
        quitter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await quitter
        return await first, await stayer
    assert run_sync(go()) == ("answer", "answer") and len(calls) == 1 and no_futures_left(cache)
