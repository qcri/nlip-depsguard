# A copy of tests/test_resolver_ahead.py of the nlip-depsguard repository, adapted to the plugin's copy of the code;
# claude-code-plugin/tests/README.md says what was left out and why.
"""
test_resolver_ahead.py - the dependency walk starts the requests it is about to need early and side by side.

A cold check of a big dependency tree used to take one registry round trip after another (about two per package: the
version list, then the release record).  The walk now starts the requests for the packages it is about to pick as soon
as it has read a release's requirements.  What must not change: the closure (same packages, notes, edges), the set of
requests (only ones the strictly sequential walk makes too), and fail-closed behaviour.  evaluation/run_eval.py --check
finds, for all 5,648 recorded decisions, the same closure size and completeness and the same number of registry requests
(and the same closure in the 2,048 rows that keep it), and evaluation/walk_speed.py --check the same decision, closure,
notes and number of requests both ways for its 284 closures of two or more packages.  These tests check the closure, its
edges and the requests themselves on small registries that contain the awkward cases (version clashes, an exact pin, a
cycle back to the root, extras, two lines for one package, a requirement whose marker is false here), and show that the
requests really do overlap.
"""
import asyncio

import httpx
import pytest

from depsguard.guard import Guard, InstallRequest, IntelError, PyPIIntel
from test_live_fixes import SPHINXLIKE, make_pypi, run_sync

FAN = {
    "app": {"1.0": ["shared>=1,<3", "lib-a", "lib-b", "lib-c", "lib-d", "lib-e==1.0", "lib-f[extra]>=1", "lib-g", "lib-h",
                    "ghost; python_version < '3'", "other>=1; extra == 'dev'"]},
    "lib-a": {"1.0": ["shared>=1"], "2.0": ["shared>=2"]},
    "lib-b": {"1.0": ["shared<2", "util"], "1.1": ["shared>=3"]},         # both lib-b releases clash with the shared that app picks
    "lib-c": {"1.0": ["app"]},                                            # a cycle back to the root
    "lib-d": {"1.0": ["util>=1", "util<2", "lib-e>=0.5"]},                # two lines for one package; a loose line for a pinned one
    "lib-e": {"1.0": ["shared"]},
    "lib-f": {"1.0": ["util"], "2.0": ["util", "tiny; extra == 'extra'"]},
    "lib-g": {"1.0": ["shared>=3"]},                                      # a requirement nothing can satisfy next to app's own
    "lib-h": {"1.0": ["app>=2"]},                                         # asks the root for a version it is not
    "shared": {"1.0": [], "2.0": [], "3.0": []},
    "util": {"1.0": ["tiny"], "2.0": ["tiny"]},
    "tiny": {"1.0": []},
}
CHAIN = {f"p{i}": {"1.0": [f"p{i + 1}"]} for i in range(6)} | {"p6": {"1.0": []}}
REGISTRIES = {"fan": (FAN, "app", "1.0"), "sphinx": (SPHINXLIKE, "sphinxlike", "1.8.0"), "chain": (CHAIN, "p0", "1.0")}


def intel(look_ahead: bool):
    """The backend as shipped for True (starting requests early is the default), a strictly sequential one for False."""
    if look_ahead:
        assert PyPIIntel.LOOK_AHEAD is True
        return PyPIIntel

    class Sequential(PyPIIntel):
        LOOK_AHEAD = False

    return Sequential


async def walk(reg: dict, name: str, version: str, look_ahead: bool, delay: float = 0.0):
    """Closure of one release against a fake registry; returns what it contains, the requests made, and how many were in
    flight at once."""
    seen, live = [], {"now": 0, "max": 0}
    base = make_pypi(reg, seen=seen)

    async def handler(request: httpx.Request) -> httpx.Response:
        live["now"] += 1
        live["max"] = max(live["max"], live["now"])
        try:
            await asyncio.sleep(delay)
            return base(request)
        finally:
            live["now"] -= 1

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        cl = await intel(look_ahead)(c).closure("pypi", name, version)
        assert len(asyncio.all_tasks()) == 1, "the walk left requests running behind it"
    return {"refs": [r.label() for r in cl.refs], "notes": cl.notes, "incomplete": cl.incomplete, "edges": cl.edges}, \
        sorted(seen), live["max"]


@pytest.mark.parametrize("which", sorted(REGISTRIES))
def test_starting_requests_early_changes_neither_the_closure_nor_the_requests(which):
    reg, name, version = REGISTRIES[which]
    early, asked_early, _ = run_sync(walk(reg, name, version, True))
    plain, asked_plain, _ = run_sync(walk(reg, name, version, False))
    assert early == plain, (early, plain)
    assert asked_early == asked_plain, "only requests that the sequential walk makes too may be started early"
    print(f"{which}: same closure ({len(early['refs'])} packages) and the same {len(asked_early)} requests: ok")


def test_the_awkward_cases_come_out_as_they_should():
    got, asked, _ = run_sync(walk(FAN, "app", "1.0", True))
    assert got["refs"][0] == "app==1.0"                                   # the cycle through lib-c never swaps the root
    assert "/simple/ghost/" not in asked and "/pypi/ghost/1.0/json" not in asked, "a requirement whose marker is false"
    assert not any("other" in p for p in asked), "an extra nobody asked for"
    assert "lib-e==1.0" in got["refs"] and "tiny==1.0" in got["refs"]     # the pin, and the package behind an extra
    assert [r for r in got["refs"] if r.startswith("shared==")] == ["shared==2.0"], got["refs"]


def test_the_requests_really_overlap():
    early, _, overlap = run_sync(walk(FAN, "app", "1.0", True, delay=0.02))
    plain, _, one_at_a_time = run_sync(walk(FAN, "app", "1.0", False, delay=0.02))
    assert early == plain
    assert one_at_a_time == 1, one_at_a_time
    assert overlap >= 4, f"expected the root's dependencies to be fetched side by side, saw at most {overlap} at once"


def test_the_walk_is_quicker_with_early_requests():
    import time
    t = time.perf_counter()
    run_sync(walk(FAN, "app", "1.0", True, delay=0.02))
    fast = time.perf_counter() - t
    t = time.perf_counter()
    run_sync(walk(FAN, "app", "1.0", False, delay=0.02))
    slow = time.perf_counter() - t
    assert fast < slow * 0.7, (fast, slow)               # about 2x on this registry; the margin keeps it from flaking


@pytest.mark.parametrize("look_ahead", [True, False])
def test_a_dependency_the_registry_cannot_answer_still_blocks(look_ahead):
    base = make_pypi(FAN)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/simple/lib-c/":
            return httpx.Response(503, json={})
        return base(request)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            with pytest.raises(IntelError):
                await intel(look_ahead)(c).closure("pypi", "app", "1.0")
            assert len(asyncio.all_tasks()) == 1, "a failed walk left requests running behind it"
            v = await Guard(intel(look_ahead)(c)).vet(InstallRequest("pypi", "app", "1.0"))
            assert v["decision"] == "block" and "fail-closed" in v["reasons"][0], v

    run_sync(go())


def test_an_unexpected_error_in_an_early_request_is_not_left_unreported():
    base = make_pypi(FAN)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/simple/util/":
            raise RuntimeError("the transport itself broke")      # not an httpx error: nothing converts it to IntelError
        return base(request)

    problems = []

    async def go():
        asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: problems.append(ctx.get("message")))
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            with pytest.raises(RuntimeError):
                await PyPIIntel(c).closure("pypi", "app", "1.0")
        import gc
        gc.collect()
        await asyncio.sleep(0)

    run_sync(go())
    assert problems == [], problems          # no "Task exception was never retrieved"
