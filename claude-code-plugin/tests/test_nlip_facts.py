# A copy of tests/test_nlip_facts.py of the nlip-depsguard repository, adapted to the plugin's copy of the code;
# claude-code-plugin/tests/README.md says what was left out and why.
"""
test_nlip_facts.py - what the NLIP packages do where the guard's code and documents rely on it.  No network.

  * nlip_sdk: extract_field_list(..., label=...) also returns parts that have no label, so the clients match labels by hand
    (nlip_clients.json_parts).
  * nlip_server: the service answers on /nlip/ and redirects /nlip there with a 307, and GET /health answers
    {"status": "healthy"}.  Both are asked of the real service (guard_server.build_app, in the snapshot mode that `make serve`
    runs) from a loopback address, because without access tokens the service answers callers on a loopback address only
    (access.py).
  * nlip_server: every HTTP request gets a new session, so the guard keeps its state (the cache) on the application
    (guard_server.GuardApplication).

docs/nlip-interface.md states the first two.  The facts belong to the package versions that constraints.txt pins, and the
first test checks that those are the versions installed.

    python -m pytest -q tests/test_nlip_facts.py
"""
import contextlib
from importlib.metadata import version
from pathlib import Path

import httpx
from nlip_sdk.nlip import NLIP_Factory
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from starlette.testclient import TestClient

from depsguard import guard_server
import hook

ROOT = Path(__file__).resolve().parent.parent
LOCAL = ("127.0.0.1", 50000)                           # a caller on a loopback address
STACK = ("nlip-sdk", "nlip-server", "fastapi", "starlette")   # nlip_server is a FastAPI app; the 307 comes from Starlette's router
REAL_ASYNC_CLIENT = httpx.AsyncClient                  # before a test puts a registry that never answers in its place


def pinned(name: str) -> str:
    """The version constraints.txt pins for a package on this Python (a few pins depend on the Python version)."""
    for raw in (ROOT / "plugin" / "constraints.txt").read_text().splitlines():
        line = raw.split("#")[0].strip()
        if line:
            req = Requirement(line)
            if canonicalize_name(req.name) == canonicalize_name(name) and (req.marker is None or req.marker.evaluate()):
                return next(iter(req.specifier)).version
    raise AssertionError(f"constraints.txt pins no version of {name}")


@contextlib.contextmanager
def service(monkeypatch):
    """The real service as the plugin runs it (its default backend, no access tokens), asked from a loopback address.  Nothing here
    should reach the registry: a request that tries is recorded in `fetched` and answered with an error, never sent."""
    fetched = []

    def no_network(request):
        fetched.append(str(request.url))
        return httpx.Response(599)
    monkeypatch.setattr(guard_server.httpx, "AsyncClient", lambda **kw: REAL_ASYNC_CLIENT(transport=httpx.MockTransport(no_network), **kw))
    with TestClient(guard_server.build_app({}), client=LOCAL) as c:
        yield c, fetched


def hello() -> dict:
    """A message with no install request in it: the guard answers it without looking anything up."""
    return NLIP_Factory.create_text("hello").to_dict()


def verdict_of(r: httpx.Response):
    parts = hook.json_parts(r.json(), "verdict")                # read as nlip_clients.json_part reads it
    return parts[0] if parts else None


def test_these_facts_are_checked_on_the_package_versions_the_project_pins():
    installed = {name: version(name) for name in STACK}
    assert installed == {name: pinned(name) for name in STACK}, (
        "the facts in this file belong to the versions in constraints.txt: install those, or check the facts and the documents again")


def test_nlip_sdk_returns_a_part_without_a_label_for_any_label_asked_for_so_the_clients_match_labels_by_hand():
    alone = NLIP_Factory.create_text("reply")
    alone.add_json({"unlabelled": 1})                                    # a JSON part with no label
    assert alone.extract_field_list("structured", "JSON", "verdict") == [{"unlabelled": 1}], "the SDK returns it as a verdict"
    assert hook.json_parts(alone.to_dict(), "verdict") == [], "the hook does not"

    other = NLIP_Factory.create_text("reply")
    other.add_json({"a": 1}, label="other")
    assert other.extract_field_list("structured", "JSON", "verdict") == [], "a part with another label is not returned"

    both = NLIP_Factory.create_text("reply")                              # why it matters
    both.add_json({"decision": "allow"})
    both.add_json({"decision": "block"}, label="verdict")
    assert both.extract_field_list("structured", "JSON", "verdict")[0] == {"decision": "allow"}, "the SDK's first 'verdict' is the part without a label"
    assert hook.json_parts(both.to_dict(), "verdict") == [{"decision": "block"}]


def test_nlip_server_answers_on_nlip_with_a_slash_and_redirects_nlip_there_with_a_307(monkeypatch):
    with service(monkeypatch) as (c, fetched):
        r = c.post("/nlip", json=hello(), follow_redirects=False)
        assert r.status_code == 307 and httpx.URL(r.headers["location"]).path == "/nlip/", (r.status_code, dict(r.headers))
        direct = c.post("/nlip/", json=hello())
        assert direct.status_code == 200 and verdict_of(direct) is not None
        followed = c.post("/nlip", json=hello())                         # a client that follows it sends the same POST again
        assert [x.status_code for x in followed.history] == [307] and followed.status_code == 200 and verdict_of(followed) is not None
    assert fetched == []


def test_nlip_server_health_check_answers_status_healthy(monkeypatch):
    with service(monkeypatch) as (c, fetched):
        r = c.get("/health")
        assert r.status_code == 200 and r.json() == {"status": "healthy"}
    assert fetched == []


def test_nlip_server_makes_a_new_session_for_every_request_so_the_guard_keeps_its_state_on_the_application(monkeypatch):
    made = []
    make = guard_server.GuardApplication.create_session

    def counted(self):
        made.append(make(self))
        return made[-1]
    monkeypatch.setattr(guard_server.GuardApplication, "create_session", counted)
    with service(monkeypatch) as (c, fetched):
        for _ in range(3):
            assert c.post("/nlip/", json=hello()).status_code == 200
    assert len(made) == 3 and len({id(s) for s in made}) == 3, "a new session for each of the 3 requests"
    assert len({id(s.app.guard) for s in made}) == 1, "and one guard, with its cache, for all of them: the application's"
    assert fetched == []
