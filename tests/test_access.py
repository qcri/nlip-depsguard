"""
test_access.py - who may ask the guard, and how much: access tokens, local callers only without them, the limit on the size of a
message, TLS with a real certificate, and the clients that carry a token and trust a certificate authority.  Also how the service
is set up: which advisories it decides from (NLIP_GUARD_BACKEND, the pinned snapshot unless told otherwise), and the record of
decisions that `make serve` keeps.

The guard is a security control, so it is also something to attack (access.py).  Nothing here touches the network except the
loopback interface: the registry is a fake, and the certificates are made here, with the openssl command, for the test.

    python -m pytest -q tests/test_access.py
"""
import asyncio
import contextlib
import gzip
import hashlib
import json
import logging
import os
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from pydantic import BaseModel
from starlette.testclient import TestClient

from nlip_depsguard import access
from nlip_depsguard import agents
from nlip_depsguard import auditlog
from nlip_depsguard import guard
from nlip_depsguard import guard_server
from nlip_depsguard import nlip_clients
from nlip_depsguard import snapshot
from nlip_depsguard.nlip_clients import NLIPClient, json_part
from test_auditlog import fake_pypi, records
from test_live_fixes import make_pypi, run_sync

A, B, C = "alice-token-0123456789abcdef", "bob-token-fedcba9876543210", "an-unnamed-token-0123456789"
REAL_ASYNC_CLIENT = httpx.AsyncClient                  # before any test puts a fake registry in its place
OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="needs the openssl command, to make a certificate")


# ---- helpers -----------------------------------------------------------------------------------------------------------------

def echo_app(**cfg) -> FastAPI:
    """A small service behind the door.  It remembers who reached it, so that a test can say who did not."""
    api = FastAPI()
    api.state.reached = []

    class Note(BaseModel):
        text: str = ""

    @api.post("/echo")
    async def echo(note: Note):
        api.state.reached.append(access.caller())
        return {"n": len(note.text), "caller": access.caller()}

    @api.get("/health/live")
    async def live():
        return {"ok": True}

    @api.get("/healthcheck")
    async def healthcheck():
        return {"not": "a health check"}

    api.add_middleware(access.AccessMiddleware, **cfg)
    return api


def call(api, method, path, peer=("127.0.0.1", 50000), **kw) -> httpx.Response:
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api, client=peer), base_url="http://guard") as c:
            return await c.request(method, path, **kw)
    return run_sync(go())


def asgi(app, *, kind="http", method="POST", path="/echo", headers=(), peer=("127.0.0.1", 50000), chunks=(b"{}",)):
    """One request, spoken in ASGI by hand, so that the body can arrive in pieces that do not say how long they are.
    Returns (what the app sent, the sizes of the pieces that were handed to it)."""
    sent, handed, left = [], [], list(chunks)

    async def receive():
        if not left:
            return {"type": "http.disconnect"}
        piece = left.pop(0)
        handed.append(len(piece))
        return {"type": "http.request", "body": piece, "more_body": bool(left)}

    async def send(message):
        sent.append(message)

    scope = {"type": kind, "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": path,
             "raw_path": path.encode(), "query_string": b"", "root_path": "", "server": ("guard", 80), "client": peer,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}
    run_sync(app(scope, receive, send))
    return sent, handed


def status_of(sent) -> int:
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


def bearer(token) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ---- the tokens -------------------------------------------------------------------------------------------------------------

def test_a_token_file_has_one_token_per_line_with_or_without_a_name():
    t = access.Tokens.parse(f"# who may ask\n\nclaude-code {A}\n   ci.runner@build-1   {B}  \n{C}\n")
    assert t.names == ["claude-code", "ci.runner@build-1", "token-" + hashlib.sha256(C.encode()).hexdigest()[:8]]
    assert (t.check(A), t.check(B), t.check(C)) == tuple(t.names)
    for nope in ("", " ", A + "x", A[:-1], A.upper(), "claude-code", f"claude-code {A}", B[::-1]):
        assert t.check(nope) is None, nope


@pytest.mark.parametrize("text, message", [
    ("", "no tokens"),
    ("# nothing but a comment\n\n   \n", "no tokens"),
    ("hunter2hunter2\n", "line 1: a token is at least 16 printable characters"),
    (f"{A}\nshort-token\n", "line 2: a token is at least 16"),
    (f"alice {A}\nbob {A}\n", "line 2: token 'bob': a name or a token is listed twice"),
    (f"alice {A}\nalice {B}\n", "line 2: token 'alice': a name or a token is listed twice"),
    (f"a b c\n", "line 1: expected 'name token' or 'token'"),
    (f"bad/name {A}\n", "line 1: token name 'bad/name'"),
    (f"{'n' * 65} {A}\n", "at most 64 characters"),
    ("alice tokén-with-an-accent-0123456789\n", "line 1: a token is at least 16 printable characters"),
])
def test_a_token_file_that_cannot_work_is_an_error_that_says_where_and_never_shows_a_token(text, message):
    with pytest.raises(ValueError) as e:
        access.Tokens.parse(text, "tokens.txt")
    assert str(e.value).startswith("tokens.txt") and message in str(e.value)
    for secret in (A, B, "hunter2", "short-token", "accent"):
        assert secret not in str(e.value), "an error message is not the place for a token"


def test_every_token_is_compared_whatever_the_outcome(monkeypatch):
    t = access.Tokens([("a", A), ("b", B), ("c", C)])
    calls, real = [], access.hmac.compare_digest
    monkeypatch.setattr(access.hmac, "compare_digest", lambda x, y: calls.append(1) or real(x, y))
    assert t.check(A) == "a" and len(calls) == 3, "found at the first: the others are still compared"
    calls.clear()
    assert t.check("nobody") is None and len(calls) == 3
    calls.clear()
    assert t.check(C) == "c" and len(calls) == 3


def test_only_digests_of_the_tokens_are_kept():
    t = access.Tokens([("a", A)])
    assert A not in repr(vars(t)) and hashlib.sha256(A.encode()).digest() == t._entries[0][1]


@pytest.mark.parametrize("headers, token", [
    ([], ""),
    ([(b"authorization", b"Bearer abc")], "abc"),
    ([(b"authorization", b"bearer abc")], "abc"),
    ([(b"authorization", b"BEARER   abc  ")], "abc"),
    ([(b"authorization", b"Basic abc")], ""),
    ([(b"authorization", b"Bearer")], ""),
    ([(b"authorization", b"abc")], ""),
    ([(b"authorization", b"Bearer one"), (b"authorization", b"Bearer two")], "one"),
    ([(b"x-authorization", b"Bearer abc")], ""),
    ([(b"authorization", b"Bearer a b")], "a b"),
])
def test_the_token_is_the_one_in_the_first_authorization_header(headers, token):
    assert access.bearer({"headers": headers}) == token


@pytest.mark.parametrize("peer, local", [
    (("127.0.0.1", 1), True), (("127.9.9.9", 1), True), (("::1", 1), True), (("::ffff:127.0.0.1", 1), True), (("::1%lo", 1), True),
    (("::ffff:7f00:1", 1), True), (("0:0:0:0:0:FFFF:127.0.0.1", 1), True), (("::ffff:127.9.9.9", 1), True),
    (None, True), ((), True),
    (("10.0.0.1", 1), False), (("192.168.1.5", 1), False), (("203.0.113.9", 1), False), (("2001:db8::1", 1), False),
    (("::ffff:10.0.0.1", 1), False), (("::ffff:a00:1", 1), False), (("::ffff:0.0.0.0", 1), False), (("fe80::1%eth0", 1), False), (("0.0.0.0", 1), False),
    (("testclient", 50000), False), (("localhost", 1), False), (("", 1), False),
])
def test_loopback_addresses_are_local_and_nothing_else_is_known_to_be(peer, local):
    """An IPv4 address written in IPv6 form (::ffff:a.b.c.d) is judged by the IPv4 address in it, on every Python: the standard library
    of some releases (3.12.3 among them) does not look through the mapping itself."""
    assert access.is_loopback(peer) is local


# ---- the door ---------------------------------------------------------------------------------------------------------------

def test_with_tokens_only_a_request_with_a_listed_token_gets_in():
    api = echo_app(tokens=access.Tokens.parse(f"alice {A}\nbob {B}\n"))
    refused = [call(api, "POST", "/echo", json={"text": "hi"}, headers=h) for h in (
        {}, bearer("nope"), {"Authorization": f"Basic {A}"}, {"Authorization": A}, {"Authorization": "Bearer "}, bearer(A + " x"))]
    assert {r.status_code for r in refused} == {401} and len({r.text for r in refused}) == 1, "one answer for a missing and a wrong token"
    assert all(r.headers["www-authenticate"] == "Bearer" and r.json() == {"detail": "authentication required"} for r in refused)
    assert api.state.reached == [], "a request that is turned away never reaches the service"
    ok = call(api, "POST", "/echo", json={"text": "hi"}, headers=bearer(A))
    assert ok.status_code == 200 and ok.json() == {"n": 2, "caller": {"principal": "alice", "peer": "127.0.0.1"}}
    assert call(api, "POST", "/echo", json={}, headers={"authorization": f"bearer {B}"}).json()["caller"]["principal"] == "bob"
    assert [c["principal"] for c in api.state.reached] == ["alice", "bob"]


def test_with_tokens_the_address_does_not_matter_in_either_direction():
    api = echo_app(tokens=access.Tokens.parse(f"alice {A}\n"))
    assert call(api, "POST", "/echo", json={}, peer=("127.0.0.1", 1)).status_code == 401, "a local caller needs a token too"
    r = call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 4000), headers=bearer(A))
    assert r.status_code == 200 and r.json()["caller"] == {"principal": "alice", "peer": "203.0.113.9"}


def test_without_tokens_only_local_callers_are_answered():
    api = echo_app()
    for peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        r = call(api, "POST", "/echo", json={}, peer=(peer, 1))
        assert r.status_code == 200 and r.json()["caller"] == {"peer": peer}, "no token, so no principal"
    for peer in ("10.0.0.5", "203.0.113.9", "2001:db8::1", "testclient"):
        r = call(api, "POST", "/echo", json={}, peer=(peer, 1))
        assert r.status_code == 403 and "NLIP_GUARD_TOKENS_FILE" in r.json()["detail"], peer
    assert len(api.state.reached) == 3
    sent, _ = asgi(api, peer=None, headers=[("content-type", "application/json")])      # a unix socket has no address to be strangers from
    assert status_of(sent) == 200


def test_a_token_that_is_offered_without_tokens_being_configured_does_not_open_the_door():
    api = echo_app()
    assert call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 1), headers=bearer(A)).status_code == 403


def test_answering_remote_callers_without_tokens_has_to_be_asked_for():
    api = echo_app(allow_remote=True)
    r = call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 4000))
    assert r.status_code == 200 and r.json()["caller"] == {"peer": "203.0.113.9"}, "the audit log still says where it came from"


def test_the_health_checks_answer_everyone_and_nothing_else_does():
    api = echo_app(tokens=access.Tokens.parse(f"alice {A}\n"))
    stranger = ("203.0.113.9", 4000)
    assert call(api, "GET", "/health/live", peer=stranger).status_code == 200
    assert call(api, "GET", "/healthcheck", peer=stranger).status_code == 401, "only /health and what is below it"
    assert call(api, "GET", "/docs", peer=stranger).status_code == 401 and call(api, "GET", "/openapi.json", peer=stranger).status_code == 401
    sent, _ = asgi(api, method="POST", path="/health/../echo", chunks=(b"{}",), peer=stranger)
    assert status_of(sent) == 404 and api.state.reached == [], "being below /health in the path is not a way in: the service routes on the same path"
    local = echo_app()
    assert call(local, "GET", "/health/live", peer=("203.0.113.9", 1)).status_code == 200, "also without tokens"
    assert call(local, "GET", "/healthcheck", peer=("203.0.113.9", 1)).status_code == 403


def test_a_message_over_the_limit_is_refused_before_a_byte_of_it_is_read():
    api = echo_app(max_body=2048)
    sent, handed = asgi(api, headers=[("content-length", "3000")], chunks=(b"x" * 3000,))
    assert status_of(sent) == 413 and handed == [] and api.state.reached == []
    body = next(m for m in sent if m["type"] == "http.response.body")["body"]
    assert b"at most 2048 bytes" in body


def test_a_message_that_does_not_say_how_long_it_is_is_cut_off_at_the_limit():
    api = echo_app(max_body=2048)
    head = b'{"text": "'
    sent, handed = asgi(api, chunks=(head + b"a" * 1500, b"a" * 1500, b"a" * 1500, b'"}'))
    assert status_of(sent) == 413, "a 413, not the 400 that FastAPI makes of anything that goes wrong while it reads a body"
    assert handed == [len(head) + 1500, 1500], "the reading stopped at the piece that went over, and did not go on to the rest"
    assert api.state.reached == [] and [m["type"] for m in sent] == ["http.response.start", "http.response.body"]


@pytest.mark.parametrize("size, status", [(2047, 200), (2048, 200), (2049, 413)])
def test_the_limit_is_on_the_size_of_the_message_and_includes_it(size, status):
    api = echo_app(max_body=2048)
    body = b'{"text": "' + b"a" * (size - len(b'{"text": ""}')) + b'"}'
    assert len(body) == size
    declared, _ = asgi(api, headers=[("content-length", str(size)), ("content-type", "application/json")], chunks=(body,))
    pieces, _ = asgi(api, headers=[("content-type", "application/json")], chunks=(body[:100], body[100:]))
    assert status_of(declared) == status and status_of(pieces) == status


@pytest.mark.parametrize("length", ["abc", "-1", "1e3", "", "5 5", "0x10"])
def test_a_length_that_is_not_a_number_is_refused(length):
    sent, handed = asgi(echo_app(), headers=[("content-length", length)])
    assert status_of(sent) == 413 and handed == []


def test_a_response_that_has_begun_is_not_followed_by_a_second_one():
    async def late(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await receive()                                               # over the limit: raises
        await send({"type": "http.response.body", "body": b"never"})
    sent, _ = asgi(access.AccessMiddleware(late, max_body=1024), chunks=(b"x" * 2000,))
    assert [m["type"] for m in sent] == ["http.response.start"]


def test_the_door_lets_the_lifespan_through_and_turns_away_everything_but_http():
    scopes = []

    async def inner(scope, receive, send):
        scopes.append(scope["type"])
    door = access.AccessMiddleware(inner, tokens=access.Tokens.parse(f"alice {A}\n"))
    sent, _ = asgi(door, kind="lifespan")
    assert scopes == ["lifespan"] and sent == []
    sent, _ = asgi(door, kind="websocket", path="/ws")
    assert sent == [{"type": "websocket.close", "code": 1008}] and scopes == ["lifespan"], "a websocket would get past a check made for http"
    sent, _ = asgi(door, kind="something-new")
    assert sent == [] and scopes == ["lifespan"]


def test_who_asked_is_known_only_inside_the_request_and_never_mixed_up():
    api = FastAPI()

    @api.get("/who")
    async def who():
        await asyncio.sleep(0.05)                                     # the other request runs while this one waits
        return access.caller()
    api.add_middleware(access.AccessMiddleware, tokens=access.Tokens.parse(f"alice {A}\nbob {B}\n"))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api, client=("127.0.0.1", 1)), base_url="http://guard") as c:
            ra, rb = await asyncio.gather(c.get("/who", headers=bearer(A)), c.get("/who", headers=bearer(B)))
            one_after_the_other = await c.get("/who", headers=bearer(B))              # in this task: it must be put back
            return ra.json(), rb.json(), one_after_the_other.json(), access.caller()
    a, b, again, after = run_sync(go())
    assert (a["principal"], b["principal"], again["principal"]) == ("alice", "bob", "bob") and after == {}
    assert access.caller() == {}


def test_a_request_that_is_turned_away_is_logged_with_where_it_came_from_and_never_with_its_token(caplog):
    caplog.set_level(logging.INFO, logger="nlip_depsguard.access")
    secret = "sekret-sekret-sekret-sekret"
    call(echo_app(tokens=access.Tokens.parse(f"alice {A}\n")), "POST", "/echo", json={}, peer=("203.0.113.9", 4000), headers=bearer(secret))
    call(echo_app(), "POST", "/echo", json={}, peer=("198.51.100.7", 4001))
    call(echo_app(max_body=1024), "POST", "/echo", content=b"x" * 2000, peer=("127.0.0.1", 4002))
    asgi(echo_app(max_body=1024), chunks=(b"x" * 600, b"x" * 600), peer=("127.0.0.1", 4003))
    text = "\n".join(r.getMessage() for r in caplog.records)
    for line in ("denied POST /echo from 203.0.113.9:4000: no valid token", "denied POST /echo from 198.51.100.7:4001: no tokens are configured",
                 "denied POST /echo from 127.0.0.1:4002: a message of 2000 bytes", "denied POST /echo from 127.0.0.1:4003: a message of more than 1024 bytes"):
        assert line in text, line
    assert secret not in text and A not in text and all(r.levelno == logging.WARNING for r in caplog.records)


# ---- the settings -----------------------------------------------------------------------------------------------------------

def tokens_file(tmp_path, text=f"alice {A}\nbob {B}\n", mode=0o600):
    path = tmp_path / "tokens.txt"
    path.write_text(text)
    path.chmod(mode)
    return path


def test_the_settings_come_from_the_environment(tmp_path):
    assert access.settings({}) == {"tokens": None, "max_body": 256 * 1024, "allow_remote": False, "rate": 600}
    s = access.settings({"NLIP_GUARD_TOKENS_FILE": f"  {tokens_file(tmp_path)} ", "NLIP_GUARD_MAX_BODY": " 4096 ",
                         "NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS": "Yes", "NLIP_GUARD_RATE": " 120 "})
    assert s["tokens"].names == ["alice", "bob"] and s["max_body"] == 4096 and s["allow_remote"] is True and s["rate"] == 120
    assert access.settings({"NLIP_GUARD_RATE": "0"})["rate"] == 0, "0: no limit"
    for off in ("", "0", "no", "false", "maybe"):
        assert access.settings({"NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS": off})["allow_remote"] is False


def test_a_setting_that_cannot_work_stops_the_service_at_start_up(tmp_path):
    empty, short, binary = tmp_path / "empty.txt", tmp_path / "short.txt", tmp_path / "binary.txt"
    empty.write_text("# nobody\n")
    short.write_text("alice password\n")
    binary.write_bytes(b"\xff\xfe\x00\x80" * 8)
    for env, message in [
        ({"NLIP_GUARD_MAX_BODY": "lots"}, "NLIP_GUARD_MAX_BODY must be a number of bytes"),
        ({"NLIP_GUARD_MAX_BODY": "1023"}, "NLIP_GUARD_MAX_BODY must be at least 1024 bytes"),
        ({"NLIP_GUARD_RATE": "fast"}, "NLIP_GUARD_RATE must be a number of requests a minute"),
        ({"NLIP_GUARD_RATE": "-1"}, "NLIP_GUARD_RATE must be a number of requests a minute"),
        ({"NLIP_GUARD_RATE": "1.5"}, "NLIP_GUARD_RATE must be a number of requests a minute"),
        ({"NLIP_GUARD_TOKENS_FILE": str(tmp_path / "no-such-file")}, "NLIP_GUARD_TOKENS_FILE: cannot read .*no-such-file"),
        ({"NLIP_GUARD_TOKENS_FILE": str(tmp_path)}, "NLIP_GUARD_TOKENS_FILE: cannot read"),
        ({"NLIP_GUARD_TOKENS_FILE": str(empty)}, "NLIP_GUARD_TOKENS_FILE: .*empty.txt: no tokens"),
        ({"NLIP_GUARD_TOKENS_FILE": str(short)}, "NLIP_GUARD_TOKENS_FILE: .*short.txt, line 1: a token is at least 16"),
        ({"NLIP_GUARD_TOKENS_FILE": str(binary)}, "NLIP_GUARD_TOKENS_FILE"),
    ]:
        with pytest.raises(ValueError, match=message) as e:
            guard_server.build_app(env)                               # a typo in the name of the file must not mean "no authentication"
        assert "password" not in str(e.value)


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_a_token_file_that_others_can_read_is_said_to_be(tmp_path, caplog):
    caplog.set_level(logging.WARNING, logger="nlip_depsguard.access")
    access.settings({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path, mode=0o600))})
    assert "chmod 600" not in caplog.text
    access.settings({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path, mode=0o644))})
    assert "chmod 600" in caplog.text and "0644" in caplog.text and A not in caplog.text


def test_start_up_says_which_way_the_door_is_set_and_names_the_tokens_without_showing_them(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="nlip_depsguard.access")
    for env, said in [({}, "only callers on a loopback address are answered"),
                      ({"NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS": "1"}, "NO TOKENS and remote callers allowed"),
                      ({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path))}, "2 tokens (alice, bob)")]:
        caplog.clear()
        access.install(FastAPI(), env)
        assert said in caplog.text
    assert A not in caplog.text and B not in caplog.text and "no limit on how often" not in caplog.text
    caplog.clear()
    access.install(FastAPI(), {"NLIP_GUARD_RATE": "0"})
    assert "no limit on how often a caller may ask" in caplog.text


# ---- throttling (ECMA-434 7.2.5) ------------------------------------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def tick(self, seconds):
        self.now += seconds


def test_a_bucket_allows_a_burst_and_then_the_average_rate():
    clock = Clock()
    t = access.Throttle(60, clock)                                    # one a second on average, a burst of ten
    assert [t.take("a") for _ in range(10)] == [(0.0, False)] * 10
    assert t.take("a") == (pytest.approx(1.0), True), "the first refusal of a run says so (that is when it is logged)"
    assert t.take("a") == (pytest.approx(1.0), False)
    clock.tick(0.5)
    assert t.take("a") == (pytest.approx(0.5), False), "and says how long until the next request would be let through"
    clock.tick(0.5)
    assert t.take("a") == (0.0, False)
    assert t.take("a") == (pytest.approx(1.0), True), "a new run of refusals"
    clock.tick(10_000)                                                # a long quiet spell is a burst, not a stock of requests
    assert [t.take("a")[0] for _ in range(12)] == [0.0] * 10 + [pytest.approx(1.0)] * 2


@pytest.mark.parametrize("per_minute, burst", [(6, 10), (60, 10), (600, 100), (3000, 500)])
def test_the_burst_is_ten_seconds_worth_and_at_least_ten_requests(per_minute, burst):
    assert access.Throttle(per_minute).burst == burst


def test_every_caller_has_a_bucket_of_its_own_and_the_table_cannot_grow_without_end():
    clock = Clock()
    t = access.Throttle(60, clock, max_callers=3)
    for _ in range(10):
        t.take("a")
    assert t.take("a")[0] > 0 and t.take("b") == (0.0, False), "a is out of requests; b has not asked yet"
    for caller in ("c", "d"):
        t.take(caller)
    assert len(t._buckets) == 3 and list(t._buckets) == ["a", "b", "c", "d"][-3:] or list(t._buckets) == ["b", "c", "d"]
    assert "a" not in t._buckets, "the caller that was quiet longest is the one that is forgotten"
    assert t.take("a") == (0.0, False), "and starts over with a full bucket"


def test_a_caller_that_asks_too_often_is_told_to_wait_and_the_service_is_not_reached():
    clock = Clock()
    api = echo_app(rate=60, clock=clock)
    assert [call(api, "POST", "/echo", json={}).status_code for _ in range(10)] == [200] * 10
    r = call(api, "POST", "/echo", json={})
    assert r.status_code == 429 and r.headers["retry-after"] == "1" and r.json() == {"detail": "too many requests: slow down"}
    assert len(api.state.reached) == 10, "a request that is turned away never reaches the service"
    clock.tick(1)
    assert call(api, "POST", "/echo", json={}).status_code == 200 and call(api, "POST", "/echo", json={}).status_code == 429


def test_a_request_that_is_too_large_is_counted_too():
    api = echo_app(rate=60, clock=Clock(), max_body=1024)
    codes = [status_of(asgi(api, headers=[("content-length", "30000"), ("content-type", "application/json")], chunks=(b"x",))[0]) for _ in range(12)]
    assert codes == [413] * 10 + [429] * 2 and api.state.reached == []


def test_the_retry_after_says_how_many_whole_seconds_to_wait():
    clock = Clock()
    api = echo_app(rate=6, clock=clock)                               # one in ten seconds, a burst of ten
    for _ in range(10):
        call(api, "POST", "/echo", json={})
    assert call(api, "POST", "/echo", json={}).headers["retry-after"] == "10"
    clock.tick(3.5)
    assert call(api, "POST", "/echo", json={}).headers["retry-after"] == "7"


def test_the_health_checks_are_not_counted():
    api = echo_app(rate=60, clock=Clock())
    assert {call(api, "GET", "/health/live").status_code for _ in range(100)} == {200}
    assert call(api, "POST", "/echo", json={}).status_code == 200


def test_each_token_has_a_budget_of_its_own():
    api = echo_app(tokens=access.Tokens.parse(f"alice {A}\nbob {B}\n"), rate=60, clock=Clock())
    codes = [call(api, "POST", "/echo", json={}, headers=bearer(A)).status_code for _ in range(12)]
    assert codes == [200] * 10 + [429] * 2
    assert call(api, "POST", "/echo", json={}, headers=bearer(B)).status_code == 200, "bob is not slowed down by alice"
    assert call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 1), headers=bearer(A)).status_code == 429, "a token is a caller wherever it comes from"


def test_guessing_tokens_is_throttled_and_does_not_use_up_the_budget_of_a_caller_that_has_one():
    api = echo_app(tokens=access.Tokens.parse(f"alice {A}\n"), rate=60, clock=Clock())
    guesses = [call(api, "POST", "/echo", json={}, headers=bearer(f"guess-{i:04d}-guess-guess")).status_code for i in range(14)]
    assert guesses == [401] * 10 + [429] * 4, "from one address: ten guesses, then it is told to slow down"
    assert call(api, "POST", "/echo", json={}, peer=("198.51.100.7", 1), headers=bearer("another-guess-another")).status_code == 401, "another address has its own"
    assert call(api, "POST", "/echo", json={}, headers=bearer(A)).status_code == 200, "alice, from the address that has been guessing, is let in"


def test_without_tokens_a_caller_is_its_address_and_strangers_are_throttled_too():
    api = echo_app(rate=60, clock=Clock())
    assert [call(api, "POST", "/echo", json={}, peer=("127.0.0.1", 1)).status_code for _ in range(11)] == [200] * 10 + [429]
    assert call(api, "POST", "/echo", json={}, peer=("::1", 1)).status_code == 200, "another address, another budget"
    assert [call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 1)).status_code for _ in range(12)] == [403] * 10 + [429] * 2


def test_a_run_of_refusals_is_one_line_in_the_log(caplog):
    caplog.set_level(logging.INFO, logger="nlip_depsguard.access")
    clock = Clock()
    api = echo_app(rate=60, clock=clock)
    for _ in range(40):
        call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 4000))
    throttled = [r.getMessage() for r in caplog.records if "throttled" in r.getMessage()]
    assert throttled == ["throttled POST /echo from 203.0.113.9:4000: an address that is not local asked too often"]
    clock.tick(60)
    for _ in range(40):
        call(api, "POST", "/echo", json={}, peer=("203.0.113.9", 4000))
    assert len([r for r in caplog.records if "throttled" in r.getMessage()]) == 2, "a second run, a second line"


def test_a_rate_of_zero_means_no_limit():
    api = echo_app(rate=0)
    assert {call(api, "POST", "/echo", json={}).status_code for _ in range(150)} == {200}


# ---- the service ------------------------------------------------------------------------------------------------------------

@contextlib.contextmanager
def service(monkeypatch, env=None, peer=("127.0.0.1", 50000), registry=None, backend="pypi"):
    """The real service (guard_server.build_app) on a fake registry, spoken to through Starlette's test client from `peer`.
    `backend` None leaves NLIP_GUARD_BACKEND to `env`, unset unless `env` sets it, as when the service is started without it."""
    handler = registry or fake_pypi()
    monkeypatch.setattr(guard_server.httpx, "AsyncClient", lambda **kw: REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler), **kw))
    with TestClient(guard_server.build_app({**({"NLIP_GUARD_BACKEND": backend} if backend else {}), **(env or {})}), client=peer) as c:
        yield c


def say(text_or_message) -> dict:
    msg = NLIP_Factory.create_text(text_or_message) if isinstance(text_or_message, str) else text_or_message
    return msg.to_dict()


def verdict_of(r: httpx.Response) -> dict:
    assert r.status_code == 200, r.text
    return json_part(NLIP_Message.model_validate(r.json()), "verdict")


def test_with_tokens_the_service_answers_the_holder_of_one_and_the_audit_log_says_who_asked(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    env = {"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path, f"claude-code {A}\n")), "NLIP_GUARD_AUDIT": str(audit)}
    with service(monkeypatch, env, peer=("198.51.100.7", 4040)) as c:
        install = say("pip install clean==1.0")
        assert c.post("/nlip/", json=install).status_code == 401
        assert c.post("/nlip/", json=install, headers=bearer("x" * 24)).status_code == 401
        assert not audit.exists() or [r["event"] for r in records(audit)] == ["start"], "nothing was vetted for them"
        v = verdict_of(c.post("/nlip/", json=install, headers=bearer(A)))
        assert v["decision"] == "allow" and v["verdicts"][0]["audit"]["seq"] == 2
        assert c.get("/health/live").status_code == 200 and c.get("/health/ready").status_code == 200, "open to everybody"
        assert c.get("/docs").status_code == 401 and c.get("/openapi.json").status_code == 401
    recs = records(audit)
    assert [r["event"] for r in recs] == ["start", "decision"]
    assert recs[1]["context"] == {"via": "nlip", "principal": "claude-code", "peer": "198.51.100.7"}
    assert A not in audit.read_text()


def test_the_audit_context_of_a_message_with_several_requests_is_the_same_for_each(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    env = {"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path)), "NLIP_GUARD_AUDIT": str(audit)}
    with service(monkeypatch, env) as c:
        verdict_of(c.post("/nlip/", json=say("pip install clean==1.0 && pip install badlib==1.0"), headers=bearer(B)))
    assert {(r["context"]["via"], r["context"]["principal"]) for r in records(audit)[1:]} == {("nlip", "bob")}


def test_without_tokens_the_service_answers_local_callers_only(monkeypatch):
    for peer, ok in [(("127.0.0.1", 4000), True), (("::1", 4000), True), (("203.0.113.9", 4000), False), (("testclient", 4000), False)]:
        with service(monkeypatch, peer=peer) as c:
            r = c.post("/nlip/", json=say("pip install clean==1.0"))
            assert (r.status_code == 200) is ok and (ok or r.status_code == 403), peer
            assert c.get("/health/live").status_code == 200
    with service(monkeypatch, {"NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS": "1"}, peer=("203.0.113.9", 4000)) as c:
        assert verdict_of(c.post("/nlip/", json=say("pip install clean==1.0")))["decision"] == "allow"


def test_the_service_throttles_a_caller_that_asks_too_often_and_vets_nothing_for_the_refused(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    with service(monkeypatch, {"NLIP_GUARD_RATE": "60", "NLIP_GUARD_AUDIT": str(audit)}) as c:
        codes = [c.post("/nlip/", json=say("pip install clean==1.0")).status_code for _ in range(14)]
        assert codes[:10] == [200] * 10 and 429 in codes[10:], codes
        assert c.get("/health/live").status_code == 200
    assert len([r for r in records(audit) if r["event"] == "decision"]) == codes.count(200)


def test_a_message_over_the_limit_is_refused_by_the_service_and_vets_nothing(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    with service(monkeypatch, {"NLIP_GUARD_MAX_BODY": "1024", "NLIP_GUARD_AUDIT": str(audit)}) as c:
        r = c.post("/nlip/", json=say("pip install clean==1.0\n" + "# padding\n" * 200))
        assert r.status_code == 413 and "1024" in r.json()["detail"]
        assert verdict_of(c.post("/nlip/", json=say("pip install clean==1.0")))["decision"] == "allow"
    assert [r["event"] for r in records(audit)] == ["start", "decision"], "only the message that was read was vetted"


def test_a_message_that_names_more_packages_than_the_guard_will_look_up_is_blocked_as_a_whole(monkeypatch):
    names = [f"pkg{i:03d}" for i in range(60)]
    seen = []
    registry = make_pypi({n: {"1.0": []} for n in names}, seen=seen)
    as_text = say("\n".join(f"pip install {n}" for n in names))
    msg = NLIP_Factory.create_text("vet these")
    msg.add_json({"requests": [{"ecosystem": "pypi", "name": n} for n in names]}, label="install_request")
    for message in (as_text, msg.to_dict()):                          # in the words of a shell command, and as a list in JSON
        seen.clear()
        with service(monkeypatch, registry=registry) as c:            # a guard of its own each time: what it has seen is not in its cache
            v = verdict_of(c.post("/nlip/", json=message))
        assert v["decision"] == "block" and len(v["verdicts"]) == guard.MAX_REQUESTS + 1
        assert [x["decision"] for x in v["verdicts"][:-1]] == ["allow"] * guard.MAX_REQUESTS
        last = v["verdicts"][-1]
        assert last["decision"] == "block" and last["request"]["name"] == "(10 more install requests)" and last["request"]["purl"] is None
        assert "60 install requests in one message: the first 50 were vetted, the other 10 were not looked at" in last["reasons"][0]
        looked_up = {p.strip("/").split("/")[1] for p in seen if p.startswith("/pypi/")}
        assert looked_up == set(names[:guard.MAX_REQUESTS]), "the registry was asked about 50 names, not 60"


# ---- where the advisories come from (NLIP_GUARD_BACKEND), and the record of decisions (make serve) ------------------------------

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = snapshot.Snapshot.load()                     # snapshot_data/, as the service loads it by default


def known_malware() -> str:
    """A name the pinned malware feed reports for every version, so that any release of it is known malware."""
    return next(n for n in SHIPPED.malware_names() if SHIPPED.malware_for(n))


def test_without_a_setting_the_service_decides_from_the_pinned_snapshot(monkeypatch):
    bad = known_malware()
    registry = make_pypi({bad: {"1.0": []}})                         # the registry lists it, and its own advisory field is empty
    for env in ({}, {"NLIP_GUARD_BACKEND": ""}, {"NLIP_GUARD_BACKEND": "  "}):
        with service(monkeypatch, env, registry=registry, backend=None) as c:
            app = c.app.state.client_app
            assert app.backend == "snapshot" and app.guard.intel.name == "snapshot+pypi-json", env
            assert app.guard.intel.data_info()["snapshot_id"] == SHIPPED.manifest["snapshot_id"], "the snapshot that was evaluated"
            v = verdict_of(c.post("/nlip/", json=say(f"pip install {bad}==1.0")))
        assert v["decision"] == "block" and "MAL-" in v["verdicts"][0]["reasons"][0], v
    # PyPI's own advisory field, the weaker baseline, has to be asked for.  The look-alike rule is off for this comparison (the name
    # may also be one slip from a popular one, a warn of its own), so that only the source of advisories differs.
    with service(monkeypatch, {"NLIP_GUARD_LOOKALIKE": "off"}, registry=registry, backend="pypi") as c:
        assert verdict_of(c.post("/nlip/", json=say(f"pip install {bad}==1.0")))["decision"] == "allow"


@pytest.mark.parametrize("value", ["snapshto", "snapshots", "snap", "osv", "deps.dev", "pypi-json", "snapshot+pypi-json", "none", "off", "0"])
def test_a_backend_that_is_none_of_the_three_stops_the_service(value):
    with pytest.raises(ValueError, match=r'NLIP_GUARD_BACKEND is .*none of "snapshot", "pypi", "depsdev"') as e:
        guard_server.build_app({"NLIP_GUARD_BACKEND": value})        # a misspelt name must not quietly pick another source
    assert repr(value) in str(e.value), "the message says which value it did not understand"
    with pytest.raises(ValueError, match="NLIP_GUARD_BACKEND"):
        guard_server.GuardApplication(value, {})


def test_the_backend_is_read_like_the_other_settings_case_and_spaces_aside():
    for value, backend in [(None, "snapshot"), ("", "snapshot"), (" ", "snapshot"), ("SNAPSHOT", "snapshot"), (" pypi ", "pypi"),
                           ("DepsDev", "depsdev")]:
        assert guard_server.GuardApplication(value, {"NLIP_GUARD_LOOKALIKE": "off"}).backend == backend, value
    assert guard_server.GuardApplication(env={"NLIP_GUARD_LOOKALIKE": "off"}).backend == "snapshot"


def copy_of_the_snapshot(where: Path, drop_malware_of: str = None) -> Path:
    """The shipped snapshot, copied to `where`; with `drop_malware_of`, its malware reports for that name are quietly removed."""
    where.mkdir()
    for name in ("manifest.json", SHIPPED.manifest["data_file"]):
        shutil.copy(snapshot.DEFAULT_DIR / name, where / name)
    if drop_malware_of:
        data = where / SHIPPED.manifest["data_file"]
        raw = json.loads(gzip.decompress(data.read_bytes()))
        raw["packages"][drop_malware_of] = [e for e in raw["packages"][drop_malware_of] if e["kind"] != "malware"]
        data.write_bytes(gzip.compress(json.dumps(raw).encode()))
    return where


def test_the_service_does_not_start_on_an_altered_or_missing_snapshot_and_starts_on_an_intact_copy(tmp_path):
    intact = copy_of_the_snapshot(tmp_path / "intact")
    altered = copy_of_the_snapshot(tmp_path / "altered", drop_malware_of=known_malware())
    for where, why in ((altered, "does not match its manifest"), (tmp_path / "nowhere", "cannot read snapshot")):
        app = guard_server.GuardApplication("snapshot", {"NLIP_GUARD_SNAPSHOT": str(where)})
        with pytest.raises(snapshot.SnapshotError, match=why):
            run_sync(app.startup())
        assert app.guard is None and app.http.is_closed, "no guard, and nothing left open"
        with pytest.raises(snapshot.SnapshotError, match=why):     # the same through the start-up that uvicorn runs
            with TestClient(guard_server.build_app({"NLIP_GUARD_SNAPSHOT": str(where)}), client=("127.0.0.1", 50000)):
                pass
    app = guard_server.GuardApplication("snapshot", {"NLIP_GUARD_SNAPSHOT": f" {intact} "})
    run_sync(app.startup())
    try:
        assert app.guard.intel.data_info()["snapshot_id"] == SHIPPED.manifest["snapshot_id"]
    finally:
        run_sync(app.shutdown())
    with TestClient(guard_server.build_app({"NLIP_GUARD_SNAPSHOT": str(intact)}), client=("127.0.0.1", 50000)) as c:
        assert c.get("/health/live").status_code == 200


def test_a_snapshot_given_to_a_backend_that_reads_none_stops_the_service(tmp_path):
    intact = copy_of_the_snapshot(tmp_path / "intact")
    for backend in ("pypi", "depsdev"):
        app = guard_server.GuardApplication(backend, {"NLIP_GUARD_SNAPSHOT": str(intact)})
        with pytest.raises(ValueError, match=f'NLIP_GUARD_SNAPSHOT is set, but NLIP_GUARD_BACKEND is "{backend}"'):
            run_sync(app.startup())
        assert app.http.is_closed


def test_start_up_says_which_advisories_the_decisions_rest_on_and_where_they_are_recorded(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="nlip_depsguard.server")
    said = []
    for backend, env in [("snapshot", {}), ("pypi", {"NLIP_GUARD_AUDIT": str(tmp_path / "audit.jsonl")}),
                         ("pypi", {"NLIP_GUARD_AUDIT": str(tmp_path / "no-such-directory" / "audit.jsonl")})]:
        caplog.clear()
        app = guard_server.GuardApplication(backend, env)
        run_sync(app.startup())
        run_sync(app.shutdown())
        said += [r.getMessage() for r in caplog.records if r.name == "nlip_depsguard.server"]
    assert said == [
        f"guard: advisories from backend snapshot (snapshot+pypi-json, snapshot {SHIPPED.manifest['snapshot_id']}); "
        "decisions are not recorded (NLIP_GUARD_AUDIT is not set)",
        f"guard: advisories from backend pypi (pypi-json); decisions are recorded in {tmp_path / 'audit.jsonl'}",
        f"guard: advisories from backend pypi (pypi-json); the audit log {tmp_path / 'no-such-directory' / 'audit.jsonl'} cannot be written, "
        "so decisions are not recorded"], said


needs_make_and_sh = pytest.mark.skipif(shutil.which("make") is None or os.name != "posix", reason="make and a POSIX shell")


def make_serve(tmp_path, *args, env=None) -> dict:
    """`make serve` with a stand-in for the environment's Python that prints what it was started with instead of starting anything.
    HOME is a folder of the test's own.  PYTHON=false stops make before any install, should it think the environment out of date."""
    venv = tmp_path / "venv"
    if not venv.exists():
        (venv / "bin").mkdir(parents=True)
        stand_in = venv / "bin" / "python"
        stand_in.write_text('#!/bin/sh\nprintf "BACKEND=%s\\nAUDIT=%s\\nARGS=%s\\n" "$NLIP_GUARD_BACKEND" "${NLIP_GUARD_AUDIT-(unset)}" "$*"\n')
        stand_in.chmod(0o755)
        (venv / ".installed").touch()                                 # newer than the requirement files: nothing to install
    clean = {k: v for k, v in os.environ.items() if k not in ("MAKELEVEL", "MAKEFLAGS", "MFLAGS", "NLIP_GUARD_AUDIT", "XDG_STATE_HOME")}
    p = subprocess.run(["make", "--no-print-directory", "serve", f"VENV={venv}", "PYTHON=false", *args], cwd=ROOT, capture_output=True,
                       text=True, env={**clean, "HOME": str(tmp_path / "home"), **(env or {})})
    assert p.returncode == 0, p.stderr
    return dict(line.split("=", 1) for line in p.stdout.splitlines() if line.split("=", 1)[0] in ("BACKEND", "AUDIT", "ARGS"))


@needs_make_and_sh
def test_make_serve_keeps_the_audit_log_outside_the_repository_unless_told_otherwise(tmp_path):
    started = make_serve(tmp_path)
    log = tmp_path / "home" / ".local" / "state" / "nlip-depsguard" / "audit.jsonl"
    assert started == {"BACKEND": "snapshot", "AUDIT": str(log), "ARGS": "-m uvicorn nlip_depsguard.guard_server:app --host 127.0.0.1 --port 8765"}
    assert ROOT not in log.parents and log.parent.is_dir() and stat.S_IMODE(log.parent.stat().st_mode) == 0o700, "made, for its owner only"
    state = tmp_path / "state"
    assert make_serve(tmp_path, env={"XDG_STATE_HOME": str(state)})["AUDIT"] == str(state / "nlip-depsguard" / "audit.jsonl")
    assert make_serve(tmp_path, env={"XDG_STATE_HOME": "relative/state"})["AUDIT"] == str(log), "a relative XDG_STATE_HOME is ignored"
    elsewhere = tmp_path / "elsewhere" / "decisions.jsonl"
    assert make_serve(tmp_path, env={"NLIP_GUARD_AUDIT": str(elsewhere)})["AUDIT"] == str(elsewhere) and elsewhere.parent.is_dir()
    other = tmp_path / "other" / "decisions.jsonl"
    assert make_serve(tmp_path, f"NLIP_GUARD_AUDIT={other}")["AUDIT"] == str(other) and other.parent.is_dir()
    shutil.rmtree(tmp_path / "home")
    assert make_serve(tmp_path, "NLIP_GUARD_AUDIT=")["AUDIT"] == "" and not (tmp_path / "home").exists(), "no record, and nothing made"


@needs_make_and_sh
def test_the_service_started_the_way_make_serve_starts_it_records_the_decision_and_the_data_it_rests_on(tmp_path, monkeypatch):
    started = make_serve(tmp_path)
    assert (tmp_path / "home") in Path(started["AUDIT"]).parents and Path(started["AUDIT"]).parent.is_dir(), started
    bad = known_malware()
    with service(monkeypatch, {"NLIP_GUARD_BACKEND": started["BACKEND"], "NLIP_GUARD_AUDIT": started["AUDIT"]},
                 registry=make_pypi({bad: {"1.0": []}}), backend=None) as c:
        v = verdict_of(c.post("/nlip/", json=say(f"pip install {bad}==1.0")))
    start, decision = records(started["AUDIT"])
    assert (start["event"], start["intel"], decision["event"], decision["decision"]) == ("start", "snapshot+pypi-json", "decision", "block")
    assert start["intel_data"]["snapshot_id"] == decision["intel_data"]["snapshot_id"] == SHIPPED.manifest["snapshot_id"]
    assert decision["reasons"] == v["verdicts"][0]["reasons"] and v["verdicts"][0]["audit"]["seq"] == decision["seq"]
    assert stat.S_IMODE(Path(started["AUDIT"]).stat().st_mode) == 0o600 and auditlog.verify(started["AUDIT"])["ok"]


# ---- TLS with a real certificate -----------------------------------------------------------------------------------------------

def make_cert(directory, name="guard", san="DNS:localhost,IP:127.0.0.1"):
    """A self-signed certificate (its own authority) and its key.  Returns (key file, certificate file)."""
    key, crt = directory / f"{name}.key", directory / f"{name}.crt"
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-keyout", str(key), "-out", str(crt), "-subj", f"/CN={name}", "-addext", f"subjectAltName={san}"],
                   check=True, capture_output=True)
    return key, crt


@contextlib.contextmanager
def tls_service(env, key, crt):
    """The real service, served by uvicorn with a certificate, on a loopback port of its own.  Yields its URL."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(guard_server.build_app(env), ssl_keyfile=str(key), ssl_certfile=str(crt), log_level="warning",
                                           timeout_graceful_shutdown=2))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    give_up = time.time() + 30
    while not server.started and time.time() < give_up and thread.is_alive():
        time.sleep(0.02)
    assert server.started, "the service did not come up"
    try:
        yield f"https://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(20)
        sock.close()


@needs_openssl
def test_the_service_over_tls_answers_a_client_that_trusts_its_certificate_and_has_a_token(tmp_path):
    key, crt = make_cert(tmp_path)
    hello = NLIP_Factory.create_text("nothing to install here")
    with tls_service({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path))}, key, crt) as url:
        with NLIPClient(url, token=A, ca_file=str(crt)) as good:
            assert json_part(good.send(hello), "verdict") == {"decision": "allow", "applicable": False, "verdicts": []}
        with NLIPClient(url.replace("127.0.0.1", "localhost"), token=B, ca_file=str(crt)) as by_name:
            assert by_name.send(hello), "the name in the certificate is checked, and localhost is in it"
        with pytest.raises(httpx.HTTPStatusError) as e, NLIPClient(url, token="x" * 24, ca_file=str(crt)) as wrong:
            wrong.send(hello)
        assert e.value.response.status_code == 401 and "access token" in nlip_clients.describe_failure(e.value)
        with NLIPClient(url, ca_file=str(crt)) as tokenless:
            with pytest.raises(httpx.HTTPStatusError) as e:
                tokenless.send(hello)
            assert e.value.response.status_code == 401, "a certificate is not a token"
            assert tokenless.http.get(url + "/health/live").status_code == 200, "the health checks need no token, TLS or not"


@needs_openssl
def test_a_client_does_not_talk_to_a_service_whose_certificate_it_has_not_been_given(tmp_path):
    key, crt = make_cert(tmp_path)
    _, other = make_cert(tmp_path, "other")                           # a different authority
    _, wrong_name = make_cert(tmp_path, "wrongname", san="DNS:other.example")
    wrong_key = tmp_path / "wrongname.key"
    hello = NLIP_Factory.create_text("nothing to install here")
    with tls_service({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path))}, key, crt) as url:
        for ca in (None, str(other), str(wrong_name)):               # the system's authorities; someone else's; one that names another host
            with pytest.raises(httpx.ConnectError) as e, NLIPClient(url, token=A, ca_file=ca) as client:
                client.send(hello)
            assert nlip_clients.describe_failure(e.value) == "the guard's certificate is not trusted (NLIP_GUARD_CA_FILE)", ca
        with pytest.raises(httpx.HTTPError), NLIPClient(url.replace("https", "http"), token=A) as plain:
            plain.send(hello)                                         # plain http to a TLS port: nothing is understood, nothing is answered
    with tls_service({"NLIP_GUARD_TOKENS_FILE": str(tokens_file(tmp_path))}, wrong_key, wrong_name) as url:
        with pytest.raises(httpx.ConnectError) as e, NLIPClient(url, token=A, ca_file=str(wrong_name)) as client:
            client.send(hello)                                        # the right authority, the wrong name: 127.0.0.1 is not in this certificate
        assert "not trusted" in nlip_clients.describe_failure(e.value)


@needs_openssl
def test_a_client_trusts_the_authority_it_was_given_and_no_other(tmp_path):
    _, crt = make_cert(tmp_path)
    ctx = nlip_clients.http_args("https://guard.example", ca_file=str(crt))["verify"]
    assert len(ctx.get_ca_certs()) == 1 and ctx.verify_mode.name == "CERT_REQUIRED" and ctx.check_hostname
    with pytest.raises(FileNotFoundError):
        nlip_clients.http_args("https://guard.example", ca_file=str(tmp_path / "no-such-file"))


# ---- the clients ------------------------------------------------------------------------------------------------------------

def test_a_client_sends_its_token_as_a_bearer_header_and_never_over_plain_http_to_another_machine():
    for url in ("http://127.0.0.1:8765", "http://localhost:8765", "http://[::1]:8765", "http://127.4.5.6", "https://guard.example", "https://10.0.0.5:8765"):
        assert NLIPClient(url, token=f" {A}\n").http.headers["authorization"] == f"Bearer {A}", url
        assert nlip_clients.NLIPAsyncClient(url, token=A).http.headers["authorization"] == f"Bearer {A}"
    for url in ("http://10.0.0.5:8765", "http://guard.example", "http://203.0.113.9", "http://[2001:db8::1]:8765"):
        with pytest.raises(ValueError, match="not sending an access token over plain http to") as e:
            NLIPClient(url, token=A)
        assert A not in str(e.value)
    for token in ("", "  ", "two words", "tab\there"):
        with pytest.raises(ValueError, match="empty or has spaces"):
            NLIPClient("https://guard.example", token=token)
    assert "authorization" not in NLIPClient("http://10.0.0.5:8765").http.headers, "no token, no header, and no objection to plain http"


def test_the_settings_of_a_client_come_from_the_environment(tmp_path):
    f = tmp_path / "token"
    f.write_text(f"# the token of this agent\n\n  claude-code   {A}  \n{B}\n")
    assert nlip_clients.settings_from_env({}) == {"base_url": "http://127.0.0.1:8765", "token": None, "ca_file": None}
    assert nlip_clients.settings_from_env({"NLIP_GUARD_URL": " https://guard.example:8443 ", "NLIP_GUARD_TOKEN": f" {A} ",
                                           "NLIP_GUARD_CA_FILE": "/etc/guard-ca.pem"}) == {
        "base_url": "https://guard.example:8443", "token": A, "ca_file": "/etc/guard-ca.pem"}
    assert nlip_clients.settings_from_env({"NLIP_GUARD_TOKEN_FILE": str(f)})["token"] == A, "the last field of the first entry"
    assert nlip_clients.read_token(f) == A
    (tmp_path / "bare").write_text(f"{B}\n")
    assert nlip_clients.read_token(tmp_path / "bare") == B
    (tmp_path / "none").write_text("# nothing\n")
    with pytest.raises(ValueError, match="no token in it"):
        nlip_clients.read_token(tmp_path / "none")
    with pytest.raises(ValueError, match="both set"):
        nlip_clients.settings_from_env({"NLIP_GUARD_TOKEN": A, "NLIP_GUARD_TOKEN_FILE": str(f)})
    with pytest.raises(OSError):
        nlip_clients.settings_from_env({"NLIP_GUARD_TOKEN_FILE": str(tmp_path / "no-such-file")})


def test_a_failure_is_described_without_a_path_or_a_secret():
    request = httpx.Request("POST", "https://guard.example/nlip/")
    status = lambda code: httpx.HTTPStatusError("x", request=request, response=httpx.Response(code))      # noqa: E731
    assert "access token" in nlip_clients.describe_failure(status(401)) and nlip_clients.describe_failure(status(401)).startswith("HTTP 401")
    assert "local callers only" in nlip_clients.describe_failure(status(403))
    assert nlip_clients.describe_failure(status(413)).startswith("HTTP 413") and nlip_clients.describe_failure(status(500)) == "HTTP 500"
    assert nlip_clients.describe_failure(status(429)).startswith("HTTP 429: the guard is limiting how often")
    assert nlip_clients.describe_failure(httpx.ConnectError("refused")) == "ConnectError"
    import ssl
    wrapped = httpx.ConnectError("tls")
    wrapped.__cause__ = ssl.SSLCertVerificationError("certificate verify failed: /etc/ssl/private/ca.pem")
    assert nlip_clients.describe_failure(wrapped) == "the guard's certificate is not trusted (NLIP_GUARD_CA_FILE)"


def test_the_tool_boundary_hook_says_when_the_guard_wanted_a_token_and_does_not_run_the_tool(monkeypatch):
    ran = []

    def refused(self, msg):
        raise httpx.HTTPStatusError("401", request=httpx.Request("POST", "http://guard.invalid/nlip/"), response=httpx.Response(401))
    monkeypatch.setattr(NLIPClient, "send", refused)

    @agents.guarded_tool("http://127.0.0.1:8765", token=A)
    def install(ecosystem, name, version=None):
        ran.append(name)
    with pytest.raises(agents.ToolBlocked) as e:
        install("pypi", "clean")
    assert ran == [] and e.value.verdict["decision"] == "block"
    assert e.value.verdict["reasons"][0].startswith("guard unavailable (fail-closed): HTTP 401") and "access token" in e.value.verdict["reasons"][0]
    assert A not in str(e.value) and A not in str(e.value.verdict)
    with pytest.raises(ValueError, match="plain http"):               # a token for a remote guard that is not https is a mistake to hear about now
        agents.guarded_tool("http://10.0.0.5:8765", token=A)


def test_the_egress_hook_removes_install_lines_when_it_may_not_send_its_token(monkeypatch):
    class Session(agents.EgressGuardMixin):
        guard_url, guard_token = "http://10.0.0.5:8765", A           # a token that would cross the network in clear: not sent

    rsp = NLIP_Factory.create_text("Run this:\n    pip install requests==2.19.0\nthen go on")
    out = run_sync(Session().egress(rsp))
    assert "pip install" not in out.extract_text() and "removed by egress guard" in out.extract_text()
    assert json_part(out, "egress_guard")["decision"] == "block"
