"""
access.py - who may ask the guard, and how much.

The guard is a security control, so it is also something to attack: whoever can send it a message makes it fetch from the
registry and write to its audit log.  This module is the front door of the NLIP service (guard_server.py): one ASGI middleware
in front of everything the service answers except the health checks.

  * Access tokens.  With NLIP_GUARD_TOKENS_FILE set, every request must carry "Authorization: Bearer <token>" for a token in
    that file, else 401.  Each token has a name, and the name goes into the audit log, so the log says who asked.  ECMA-434
    7.2.1 (Profile 2) asks NLIP agents to authenticate their clients; this is the simple form of that.
  * No tokens, no strangers.  Without tokens the service answers callers on a loopback address only (403 for the rest), so
    that "uvicorn --host 0.0.0.0" with no configuration is not an open service.  NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS=1 turns
    that off, for a deployment where something in front of the guard does the authenticating.  (Behind a reverse proxy on the
    same machine every caller looks local: set tokens there too.  And do not give uvicorn --forwarded-allow-ips '*': then any
    caller can say where it comes from.)
  * A limit on the size of a message (NLIP_GUARD_MAX_BODY, 256 KiB unless set): 413 above it, before the message is read.
  * A limit on how often one caller may ask (NLIP_GUARD_RATE, 600 a minute unless set, 0 for none): 429 above it.  ECMA-434 7.2.5
    asks NLIP agents to throttle unauthenticated and authenticated clients alike, "to prevent flooding and denial-of-service
    attacks".  A caller is the name of its token, or its address when the guard has no tokens; requests that are turned away for
    want of a valid token (or of a local address) are charged to the address they came from, so that guessing tokens is
    throttled too and does not use up the budget of a caller that has one.

Not done here: TLS (ECMA-434 7.1.1), which uvicorn serves (--ssl-keyfile, --ssl-certfile; docs/nlip-interface.md).  The health
checks (/health, /health/live, /health/ready) answer everyone, and are not counted: they say nothing about decisions.  A request
that is turned away is logged (the process log, not the audit log: that one holds decisions, and anybody could fill it).

Token file: one token per line, "name token" or just "token" (it is then named after a digest of itself); blank lines and lines
that start with # are ignored.  A token is at least 16 printable characters without spaces.  The file is read once, at start-up:
change the tokens, restart the service.  It holds the tokens in clear, so keep it readable by the service only (chmod 600):
    python -c "import secrets; print('claude-code', secrets.token_urlsafe(32))" >> tokens.txt
"""
from __future__ import annotations

import contextvars
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import stat
import time
from collections import OrderedDict
from pathlib import Path
from typing import Optional

log = logging.getLogger("nlip_depsguard.access")

_caller: contextvars.ContextVar = contextvars.ContextVar("depsguard_caller", default=None)     # who is asking, for the audit log
MIN_TOKEN = 16
DEFAULT_MAX_BODY = 256 * 1024
DEFAULT_RATE = 600                              # requests a minute for one caller
OPEN_PATHS = ("/health",)                       # and everything below it
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
_TOKEN = re.compile(r"^[\x21-\x7e]+$")


def caller() -> dict:
    """Who is asking, as the audit log records it: {"principal": name of the token, "peer": address}.  A part that is not known
    (no tokens are configured; the connection has no address) is left out.  Empty outside a request."""
    return dict(_caller.get() or {})


class Tokens:
    """The tokens that may ask the guard, by name.  Only their SHA-256 digests are kept."""

    def __init__(self, entries, lines=None):
        """entries: (name, token) pairs, name "" for a token without one.  lines: where each came from, for the messages."""
        self._entries: list = []
        names, digests = set(), set()
        for i, (name, token) in enumerate(entries):
            where = f"line {lines[i]}" if lines else f"entry {i + 1}"
            if len(token) < MIN_TOKEN or not _TOKEN.match(token):
                raise ValueError(f"{where}: a token is at least {MIN_TOKEN} printable characters, no spaces")
            digest = hashlib.sha256(token.encode("ascii")).digest()
            name = name or "token-" + digest.hex()[:8]
            if not _NAME.match(name):
                raise ValueError(f"{where}: token name {name!r}: letters, digits and . _ @ - only, at most 64 characters")
            if name in names or digest in digests:
                raise ValueError(f"{where}: token {name!r}: a name or a token is listed twice")
            names.add(name)
            digests.add(digest)
            self._entries.append((name, digest))
        if not self._entries:
            raise ValueError("no tokens: an empty list would mean that nobody may ask (or, misread, that anybody may)")

    @classmethod
    def parse(cls, text: str, source: str = "token file") -> "Tokens":
        entries, lines = [], []
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            if len(fields) > 2:
                raise ValueError(f"{source}, line {n}: expected 'name token' or 'token'")
            entries.append((fields[0], fields[1]) if len(fields) == 2 else ("", fields[0]))
            lines.append(n)
        try:
            return cls(entries, lines)
        except ValueError as e:
            raise ValueError(f"{source}, {e}" if str(e).startswith("line ") else f"{source}: {e}") from None

    @classmethod
    def load(cls, path) -> "Tokens":
        return cls.parse(Path(path).read_text(), str(path))

    @property
    def names(self) -> list:
        return [n for n, _ in self._entries]

    def check(self, presented: str) -> Optional[str]:
        """The name of the token that was presented, None if it is none of them.  Every token is compared, whatever the
        outcome, and the comparison is on digests of equal length, so the time taken says nothing about which one was close."""
        digest = hashlib.sha256(presented.encode("utf-8", "replace")).digest()
        found = None
        for name, stored in self._entries:
            if hmac.compare_digest(digest, stored):
                found = name
        return found


def bearer(scope) -> str:
    """The token of the first Authorization header, "" when there is none or it is not a Bearer one."""
    for key, value in scope.get("headers") or []:
        if key == b"authorization":
            parts = value.decode("latin-1").split(None, 1)
            return parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else ""
    return ""


def is_loopback(client) -> bool:
    """True for a peer on a loopback address, and for no peer address at all (a unix socket, or a call in the same process).
    Anything that is not an address (a host name) is not known to be local."""
    if not client:
        return True
    try:
        ip = ipaddress.ip_address(str(client[0]))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped                                 # ::ffff:127.0.0.1 is 127.0.0.1: some Python releases (3.12.3) do not look through the mapping
    return ip.is_loopback


def _where(client) -> str:
    return f"{client[0]}:{client[1]}" if client else "-"


async def _reply(send, status: int, detail: str, headers=()) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *headers]})
    await send({"type": "http.response.body", "body": body})


class Throttle:
    """A token bucket for each caller: `per_minute` requests a minute on average, and a burst of up to ten seconds' worth (at
    least ten requests) after a quiet spell.  It remembers at most `max_callers` callers, the most recently seen ones: a flood
    from more sources than that starts the others over with a full bucket, which is the price of a table that cannot grow."""

    def __init__(self, per_minute: int, clock=time.monotonic, max_callers: int = 10_000):
        self.per_second = per_minute / 60.0
        self.burst = max(10, per_minute // 6)
        self.clock, self.max_callers = clock, max_callers
        self._buckets: OrderedDict = OrderedDict()                 # caller -> (tokens, when they were counted, whether the last was refused)

    def take(self, caller: str):
        """(0.0, False) when this request may go on, else (the seconds until it could, whether this is the first refusal in a row)."""
        now = self.clock()
        tokens, stamp, refused = self._buckets.pop(caller, (float(self.burst), now, False))
        tokens = min(float(self.burst), tokens + max(0.0, now - stamp) * self.per_second)
        if tokens >= 1.0:
            self._buckets[caller] = (tokens - 1.0, now, False)
            result = (0.0, False)
        else:
            self._buckets[caller] = (tokens, now, True)
            result = ((1.0 - tokens) / self.per_second, not refused)
        while len(self._buckets) > self.max_callers:
            self._buckets.popitem(last=False)
        return result


class _TooBig(BaseException):
    """Raised out of the message reader.  Not an Exception: FastAPI turns any Exception raised while it reads a body into a
    400, and this has to come out as the 413 it is."""


class AccessMiddleware:
    def __init__(self, app, tokens: Optional[Tokens] = None, max_body: int = DEFAULT_MAX_BODY, allow_remote: bool = False,
                 rate: int = 0, clock=time.monotonic):
        self.app, self.tokens, self.max_body, self.allow_remote = app, tokens, int(max_body), bool(allow_remote)
        self.throttle = Throttle(int(rate), clock) if int(rate) > 0 else None

    async def _slow_down(self, send, caller: str, scope, why: str) -> bool:
        """Charge a request to `caller`; when it is over the limit, answer 429 and say True."""
        if self.throttle is None:
            return False
        wait, first = self.throttle.take(caller)
        if not wait:
            return False
        if first:                                                    # once for a run of them: the log is not the place to be flooded
            log.warning("throttled %s %s from %s: %s asked too often", scope.get("method"), scope.get("path", ""), _where(scope.get("client")), why)
        await _reply(send, 429, "too many requests: slow down", [(b"retry-after", str(max(1, math.ceil(wait))).encode())])
        return True

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "lifespan":
            return await self.app(scope, receive, send)
        if kind != "http":                                           # the service has no websockets, and one must not get past the checks below
            if kind == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        path, client = scope.get("path", ""), scope.get("client")
        if any(path == p or path.startswith(p + "/") for p in OPEN_PATHS):
            return await self.app(scope, receive, send)
        name = None
        address = "address " + (str(client[0])[:64] if client else "-")
        if self.tokens is not None:
            name = self.tokens.check(bearer(scope))
            if name is None:                                         # the same answer for a missing and a wrong token
                if await self._slow_down(send, address, scope, "an address that has no valid token"):
                    return
                log.warning("denied %s %s from %s: no valid token", scope.get("method"), path, _where(client))
                return await _reply(send, 401, "authentication required", [(b"www-authenticate", b"Bearer")])
        elif not self.allow_remote and not is_loopback(client):
            if await self._slow_down(send, address, scope, "an address that is not local"):
                return
            log.warning("denied %s %s from %s: no tokens are configured, local callers only", scope.get("method"), path, _where(client))
            return await _reply(send, 403, "this guard has no access tokens configured and answers local callers only "
                                           "(NLIP_GUARD_TOKENS_FILE)")
        if await self._slow_down(send, f"token {name}" if name else address, scope, f"token {name}" if name else "this address"):
            return
        length = next((v for k, v in scope.get("headers") or [] if k == b"content-length"), None)
        if length is not None and (not length.isdigit() or int(length) > self.max_body):
            log.warning("denied %s %s from %s: a message of %s bytes", scope.get("method"), path, _where(client),
                        length.decode("latin-1")[:20])
            return await _reply(send, 413, f"a message may be at most {self.max_body} bytes")
        seen, started = 0, False

        async def limited():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body") or b"")
                if seen > self.max_body:                              # a body that did not say how long it is
                    raise _TooBig
            return message

        async def watching(message):
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        who = {k: v for k, v in (("principal", name), ("peer", str(client[0])[:64] if client else None)) if v}
        mark = _caller.set(who)
        try:
            await self.app(scope, limited, watching)
        except _TooBig:
            log.warning("denied %s %s from %s: a message of more than %d bytes", scope.get("method"), path, _where(client), self.max_body)
            if not started:
                await _reply(send, 413, f"a message may be at most {self.max_body} bytes")
        finally:
            _caller.reset(mark)


def _warn_if_shared(path: str) -> None:
    """The token file holds the tokens in clear: say so when other users of the machine can read it."""
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return
    if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
        log.warning("access: %s can be used by other users of this machine (mode %04o) and it holds the tokens in clear: chmod 600 it",
                    path, stat.S_IMODE(mode))


def settings(env=None) -> dict:
    """AccessMiddleware's arguments from the environment.  A setting that cannot work is an error here, at start-up: a typo in
    the name of the token file must not quietly mean "no authentication"."""
    env = os.environ if env is None else env
    flag = lambda name: env.get(name, "").strip().lower() in ("1", "true", "yes", "on")      # noqa: E731
    path = env.get("NLIP_GUARD_TOKENS_FILE", "").strip()
    try:
        max_body = int(env.get("NLIP_GUARD_MAX_BODY", "").strip() or DEFAULT_MAX_BODY)
    except ValueError:
        raise ValueError("NLIP_GUARD_MAX_BODY must be a number of bytes") from None
    if max_body < 1024:
        raise ValueError("NLIP_GUARD_MAX_BODY must be at least 1024 bytes")
    try:
        rate = int(env.get("NLIP_GUARD_RATE", "").strip() or DEFAULT_RATE)
    except ValueError:
        rate = -1
    if rate < 0:
        raise ValueError("NLIP_GUARD_RATE must be a number of requests a minute for one caller, or 0 for no limit")
    tokens = None
    if path:
        try:
            tokens = Tokens.load(path)
        except OSError as e:
            raise ValueError(f"NLIP_GUARD_TOKENS_FILE: cannot read {path}: {e.strerror or type(e).__name__}") from None
        except ValueError as e:
            raise ValueError(f"NLIP_GUARD_TOKENS_FILE: {e}") from None
        _warn_if_shared(path)
    return {"tokens": tokens, "max_body": max_body, "allow_remote": flag("NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS"), "rate": rate}


def install(app, env=None) -> None:
    """Put the front door in front of a FastAPI app (before it starts)."""
    cfg = settings(env)
    app.add_middleware(AccessMiddleware, **cfg)
    if cfg["tokens"] is not None:
        log.info("access: %d tokens (%s)", len(cfg["tokens"].names), ", ".join(cfg["tokens"].names))
    elif cfg["allow_remote"]:
        log.warning("access: NO TOKENS and remote callers allowed: the guard answers anybody who can reach it")
    else:
        log.warning("access: no tokens configured, so only callers on a loopback address are answered")
    if not cfg["rate"]:
        log.warning("access: no limit on how often a caller may ask (NLIP_GUARD_RATE=0)")
