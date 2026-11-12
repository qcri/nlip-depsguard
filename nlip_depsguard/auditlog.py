#!/usr/bin/env python3
"""
auditlog.py - the guard's own record of every decision, written so that a later change to it shows.

Why it exists.  ECMA-434 7.2.4 asks for agent behaviour that is "auditable for compliance and forensic needs", and the proposed
entry 7.3.4 (docs/ECMA-434-proposal.md) asks that each decision, its reasons and the identifier of the vulnerability data used
be recorded.  A verdict that is only handed back to the caller is recorded by the caller, if at all.  With NLIP_GUARD_AUDIT
set, the guard writes one line per decision itself, before the verdict leaves it.

What a line holds: when; which package was asked for and what it resolved to (name, versions, Package-URL); the decision and
its reasons; the size of the closure and a digest of it; the advisory ids; the data (snapshot id) and policy the decision
rested on; how it was reached (cache, registry calls); and who asked (the entry point).  It does not hold the text of the
conversation, package contents or the bill of materials.  Strings pass through a filter that removes credentials from URLs and
well-known token formats.  The filter is best effort: keep the file readable only by those who may read it.

How a change shows.  Every line carries a sequence number, the hash (SHA-256) of the line before it and its own hash.  Editing,
removing, inserting or reordering a line breaks the chain at that line, and `verify` says where.  The hash alone stops accidents
and casual edits only: whoever can write the file can rewrite all of it.  With a key (HMAC-SHA-256, held by the guard and the
verifier, not by the agent) a rewrite made without the key is found too.  Removing the last lines leaves a valid chain, so that
is found only by comparing with a head (sequence number and hash of the last line) noted somewhere else: `verify --anchor`.
Not covered: someone who holds both the file and the key, the guard process itself writing false lines, and anything that
needs the log to leave the machine.

    python -m nlip_depsguard.auditlog verify audit.jsonl [--key-file KEY] [--anchor SEQ:HASH ...] [--json]     exit 0 = chain intact, 1 = not
    python -m nlip_depsguard.auditlog head   audit.jsonl              prints SEQ:HASH of the last line: note it somewhere else
    python -m nlip_depsguard.auditlog show   audit.jsonl [-n 20]      the last decisions, one per line

The service reads its settings from the environment (guard_server.py, `from_env` below):
    NLIP_GUARD_AUDIT=<file>             write the log there
    NLIP_GUARD_AUDIT_KEY_FILE=<file>    sign every line with the key in this file (at least 16 bytes of secret)
    NLIP_GUARD_AUDIT_REQUIRED=1         no verdict other than a block leaves the guard unless its line is written
    NLIP_GUARD_AUDIT_FSYNC=1            flush every line to disk before answering
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import json
import logging
import math
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import fcntl
except ImportError:                                  # Windows: the lock between threads only, so one writing process
    fcntl = None

FORMAT = 1
GENESIS = "0" * 64                                   # "the line before" the first line
RESERVED = frozenset({"v", "seq", "ts", "event", "prev", "hash", "mac"})
TAIL_BYTES = 64 * 1024                               # how far back from the end the writer looks for the last line
MAX_STRING, MAX_ITEMS, MAX_DEPTH = 500, 100, 6
MIN_KEY = 16

log = logging.getLogger("nlip_depsguard.audit")


class AuditError(Exception):
    """A line could not be written, or the log is damaged so that the writer cannot continue it."""


# ---- what goes into a line ------------------------------------------------------------------------------------------------

_AUTH_HEADER = re.compile(r"(?i)\b(authorization\s*[:=]\s*)\S+(?:\s+\S+)?")
_BEARER = re.compile(r"(?i)\b(bearer\s+)(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,}")
_USERINFO = re.compile(r"(?<=://)[^/\s@]+@")
_SECRET_PARAM = re.compile(r"(?i)((?:^|[?&;\s])[\w.-]*(?:token|secret|password|passwd|pwd|apikey|api_key|api-key|auth|signature|sig|key)=)[^&\s#]+")
_TOKEN_FORMS = re.compile(r"\b(?:pypi-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}"
                          r"|npm_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b")


def redact(s: str) -> str:
    """Remove what looks like a credential: user:password@ in a URL, secret-named query parameters, Authorization headers,
    bearer tokens and a few well-known token formats.  Best effort, not a guarantee."""
    s = _AUTH_HEADER.sub(r"\1***", s)
    s = _BEARER.sub(r"\1***", s)
    s = _USERINFO.sub("***@", s)
    s = _SECRET_PARAM.sub(r"\1***", s)
    return _TOKEN_FORMS.sub("***", s)


def clean(obj, depth: int = 0):
    """A copy of `obj` that is JSON-safe (no floats, which would need one agreed spelling), size-limited and free of credentials."""
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, float):
        return repr(obj) if math.isfinite(obj) else None
    if isinstance(obj, str):
        s = redact(obj)
        return s if len(s) <= MAX_STRING else s[:MAX_STRING - 3] + "..."
    if depth >= MAX_DEPTH:
        return "..."
    if isinstance(obj, dict):
        return {str(k)[:100]: clean(v, depth + 1) for k, v in list(obj.items())[:MAX_ITEMS]}
    if isinstance(obj, (set, frozenset)):
        obj = sorted(obj, key=str)
    if isinstance(obj, (list, tuple)):
        return [clean(v, depth + 1) for v in list(obj)[:MAX_ITEMS]]
    return clean(str(obj), depth)


# ---- the chain ------------------------------------------------------------------------------------------------------------

def canonical(obj) -> str:
    """The one spelling that is hashed: sorted keys, no spaces, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(body: dict) -> str:
    return hashlib.sha256(canonical(body).encode("ascii")).hexdigest()


def mac_of(key: bytes, line_hash: str) -> str:
    return hmac.new(key, b"nlip-depsguard-audit/1:" + line_hash.encode("ascii", "replace"), hashlib.sha256).hexdigest()


def render(rec: dict) -> bytes:
    """The line as written (fields in reading order; the hash does not depend on the order)."""
    return (json.dumps(rec, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def last_line(fd: int):
    """(seq, hash, torn) of the last readable record, looking at most TAIL_BYTES back; None for an empty file.  `torn` means the
    file does not end in a newline: an earlier write was interrupted, and the next record starts a new line."""
    size = os.fstat(fd).st_size
    if size == 0:
        return None
    n = min(size, TAIL_BYTES)
    os.lseek(fd, size - n, os.SEEK_SET)
    chunk = os.read(fd, n)
    torn = not chunk.endswith(b"\n")
    pieces = chunk.split(b"\n")
    if size > n:
        pieces = pieces[1:]                          # the first piece may begin in the middle of a line
    for raw in reversed(pieces):
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if isinstance(rec, dict) and type(rec.get("seq")) is int and isinstance(rec.get("hash"), str) and len(rec["hash"]) == 64:
            return rec["seq"], rec["hash"], torn
    raise AuditError(f"no readable record in the last {n} bytes of the log: it is damaged (python -m nlip_depsguard.auditlog verify)")


class AuditLog:
    """Append-only, one JSON line per event.  Safe for several threads and (on POSIX) several processes writing the same file:
    the file is locked while the last line is read and the next one is appended, so the chain has no forks."""

    def __init__(self, path, key: Optional[bytes] = None, required: bool = False, fsync: bool = False, clock=time.time):
        if key is not None and len(key) < MIN_KEY:
            raise ValueError(f"the audit key must be at least {MIN_KEY} bytes (python -c 'import secrets; print(secrets.token_hex(32))')")
        self.path, self.key, self.required, self.fsync, self._clock = Path(path), key, bool(required), bool(fsync), clock
        self._lock = threading.Lock()
        self.written = 0
        self.errors = 0

    def _now(self) -> str:
        return datetime.fromtimestamp(self._clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    def write(self, event: str, /, **fields) -> dict:
        """Append one record and return it (with `seq` and `hash`).  Raises AuditError when it cannot be written."""
        clash = RESERVED & set(fields)
        if clash:
            raise ValueError(f"field names reserved for the chain: {sorted(clash)}")
        fields = clean(fields)
        try:
            with self._lock:
                rec = self._append(str(event), fields)
        except (OSError, AuditError) as e:
            self.errors += 1
            raise (e if isinstance(e, AuditError) else AuditError(f"{self.path}: {e}")) from None
        self.written += 1
        return rec

    def _append(self, event: str, fields: dict) -> dict:
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)
            last = last_line(fd)
            seq, prev, torn = (1, GENESIS, False) if last is None else (last[0] + 1, last[1], last[2])
            body = {"v": FORMAT, "seq": seq, "ts": self._now(), "event": event, **fields, "prev": prev}
            rec = {**body, "hash": digest(body)}
            if self.key:
                rec["mac"] = mac_of(self.key, rec["hash"])
            data = (b"\n" if torn else b"") + render(rec)
            n = os.write(fd, data)
            if n != len(data):
                raise AuditError(f"short write ({n} of {len(data)} bytes)")
            if self.fsync:
                os.fsync(fd)
            return rec
        finally:
            os.close(fd)                             # also releases the lock

    def head(self) -> Optional[dict]:
        return head(self.path)


def head(path) -> Optional[dict]:
    """{"seq", "hash"} of the last record of the log, None when there is none."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        return None
    try:
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_SH)
        last = last_line(fd)
    finally:
        os.close(fd)
    return None if last is None else {"seq": last[0], "hash": last[1]}


def read_key(path) -> bytes:
    key = Path(path).read_bytes().strip()
    if len(key) < MIN_KEY:
        raise ValueError(f"{path}: the key must be at least {MIN_KEY} bytes")
    return key


def from_env(env=None) -> Optional[AuditLog]:
    """The log the environment asks for, None when it asks for none.  Settings that make no sense together are an error, so that
    a misspelt variable cannot silently mean "no log"."""
    env = os.environ if env is None else env
    flag = lambda name: env.get(name, "").strip().lower() in ("1", "true", "yes", "on")      # noqa: E731
    path = env.get("NLIP_GUARD_AUDIT", "").strip()
    key_file = env.get("NLIP_GUARD_AUDIT_KEY_FILE", "").strip()
    required, fsync = flag("NLIP_GUARD_AUDIT_REQUIRED"), flag("NLIP_GUARD_AUDIT_FSYNC")
    if not path:
        stray = [n for n, on in (("NLIP_GUARD_AUDIT_KEY_FILE", key_file), ("NLIP_GUARD_AUDIT_REQUIRED", required),
                                 ("NLIP_GUARD_AUDIT_FSYNC", fsync)) if on]
        if stray:
            raise ValueError(f"{', '.join(stray)} set but NLIP_GUARD_AUDIT (the file to write) is not")
        return None
    return AuditLog(path, read_key(key_file) if key_file else None, required=required, fsync=fsync)


# ---- checking a log -------------------------------------------------------------------------------------------------------

def verify(path, key: Optional[bytes] = None, anchors=(), limit: int = 20) -> dict:
    """Check the whole chain.  `anchors` are (seq, hash-or-prefix) pairs noted earlier (see `head`): the log must contain that
    record, which is how removed last lines are found.  Returns a summary with `ok` and the problems found."""
    problems, notes = [], []
    events: dict = {}
    decisions: dict = {}
    wanted = {int(s): h.lower() for s, h in anchors}
    seen: dict = {}
    prev, last_seq, n, pending, macs = GENESIS, 0, 0, None, 0
    first_ts = last_ts = None
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
                if not isinstance(rec, dict):
                    raise ValueError("not an object")
            except ValueError:
                if pending is not None:
                    problems.append(f"line {pending}: not a record")
                pending = lineno
                continue
            n += 1
            seq, claimed, before = rec.get("seq"), rec.get("hash"), rec.get("prev")
            where = f"line {lineno} (seq {seq})"
            missing = [k for k in ("v", "seq", "ts", "event", "prev", "hash") if k not in rec]
            if missing or type(seq) is not int or not isinstance(claimed, str) or not isinstance(before, str):
                problems.append(f"line {lineno}: not a well-formed record" + (f" (missing {', '.join(missing)})" if missing else ""))
                pending = None
                continue
            if pending is not None:
                if before == prev and seq == last_seq + 1:
                    notes.append(f"line {pending}: an interrupted write (the record after it continues the chain without it)")
                else:
                    problems.append(f"line {pending}: not a record, and the chain does not continue past it")
                pending = None
            if rec["v"] != FORMAT:
                problems.append(f"{where}: format version {rec['v']!r}, this verifier reads {FORMAT}")
            try:
                intact = digest({k: v for k, v in rec.items() if k not in ("hash", "mac")}) == claimed
            except (TypeError, ValueError):
                intact = False
            if not intact:
                problems.append(f"{where}: the line does not match its own hash: it was changed")
            if before != prev or seq != last_seq + 1:
                problems.append(f"{where}: follows seq {last_seq}" + ("" if before == prev else " but does not chain to it") +
                                ": lines were removed, inserted or reordered")
            if key is not None:
                mac = rec.get("mac")
                if not (isinstance(mac, str) and hmac.compare_digest(mac, mac_of(key, claimed))):
                    problems.append(f"{where}: the MAC is missing or wrong: the line was written or changed without the key")
            elif "mac" in rec:
                macs += 1
            events[str(rec["event"])] = events.get(str(rec["event"]), 0) + 1
            if rec["event"] == "decision":
                decisions[str(rec.get("decision"))] = decisions.get(str(rec.get("decision")), 0) + 1
            first_ts = first_ts or rec["ts"]
            last_ts = rec["ts"]
            if seq in wanted:
                seen[seq] = claimed
            prev, last_seq = claimed, seq
    if pending is not None:
        notes.append(f"line {pending}: the last line is an interrupted write")
    if key is None and macs:
        notes.append(f"{macs} lines carry a MAC that was not checked: pass the key (--key-file)")
    for seq, want in sorted(wanted.items()):
        if seq > last_seq:
            problems.append(f"the log ends at seq {last_seq}, before the noted seq {seq}: lines at the end were removed")
        elif seq not in seen or not seen[seq].startswith(want):
            problems.append(f"the line at seq {seq} is not the one that was noted")
    return {"ok": not problems, "file": str(path), "records": n, "last_seq": last_seq, "head": f"{last_seq}:{prev}" if n else None,
            "key_checked": key is not None, "events": events, "decisions": decisions, "first_ts": first_ts, "last_ts": last_ts,
            "problems": problems[:limit], "problems_total": len(problems), "notes": notes[:limit]}


# ---- command line ---------------------------------------------------------------------------------------------------------

def _show(path, count: int) -> int:
    rows = collections.deque(maxlen=count)
    with open(path, "rb") as f:
        for raw in f:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("event") == "decision":
                rows.append(rec)
    for r in rows:
        q = r.get("request") or {}
        what = q.get("purl") or q.get("name") or "?"
        why = (r.get("reasons") or ["no known advisories in the resolved closure"])[0]
        print(f"{r['seq']:>6}  {r['ts']}  {str(r.get('decision')).upper():5}  {what}  {why[:90]}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check the chain; exit 0 when intact, 1 when not")
    v.add_argument("file")
    v.add_argument("--key-file", help="the key the log was written with: also checks the MAC of every line")
    v.add_argument("--anchor", action="append", default=[], metavar="SEQ:HASH", help="a head noted earlier (from `head`): that line must still be there")
    v.add_argument("--json", action="store_true", help="print the whole summary as JSON")
    h = sub.add_parser("head", help="print SEQ:HASH of the last line")
    h.add_argument("file")
    s = sub.add_parser("show", help="the last decisions, one per line")
    s.add_argument("file")
    s.add_argument("-n", type=int, default=20)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "head":
            r = head(a.file)
            print("none" if r is None else f"{r['seq']}:{r['hash']}")
            return 0 if r else 1
        if a.cmd == "show":
            return _show(a.file, a.n)
        anchors = []
        for x in a.anchor:
            seq, _, hx = x.partition(":")
            if not seq.isdigit() or len(hx) < 8:
                raise ValueError(f"--anchor wants SEQ:HASH (at least 8 hex digits of the hash), got {x!r}")
            anchors.append((int(seq), hx))
        res = verify(a.file, read_key(a.key_file) if a.key_file else None, anchors)
    except (OSError, ValueError) as e:
        print(f"auditlog: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(res, indent=1, sort_keys=True))
    else:
        print(f"{res['file']}: {res['records']} records, last seq {res['last_seq']}, "
              f"{'MACs checked' if res['key_checked'] else 'chain only (no key given)'}; "
              f"decisions {res['decisions'] or 'none'}; {res['first_ts'] or '-'} to {res['last_ts'] or '-'}")
        for p in res["problems"]:
            print("  PROBLEM:", p)
        if res["problems_total"] > len(res["problems"]):
            print(f"  ... and {res['problems_total'] - len(res['problems'])} more")
        for note in res["notes"]:
            print("  note:", note)
        print("intact" if res["ok"] else "NOT INTACT")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
