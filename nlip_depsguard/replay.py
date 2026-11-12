"""
replay.py - record real HTTP exchanges once, replay them offline.

    recording_hooks(dir)             httpx event hooks that store every response under dir/<key>.json.gz; use as
                                     httpx.AsyncClient(event_hooks=recording_hooks(dir)) so the client keeps its normal
                                     transport and proxy settings
    CachingTransport(inner, dir)     replays what is recorded, fetches and records (slim) what is missing
    ReplayTransport(dir)             serves recorded responses; anything not recorded raises httpx.ConnectError, which
                                     the guard treats as "intel unavailable" (fail-closed)
    python -m nlip_depsguard.replay slim SRC DST    keep only the fields the guard reads from PyPI responses (see slim_body)

A recording is one gzip-compressed JSON object per exchange (deterministic bytes: sorted keys, no timestamp).  Text
bodies are stored as text so they compress well; anything else as base64.

Used by scripts/live_check.py (record against the real services) and by tests and the evaluation (replay frozen data).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

_DROP = {"content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"}


def exchange_key(request: httpx.Request) -> str:
    h = hashlib.sha256()
    for part in (request.method.encode(), str(request.url).encode(), request.content or b""):
        h.update(part)
        h.update(b"\0")
    return h.hexdigest()[:32]


def _encode(method: str, url: str, request_body: bytes, status: int, headers: list, body: bytes) -> bytes:
    rec = {"method": method, "url": url, "request_body": base64.b64encode(request_body or b"").decode(),
           "status": status, "headers": [list(h) for h in headers]}
    try:
        rec["body_text"] = body.decode("utf-8")
    except UnicodeDecodeError:
        rec["body"] = base64.b64encode(body).decode()
    return gzip.compress(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode(), 9, mtime=0)


def _store(directory: Path, request: httpx.Request, status: int, headers: list, body: bytes) -> None:
    (directory / f"{exchange_key(request)}.json.gz").write_bytes(
        _encode(request.method, str(request.url), request.content, status, headers, body))


def _body(rec: dict) -> bytes:
    return rec["body_text"].encode() if "body_text" in rec else base64.b64decode(rec.get("body", ""))


def load(directory: Path, key: str):
    """The recorded exchange for this key, or None."""
    gz = directory / f"{key}.json.gz"
    return json.loads(gzip.decompress(gz.read_bytes())) if gz.exists() else None


_JSON_RELEASE_INFO = ("name", "version", "requires_dist", "requires_python", "yanked", "yanked_reason")
_JSON_RELEASE_FILE = ("packagetype", "filename", "url", "yanked", "python_version", "requires_python", "upload_time_iso_8601")


_METADATA_KEEP = ("metadata-version", "name", "version", "requires-dist", "requires-python", "provides-extra")


def _slim_metadata(text: str) -> str:
    """The core-metadata headers the guard reads (Requires-Dist, Requires-Python and the names that identify the release).
    Author names and emails, the summary, the classifiers and everything after the headers are dropped."""
    keep, take = [], False
    for line in text.replace("\r\n", "\n").partition("\n\n")[0].split("\n"):
        if line[:1] in (" ", "\t"):                                  # a folded continuation of the previous header
            if take:
                keep.append(line)
            continue
        take = line.split(":", 1)[0].strip().lower() in _METADATA_KEEP
        if take:
            keep.append(line)
    return "\n".join(keep) + "\n\n"


def _slim_vulnerability(v):
    """The guard reads `details` only as a fallback for a missing `summary`, and then only its first line (160 characters)."""
    if not isinstance(v, dict) or not isinstance(v.get("details"), str):
        return v
    lines = v["details"].strip().splitlines()
    return {**v, "details": lines[0][:160].rstrip() if lines else ""}


# What the guard reads from deps.dev and OSV (DepsDevOsvIntel and _osv_to_advisory in guard.py), by endpoint: a deps.dev package's
# versions (version, isDefault) and a version's dependency graph (nodes: relation, name, version, errors; edges; error); OSV's
# querybatch (the ids of each result, and its next_page_token), a query (its records and next_page_token) and one record.  A record
# keeps id, aliases, summary, withdrawn, database_specific.severity, severity[].type and .score, the "fixed" events of its ranges,
# and details only when it has no summary, cut to the start from which the guard reads the same first line (_details_start).
_DEPSDEV_PACKAGE = {"versions": {"versionKey": {"version": None}, "isDefault": None}}
_DEPSDEV_DEPENDENCIES = {"nodes": {"relation": None, "versionKey": {"name": None, "version": None}, "errors": None},
                         "edges": {"fromNode": None, "toNode": None}, "error": None}
_OSV_QUERYBATCH = {"results": {"vulns": {"id": None}, "next_page_token": None}}
_OSV_RECORD = ("id", "aliases", "summary", "withdrawn")
_SUMMARY_CHARS = 160                    # what guard._osv_to_advisory reads of a summary or of the details


def _project(value, spec):
    """value with only the keys that spec names, at every level; a list item by item; None keeps a value whole."""
    if spec is None:
        return value
    if isinstance(value, list):
        return [_project(v, spec) for v in value]
    if isinstance(value, dict):
        return {k: _project(value[k], sub) for k, sub in spec.items() if k in value}
    return value


def _details_start(details: str) -> str:
    """The shortest start of the stripped details from which the guard reads the same summary as from the whole text: the first
    line cut at 160 characters, and one character more for each blank that strip() would otherwise take off the end of the cut."""
    text = details.strip()
    want = text.split("\n")[0][:_SUMMARY_CHARS]
    k = len(want)
    while text[:k].strip().split("\n")[0][:_SUMMARY_CHARS] != want:
        k += 1
    return text[:k]


def _slim_record(r):
    if not isinstance(r, dict):
        return r
    out = {k: r[k] for k in _OSV_RECORD if k in r}
    ds = r.get("database_specific")
    if isinstance(ds, dict) and "severity" in ds:
        out["database_specific"] = {"severity": ds["severity"]}
    if "severity" in r:
        out["severity"] = _project(r["severity"], {"type": None, "score": None})
    affected = []
    for a in r.get("affected") if isinstance(r.get("affected"), list) else []:
        ranges = []
        for rg in (a.get("ranges") or []) if isinstance(a, dict) else []:
            events = [{"fixed": e["fixed"]} for e in (rg.get("events") or []) if isinstance(e, dict) and "fixed" in e] \
                if isinstance(rg, dict) else []
            if events:
                ranges.append({"events": events})
        if ranges:
            affected.append({"ranges": ranges})
    if affected:
        out["affected"] = affected
    if not r.get("summary") and "details" in r:
        out["details"] = _details_start(r["details"]) if isinstance(r["details"], str) else r["details"]
    return out


def _slim_depsdev_osv(u, body: bytes):
    """slim_body for deps.dev and OSV, or None for an endpoint the guard does not ask."""
    parts = u.path.split("/")
    if u.netloc == "api.deps.dev" and parts[1:3] == ["v3", "systems"] and len(parts) > 4 and parts[4] == "packages":
        if len(parts) == 6:
            return _project(json.loads(body), _DEPSDEV_PACKAGE)
        if len(parts) == 8 and parts[6] == "versions" and parts[7].endswith(":dependencies"):
            return _project(json.loads(body), _DEPSDEV_DEPENDENCIES)
    elif u.netloc == "api.osv.dev" and u.path == "/v1/querybatch":
        return _project(json.loads(body), _OSV_QUERYBATCH)
    elif u.netloc == "api.osv.dev" and u.path == "/v1/query":
        d = json.loads(body)
        out = {k: d[k] for k in ("next_page_token",) if k in d}
        if "vulns" in d:
            out["vulns"] = [_slim_record(v) for v in d["vulns"]] if isinstance(d["vulns"], list) else d["vulns"]
        return out
    elif u.netloc == "api.osv.dev" and u.path.startswith("/v1/vulns/"):
        return _slim_record(json.loads(body))
    return None


def slim_body(url: str, status: int, body: bytes) -> bytes:
    """Keep only what the guard reads from a PyPI, deps.dev or OSV response, so thousands of packages fit in a few MB and no
    author names, emails or long advisory texts are redistributed: a release JSON loses its long description, file hashes and
    all but the first line of each advisory's details, the simple index its file list, a wheel's .metadata everything except the
    dependency headers, and a deps.dev or OSV answer every field the guard does not read (_slim_depsdev_osv).  Other hosts,
    other paths and error responses are returned unchanged."""
    u = urlsplit(url)
    if status != 200:
        return body
    try:
        if u.netloc == "pypi.org" and u.path.startswith("/pypi/") and u.path.endswith("/json"):
            d = json.loads(body)
            if len(u.path.strip("/").split("/")) == 4:                     # /pypi/<name>/<version>/json
                info = d.get("info") or {}
                out = {"info": {k: info[k] for k in _JSON_RELEASE_INFO if k in info},
                       "urls": [{k: f[k] for k in _JSON_RELEASE_FILE if k in f} for f in d.get("urls") or []],
                       "vulnerabilities": [_slim_vulnerability(v) for v in d.get("vulnerabilities") or []]}
            else:                                                          # /pypi/<name>/json: only the release names are read
                out = {"info": {k: (d.get("info") or {}).get(k) for k in ("name", "version")},
                       "releases": {v: [] for v in (d.get("releases") or {})}}
            return json.dumps(out, sort_keys=True, separators=(",", ":")).encode()
        if u.netloc == "pypi.org" and u.path.startswith("/simple/"):
            d = json.loads(body)
            if "versions" in d:
                return json.dumps({"meta": d.get("meta"), "name": d.get("name"), "versions": d["versions"]},
                                  sort_keys=True, separators=(",", ":")).encode()
        if u.netloc == "files.pythonhosted.org" and u.path.endswith(".metadata"):
            return _slim_metadata(body.decode("utf-8")).encode()
        if u.netloc in ("api.deps.dev", "api.osv.dev"):
            out = _slim_depsdev_osv(u, body)
            if out is not None:
                return json.dumps(out, sort_keys=True, separators=(",", ":")).encode()
    except (ValueError, UnicodeDecodeError):
        pass
    return body


def recording_hooks(directory, slim: bool = False) -> dict:
    """slim=True stores slim_body() of every response; the client still receives the full response."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)

    async def on_response(response: httpx.Response) -> None:
        body = await response.aread()
        headers = [(k, v) for k, v in response.headers.items() if k.lower() not in _DROP]
        if slim:
            body = slim_body(str(response.request.url), response.status_code, body)
        _store(d, response.request, response.status_code, headers, body)

    return {"response": [on_response]}


class CachingTransport(httpx.AsyncBaseTransport):
    """Serve recorded exchanges; fetch through `inner` and record (slim) the ones that are missing.  A long recording
    run can be stopped and resumed, a complete recording replays with no network call (`fetched` stays 0), and the
    guard sees the same slim response whether it was just fetched or replayed.  Only answers (200, 404) are recorded:
    a timeout or a 5xx is passed on so the guard fails closed, and is not frozen into the recording."""
    RECORDED = (200, 404)

    def __init__(self, inner: httpx.AsyncBaseTransport, directory, slim: bool = True):
        self.inner = inner
        self.dir = Path(directory)
        self.slim = slim
        self.fetched = 0
        self.dir.mkdir(parents=True, exist_ok=True)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        rec = load(self.dir, exchange_key(request))
        if rec is not None:
            return httpx.Response(rec["status"], headers=[tuple(h) for h in rec["headers"]], content=_body(rec), request=request)
        resp = await self.inner.handle_async_request(request)
        body = await resp.aread()
        headers = [(k, v) for k, v in resp.headers.items() if k.lower() not in _DROP]
        if resp.status_code in self.RECORDED:
            if self.slim:
                body = slim_body(str(request.url), resp.status_code, body)
            _store(self.dir, request, resp.status_code, headers, body)
            self.fetched += 1
        return httpx.Response(resp.status_code, headers=headers, content=body, request=request)

    async def aclose(self) -> None:
        """No-op: many short-lived clients share one transport, and each closes it when it ends.  Call close()."""

    async def close(self) -> None:
        await self.inner.aclose()


class ReplayTransport(httpx.AsyncBaseTransport):
    def __init__(self, directory):
        self.dir = Path(directory)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        rec = load(self.dir, exchange_key(request))
        if rec is None:
            raise httpx.ConnectError(f"not in recorded snapshot: {request.method} {request.url}", request=request)
        return httpx.Response(rec["status"], headers=[tuple(h) for h in rec["headers"]], content=_body(rec), request=request)


def slim(src: Path, dst: Path) -> tuple:
    """Re-encode every recording under src into dst with slim_body applied.  Returns (files, bytes_before, bytes_after)."""
    n = before = after = 0
    for p in sorted(src.rglob("*.json.gz")):
        rec = json.loads(gzip.decompress(p.read_bytes()))
        body = slim_body(rec["url"], rec["status"], _body(rec))
        out = dst / p.relative_to(src)
        out.parent.mkdir(parents=True, exist_ok=True)
        data = _encode(rec["method"], rec["url"], base64.b64decode(rec.get("request_body", "")), rec["status"], rec["headers"], body)
        size = p.stat().st_size                                   # before writing: src and dst may be the same folder
        out.write_bytes(data)
        n, before, after = n + 1, before + size, after + len(data)
    return n, before, after


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "slim":
        files, b, a = slim(Path(sys.argv[2]), Path(sys.argv[3]))
        print(f"slimmed {files} recordings: {b / 1e6:.1f} MB -> {a / 1e6:.1f} MB")
    else:
        sys.exit(__doc__)
