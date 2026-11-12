"""
nlip_clients.py - minimal NLIP HTTP clients (plain httpx + nlip_sdk message model).

A client of a guard that wants access tokens (access.py) and speaks TLS needs two more things, and takes them as arguments or from
the environment (settings_from_env): the access token (NLIP_GUARD_TOKEN, or NLIP_GUARD_TOKEN_FILE) and the certificate authority
that signed the guard's certificate (NLIP_GUARD_CA_FILE; that one only is trusted).  A token is never sent over plain http to
another machine.
"""
import os
import ssl
from pathlib import Path
from typing import Optional

import httpx
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from . import access

DEFAULT_URL = "http://127.0.0.1:8765"


def read_token(path) -> str:
    """The token in a file: the last field of its first line that is neither blank nor a comment ("token" or "name token", as
    in the guard's own token file, whose first entry this then is)."""
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line.split()[-1]
    raise ValueError(f"{path}: no token in it")


def settings_from_env(env=None) -> dict:
    """{"base_url", "token", "ca_file"} from NLIP_GUARD_URL (default http://127.0.0.1:8765), NLIP_GUARD_TOKEN or
    NLIP_GUARD_TOKEN_FILE, and NLIP_GUARD_CA_FILE: the keyword arguments of NLIPClient and NLIPAsyncClient."""
    env = os.environ if env is None else env
    token, token_file = env.get("NLIP_GUARD_TOKEN", "").strip(), env.get("NLIP_GUARD_TOKEN_FILE", "").strip()
    if token and token_file:
        raise ValueError("NLIP_GUARD_TOKEN and NLIP_GUARD_TOKEN_FILE are both set: which one?")
    if token_file:
        token = read_token(token_file)
    return {"base_url": env.get("NLIP_GUARD_URL", "").strip() or DEFAULT_URL, "token": token or None,
            "ca_file": env.get("NLIP_GUARD_CA_FILE", "").strip() or None}


def http_args(base_url: str, token: Optional[str] = None, ca_file: Optional[str] = None) -> dict:
    """The httpx arguments for a client of the guard at base_url: the token as a bearer header, and for https the certificate
    authority to trust (that one, not the system's).  A token is not sent over plain http except to this machine."""
    url = httpx.URL(base_url)
    args: dict = {}
    if token is not None:
        token = token.strip()
        if not token or any(c.isspace() for c in token):
            raise ValueError("the access token is empty or has spaces in it")
        if url.scheme != "https" and not (url.host == "localhost" or access.is_loopback((url.host, 0))):
            raise ValueError(f"not sending an access token over plain http to {url.host}: use https")
        args["headers"] = {"Authorization": f"Bearer {token}"}
    if ca_file:
        args["verify"] = ssl.create_default_context(cafile=str(ca_file))
    return args


def describe_failure(err: Exception) -> str:
    """A short reason for a person to read when the guard could not be asked or did not answer.  No paths, no secrets."""
    if isinstance(err, httpx.HTTPStatusError):
        code = err.response.status_code
        hint = {401: ": the guard wants an access token (NLIP_GUARD_TOKEN) or did not accept this one",
                403: ": the guard does not answer this caller (it has no access tokens and answers local callers only)",
                413: ": the message was too large",
                429: ": the guard is limiting how often this caller may ask; try again in a moment"}.get(code, "")
        return f"HTTP {code}{hint}"
    seen, e = set(), err
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        if isinstance(e, ssl.SSLCertVerificationError):
            return "the guard's certificate is not trusted (NLIP_GUARD_CA_FILE)"
        e = e.__cause__ or e.__context__
    return type(err).__name__


def json_parts(msg: NLIP_Message, label: str) -> list:
    """Every structured JSON part with an exact label, submessages in order, then the message itself.

    Done by hand on purpose: NLIP_Message.extract_field_list(..., label=...) matches *unlabeled* parts
    for any requested label in nlip_sdk 0.1.3 (see test_nlip_facts.py)."""
    out = [sm.content for sm in msg.submessages or []
           if sm.format == "structured" and sm.subformat.lower() == "json" and (sm.label or "").lower() == label]
    if msg.format == "structured" and msg.subformat.lower() == "json" and (msg.label or "").lower() == label:
        out.append(msg.content)
    return out


def json_part(msg: NLIP_Message, label: str) -> Optional[dict]:
    """The first structured JSON part with an exact label (see json_parts), or None."""
    parts = json_parts(msg, label)
    return parts[0] if parts else None


def vet_message(ecosystem: str, name: str, version: Optional[str] = None, include: Optional[list] = None,
                extras: Optional[list] = None) -> NLIP_Message:
    """Ask the guard about one package.  include=["cyclonedx"] also asks for a CycloneDX bill of materials.  extras: the extras the
    install asks for (["socks"] for requests[socks]); what they add is vetted too."""
    body = {"ecosystem": ecosystem, "name": name}
    if version:
        body["version"] = version
    if extras:
        body["extras"] = [extras] if isinstance(extras, str) else list(extras)
    msg = NLIP_Factory.create_text(f"vet {ecosystem}:{name}{'==' + version if version else ''}")
    msg.add_json(body, label="install_request")
    if include:
        msg.add_json({"include": list(include)}, label="options")
    return msg


def first_verdict(rsp: NLIP_Message) -> dict:
    """The first per-package verdict of a guard response.  A response without one is an error, never an "allow".

    The guard answers {"decision": "allow", "applicable": false, "verdicts": []} when it finds no install request in a
    message, and a misspelt field name ("eco" for "ecosystem") looks exactly like that.  The guard cannot tell a message
    that was never about an install from one that was meant to be, so the caller that asked about a package must not read
    "nothing to vet" as permission."""
    body = json_part(rsp, "verdict")
    if body is None:
        raise RuntimeError(f"no verdict in response: {rsp.to_json()[:300]}")
    if not body.get("verdicts"):
        raise RuntimeError("the guard found no install request in the message, so nothing was vetted")
    return body["verdicts"][0]


class NLIPClient:
    def __init__(self, base_url: str = DEFAULT_URL, timeout: float = 90.0, token: Optional[str] = None, ca_file: Optional[str] = None):
        self.base = base_url.rstrip("/")
        self.http = httpx.Client(timeout=timeout, **http_args(self.base, token, ca_file))

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def send(self, msg: NLIP_Message) -> NLIP_Message:
        r = self.http.post(f"{self.base}/nlip/", json=msg.to_dict())   # trailing slash matters: /nlip 307-redirects
        r.raise_for_status()
        return NLIP_Message.model_validate(r.json())

    def vet(self, ecosystem: str, name: str, version: Optional[str] = None) -> dict:
        return first_verdict(self.send(vet_message(ecosystem, name, version)))

    def vet_with_bom(self, ecosystem: str, name: str, version: Optional[str] = None) -> tuple:
        """(verdict, CycloneDX bill of materials or None) for one package."""
        rsp = self.send(vet_message(ecosystem, name, version, include=["cyclonedx"]))
        return first_verdict(rsp), json_part(rsp, "cyclonedx")


class NLIPAsyncClient:
    def __init__(self, base_url: str = DEFAULT_URL, timeout: float = 90.0, token: Optional[str] = None, ca_file: Optional[str] = None):
        self.base = base_url.rstrip("/")
        self.http = httpx.AsyncClient(timeout=timeout, **http_args(self.base, token, ca_file))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.http.aclose()

    async def send(self, msg: NLIP_Message) -> NLIP_Message:
        r = await self.http.post(f"{self.base}/nlip/", json=msg.to_dict())
        r.raise_for_status()
        return NLIP_Message.model_validate(r.json())
