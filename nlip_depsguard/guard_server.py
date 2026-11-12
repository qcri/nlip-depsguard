"""
guard_server.py - the dependency guard exposed as an NLIP service.

    uvicorn nlip_depsguard.guard_server:app --port 8765        (make serve: the same, and it keeps the audit log, see below)
    ... NLIP_GUARD_BACKEND says where the advisories come from: snapshot (the default; the pinned snapshot in snapshot_data/,
        or in NLIP_GUARD_SNAPSHOT=<dir>), pypi (PyPI's own advisory field) or depsdev (deps.dev and OSV, live).  Case and
        spaces do not matter and an empty value is the default; any other value stops the service at start-up, so that a
        misspelt name cannot quietly pick another source.  NLIP_GUARD_SNAPSHOT with another backend stops it too.
    ... plus NLIP_GUARD_AUDIT=audit.jsonl to keep a tamper-evident record of every decision (auditlog.py);
        make serve keeps one in ~/.local/state/nlip-depsguard/audit.jsonl ($XDG_STATE_HOME/nlip-depsguard/ when that is set)
        unless told otherwise (the Makefile says how)
    ... and NLIP_GUARD_TOKENS_FILE=tokens.txt to answer only callers that present one of its access tokens (access.py);
        without it the service answers callers on a loopback address only.  TLS: uvicorn --ssl-keyfile ... --ssl-certfile ...
    ... and NLIP_GUARD_LOOKALIKE=off to stop warning about names one slip from a very popular package (lookalike.py);
        NLIP_GUARD_POPULAR=file to read the list of popular names from somewhere else

Request : NLIP message carrying structured JSON {"ecosystem","name","version"?} (or {"requests":[...]}),
          and/or free text containing install commands ("pip install requests==2.19.0").
          Optional: a JSON part labelled "options", {"include": ["cyclonedx"], "cyclonedx_version": "1.7"}.
Response: text summary + a structured JSON submessage labelled "verdict"
          + (when asked) one JSON submessage labelled "cyclonedx" per vetted package: a CycloneDX bill of materials.
The interface is documented in docs/nlip-interface.md.
"""
import asyncio
import json
import logging
import os
from typing import Optional

import httpx
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import NLIP_Session, SafeApplication, setup_server

from . import access
from . import auditlog
from . import guard
from . import lookalike
from . import sbom

INCLUDE = ("cyclonedx",)             # extra outputs a caller may ask for
BACKENDS = ("snapshot", "pypi", "depsdev")     # NLIP_GUARD_BACKEND; the first is the default, the mode the evaluation measured

log = logging.getLogger("nlip_depsguard.server")


def options_of(msg: NLIP_Message) -> dict:
    """The JSON part labelled "options", or {}.  Matched by exact label, as nlip_clients.json_part does."""
    for sm in msg.submessages or []:
        if sm.format == "structured" and str(sm.subformat).lower() == "json" and (sm.label or "").lower() == "options":
            obj = sm.content
            if isinstance(obj, str):
                try:
                    obj = json.loads(obj)
                except ValueError:
                    return {}
            return obj if isinstance(obj, dict) else {}
    return {}


class GuardSession(NLIP_Session):
    def __init__(self, app: "GuardApplication"):
        self.app = app

    async def execute(self, msg: NLIP_Message) -> NLIP_Message:
        reqs = guard.requests_from_message(msg)
        if not reqs:                       # explicit "not applicable": the caller decides what that means for it
            rsp = NLIP_Factory.create_text("No install request found: nothing to vet.")
            rsp.add_json({"decision": "allow", "applicable": False, "verdicts": []}, label="verdict")
            return rsp
        opts = options_of(msg)
        asked = opts.get("include") if isinstance(opts.get("include"), list) else []
        spec = opts.get("cyclonedx_version") if opts.get("cyclonedx_version") in sbom.SPEC_VERSIONS else sbom.DEFAULT_SPEC
        context = {"via": "nlip", **access.caller()}      # who asked, for the audit log: the name of the token, the address
        verdicts = await asyncio.gather(*(self.app.guard.vet(r, context=context) for r in reqs))
        overall = max((v["decision"] for v in verdicts), key=guard.RANK.__getitem__)
        rsp = NLIP_Factory.create_text("\n".join(guard.summarize(v) for v in verdicts))
        # the per-package detail (identifiers, edges, every advisory) is the bill of materials; the verdict stays a short summary
        wire = [{k: v for k, v in x.items() if k != "components"} for x in verdicts]
        body = {"decision": overall, "applicable": True, "verdicts": wire}
        unknown = sorted(str(x) for x in asked if x not in INCLUDE)
        if unknown:                        # a typo must not silently mean "no bill of materials"
            body["options_ignored"] = unknown
        rsp.add_json(body, label="verdict")
        if "cyclonedx" in asked:
            for v in verdicts:
                bom = sbom.cyclonedx(v, spec)
                if bom is not None:        # install forms the guard cannot read name no package
                    rsp.add_json(bom, label="cyclonedx")
        return rsp


class GuardApplication(SafeApplication):
    """Sessions are created per HTTP request by nlip_server 0.1.3, so shared state lives here."""

    def __init__(self, backend: Optional[str] = BACKENDS[0], env=None):
        self.env = os.environ if env is None else env
        # read like NLIP_GUARD_LOOKALIKE below; a name that is not one of the three stops the service: no quiet switch to another source
        self.backend = (backend or "").strip().lower() or BACKENDS[0]
        if self.backend not in BACKENDS:
            raise ValueError(f"NLIP_GUARD_BACKEND is {backend!r}, none of " + ", ".join(f'"{b}"' for b in BACKENDS) +
                             f' (unset: "{BACKENDS[0]}")')
        mode = (self.env.get("NLIP_GUARD_LOOKALIKE") or "warn").strip().lower()
        if mode not in ("warn", "off"):
            raise ValueError('NLIP_GUARD_LOOKALIKE is neither "warn" nor "off"')
        # a list that is missing or has been changed stops the service, as the snapshot does: no quiet fall back to "no look-alikes"
        self.popular = None if mode == "off" else lookalike.PopularNames.load(self.env.get("NLIP_GUARD_POPULAR") or lookalike.DEFAULT_DIR)
        self.http = None
        self.guard = None

    async def startup(self):
        await super().startup()
        self.http = httpx.AsyncClient(headers={"User-Agent": "nlip-depsguard-spike/0.1"}, follow_redirects=True)
        try:
            self.guard = guard.Guard(self._intel(), guard.Policy(warn_lookalike=self.popular is not None), popular=self.popular,
                                     audit=auditlog.from_env(self.env))     # NLIP_GUARD_AUDIT[_KEY_FILE|_REQUIRED|_FSYNC]
        except Exception:                      # an altered snapshot, a required log that cannot be written: no service, not a lesser one
            await self.http.aclose()
            raise
        self._say_what_it_decides_from()

    def _say_what_it_decides_from(self) -> None:
        """One line in the service's own log: which advisories the decisions rest on, and where they are recorded, if anywhere."""
        intel, audit = self.guard.intel, self.guard.audit
        data = intel.data_info().get("snapshot_id")
        if audit is None:
            record = "decisions are not recorded (NLIP_GUARD_AUDIT is not set)"
        elif audit.errors:                     # its start line could not be written; guard.py has logged why
            record = f"the audit log {audit.path} cannot be written, so decisions are not recorded"
        else:
            record = f"decisions are recorded in {audit.path}"
        log.info("guard: advisories from backend %s (%s%s); %s", self.backend, intel.name, f", snapshot {data}" if data else "", record)

    def _intel(self) -> guard.Intel:
        """The source of advisories that the backend names.  A snapshot that is missing or does not match its recorded hashes raises
        SnapshotError here, and the service does not start: there is no fallback to another source."""
        where = (self.env.get("NLIP_GUARD_SNAPSHOT") or "").strip()
        if self.backend == "snapshot":
            from . import snapshot
            return snapshot.SnapshotIntel(self.http, snapshot.Snapshot.load(where or str(snapshot.DEFAULT_DIR)))
        if where:                              # settings that contradict each other stop the service, as in auditlog.from_env
            raise ValueError(f'NLIP_GUARD_SNAPSHOT is set, but NLIP_GUARD_BACKEND is "{self.backend}", which reads no snapshot')
        if self.backend == "pypi":
            return guard.PyPIIntel(self.http)
        if self.backend == "depsdev":
            return guard.DepsDevOsvIntel(self.http)
        raise ValueError(f"unknown backend {self.backend!r}")

    async def shutdown(self):
        if self.http:
            await self.http.aclose()
        await super().shutdown()

    def create_session(self) -> NLIP_Session:
        return GuardSession(self)


def _show_the_guards_own_log() -> None:
    """Under uvicorn the guard's own messages (who is let in, who is turned away, what could not be written) would not show: only
    warnings get through, bare, and no handler is set for them.  Give them one, unless the application has set logging up."""
    top = logging.getLogger("nlip_depsguard")
    if not top.handlers and not logging.getLogger().handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:     %(message)s"))
        top.addHandler(handler)
        top.setLevel(logging.INFO)


def build_app(env=None):
    """The service, with the front door (access.py) in front of it.  A setting that cannot work stops it here, at start-up."""
    env = os.environ if env is None else env
    _show_the_guards_own_log()
    server = setup_server(GuardApplication(env.get("NLIP_GUARD_BACKEND"), env))     # unset or empty: snapshot
    access.install(server, env)                 # NLIP_GUARD_TOKENS_FILE, NLIP_GUARD_MAX_BODY, NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS
    return server


app = build_app()
