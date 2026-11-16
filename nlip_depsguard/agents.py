"""
agents.py - the adapter for an agent whose install step is a Python function, and an optional check of outgoing messages.

 1. guarded_tool      The adapter at the tool boundary: a decorator that asks the guard about a package (over NLIP) before the
                      wrapped install tool runs, and carries out the answer.  It is one of the two adapters that ask the guard.
                      The other, claude_code_hook.py (a Claude Code hook), is separate code and does not use this one.
 2. EgressGuardMixin  Optional, and not part of the hackathon entry, which is the check at the tool boundary: the guard and its
                      two adapters.  Mixed into an NLIP_Session, it reads the install commands in the agent's outgoing text, asks
                      the guard about them, and cuts out each command the guard did not allow before the message leaves the
                      agent.  It has unit tests (test_agents.py, test_offline.py, test_access.py) and no results in evaluation/.
"""
import functools
from typing import Optional

import httpx
from nlip_sdk.nlip import NLIP_Factory
from packaging.utils import canonicalize_name

from . import guard
from .nlip_clients import NLIPAsyncClient, NLIPClient, describe_failure, json_part, vet_message

RUN_ON = ("allow", "warn")      # the only decisions on which an install goes ahead; any other answer, or none, stops it
NOT_VETTED = ("not vetted (fail-closed): the guard resolved no package for this install, and nobody is asked here, "
              "so its warning does not let the install run")
NO_ONE_ASKED = ("not run: the guard warned, a warning needs a person's decision, and nobody is asked here "
                "(block_on=(\"block\",) lets a warning about a package the guard vetted run the tool)")
REMOVED = "# [removed by egress guard: "      # what an outgoing command that is cut out becomes


class ToolBlocked(Exception):
    """The wrapped tool did not run.  .verdict is the verdict it acted on: the guard's own, or one made here with decision "block"
    and a first reason that says why (no verdict it could use, a warning about an install the guard did not vet, or a warning while
    warnings may not run, which is the default)."""

    def __init__(self, verdict: dict):
        super().__init__(_say(verdict))
        self.verdict = verdict


class _Unreadable(ValueError):
    """The guard answered, but not with a verdict this adapter can act on.  The message says what was wrong (no paths, no secrets)."""


def _say(verdict: dict) -> str:
    """One line for a person: guard.summarize for a verdict of the guard (or a copy of one), else its reasons."""
    if "timing_ms" in verdict:
        try:
            return guard.summarize(verdict)
        except (KeyError, TypeError, AttributeError):         # fields missing: the reasons are enough
            pass
    return "; ".join(verdict.get("reasons", []))


def _no_verdict(ecosystem: str, name: str, err: Exception) -> dict:
    """The verdict acted on when the guard gave none that can be used: block (fail-closed), with the cause."""
    why = (f"no usable verdict (fail-closed): {err}" if isinstance(err, _Unreadable)
           else f"guard unavailable (fail-closed): {describe_failure(err)}")
    return {"decision": "block", "reasons": [why], "request": {"ecosystem": ecosystem, "name": name, "version_resolved": None}}


def _verdict_body(rsp) -> dict:
    """The verdict part of the guard's answer, checked as claude_code_hook.read_verdict checks it: the overall decision and each
    verdict's are allow, warn or block, and each verdict names its package and gives its reasons as a list.  Anything else raises
    _Unreadable, because an answer that cannot be read is not permission."""
    body = json_part(rsp, "verdict")
    if not isinstance(body, dict):
        raise _Unreadable("the answer has no verdict in it")
    verdicts = body.get("verdicts")
    if not isinstance(verdicts, list) or not all(isinstance(v, dict) for v in verdicts):
        raise _Unreadable("the verdict is not in the guard's form")
    for d in [body.get("decision")] + [v.get("decision") for v in verdicts]:
        if not isinstance(d, str) or d not in guard.RANK:
            raise _Unreadable(f"the decision {d!r:.40} is none of allow, warn and block")
    for v in verdicts:
        request, reasons = v.get("request"), v.get("reasons")
        if not (isinstance(request, dict) and isinstance(request.get("name"), str)
                and isinstance(reasons, list) and all(isinstance(x, str) for x in reasons)):
            raise _Unreadable("a verdict does not name its package and its reasons")
    return body


def _verdict_about_one(rsp) -> dict:
    """The verdict of the guard's answer about one package.  It is not softened by the overall decision: the stricter of the two
    counts, as in claude_code_hook.py.  Raises _Unreadable for an answer that is not a verdict or in which nothing was vetted."""
    body = _verdict_body(rsp)
    if not body["verdicts"]:                 # "applicable": false: the guard could not read the request (as nlip_clients.first_verdict)
        raise _Unreadable("the guard found no install request in the message, so nothing was vetted")
    v = body["verdicts"][0]
    worst = max([body["decision"]] + [x["decision"] for x in body["verdicts"]], key=guard.RANK.__getitem__)
    if worst == v["decision"]:
        return v
    return {**v, "decision": worst, "reasons": [f"the guard's overall decision is {worst}", *v["reasons"]]}


def _vetted(v: dict) -> bool:
    """Whether the guard resolved the package and walked its dependency tree: closure_complete is then true or false.  It is null
    when nothing was resolved (docs/nlip-interface.md, section 4): an ecosystem the backend does not support or a misspelt one,
    an install form the guard cannot read, a package the registry does not know, a registry it could not reach, and a name the
    malware feed matched before the registry was asked."""
    return v.get("closure_complete") is not None


OUTAGE = "intel backend unavailable (fail-open)"     # how the guard's reason starts when, fail-open, it could not reach the registry


def _fail_open(v: dict) -> bool:
    """Whether the guard warned because it could not decide, under a fail-open policy: policy.fail_closed false (the policy is
    echoed in every verdict), and a first reason that says the registry could not be reached or did not answer in time.  A warning
    about an ecosystem the backend does not support, or a misspelt one, is no such case."""
    policy, reasons = v.get("policy"), v.get("reasons") or []
    return isinstance(policy, dict) and policy.get("fail_closed") is False and str(reasons[0]).startswith(OUTAGE)


def guarded_tool(guard_url: str, block_on=("block", "warn"), fail_closed: bool = True, token=None, ca_file=None):
    """The adapter: before the wrapped tool installs (ecosystem, name, version), ask the guard over NLIP and carry out its answer.

    The tool runs, with the version the guard resolved, on allow.  A warning needs a person's decision, and nobody is asked here,
    so by default (block_on=("block", "warn")) a warning stops the tool, with NO_ONE_ASKED before the guard's reasons: the Claude
    Code hook does the same where nobody can be asked.  block_on=("block",) lets a warning about a package the guard vetted (see
    _vetted) run the tool, with the warning in .last_verdict.  Otherwise it raises ToolBlocked and the tool does not run:
      - on block, and on any decision named in block_on;
      - on a warning about an install the guard did not vet at all (an ecosystem its backend does not support, a misspelt one),
        with NOT_VETTED first.  When warnings may run, and the guard's own policy is fail-open and it warned because it could not
        reach the registry (its reason says so), the tool runs, as documented for a registry that cannot be reached; any other
        warning without vetting still stops it;
      - when the guard cannot be reached, answers with an error, or its answer is not a verdict this adapter can read (no
        verdict, nothing vetted, a decision other than allow, warn or block).  With fail_closed=False that error is raised as it is.
    The answer is not softened by its overall decision: the stricter of the two counts.  A tool that takes extras (extras=["x"] for
    app[x]) has the guard vet what they add too, and gets them as it was given them.
    token: the guard's access token; ca_file: the certificate authority of its https certificate (nlip_clients.py)."""
    client = NLIPClient(guard_url, token=token, ca_file=ca_file)

    def deco(fn):
        @functools.wraps(fn)
        def inner(ecosystem, name, version=None, **kw):
            extras = kw.get("extras")                       # what an extra adds is installed too, so it is vetted too
            try:
                v = _verdict_about_one(client.send(vet_message(ecosystem, name, version, extras=extras)))
            except (httpx.HTTPError, ValueError, RuntimeError) as e:
                if not fail_closed:
                    raise
                v = _no_verdict(ecosystem, name, e)
            if v["decision"] == "warn" and not _vetted(v) and not _fail_open(v):
                v = {**v, "decision": "block", "reasons": [NOT_VETTED, *v["reasons"]]}
            elif v["decision"] == "warn" and "warn" in block_on:
                v = {**v, "decision": "block", "reasons": [NO_ONE_ASKED, *v["reasons"]]}
            inner.last_verdict = v
            if v["decision"] not in RUN_ON or v["decision"] in block_on:
                raise ToolBlocked(v)
            return fn(ecosystem, name, v["request"].get("version_resolved"), **kw)

        inner.last_verdict = None
        return inner

    return deco


# ---- the optional check of outgoing messages (not part of the entry) -------------------------------------------------------------

def _key(req) -> tuple:
    """An install request as the reader tells requests apart: ecosystem, name (case ignored), exact version, other specifier."""
    return req.ecosystem.lower(), req.name.lower(), req.version, req.specifier


def _same_package(req, v: dict) -> bool:
    """Whether a verdict is about this install request: the same ecosystem, and the same name once its spelling is normalised.  The
    guard's cache can answer with the verdict of an earlier request for the same release, which echoes that request: spelt
    differently, or without the version this one asked for.  So the request in a verdict is not matched on more than this."""
    r = v["request"]
    return (str(r.get("ecosystem")).lower() == req.ecosystem.lower()
            and canonicalize_name(r["name"]) == canonicalize_name(req.name))


def _text_parts(msg) -> list:
    """The parts of a message that carry text, in any language: the message itself and its submessages, in order.  These are the
    parts that are read and, where needed, edited.  (A submessage's format is an enum in nlip_sdk 0.1.3: its value is compared.)"""
    return [p for p in [msg, *(msg.submessages or [])]
            if str(getattr(p.format, "value", p.format)).lower() == "text" and isinstance(p.content, str)]


def _continues(line: str) -> bool:
    """Whether the next line is part of the same command: a backslash just before the line break (the guard's reader joins those
    lines too), or a line that ends with && or ||.  A comment is not part of the command: bash does not continue a comment onto the
    next line when a backslash ends it, and the guard's reader takes comments out before it joins lines (guard._without_comments)."""
    line = guard._without_comments(line)
    return line.rstrip("\r").endswith("\\") or line.rstrip().endswith(("&&", "||"))


def _commands(lines: list) -> list:
    """(first, last) line index of each command: a line together with the lines it continues onto."""
    out, i = [], 0
    while i < len(lines):
        j = i
        while j + 1 < len(lines) and _continues(lines[j]):
            j += 1
        out.append((i, j))
        i = j + 1
    return out


class _Decisions:
    """The guard's decision about each install request of a text.  The guard reads the text with the same reader and answers with
    one verdict per request, in the order found (docs/nlip-interface.md, section 4), so verdicts are paired with requests by place,
    as long as each pair names the same package.  Past its limit of requests in one message (guard.MAX_REQUESTS) the guard answers
    for all the others with one more verdict.  A request without a verdict is not let through.  A verdict that is not allow or
    warn and stands for no request read here (the two readers differ) is kept in .unmatched."""

    def __init__(self, reqs: list, verdicts: list):
        self.of: dict = {}               # key of a request -> (decision, its first reason); the strictest when a key comes twice
        n = 0
        while n < min(len(reqs), len(verdicts)) and _same_package(reqs[n], verdicts[n]):
            n += 1
        pairs, rest, cap = list(zip(reqs, verdicts[:n])), verdicts[n:], guard.MAX_REQUESTS
        if n == cap and len(reqs) > cap and len(rest) == 1:
            pairs += [(r, rest[0]) for r in reqs[cap:]]
            rest = []
        for r, v in pairs:
            d = v["decision"] if v["decision"] in RUN_ON else "block"
            if _key(r) not in self.of or guard.RANK[d] > guard.RANK[self.of[_key(r)][0]]:
                self.of[_key(r)] = (d, (v["reasons"] or [d])[0])
        self.unmatched = [(v["request"]["name"], (v["reasons"] or ["block"])[0]) for v in rest if v["decision"] not in RUN_ON]
        self.cut: set = set()            # keys of the requests whose command was cut out

    def lets_through(self, req) -> bool:
        return self.of.get(_key(req), ("block",))[0] in RUN_ON

    def why(self, req) -> str:
        return self.of.get(_key(req), ("", "the guard did not vet it"))[1]

    def stopped(self) -> list:
        """The names (lower case) of the requests not let through: a verdict said so, or their command was cut out."""
        return sorted({k[1] for k, (d, _) in self.of.items() if d not in RUN_ON} | {k[1] for k in self.cut}
                      | {name.lower() for name, _ in self.unmatched})

    def lost(self) -> list:
        """(name, reason) of each verdict not let through whose request was not cut out with its command: it is still in the text, or
        the guard found it where this side cannot cut it."""
        return [(k[1], why) for k, (d, why) in self.of.items() if d not in RUN_ON and k not in self.cut] + self.unmatched

    def cut_out(self, text: str) -> str:
        """The text with each command that installs something not let through replaced, whole, by one line that says why."""
        lines, out = text.split("\n"), []
        for i, j in _commands(lines):
            stop = [r for r in guard.requests_from_text("\n".join(lines[i:j + 1])) if not self.lets_through(r)]
            if not stop:
                out.extend(lines[i:j + 1])
                continue
            indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
            end = "\r" if lines[j].endswith("\r") else ""          # the text's own line ending
            out.append(f"{indent}{REMOVED}{stop[0].name} - {self.why(stop[0])[:110]}]{end}")
            self.cut.update(_key(r) for r in stop)
        return "\n".join(out)


class EgressGuardMixin:
    """Optional, and not part of the entry (see the module docstring).  Put it before NLIP_Session in the bases of an agent's
    session.  Every outgoing message is read for install commands in its text parts, and the guard is asked about them.  Each
    command that installs something the guard did not let through (block, a decision it does not know, or not vetted at all) is
    cut out whole: a line together with the lines it continues onto (a trailing backslash, && or ||).  Some installs cannot be
    cut out on their own: an argv list spread over lines, an index set on another line than the install, more installs than the
    guard looks at in one message.  If one of these is not let through, every text part is replaced by one line that says so.
    The message gets an "egress_guard" part: the decision, the names stopped, the names the guard checked, and "withheld": true
    when the whole text was replaced.  Warnings pass, tagged in that part."""
    guard_url: str = "http://127.0.0.1:8765"
    guard_token: Optional[str] = None   # the guard's access token, and the certificate authority of its https certificate
    guard_ca_file: Optional[str] = None
    fail_closed: bool = True            # guard unreachable or no verdict -> install commands are cut out, not passed through

    async def correlated_execute(self, msg):
        rsp = await super().correlated_execute(msg)
        return await self.egress(rsp)

    async def egress(self, rsp):
        parts = _text_parts(rsp)
        text = "\n".join(p.content for p in parts)
        reqs = guard.requests_from_text(text) if text else []
        if not reqs:
            return rsp
        try:
            async with NLIPAsyncClient(self.guard_url, token=self.guard_token, ca_file=self.guard_ca_file) as gc:
                body = _verdict_body(await gc.send(NLIP_Factory.create_text(text)))   # the guard is itself an NLIP agent
        except (httpx.HTTPError, ValueError, RuntimeError):     # guard down, an answer that is not a verdict, a token it may not send
            if not self.fail_closed:
                return rsp
            body = {"decision": "block", "verdicts": [
                {"request": {"ecosystem": r.ecosystem, "name": r.name, "version_requested": r.version}, "decision": "block",
                 "reasons": ["guard unavailable (fail-closed)"]} for r in reqs]}
        decided = _Decisions(reqs, body["verdicts"])
        for p in parts:
            p.content = decided.cut_out(p.content)
        after = "\n".join(line for p in parts for line in p.content.split("\n") if not line.lstrip().startswith(REMOVED))
        left = [(r.name, decided.why(r)) for r in guard.requests_from_text(after) if not decided.lets_through(r)]
        lost = decided.lost()
        if left or lost:
            name, why = (left or lost)[0]
            for p in parts:
                p.content = (f"{REMOVED}the whole text, because an install in it that the guard did not let through could not be "
                             f"cut out on its own: {name} - {why[:110]}]")
        stopped = decided.stopped()
        worst = max([body["decision"]] + [v["decision"] for v in body["verdicts"]], key=guard.RANK.__getitem__)
        tag = {"decision": "block" if stopped else worst, "blocked": stopped,
               "checked": [v["request"]["name"] for v in body["verdicts"]]}
        if left or lost:
            tag["withheld"] = True
        rsp.add_json(tag, label="egress_guard")
        return rsp
