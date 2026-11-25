# The guard's NLIP interface

The dependency guard is an NLIP agent. Before a coding agent runs `pip install X`, an adapter at the agent's tool boundary sends the guard one NLIP message and gets back a decision: **allow**, **warn** or **block**, with reasons. The adapter then carries out the decision (section 6). The guard only reads data: package metadata, advisory data and a list of popular names (section 8). It never installs or runs anything.

This page documents the messages. Every example under [docs/examples/](examples/) is made by `python docs/make_examples.py`, which runs the guard's code on recorded data. `python docs/make_examples.py --check` fails if a file is out of date. The numbers and counts quoted here come from [evaluation/results/summary.md](../evaluation/results/summary.md), unless another file or source is named next to them.

## 1. Where it sits

```
 adapter at the agent's tool boundary              guard (NLIP service)
 ────────────────────────────────────              ────────────────────
 about to run "pip install X"
        │   NLIP message: install request  ───────────►  resolve X and everything it depends on
        │   (JSON part and/or the command text)          look up known advisories and malware for each package
        │                                                apply the policy (deterministic, no language model)
        │   ◄──────────  NLIP message: text summary
        │                + JSON "verdict"
        │                + JSON "cyclonedx" (if asked)
        ▼
 allow → run     warn → ask the person, refuse, or run and keep the reasons (section 6)     block → do not run
```

In the hackathon's vocabulary the guard and its adapter together are a Type-3 security extension: the hackathon page's name for a check at the tool boundary (Focus Area 3). It has two parts. The guard decides. The adapter, at the tool boundary, asks the guard before each install and carries out its answer. There are two adapters (section 6): `guarded_tool`, a Python decorator in `agents.py`, and `claude_code_hook.py`, a Claude Code hook. The hook does not use `guarded_tool`. The hackathon's vocabulary is not in the standards: ECMA-434 never uses the word *extension* or the terms Type 1, 2 and 3, and ECMA-430 uses *extension* once, in the `generic` row of its format table. The NLIP SDK (`nlip_sdk` 0.1.3) has no extension interface either. So the guard defines its request and response as an ordinary NLIP message exchange, using only what ECMA-430 provides: a text message with labelled structured JSON submessages.

How nlip-depsguard fills the hackathon's reference architecture (Focus Area 3); Section 4 of the report refers to this table:

| Reference architecture | nlip-depsguard |
|---|---|
| Agent | An AI coding agent and its model. Neither is modified beyond the adapter. |
| Control point, Type-3 SE | The adapter, in the agent's tool path, and the guard, a separate NLIP service. |
| NLIP messages | An install request, and a verdict with reasons. |
| Tool call | The install command. |
| SE actions | allow → allow, block → reject, warn → tag, then ask the person, or reject where nobody can answer. |
| LLM calls | None. |

| Standard | What the guard uses it for |
|---|---|
| ECMA-430 NLIP (message model) | A first message of `format: text` plus `submessages` of `format: structured`, `subformat: JSON`, each with a `label` (clause 5, 5.2.1). Clause 5.2.1 leaves labels free ("its example uses could be to carry its submessage's sequence number or the 'role' information in a LLM chat"), so the four labels below are this guard's own convention. |
| ECMA-431 HTTP/HTTPS binding | One `POST` per message to the NLIP endpoint (clause 6). |
| ECMA-434 security profiles | The decision is a run-time countermeasure for a gap in the standard; see [docs/ECMA-434-proposal.md](ECMA-434-proposal.md). |
| ECMA-427 Package-URL | `request.purl` and every component of the bill of materials. |
| ECMA-424 CycloneDX | The `cyclonedx` part: a bill of materials of the vetted closure. |

## 2. Running it and reaching it

```
uvicorn nlip_depsguard.guard_server:app --port 8765     # the snapshot backend, the default
make serve                               # the same on 127.0.0.1:8765, and it keeps the audit log (below)
```

| `NLIP_GUARD_BACKEND` | Advisory data | Package metadata | Use |
|---|---|---|---|
| `snapshot` (the default) | the pinned snapshot in `snapshot_data/` (set `NLIP_GUARD_SNAPSHOT` to use another directory) | the registry, at decision time | **the backend we submit**: decisions do not depend on any live advisory service |
| `pypi` | PyPI's own advisory field | the registry | works where only PyPI is reachable; PyPI advisories carry no severity |
| `depsdev` | OSV, live | deps.dev, live | for comparison; needs both hosts. Vets PyPI and npm. A request with extras, or with pre-releases allowed for its dependencies (`pip install --pre`), is at least warn, because deps.dev resolves neither, and the reason says so |

An unset or empty `NLIP_GUARD_BACKEND` means `snapshot`; case and spaces around the name do not matter. Any other value stops the service at start-up, and so does `NLIP_GUARD_SNAPSHOT` set together with the `pypi` or `depsdev` backend, so that a misspelt name cannot quietly pick another source. The server also refuses to start with the `snapshot` backend if the snapshot is missing or its files do not match their recorded hashes. Once started, the service writes one line to its own log that names the backend (for `snapshot`, with the snapshot id) and where its decisions are recorded, or that they are not.

Endpoint: `POST http://host:8765/nlip/` with the NLIP message as the JSON body; the reply is an NLIP message. ECMA-431 clause 6 names the endpoint `/nlip`. The SDK's server (nlip-server 0.1.3) answers on `/nlip/` and redirects `/nlip` with a 307, so clients post to the form with the trailing slash (`nlip_clients.NLIPClient` does). As far as we could read ECMA-431, it defines no HTTP status codes or media type, so error behaviour at the HTTP level is the SDK's. `GET /health` answers `{"status": "healthy"}`. The redirect and the health answer are checked against the pinned package versions by `test_nlip_facts.py`.

The guard can also keep a tamper-evident record of every decision it makes: set `NLIP_GUARD_AUDIT=<file>` (section 8, "The audit log"). `make serve` sets it to `~/.local/state/nlip-depsguard/audit.jsonl` (in `$XDG_STATE_HOME/nlip-depsguard/` when that is set to an absolute path), outside the repository, and makes the folder; `make serve NLIP_GUARD_AUDIT=` keeps no record.

### The list of popular names

One rule (section 5, "Look-alike names") needs to know which PyPI projects are very popular. The guard reads that from `snapshot_data/popular_pypi.json.gz`. The file holds only the names of the 15,000 most downloaded PyPI projects of October 2026, in rank order. Its id is `511773fcf8af`, and its source is [hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages) at commit `29c0d4c`. Nothing is fetched when a decision is made. As with the snapshot, the file is checked when the server starts, against its own id and count, and a file that is missing, cut short, reordered or edited stops the service: there is no quiet fall back to "no look-alikes". `python -m nlip_depsguard.lookalike reproduce` fetches the pinned source and builds the list again (it needs network access).

| Variable | Meaning |
|---|---|
| `NLIP_GUARD_LOOKALIKE` | `warn` (the default) or `off`. `off` leaves the look-alike rule out and the list is not loaded. Any other value stops the service at start-up, so that a misspelt "off" cannot mean "on" or the other way round |
| `NLIP_GUARD_POPULAR` | read the list from here instead: a file, or a directory that holds `popular_pypi.json.gz` |

### Who may ask

The guard is a security control, so it is also something to attack: whoever can send it a message makes it fetch from the registry and write to its audit log. `access.py` is one ASGI middleware in front of everything the service answers, except the health checks (`/health`, `/health/live`, `/health/ready`). These say nothing about decisions and are not counted. Without any setting the guard answers callers on a loopback address only (403 for the rest), so `uvicorn --host 0.0.0.0` with no configuration is not an open service.

| Variable | Meaning |
|---|---|
| `NLIP_GUARD_TOKENS_FILE` | a file of access tokens, one per line: `name token`, or just `token` (it is then named after a digest of itself). Blank lines and lines starting with `#` are ignored; a token is at least 16 printable characters without spaces. With this set, every request must carry `Authorization: Bearer <token>` for a token in the file, else the answer is 401 (the same for a missing and a wrong token), whatever address it comes from. The name of the token goes into every audit line. The file is read once, at start-up |
| `NLIP_GUARD_ALLOW_REMOTE_WITHOUT_TOKENS` | `1`: with no tokens, answer callers from any address. For a deployment where something in front of the guard does the authenticating |
| `NLIP_GUARD_MAX_BODY` | the largest message in bytes (default 262144, at least 1024); 413 above it, answered before the message is read |
| `NLIP_GUARD_RATE` | how many requests a minute one caller may make (default 600; `0`: no limit); 429 with a `Retry-After` above it. A caller is the name of its token, or its address when there are no tokens. After a quiet spell a burst of ten seconds' worth (at least ten requests) is allowed. Requests that are turned away for want of a valid token are charged to the address they came from, so that guessing tokens is throttled and does not use up the budget of a caller that has one |

A setting that cannot work (a token file that is missing, empty or has a bad line; a size or a rate that is not a number) stops the service at start-up and says why: a typo in the name of the token file must not quietly mean "no authentication". The guard keeps only SHA-256 digests of the tokens, compares every one of them whatever the outcome, and never writes a token to a log or to a message. The token file holds them in clear, so it should be readable by the service only (`chmod 600`; the guard says so at start-up when it is not). A request that is turned away is logged in the service's own log, with the address it came from. A run of refusals by the rate limit is logged once. A refused request is not written to the audit log. That log holds decisions, and anybody could otherwise fill it. Behind a reverse proxy on the same machine every caller looks local: set tokens there too, and do not give uvicorn `--forwarded-allow-ips '*'`, which lets any caller say where it comes from. The pages `/docs` and `/openapi.json` need a token like everything else.

**TLS.** uvicorn serves it; the guard adds nothing to it:

```
uvicorn nlip_depsguard.guard_server:app --host 0.0.0.0 --port 8443 --ssl-keyfile guard.key --ssl-certfile guard.crt
```

The clients learn where the guard is and how to trust it from `NLIP_GUARD_URL` (default `http://127.0.0.1:8765`), `NLIP_GUARD_TOKEN` or `NLIP_GUARD_TOKEN_FILE` (the first token in the file) and `NLIP_GUARD_CA_FILE` (`nlip_clients.settings_from_env`), or from the arguments `token` and `ca_file` of `NLIPClient`, `NLIPAsyncClient` and `guarded_tool`. A client trusts the certificate authority it is given and no other, and checks the name in the certificate. It does not send a token over plain http to another machine: it refuses to be built that way. When the certificate is not trusted, the reason the Claude Code hook gives is "the guard's certificate is not trusted (NLIP_GUARD_CA_FILE)", and it holds back any command that looks like an install, as it does whenever it cannot ask the guard. For a trial, one command makes a certificate that is its own authority:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -keyout guard.key -out guard.crt -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1
```

The table below compares what this gives the guard, as an NLIP agent, with the entries of ECMA-434 about an agent's own security. The entry the guard proposes is a separate matter ([docs/ECMA-434-proposal.md](ECMA-434-proposal.md)).

| Entry | What it asks | Here |
|---|---|---|
| 7.1.1 (Profile 1) | TLS with message integrity between clients and agents | uvicorn's TLS, as above. Tested with a real certificate (`test_access.py`) |
| 7.1.2 (Profile 1) | the client authenticates the agent, for example by verifying its certificate | the clients verify the certificate and its name against the authority they were given. Tested: another authority, another name, and plain http to the TLS port are each refused |
| 7.2.1 (Profile 2) | the agent authenticates its clients, "using secure practices or protocols such as OAuth" | static bearer tokens read from a file: a name and a secret, with no expiry, no scopes and no OAuth |
| 7.2.4 (Profile 2) | traceable, auditable behaviour | the audit log (section 8); each line names the token and the address that asked |
| 7.2.5 (Profile 2) | throttling of unauthenticated and authenticated clients, "to prevent flooding and denial-of-service attacks" | a limit on how often a caller may ask, and limits on what one message can cost (section 7). Not a limit on what one caller costs over time |

With no settings, the guard answers loopback callers only, and the rate limit and the limits of section 7 are on. TLS, tokens and the audit log are on only when they are configured (`make serve` turns the audit log on). So 7.1.1, 7.1.2, 7.2.1 and 7.2.4 hold only in a deployment that configures them.

## 3. The request

The guard reads three things from an incoming message.

**A structured install request.** Any JSON part, at the top level or among the submessages, that has `ecosystem` and `name` counts as one. The label `install_request` is the convention but is not required. Several packages go in one part as `{"requests": [ {...}, {...} ]}`, or in several parts.

| Field | Type | Meaning |
|---|---|---|
| `ecosystem` | string | `pypi`, or `npm`, which only the `depsdev` backend vets; case and spaces around it do not matter. Any other value, `cargo`, `go` and a misspelt name included, is answered warn ("ecosystem ... is not supported", section 5). Only `pypi` and `npm` have been run against real data (section 11) |
| `name` | string | package name |
| `version` | string, optional | an exact version. Left out: with the `snapshot` and `pypi` backends, the newest release that installs on the guard's fixed Python, 3.12 (not yanked, and its `Requires-Python` admits 3.12); with `depsdev`, the version deps.dev marks as the default. The guard resolves for one fixed environment, Python 3.12 on Linux x86_64 (`PY_ENV` in `guard.py`), so that the answer does not depend on the machine it runs on |
| `extras` | string or list of strings, optional | the extras asked for, as in `requests[socks]`: `"socks"` or `["socks"]`. The packages they add are vetted too. A value of any other form makes the request one the guard cannot vet, which the default policy blocks |

**Install commands in text.** If no structured request was found, the guard reads the message text for install commands. `evaluation/install_forms.py` lists the forms it is scored on, each with what it must give (section 7, "Coverage of text mode"). In short:

- Python installers: `pip` and `pip3` (also by a path such as `.venv/bin/pip`, by a version such as `pip3.12`, in quotes, and as `python -m pip`), `pip download` and `pip wheel`, `pipx`, `uv` (`uv pip`, `uv add`, `uvx`, `uv tool install`, `uv run --with`), `poetry`, `pdm`, `rye`, `pipenv`, `easy_install`;
- other ecosystems: `npm`, `pnpm`, `yarn` and `bun` (with `npx` and the `create` commands), `cargo add`, `cargo install` and `cargo binstall`, `go get`, `go install`, `go run` of a module at a version, and `conda`, `mamba`, `micromamba` and `pixi`;
- wherever the command is: after `sudo`, `&&`, `;` or `|`, inside `bash -c`, `$(...)` or backticks, in notebook `!pip` and `%pip` lines, in argument lists in code (`os.system`, `subprocess`, `pip.main`), split over lines (by `\`, PowerShell's backtick or cmd's `^`), after a command with a `#` inside quotes (`git commit -m "fix #12" && pip install x`), and with an installer's name or verb in quotes or pieced together by the shell (`pi''p install x`).

Version pins, extras (`requests[socks]`, also `uv add --extra` and `poetry add -E`) and, for PyPI, ranges (`requests>=2,<3`: the newest release that fits is vetted) are understood. So are pre-releases: with `pip install --pre`, `uv --prerelease allow`, `pipenv --pre`, `PIP_PRE=1` or `UV_PRERELEASE=allow` the guard vets the pre-releases the installer may pick, for the package and its dependencies; with poetry's `--allow-prereleases` and the `--pre` of pdm and rye, for the package named only. For npm only exact pins are honoured; a range such as `lodash@^3` is vetted as the newest release. If the message has both a structured request and install text, the text is not read.

Install forms the guard cannot look inside are not skipped. Each becomes a verdict of its own, with `request.purl` null and the reason "cannot vet this install form". Each is one of two kinds, and the default policy blocks the remote ones and warns on the local ones:

- remote: a URL or a git source; another index or source of packages (`--index-url` and `--extra-index-url`, also as pip's abbreviations such as `--extra-index=URL`, uv's `--index` and `--default-index`, poetry's `--source`, pipenv's `--pypi-mirror`, a conda channel given as a URL, a variable such as `PIP_INDEX_URL` or `UV_INDEX`, and a command that sets one, such as `pip config set global.index-url`); an option the guard does not know whose value is a URL; packages chosen at run time from the network (`curl ... | xargs pip install`);
- local: a requirements, lock or project file (`-r requirements.txt`, `pip-sync`, `uv sync`, `poetry install`, `npm ci`, `hatch env create`, a conda environment file); a local path or wheel, or `--find-links` with a folder; `python setup.py install`; an update (`poetry update`, `npm update`: the versions come from the project's files); packages chosen at run time from local input (`cat reqs.txt | xargs pip install`, `$(cat reqs.txt)`); an unexpanded shell variable (`pip install $PKG`); an installer's name or verb of which a part is built when the command runs (`pi$(echo p) install x`).

A command whose installer or verb is only a shell variable (`p=pip; $p install x`, `pip $VERB x`) is not read as an install at all, so the guard finds nothing to vet in it. A variable named like an installer (`$PIP install x`) is read as that installer.

**Options.** A JSON part labelled `options` (matched by exact label, any capitalisation):

```json
{"include": ["cyclonedx"], "cyclonedx_version": "1.7"}
```

`include` asks for extra output; the only value is `cyclonedx`. Unknown values are not silently dropped: they come back in the verdict body as `options_ignored`, so a typo does not mean "no bill of materials" without anyone noticing. `cyclonedx_version` is `1.7` (default) or `1.6`; anything else gives the default.

A request, complete (`docs/examples/requests-2.19.0-pinned.request.json`):

```json
{
  "format": "text",
  "subformat": "english",
  "content": "vet pypi:requests==2.19.0",
  "submessages": [
    {"format": "structured", "subformat": "JSON", "label": "install_request",
     "content": {"ecosystem": "pypi", "name": "requests", "version": "2.19.0"}},
    {"format": "structured", "subformat": "JSON", "label": "options",
     "content": {"include": ["cyclonedx"]}}
  ]
}
```

## 4. The response

A message with a text summary first and, in this order, these JSON submessages (the order of submessages is significant in ECMA-430, 5.1.5):

1. `verdict`, always, exactly one.
2. `cyclonedx`, only when asked: one per verdict whose request has a Package-URL (`request.purl`), in the order of `verdicts`. Install forms the guard cannot read name no package and get none.

The text is one line per verdict, for agents and people who read the message without parsing JSON:
`BLOCK pypi:requests==2.19.0 - <reasons joined by "; "> [closure=5, 41.3 ms, cache=miss]`. Extras, when asked for, follow the name: `pypi:requests[socks]==2.31.0`.

### The `verdict` part

| Field | Meaning |
|---|---|
| `decision` | `allow`, `warn` or `block`: the strictest of the per-package decisions |
| `applicable` | `false` when no install request was found; then `verdicts` is empty and `decision` is `allow`. See section 7 |
| `verdicts` | one entry per install request, in the order found |
| `options_ignored` | only when `include` held values the guard does not know |

Each entry of `verdicts`:

| Field | Meaning |
|---|---|
| `decision`, `reasons` | the decision and every reason behind it, in plain sentences |
| `request` | `ecosystem`, `name`, `extras` (only when extras were asked for: their names, normalised and sorted), `version_requested`, `version_resolved` (what was actually vetted), `purl` (null if the form cannot be read or the ecosystem has no Package-URL type here; a request that was not vetted is named at the version asked for, as in `pkg:npm/lodash@4.17.21`, while `version_resolved` stays null) |
| `root_advisories` | advisories on the requested package: `id`, `aliases`, `summary` (the advisory's one-line summary; the snapshot keeps its first 160 characters), `fixed_in`, `severity` (may be null), `malicious`, `extrapolated` (matched only by a range that reaches past the newest version the advisory lists) |
| `transitive` | one entry per dependency that has advisories: `package`, `version`, `advisories` (their ids) |
| `closure_size`, `closure` | how many packages were resolved, and their names and versions (the first 200) |
| `closure_complete` | `false` when the tree may be incomplete: some package's dependencies could not be determined, or could not be reconciled with the versions already chosen, the resolver reached a limit (section 7), or the `depsdev` backend was asked for what it does not resolve (section 2); null when nothing was resolved |
| `notes` | what the resolver noted while walking the tree, mostly its gaps, and an extra that adds no packages (first 20) |
| `policy` | the policy that was in force (see below) |
| `intel`, `intel_data` | which backend answered, by its full name: `snapshot+pypi-json` (advisories from the snapshot, package data from PyPI), `pypi-json` or `deps.dev+osv` ("intel" is the code's word for a backend, as in the reason "intel backend unavailable"); and for the snapshot backend its `snapshot_id`, its `as_of` time and the ids of its three `sources` |
| `lookalike`, `lookalike_data` | `lookalike`: for a PyPI name that is one slip from a very popular project (section 5), `{"of": the popular name, "rank": its place among the most downloaded projects, "kind": "substitution", "insertion", "deletion", "transposition" or "separator"}`; otherwise null. `lookalike_data`: `{"popular_names_id": ...}`, the id of the list that was asked, or null when the rule was not asked (the guard has no list loaded, the name is not a PyPI name, or the install form is one the guard cannot read): then a null `lookalike` means "not asked", not "asked and clear". Present in every verdict, a block for another reason included: a name the registry does not know that is one slip from `requests` is a block, and the finding lets a caller say "did you mean requests?". It changes the decision only for a name the registry knows |
| `cache`, `http_calls`, `timing_ms` | whether the answer came from the cache, registry requests made, time taken (total and per phase) |
| `audit` | only when the guard keeps an audit log: `seq` and `hash` of the line that records this decision, or `{"written": false, "error": ...}` when that line could not be written (section 8). A caller can put the receipt in its own log, which ties the two records together |

The per-package detail (every component with its identifier, who requires whom, every advisory) is not in the verdict; it is the bill of materials. This keeps the verdict small (about 1 to 4 KB in the examples below).

### The `cyclonedx` part

The part is a CycloneDX 1.7 (or 1.6) JSON document. The requested package is its `metadata.component`, and the rest of the closure is its `components`. It also holds `dependencies` and one `vulnerabilities` entry per advisory, with the packages that advisory affects. The decision, reasons, policy and advisory-data id are `depsguard:*` properties in `metadata`. So are the popular-names id, when the look-alike rule was asked, and the extras, when extras were asked for. A Package-URL names the package only, so `requests[socks]` and `requests` have the same one; the property and the components the extras add tell them apart. No timestamp is written, so equal verdicts give equal bytes. The serial number is derived from the content. Version 1.7 is the 2nd edition of ECMA-424 (December 2025) and 1.6 the 1st, and the subset used here is the same in both. When a backend did not record the dependency edges, the document leaves `dependencies` out and says so in a property, instead of implying that there are none. The document uses no `formulation`, no signatures and no separate VEX documents. Size in our evaluation: median 1.3 to 1.8 KB per set, 95th percentile up to 11.1 KB, largest 46 KB.

Response for the request above, shortened from [docs/examples/requests-2.19.0-pinned.response.json](examples/requests-2.19.0-pinned.response.json). In that file each timing is `"<varies>"`, so that the file is the same on every machine:

```json
{
  "format": "text",
  "subformat": "english",
  "content": "BLOCK pypi:requests==2.19.0 - requests==2.19.0 itself has 5 known advisories: PYSEC-2018-28, PYSEC-2023-74, PYSEC-2026-1872, PYSEC-2026-1873, PYSEC-2026-2275; 2 transitive dependencies carry known advisories: idna==2.7, urllib3==1.23 [closure=5, 41.3 ms, cache=miss]",
  "submessages": [
    {"format": "structured", "subformat": "JSON", "label": "verdict",
     "content": {
       "decision": "block", "applicable": true,
       "verdicts": [{
         "decision": "block",
         "reasons": ["requests==2.19.0 itself has 5 known advisories: PYSEC-2018-28, ...",
                     "2 transitive dependencies carry known advisories: idna==2.7, urllib3==1.23"],
         "request": {"ecosystem": "pypi", "name": "requests", "version_requested": "2.19.0",
                     "version_resolved": "2.19.0", "purl": "pkg:pypi/requests@2.19.0"},
         "root_advisories": [{"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"],
                              "fixed_in": ["2.20.0"], "severity": "HIGH", "malicious": false,
                              "extrapolated": false, "summary": "The Requests package before 2.20.0 ..."}],
         "transitive": [{"package": "idna", "version": "2.7", "advisories": ["PYSEC-2024-60", "PYSEC-2026-215"]}],
         "closure_size": 5, "closure_complete": true, "notes": [],
         "closure": ["requests==2.19.0", "chardet==3.0.4", "idna==2.7", "urllib3==1.23", "certifi==2026.10.23"],
         "policy": {"fail_closed": true, "...": "..."},
         "intel": "snapshot+pypi-json",
         "intel_data": {"snapshot_id": "8fd3fbe55c23", "as_of": "2026-11-04T10:50:15Z", "sources": {"...": "..."}},
         "cache": "miss", "http_calls": 12, "timing_ms": {"total": 41.3}
       }]}},
    {"format": "structured", "subformat": "JSON", "label": "cyclonedx",
     "content": {"bomFormat": "CycloneDX", "specVersion": "1.7", "...": "..."}}
  ]
}
```

### Package-URLs

The requested package of a verdict (`request.purl`) and every component of the bill of materials are named by a Package-URL (ECMA-427), for example `pkg:pypi/requests@2.19.0`. The types written are `pypi`, `npm`, `cargo` and `golang`. Other ecosystems, conda among them, get no identifier. A request the guard did not vet, such as one for an ecosystem its backend does not support, is named at the version asked for. Percent-encoding follows clause 5.4, and the colon is never encoded. The type rules (case, scopes, namespaces) follow the reference implementation `packageurl-python`, which the tests compare against. One deviation is deliberate: PyPI names are written in their PEP 503 normalised form, the form PyPI, OSV and deps.dev use, so `zope.interface` becomes `pkg:pypi/zope-interface`. The purl-spec asks only for lower case and `_` turned into `-`, so a tool that keeps the dot will not match these strings for such names.

## 5. When each decision is made

Default policy; every field is echoed in each verdict under `policy`. The overall decision is the strictest one (allow < warn < block).

| Finding | Decision | Reason text starts with |
|---|---|---|
| the package is in the malware feed, by name, or by name and version where the feed lists only some releases (checked before any registry lookup, so a removed package still gets the right reason), or a package in the closure has a malicious-package advisory | block | "known malicious package" / "malicious-package advisory" |
| the registry does not know the package or version | block | "not found in registry (possibly hallucinated, removed or mistyped)" |
| the registry knows the name, but none of the 100 newest releases that fit the request installs on the guard's Python (3.12): each is yanked or needs another Python | block (also with `fail_closed` off, unless `block_not_found` is off too) | "no release to vet (fail-closed)" |
| the requested package has known advisories | block | "... itself has N known advisories" |
| the requested package matches only advisories that list older versions only (extrapolation) | warn | "... older advisories only by extrapolation" |
| a dependency has an advisory of severity CRITICAL | block | "critical advisory in transitive dependency" |
| a dependency has any other advisory | warn | "N transitive dependencies carry known advisories" |
| the dependency tree may be incomplete: some package's dependencies could not be determined, or could not be reconciled with the versions already chosen, the resolver reached a limit (section 7), or, with the `depsdev` backend, extras or pre-releases were asked for | warn | "closure may be incomplete" |
| a PyPI name the registry knows that is one slip from one of the most downloaded projects, and is not itself among the 15,000 most downloaded | warn | "the name ... looks like ..." |
| an install form that cannot be inspected: remote source / local file | block / warn | "cannot vet this install form" |
| the ecosystem is not supported by the backend: `cargo`, `go` and `conda` with every backend, `npm` with all but `depsdev` | warn | "ecosystem ... is not supported" |
| the registry or advisory source could not be reached | block (fail-closed, the default) | "intel backend unavailable (fail-closed)" |
| nothing found | allow | (no reasons) |

Advisories are counted once per vulnerability: a PYSEC record and a GHSA record for the same CVE are merged, so "5 known advisories" means five vulnerabilities.

**Look-alike names.** A name that does not exist is stopped by the "not found" rule. A name that does exist is not, and models and people do make one-letter slips (`reqeusts`, `aiohhttp`, `python-dateutl`), so someone may have registered the slip. The guard therefore asks one more question about a PyPI name that the registry knows: is it one slip from the name of a project that is among the 1,000 most downloaded and whose name has 6 or more characters, and is it not itself among the 15,000 most downloaded? Names are compared after PEP 503 normalisation (case, `-`, `_` and `.` are one). A slip is one letter more, one letter fewer, one letter different, two letters side by side swapped, or the two names differ only in their hyphens (`xml-to-dict` for `xmltodict`). A name in the list of 15,000 is never flagged: a project with that many downloads is not a squat of a smaller one. If the question is answered yes, the decision is at least warn, and the reason names the project: "the name pandsa looks like pandas, the 38th most downloaded PyPI project (two letters swapped), and is not widely downloaded itself: check that it is the package you mean". It never blocks on this alone: nothing in a name tells a squat from a small legitimate project that happens to sit one slip away (24 of the next 5,000 most downloaded projects would be flagged; [evaluation/results/summary.md](../evaluation/results/summary.md), section 8). The rule reads the name and the pinned list and nothing else, so it adds no registry request, and it is part of the policy (`warn_lookalike`, `lookalike_top`, `lookalike_min_length`).

## 6. What the adapter does with it

The guard only returns a decision; the adapter carries it out. Two adapters are ready-made, and they act as below. The table uses the hackathon's names for actions (allow, reject, tag, log, rewrite, redact, throttle) where one fits.

| Decision | `guarded_tool`, a Python decorator (`agents.py`) | `claude_code_hook.py`, a Claude Code hook |
|---|---|---|
| allow | allow and rewrite: the tool runs with the version the guard vetted, so an unpinned call is pinned to it | allow: a one-line note, and Claude Code's own permission rules decide as they would without the hook |
| warn | reject, with the reasons: a warn needs a person's decision, and nobody is asked here, as with the hook in a mode where nobody may be asked. With `block_on=("block",)`: for a package the guard vetted (`closure_complete` true or false), allow and tag, as on allow, with the verdict and its reasons in `last_verdict`; for an install it did not vet (`closure_complete` null, such as an ecosystem its backend does not support), reject, unless the guard's policy is fail-open and it warned because it could not reach the registry | ask the person, who sees the reasons. Reject, with the reasons, in a mode where nobody may be asked (`bypassPermissions`, `dontAsk`, `plan`, or a mode the hook does not know), and everywhere with `NLIP_GUARD_HOOK_WARN=deny` |
| block | reject: it raises `ToolBlocked` and the tool does not run | reject: exit 2; the command does not run and the model reads the reasons |
| no usable answer | reject (fail-closed) | reject a command that looks like an install; let any other command run, with a note |

Log: when `NLIP_GUARD_AUDIT` is set (`make serve` sets it), the guard writes every decision to its audit log before it answers (section 8). Without it the guard keeps no record, and the verdict, a structured record, is the adapter's to keep; on request the bill of materials makes it a standard one. Throttle is not an action on installs here: the rate limit of section 2 protects the guard itself. Redact is used only by the optional check of outgoing messages at the end of this section, which is not part of our hackathon entry.

The decorator, `guarded_tool`, is for an agent whose install step is a Python function:

```python
from nlip_depsguard.agents import guarded_tool

@guarded_tool("http://127.0.0.1:8765")             # asks the guard before the body runs
def install(ecosystem, name, version=None):
    ...                                            # runs only on allow, with the version that was vetted
```

For a guard that wants a token or speaks TLS, give the decorator `token=` and `ca_file=` (section 2). It raises `ToolBlocked`, and the tool does not run, in three cases: on block; on warn, because a warning needs a person's decision and nobody is asked here; and when the guard cannot be reached, times out, answers with an error, or answers with something it cannot act on (no verdict, nothing vetted, a decision other than allow, warn or block, a verdict in another form), which is fail-closed. The decorator reads both the decision for its package and the decision for the whole message, and acts on the stricter of the two. `python scripts/demo_snapshot.py` runs the service and sends it nine cases.

The hook, `claude_code_hook.py`, needs no code in the agent at all: it is a `PreToolUse` hook that sends every shell command Claude Code is about to run to the guard as a text message, and turns the verdict into Claude Code's own answers, as in the table. [claude-code.md](claude-code.md) shows how the hook is set up and what each case looks like in Claude Code. It also explains why the hook's settings look the way they do. In Claude Code, a hook that crashes lets the command run unless its settings entry says otherwise.

**An optional extra, not part of our hackathon entry.** `agents.py` also has `EgressGuardMixin`, a check of an agent's outgoing messages. The entry is one check at one place, the tool boundary. This check sits at another place, on the agent's outgoing messages. It has unit tests (`test_agents.py`, `test_offline.py`, `test_access.py`) and no results in `evaluation/`. Mixed into an NLIP session, it reads the install commands in every text part of each outgoing message and asks the guard about them. Each command that installs something the guard did not let through (block, a decision it does not know, or not vetted at all) is cut out whole and replaced by `# [removed by egress guard: ...]`. When such an install cannot be cut out on its own (an argument list spread over lines, an index set on another line than the install, more installs than the guard looks at in one message), every text part is replaced by one line that says so. The message gets an `egress_guard` part: the decision, the names stopped, the names checked, and `"withheld": true` when the whole text was replaced. Warnings pass, tagged in that part.

If you write your own client, match labels by exact string yourself. In nlip_sdk 0.1.3, `extract_field_list(..., label=...)` also returns parts that have no label. So it cannot tell a `verdict` part from an unlabelled one, and the first part it returns for `verdict` can be the unlabelled one. It does leave out a part with another label (`test_nlip_facts.py`). `nlip_clients.json_part` and `json_parts` match labels by hand.

## 7. Failure behaviour

**In the guard.** If the registry or the advisory source cannot be reached, the verdict is block with the reason "intel backend unavailable (fail-closed)"; the policy switch `fail_closed` set to false turns that into warn (with the `depsdev` backend, a name the registry does not know whose malware lookup fails stays block while `block_not_found` is on). A package the registry does not know is block ("not found"), and that answer is remembered for up to 60 seconds, so an agent that repeats a made-up name does not cost a registry request each time. A name the registry knows is block as well when none of the 100 newest releases that fit the request installs on the guard's Python ("no release to vet (fail-closed)"). This answer is not remembered. It stays block with `fail_closed` off, because `block_not_found` then decides it ("no release to vet (blocked as not found)"), and it is warn only when `block_not_found` is off as well. Known-malicious names are matched against the local snapshot first, so they stay blocked with no network at all. With the registry unreachable for every request, all 300 known-malicious names stayed blocked and no decision came out weaker than in the undisturbed run ([evaluation/results/summary.md](../evaluation/results/summary.md), section 6).

**The audit log.** If a line cannot be written (disk full, file gone, log damaged), the verdict is unchanged and says `audit: {"written": false}`; the cause is in the service's own log, not in the verdict, which an agent reads. With `NLIP_GUARD_AUDIT_REQUIRED=1` the guard does not let a decision out unrecorded: any verdict that is not already a block becomes a block whose first reason is "the audit log cannot be written (fail-closed)", and the service does not start when it cannot write its first line. The refusal is for that one write; the vetting result stays in the cache, so the next request is answered and recorded as soon as the log works again.

**Limits on what one message can cost.** Whoever can send a message makes the guard parse text, fetch from the registry and write to its log, so each of those is bounded. Reaching a bound is never an allow:

| What | Limit | When it is reached |
|---|---|---|
| size of a message | 256 KiB (`NLIP_GUARD_MAX_BODY`) | 413 before the message is read; nothing is vetted |
| install requests in one message | 50 | the first 50 are vetted; the others are not dropped but become one more verdict, named "(N more install requests)", that is a block ("cannot vet this install form") |
| arguments of one install command | 20,000 characters | the command is not read; it becomes a verdict that is a block ("cannot vet this install form") |
| options and redirections between an installer and its verb | 12 | the command is not read; it becomes a verdict that is a block ("cannot vet this install form") |
| what is read of a command that runs a program (`uvx`, `npx`, `uv run`) | 1,024 characters of options before the program | what lies past them is not read; it becomes a verdict that is a block ("cannot vet this install form") |
| commands read inside the arguments of such commands, in one message | 256 | the others are not read; they become one verdict that is a block ("cannot vet this install form") |
| packages in one dependency tree | 500, and 400 steps of the resolver | the resolver stops and the closure is flagged incomplete: warn ("closure may be incomplete: dependency expansion stopped at 500 packages"). No request is made for a package past the limit |
| releases tried, newest first, for one that installs on the guard's Python | 100 for the requested package, 16 for each dependency | the requested package: block, "no release to vet (fail-closed)" (still block with `fail_closed` off, unless `block_not_found` is off too); a dependency: the tree is flagged incomplete (warn) |
| verdicts kept in each cache (vetted packages; unknown names) | 2,048 | the oldest go first; a request whose verdict was dropped is decided again |
| time for one decision | 60 seconds (`Guard(deadline=...)`) | block, "intel backend unavailable (fail-closed): vetting did not finish within 60 s" (warn with `fail_closed` off). The answer comes at the deadline, not when the slow requests have finished, and it is not cached |
| registry requests at one time | 8 | the others wait |
| how often one caller asks | 600 a minute (`NLIP_GUARD_RATE`) | 429 |

Each is tested (`test_limits.py`, `test_access.py`, `test_reader_gaps.py`, `test_resolver_gaps.py`).

**In the caller.** Getting no verdict is not permission to install. A guard that is down, slow, or sends something unreadable must mean "do not run". Both adapters do that (section 6).

**`applicable: false`.** It means the guard found no install request in the message, and it answers allow. For a text message this is intended. An agent can send every shell command, and the guard says which contain an install. For a structured request, `applicable: false` can hide a mistake. A misspelt field (`"eco"` for `"ecosystem"`) looks exactly like "nothing to vet". A caller that meant to ask about a package must read `applicable: false` as a failure. `nlip_clients.first_verdict` (used by `NLIPClient.vet`) raises an error in that case, so the install step does not run (`test_agents.py`).

**Coverage of text mode.** `evaluation/install_forms.py` is a table of install-command forms, each with what the guard must read from it: the packages, with their versions or ranges, extras and pre-release setting, and the installs it must flag as not inspectable, each with its kind. In the stored result, 394 of 394 read as expected, including all 152 forms that cannot be inspected, and no install passes with neither a request nor a flag (`evaluation/results/install_forms.json`). 312 of the 394 forms were added after the review of our code on 10 November 2026, and the guard's install-command reader was fixed until all were exact. So the table is a regression suite for the forms we thought of. It is not an estimate for forms we did not think of. A form nobody thought of may not be recognised, and the guard then answers `applicable: false`. Where the adapter knows the package, send a structured request; use text mode as a backstop.

## 8. Determinism, state and data

The decision uses only the following.

| Input | Where it comes from | Kind |
|---|---|---|
| the install request: package name, version, command text | the message | message or tool-call data |
| advisories and the malware feed | the pinned snapshot, `snapshot_data/`, id `8fd3fbe55c23`, checked against recorded hashes when the server starts | earlier local state, frozen |
| the list of popular names, for the look-alike rule | `snapshot_data/popular_pypi.json.gz`, id `511773fcf8af` (15,000 names, ranked by downloads in October 2026), checked against its own id when the server starts | earlier local state, frozen |
| answers already worked out | an in-process cache: up to 10 minutes for a vetted package (keyed by ecosystem, canonical name, resolved version, extras, and whether pre-releases are allowed for its dependencies), up to 60 seconds for a name the registry does not know; each cache keeps at most 2,048 verdicts | earlier local state |
| thresholds and switches | the `Policy` object, echoed in each verdict | policy |
| package metadata: the versions that exist and what each release requires | the registry (the PyPI JSON API, the simple index, wheel metadata), read when the decision is made | not covered by the hackathon's fit rule as it is worded (a decision may use only the message or tool-call data, local state recorded from earlier interactions, and the team's policy); an open question for the organizers. The tests take it from recorded answers or a fake registry, and `evaluation/reproduce.py` from recorded answers. In the three dated runs with a real model and in the demos it is read from PyPI when the decision is made |

There is no language model and no randomness in the decision. The clock comes in at two places only. It expires cache entries, and it ends a decision that takes longer than 60 seconds, which is then a block (a warn with `fail_closed` off; section 7). The same request, package metadata, snapshot and policy give the same decision, reasons and closure: 5,648 decisions replayed from recordings are identical to the committed record, and 1,200 bills of materials are byte-identical across two runs. The record (`evaluation/results/cases.jsonl.gz`) keeps, for each decision, the decision, the kind of every reason, the first reason (to 220 characters), the closure size and whether it is complete, the version vetted and the number of registry requests; it keeps the closure itself in 2,048 of its 5,648 rows (the guard's and those of the comparison with `uv`). A live decision can differ from an earlier one only because the registry changed (a new release changes what "newest" means): in a live run against the real registry on 4 November 2026, with the guard of that date, 184 sampled decisions were the same as the replayed ones.

### The audit log

With `NLIP_GUARD_AUDIT=<file>` the guard appends one JSON line per decision to that file before it answers, and one `start` line when it comes up (the policy, the backend and the data id in force, so that the lines after it can be read against them). Nothing the decision uses is read back from the log. A line holds:

- the time;
- the request (ecosystem, name, requested and resolved version, Package-URL);
- the decision and its reasons;
- the closure size, whether it is complete, and a SHA-256 over its sorted Package-URLs;
- the advisory ids;
- the backend and its data id (`intel_data`);
- a digest of the policy;
- whether the answer came from the cache, and how many registry requests it took;
- `context`, which says which entry point asked and who: `{"via": "nlip", "principal": "<name of the token>", "peer": "<address>"}` for this service (`principal` only when the guard has tokens).

It does not hold the text of the message, package contents or the bill of materials. A filter removes credentials from every string (`user:password@` in URLs, secret-named query parameters, bearer tokens and a few well-known token formats); it is best effort, and the file should be readable only by those who may read the decisions.

Each line carries a sequence number, the hash of the line before it and its own hash, so that editing, removing, inserting or reordering a line breaks the chain at that line. `python -m nlip_depsguard.auditlog verify audit.jsonl` finds it and says where. A hash chain alone does not stop someone who can write the file from rewriting all of it, so the guard can also sign every line with a key (`NLIP_GUARD_AUDIT_KEY_FILE`, HMAC-SHA-256) that the verifier holds and the agent does not; then a rewrite made without the key is found as well. Cutting off the last lines leaves a valid chain: that is found only against a head noted elsewhere (`python -m nlip_depsguard.auditlog head audit.jsonl` prints `SEQ:HASH`; `verify --anchor SEQ:HASH` checks that the line is still there). Several processes may write one file (the file is locked while a line is chained and appended; POSIX), and an interrupted write is noted by the verifier and does not stop the next one.

| Variable | Meaning |
|---|---|
| `NLIP_GUARD_AUDIT` | the file to append to (created readable by its owner only; its folder must exist). `make serve` sets it and makes the folder (section 2) |
| `NLIP_GUARD_AUDIT_KEY_FILE` | sign every line with the key in this file (at least 16 bytes of secret). Without it the log is chained but not signed |
| `NLIP_GUARD_AUDIT_REQUIRED` | `1`: no verdict other than a block leaves the guard unless its line is written (section 7) |
| `NLIP_GUARD_AUDIT_FSYNC` | `1`: flush each line to disk before answering |

Setting one of the last three without `NLIP_GUARD_AUDIT` is an error at start-up, so that a misspelt name cannot silently mean "no log".

## 9. Cost

The median time per decision was measured against the live registry on 4 November 2026, with the guard of that date, from a datacenter network, with no cache. By size of the dependency tree, it is 44 ms for 1 package, 100 ms for 2 to 5, 0.23 s for 6 to 15, 0.91 s for 16 or more (4 cases). Almost all of that is registry requests, about two per package (the version list and the release record). The resolver starts the requests it is about to need early and side by side, and still decides in the same order: in a simulation with 50 ms per request, 16 or more packages take 1.15 s instead of 2.40 s one request after another, with the same decisions, closures and requests (`evaluation/walk_speed.py`). Repeated requests are answered from the cache. Replaying the recorded registry answers from disk, a decision takes 0.0 to 2.1 ms at the median depending on the set, which is the guard's own work. In the run with Claude Code and Claude Haiku 5.5 on 16 November 2026, on a laptop's network, a decision that the cache could not answer took longer ([claude-code.md](claude-code.md), "What it costs").

## 10. Examples

| File | What it shows |
|---|---|
| `requests-2.19.0-pinned` | a pinned old release: block, 5 advisories on the package, 2 vulnerable dependencies |
| `docker-compose-1.23.2-transitive` | no advisory on the package itself, a critical one on a dependency: block; some dependency metadata is missing, so the reasons also say "closure may be incomplete" |
| `made-up-name` | a name that is not on PyPI: block, "possibly hallucinated" |
| `command-text` | an agent's shell line `pip install requests==2.19.0 && pip install -r requirements.txt`: two verdicts, overall block; the requirements file is "cannot vet" (warn); one bill of materials, for the first package only |
| `npm-lodash-4.17.15` | the same exchange for npm, through deps.dev and OSV |

Each is a pair `<name>.request.json` and `<name>.response.json` in [docs/examples/](examples/).

## 11. What the interface does not do

- It does not install, download or run anything, and it does not read package contents: no source scanning, hash checking or lockfile reading.
- Its access control is simple on purpose: static bearer tokens read from a file at start-up (no expiry, no scopes, no OAuth), every holder of a token may ask about any package, and TLS is uvicorn's. The limit on how often a caller may ask is kept in the memory of one process: it does not survive a restart, and it does not span several guard processes. What one message can cost is bounded (section 7); a flood from many addresses, each within its own budget, is not.
- The audit log shows changes; it does not prevent them. Someone who holds both the file and the key can rewrite it, the last lines of a log nobody has noted the head of can be cut off unnoticed, and the log stays on the machine that wrote it. It records what the guard decided, not what the agent then did.
- It does not use NLIP control messages, or the out-of-band transfer of large binary content (ECMA-430, 6.4; ECMA-431, 6.1). A message whose `MessageType` is `control` is read like any other message: the guard looks for installs in it and answers with an ordinary message. ECMA-430, 6.3, says that an end-point that receives a message "which has the control field set to true" must answer with such a message, so the guard does not meet that clause.
- It finds known problems and one kind of suspicious name. A package that no feed lists as malicious and no advisory covers is allowed, unless the look-alike rule of section 5 flags its name, which is a warning. Of the 42 registered look-alikes in our name pool (849 names made up by fixed rules: `evaluation/sets/made_up_pool.json`), 19 were allowed in a live run on 4 November 2026, with the guard of that date (23 without that rule). The counts are in `evaluation/results/lookalikes_live.json`, and [evaluation/README.md](../evaluation/README.md) says what has changed in the guard since that run. The rule misses what it was not built for: the 26 of 35 registered one-keystroke slips that it did not flag are all slips of names shorter than 6 characters (`numpy`, `flask`, `click`), and a plausible made-up name (`requests-client`) is not a slip of anything (`evaluation/results/lookalike.json`).
- It is measured end to end for PyPI only. npm is vetted only by the `depsdev` backend, through deps.dev and OSV, and has five recorded live cases. The snapshot backend, the default, vets PyPI only. Install commands for cargo, Go and conda are read, so that they do not pass unnoticed, but no backend vets them: each gets warn ("ecosystem ... is not supported"). Cargo and Go packages are still named by a Package-URL; conda packages are not.
