# nlip-depsguard for Claude Code

A Claude Code plugin that checks packages before Claude Code installs them.

Before Claude Code runs a shell command that installs packages (with pip, uv, poetry, pdm, pipenv, pipx, npm, pnpm, yarn and
others), the plugin checks each package named and every package it pulls in. Then it lets the command run, asks you, or blocks it.

| What the plugin finds | What happens |
|---|---|
| A name that is not on the registry (a hallucinated or mistyped package) | blocked |
| A package that the malware feed lists | blocked |
| A version that itself has known vulnerabilities | blocked |
| A dependency with a critical vulnerability | blocked |
| An install from a URL, a git repository or another package index, which cannot be checked | blocked |
| Dependencies with other known vulnerabilities | Claude Code asks you |
| A name one slip from a very popular PyPI package (a possible typosquat) | Claude Code asks you |
| A dependency tree that could not be checked in full (extras, `--pre`, missing metadata) | Claude Code asks you |
| An npm version range or tag, such as `lodash@^3.0.0`: the plugin checks the default release, which may not be the one npm installs | Claude Code asks you |
| An install from a local file, a folder or a requirements file, which the guard does not read | Claude Code asks you |
| A package manager whose packages it cannot check (cargo, go, conda and others) | Claude Code asks you |
| Nothing of the above | runs, with one line that names what was checked |

When an install is blocked, Claude reads the reasons, and can pick another version or ask you. The plugin also counts what it
checked in each session, and shows a summary line after each response.

The plugin runs a small local service, the guard, on your machine. The guard makes the decisions. It looks up packages in the
public advisory data of [deps.dev](https://deps.dev) and [OSV](https://osv.dev). No language model takes part in a decision.

## Requirements

- Claude Code 2.1.295 or later: the terminal, the VS Code extension, or the desktop app's Code view (Local sessions).
- macOS or Linux. The plugin does not run on Windows or in Claude Code on the web.
- `python3`, version 3.8 or later. The plugin's hooks run with it.
- uv, or Python 3.10 to 3.13. The guard runs in its own Python environment, which the plugin makes on its first start.
- Access to the internet: pypi.org and files.pythonhosted.org on the first start, and api.deps.dev, api.osv.dev and pypi.org
  for each check.

To check, run these in a terminal:

```sh
claude --version     # 2.1.295 or later
python3 --version    # 3.8 or later
uv --version         # or one of: python3.13 --version, python3.12, python3.11, python3.10
```

On macOS, `brew install uv` installs uv.

## Install

Install it from a terminal:

```sh
claude plugin install nlip-depsguard --marketplace qcri/nlip-depsguard
```

Or type this in a Claude Code session:

```text
/plugin install nlip-depsguard --marketplace qcri/nlip-depsguard
```

Run either command from any folder: `qcri/nlip-depsguard` names this repository on GitHub, not a folder on your computer. Both
commands add the repository as a plugin marketplace and install the plugin for your user. The plugin is then on in every
project, in the terminal, in VS Code and in the desktop app alike. If Claude Code asks you for a scope, pick the user scope.

Then **start a new session**: the plugin starts its guard when a session starts. On the first start the plugin installs the
guard's Python packages, at the versions that `plugin/constraints.txt` pins. Until the guard is ready, installs are refused.
Other commands run, with a note.

In the desktop app, the plugin works in the **Code** view, the `</>` icon at the top of the sidebar, in a **Local** session.
Chat and cloud sessions do not load it. To open a Local session on a folder, run `claude --desktop` in that folder. That
command needs a Claude subscription.

The desktop app and VS Code also have a plugin browser. In the desktop app's Code view, click **+** next to the prompt box,
then **Add plugins**, or **Plugins** and then **Browse plugins**. In VS Code, type `/plugins` in the prompt box.

## What you see

When a session starts, one line:

```text
nlip-depsguard is on: it checks each install against live advisory data from deps.dev and OSV.  /nlip-depsguard:stats shows what it checked.
```

On the first start the line says that the plugin is installing its guard.

For an install that the guard allows, one line names the packages. For example:

```text
nlip-depsguard: allowed pypi:requests==2.34.2 (5 packages checked)
```

For an install that the guard blocks, Claude Code shows the refusal, and Claude reads it:

```text
nlip-depsguard blocked this command; nothing was installed.
  BLOCK pypi:requests==2.19.0: requests==2.19.0 itself has 10 known advisories: GHSA-9hjg-9r4m-mvj7, ...
```

For an install that needs your decision, Claude Code asks you, with the reasons:

```text
nlip-depsguard: this install needs a decision.
  WARN pypi:boto3==1.9.0: 1 transitive dependencies carry known advisories: urllib3==1.25.11
```

In bypassPermissions, dontAsk and plan mode, nobody may see a question. There the plugin refuses such an install instead.

After each response that ran an install, one line:

```text
nlip-depsguard, this response: 3 install commands checked (1 asked you, 2 blocked: pypi:requests==2.19.0, pypi:flask-superjson-utils-pro).  This session: 4 checked, 2 blocked.  /nlip-depsguard:stats for more.
```

The package versions, counts and reasons in these examples come from the repository's stored live check
(`fixtures/live/live_check_report.json`). Today's answers can differ, as the advisory data changes.

## Session statistics

Type `/nlip-depsguard:stats` in a session:

```text
nlip-depsguard, session 3f2a9c1e-5b7:
  shell commands checked by the hook      5
  install commands the guard checked      4   (4 packages named)
    allowed                               1
    asked you                             1
    refused: a warning, nobody to ask     0
    blocked                               2
  commands not checked (no guard)         0   (0 installs refused)
  tool calls the hook could not read      0
  Blocked:
    pypi:requests==2.19.0: requests==2.19.0 itself has 10 known advisories: GHSA-9hjg-9r4m-mvj7, ...
    pypi:flask-superjson-utils-pro: not found in registry (possibly hallucinated, removed or mistyped): ...
  Asked about:
    pypi:boto3==1.9.0: 1 transitive dependencies carry known advisories: urllib3==1.25.11
The guard: running at http://127.0.0.1:<port> (process <pid>), with live advisory data from deps.dev and OSV; plugin version 0.1.0.
  To stop it: python3 -I "<plugin folder>/scripts/session.py" stop --data "<data folder>"
All sessions: 1 session, 4 install commands checked, 2 blocked.
Data folder: <data folder>
```

The counts stay on your machine, in the plugin's data folder. For each shell command they hold the time, the tool, what
happened, and the packages with their decisions and first reasons. They do not hold the command line. To keep no counts, set
`NLIP_GUARD_STATS=off` (see Settings).

## Pause, update and remove

| To | Run in a terminal | Or in a session |
|---|---|---|
| Pause | `claude plugin disable nlip-depsguard@nlip-depsguard` | `/plugin disable nlip-depsguard@nlip-depsguard` |
| Resume | `claude plugin enable nlip-depsguard@nlip-depsguard` | `/plugin enable nlip-depsguard@nlip-depsguard` |
| Update | `claude plugin update nlip-depsguard@nlip-depsguard` | `/plugin`, the **Installed** tab, then **Update now** |
| Remove | `claude plugin uninstall nlip-depsguard@nlip-depsguard` | `/plugin uninstall nlip-depsguard@nlip-depsguard` |
| Remove the marketplace too | `claude plugin marketplace remove nlip-depsguard` | `/plugin marketplace remove nlip-depsguard` |

- **Pause.** While the plugin is disabled, no install is checked. Its guard keeps running, idle, until you stop it or restart the
  computer. To stop it as well, run the stop command that `/nlip-depsguard:stats` prints before you disable the plugin, or run
  `pkill -f depsguard/serve.py`.
- **Update.** An update takes effect in the next session. That session stops the old guard and starts the new version's guard.
- **Remove.** Claude Code deletes the plugin's data folder. The guard checks for its folder every 2 seconds, and stops when the
  folder is gone. To keep the folder, add `--keep-data` to the uninstall command. The guard then keeps running until you stop it.

## Settings

Set these as environment variables before you start Claude Code, or in the `env` block of `~/.claude/settings.json`:

```json
{
  "env": {
    "NLIP_GUARD_STATS": "off"
  }
}
```

| Variable | Effect |
|---|---|
| `NLIP_GUARD_STATS=off` | Keep no counts. The line after each response and `/nlip-depsguard:stats` then have nothing new to show. |
| `NLIP_GUARD_HOOK_WARN=deny` | Refuse an install that needs a decision, instead of asking you. |
| `NLIP_GUARD_LOOKALIKE=off` | Do not ask about names one slip from a popular package. |
| `NLIP_GUARD_BACKEND=pypi` | Use the advisory data that PyPI publishes, instead of deps.dev and OSV. It covers PyPI only: npm installs then need your decision. |
| `NLIP_GUARD_URL` | Ask a guard that runs elsewhere, instead of the plugin's own. `NLIP_GUARD_TOKEN` or `NLIP_GUARD_TOKEN_FILE` gives its access token, and `NLIP_GUARD_CA_FILE` its certificate authority. |
| `NLIP_GUARD_HOOK_TIMEOUT` | Seconds to wait for the guard's answer: 50 unless set, at most 55. |

The guard reads `NLIP_GUARD_BACKEND` and `NLIP_GUARD_LOOKALIKE` when it starts. After you change one, stop the guard (the stop
command in `/nlip-depsguard:stats`) and start a new session.

## What it sends and what it keeps

- **Sent.** The hook sends each shell command to the guard, on your machine. The guard sends package names and versions to
  api.deps.dev, api.osv.dev and pypi.org, and nothing else from your project, your prompts or your commands. On the first
  start, pip or uv downloads the guard's own packages from PyPI.
- **Kept**, in the plugin's data folder, which `/nlip-depsguard:stats` names (usually
  `~/.claude/plugins/data/nlip-depsguard-nlip-depsguard/`):

  | File | What it holds |
  |---|---|
  | `guard.json` | the guard's state (installing, starting, running, failed or stopped), its address and its process id |
  | `venv/` | the guard's Python packages |
  | `guard.log` | what the installer and the guard printed. The one before is kept as `guard.log.1`. |
  | `audit.jsonl` | a tamper-evident record of each decision: the package, the decision, its reasons and the advisories found |
  | `sessions/` | the counts, one file per session: for each shell command, what the hook did and the packages named, never the command itself. What looks like a password or a token is taken out. |
  | `host.lock` | held by the process that runs the guard |

The guard listens on 127.0.0.1 only, so other computers cannot reach it. Other programs on your computer can ask it about
packages, as the hook does.

## Limits

- The plugin checks the commands that Claude Code runs with its shell tools. It does not check what you run yourself in a terminal.
- It reads the command line only. It does not see an install that a script or a build tool starts, such as `./setup.sh` or `make`.
- It checks PyPI and npm packages. For other package managers it asks you.
- For npm, the plugin does not work out which release a version range or a tag selects. For `lodash@^3.0.0` or `lodash@next` it
  checks the release that deps.dev marks as the default, and an install that would otherwise run needs your decision.
  `lodash@latest` is checked as `lodash` is.
- It checks a dependency tree worked out for one environment, not for your machine. With the default data it is the tree that
  deps.dev resolves, which deps.dev describes as similar to an install "on a generic 64-bit Linux system". With
  `NLIP_GUARD_BACKEND=pypi`, the guard works it out for Python 3.12 on Linux x86_64. A dependency that only macOS or another Python
  version pulls in can be missing from that tree, and is then not checked.
- It checks each package in a command separately. pip installs them together, so pip may install a version of a shared dependency
  that the plugin did not check.
- It ignores what is already installed. pip may keep an installed version of a dependency instead of the one the plugin checked.
- A package that is malicious but is not yet in the malware feed or the advisory data passes.
- While the guard is starting, or when it does not answer, installs are refused. Other commands run, with a note.
- When the guard stops during a session, the plugin starts it again at the next session start: a new session, a resume or `/clear`.

## When something does not work

Run `/nlip-depsguard:stats` first. Its line "The guard:" gives the guard's state, and the reason when the guard could not start.

| You see | What to do |
|---|---|
| "the plugin's guard has not been started" | Start a new session. |
| "the plugin's guard is still starting" | Wait. On the first start the plugin installs the guard's packages first. |
| "could not start: ... no Python 3.10 to 3.13 was found and uv is not installed" | Install uv (`brew install uv`) or Python 3.12, then start a new session. |
| The same, although uv or Python is installed | Claude Code does not find it on its PATH. Check that `which uv` finds it in a new terminal. Then quit and reopen the desktop app or VS Code, so that it reads the PATH from your shell profile again. |
| "could not start: installing the guard's packages failed" | The last lines of `guard.log` follow it. Check the access to pypi.org, then start a new session. |
| Installs are refused and the guard is "not running" | Start a new session, or type `/clear`. |

## How this relates to the rest of the repository

This folder stands alone. It carries its own copy of the guard (`plugin/depsguard/`, from `nlip_depsguard/`) and of the Claude
Code hook (`plugin/scripts/hook.py`, from `nlip_depsguard/claude_code_hook.py`). The copy decides as the repository's guard does,
with live advisory data as its default and with one more rule: an npm version range or tag needs your decision (Limits, above).
The repository's README describes the guard and how it was evaluated.
[tests/README.md](tests/README.md) says how to run this folder's tests and which tests were copied.

The plugin's files:

| Path | What it is |
|---|---|
| `plugin/.claude-plugin/plugin.json` | the plugin's manifest |
| `plugin/hooks/hooks.json` | the three hooks: session start, before each shell command, after each response |
| `plugin/scripts/hook.py` | the hook that asks the guard before each shell command |
| `plugin/scripts/session.py` | starts, reports on and stops the guard |
| `plugin/skills/stats/SKILL.md` | the `/nlip-depsguard:stats` command |
| `plugin/depsguard/` | the guard, and `serve.py`, which runs it |
| `plugin/data/popular_pypi.json.gz` | the list of popular PyPI names for the look-alike check |
| `plugin/requirements.txt`, `plugin/constraints.txt` | the guard's Python packages and their pinned versions |
| `../.claude-plugin/marketplace.json` | makes the repository a plugin marketplace |

Licence: MIT, as the rest of the repository.
