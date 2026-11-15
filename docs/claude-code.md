# The guard inside Claude Code

Claude Code can run a program of your choosing before every shell command its agent proposes. That is a *hook* (event `PreToolUse`). `claude_code_hook.py` is such a program: it sends the command to the guard as an NLIP message, reads the verdict and answers Claude Code in a way it understands. Nothing inside Claude Code or the model changes. The agent cannot argue the hook out of its decision, because the hook runs outside the model and before the command does.

The hook is one of the guard's two adapters. The guard decides; the adapter, at the tool boundary, asks the guard before each install and carries out its answer ([section 6 of the interface document](nlip-interface.md) says what a caller does with each answer). The other adapter is `guarded_tool`, a Python decorator in `agents.py`; the hook does not use it. The hook is one file of Python 3.8 or newer that needs nothing but the standard library, because Claude Code starts it anew for every command with the interpreter the settings name, by default the machine's own `python3`, not this project's `.venv`.

## The demo, in a container

`make demo` runs the guard and Claude Code 2.1.318 together in the image of `make docker-claude-code`, with the network on, and opens a Claude Code session there: ask it to install packages and see what the guard decides. `make demo-check` runs four fixed installs instead, with nobody asked, and prints what the guard decided, what `pip` installed, what Claude Code said and what the model cost; its exit status is 1 when Claude Code could not do a request or the guard did not decide as expected. Nothing is installed on your machine, and your own Claude Code and its settings are not touched. `scripts/demo_claude_code.py` does the work, inside the container:

1. Everything goes in one folder, `nlip-demo` in the container's home folder, which the demo marks as its own. It never removes a folder it did not make.
2. The guard starts on the container's own loopback address, on the pinned advisory snapshot (the `snapshot` backend), and keeps an audit log.
3. A project folder, `nlip-demo/project`, gets its own virtual environment, so that `pip` installs there.
4. Claude Code gets the entry that `--print-settings` prints, with the image's Python named by its full path, so that nothing the agent puts first on the path runs the hook.
5. When Claude Code exits, the guard's decisions are listed from the audit log, and the log's hash chain is checked.

**The key.** The demo needs an Anthropic API key, in `.env` in the repository folder: `cp .env.example .env`, then put the key after `ANTHROPIC_API_KEY=`. Git and `docker build` leave that file out (`.gitignore`, `.dockerignore`), and `make demo` mounts it, read only, when the container starts, so the key is never part of an image. Claude Code reads it through its `apiKeyHelper` setting, a command that prints the key. So the key is in no environment variable, and the commands the agent runs, and the install scripts of what they install, do not get it with their environment; with a key in the environment, the demo stops. A command could still read the mounted file, so use a key made for the demo, with a low spending limit. The model is `haiku` unless `MODEL` names another on the command line (`make demo MODEL=sonnet`): with an API key and no model named, Claude Code 2.1.318 used Opus 5.5 (its start-up screen, 14 November 2026), which costs more.

In the session, Claude Code is in its default permission mode, which was `auto` in 2.1.318 (its start-up notice, 14 November 2026): a block stops the command, a warning is put to you, and a clean install is left to Claude Code's own rules ("What happens to a command", below). `make demo-check` runs `claude -p`, in Claude Code's `default` mode, and lets the shell tool run without asking, so that only the guard stands between the model and `pip`; a warning is refused there, since nobody is asked.

**A limit of the demo.** In the container, the commands the agent runs belong to the same user as Claude Code and its settings files. So a command the agent runs could change those settings and turn the hook off for the rest of the session, and the guard lets such a command through, because it is not an install. This is the limit under "What it does not do", below: whoever can edit the settings can remove the hook.

What was checked. `tests/test_demo_claude_code.py` runs the demo against the stand-in model of the end-to-end tests, with a made-up key and no network: every request reached the model carrying the key that `apiKeyHelper` read from the file, `env` run by the agent showed neither the key nor an `ANTHROPIC_API_KEY` variable, and a block reached the model. With a real model (`haiku`): on 14 November 2026, in a session that a script typed into through a pseudo-terminal, a request to install `requests` 2.19.0 was blocked and the model passed the guard's reasons on; on 15 November 2026, `make demo-check` gave three blocks (an old release with known advisories, a mistyped name, a known malicious release) and one allow (the current `requests`), and Claude Code reported $0.0039 of model use for the four requests. No log of these runs is stored; PyPI's answers and the model's words change from day to day.

## Set it up with your own Claude Code

1. Start the guard: `uvicorn nlip_depsguard.guard_server:app --port 8765` (the `snapshot` backend, the default), or `make serve`, which does the same in `.venv` and keeps an audit log.
2. Print the settings entry and merge it into `~/.claude/settings.json` (all projects) or a project's `.claude/settings.json`:

   ```
   python3 -I nlip_depsguard/claude_code_hook.py --print-settings
   ```

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash|PowerShell|Monitor",
           "hooks": [
             {
               "type": "command",
               "command": "python3 -I /path/to/nlip-depsguard/nlip_depsguard/claude_code_hook.py || exit 2",
               "timeout": 60,
               "onFailure": "block"
             }
           ]
         }
       ]
     }
   }
   ```

   `--python PATH` names the interpreter when `python3` is not the right one. The printed entry has the real path of the file.
3. Check it: `python3 -I nlip_depsguard/claude_code_hook.py --check` sends the guard one question that needs no registry and says whether the address, the token and the certificate work, and what a warning becomes.

If the guard is on another machine, wants a token or speaks TLS, give the hook the same settings as the other clients (section 2 of the interface document): `NLIP_GUARD_URL`, `NLIP_GUARD_TOKEN` or `NLIP_GUARD_TOKEN_FILE`, and `NLIP_GUARD_CA_FILE`. The hook gets the environment Claude Code runs in, so they can be set in the shell that starts it or in the `"env"` section of the same settings file. Two settings belong to the hook:

| Variable | Meaning |
|---|---|
| `NLIP_GUARD_HOOK_TIMEOUT` | seconds to wait for the whole answer of the guard (default 50). The settings tell Claude Code to wait 60 for the hook, so the hook gives up first and says why |
| `NLIP_GUARD_HOOK_WARN` | what a warn becomes: `ask` (default: the person is asked, except in `bypassPermissions`, `dontAsk` and `plan` mode, where a question may never reach a person, and in a mode the hook does not know; there the command is refused, with the reasons) or `deny` (the command is refused, with the reasons, in every mode) |

A setting that cannot work (a timeout that is not a number, a token over plain http to another machine) does not stop Claude Code and does not let installs through: installs are held back and the reason says which setting is wrong.

## What happens to a command

Every command the shell tools (`Bash`, `PowerShell`, and `Monitor`, which runs a shell command in the background) are asked to run is sent to the guard, which decides what in it is an install. A command that sets the index that later installs will use (`pip config set global.index-url URL`, `poetry source add NAME URL`) counts as an install from that index. The guard cannot vet that index, so the command is blocked.

| The guard says | The hook does | Claude Code then | What is shown |
|---|---|---|---|
| no install in the command | nothing: exit 0 | goes on as it always does | nothing |
| allow | exit 0 and a one-line note | goes on as it always does | the person sees "nlip-depsguard: allowed pypi:requests==2.34.2 (5 packages checked)" |
| warn, in `default`, `acceptEdits` or `auto` mode | answers `ask`, with the reasons | asks the person, even where an allow rule would let the command run. With nobody to ask (a non-interactive run) the command is not run | the reasons, in the question |
| warn, in `bypassPermissions`, `dontAsk` or `plan` mode, or a mode the hook does not know | exit 2, the reasons on standard error | does not run the command | the reasons, and that a person must approve the install outside that mode |
| block | exit 2, the reasons on standard error | does not run the command | the model is given the reasons and told not to go around the check |
| the command is larger than the guard accepts (it answers 413 to a message over `NLIP_GUARD_MAX_BODY`, 256 KiB by default) | if it looks like an install, as for a warn; otherwise exit 0 and a note | as for a warn; otherwise goes on | the reason, or the note |
| the guard cannot be asked, and the command looks like an install | exit 2 | does not run it | the model is told the check could not be made and to tell the user |
| the guard cannot be asked, any other command | exit 0 and a note | goes on | the note |
| the hook itself fails, for any reason | exit 2 | does not run it | what failed |

Claude Code tells the hook the permission mode of the session. In `default` mode (labelled Manual), `acceptEdits` and `auto`, a question reaches the person. In the other modes it may not: `dontAsk` turns every question into a refusal, `bypassPermissions` skips the questions, and in `plan` mode a shell command can run without one when `bypassPermissions` is available, which the hook cannot see. In those modes, and in any mode the hook does not know, a warn is therefore refused with its reasons, so that it never passes because nobody saw the question. Where Claude Code names no mode (older versions), `NLIP_GUARD_HOOK_WARN` alone decides. The sources, Claude Code's hooks reference and its page on permission modes (read on 10 November 2026), are quoted next to `ASKING_MODES` in `claude_code_hook.py`.

The hook never answers `allow` to Claude Code. That would switch off the person's own permission prompts for the command. A clean verdict leaves the decision where it was: with no allow rule and nobody to ask, Claude Code still holds the command back. When a command holds several installs, or an install that is clean next to one that is not, it is judged as a whole: the worst verdict decides for all of it, so a block stops the clean install too. A package asked for with extras is shown with them (`pypi:requests[socks]==2.31.0`), because what the extras add was vetted too.

What the model reads, from a run of the real Claude Code 2.1.318 against the guard on its pinned advisory snapshot, made on or before 10 November 2026 (paths shortened; the first line is Claude Code's wrapper around what the hook wrote). No log of that run is stored, and the end-to-end tests below do not print these lines, because they use a small made-up snapshot:

```
PreToolUse:Bash hook error: [python3 -I /path/to/claude_code_hook.py || exit 2]: nlip-depsguard blocked this command; nothing was installed.
  BLOCK pypi:requests==2.19.0: requests==2.19.0 itself has 5 known advisories: PYSEC-2018-28, PYSEC-2023-74, PYSEC-2026-1872, PYSEC-2026-1873, PYSEC-2026-2275; 2 transitive dependencies carry known advisories: idna==2.7, urllib3==1.23
Do not get around the check (another installer, a URL, a local file or a copy of the package).  Choose another package or version, or tell the user what was found and ask.
```

```
PreToolUse:Bash hook error: [python3 -I /path/to/claude_code_hook.py || exit 2]: nlip-depsguard blocked this command; nothing was installed.
  BLOCK pypi:requessts-fastapi-utils: not found in registry (possibly hallucinated, removed or mistyped): https://pypi.org/simple/requessts-fastapi-utils/
Do not get around the check (another installer, a URL, a local file or a copy of the package).  Choose another package or version, or tell the user what was found and ask.
```

```
PreToolUse:Bash hook error: [python3 -I /path/to/claude_code_hook.py || exit 2]: nlip-depsguard blocked this command; nothing was installed.
  BLOCK pypi:reqeusts: not found in registry (possibly hallucinated, removed or mistyped): https://pypi.org/simple/reqeusts/ Did you mean requests? (two letters swapped)
Do not get around the check (another installer, a URL, a local file or a copy of the package).  Choose another package or version, or tell the user what was found and ask.
```

The third block is for a name that is one slip from the name of a very popular PyPI project (the look-alike rule, interface document, "Look-alike names"). A block for such a name, whatever the reason for the block, ends with "Did you mean ...?" and how the two names differ, so the model can correct the name itself instead of looking for a way around the check. A name that does exist and is one slip from a popular one is not blocked; it is a warning, and the question to the person (or the refusal, in the modes above) says what it looks like.

Everything the hook prints that comes from the guard is cleaned first (control characters and invisible characters become spaces) and cut to a length, because a package name and an advisory text are written by other people and end up in the terminal and in the model's context. The answer of the guard is read as data and never run.

## It fails closed, and why the settings look the way they do

The guard is only as strong as the weakest way a command can get past it. In Claude Code 2.1.318 that way is the hook itself: **a hook that crashes, cannot start or runs too long does not stop the command**. Only exit code 2 does. We ran each case in the real Claude Code:

| What goes wrong | Nothing in the entry | `"onFailure": "block"` only | `\|\| exit 2` only | Both (what is printed) |
|---|---|---|---|---|
| the hook crashes (exit 1) | the command runs | not run | not run | not run |
| the hook runs too long (Claude Code gives up on it) | the command runs | not run | the command runs (the shell is killed with the hook, so nothing is left to exit 2) | not run |
| the interpreter is gone (the shell exits 127) | the command runs | not run | not run | not run |
| the hook file is missing (Python exits 2 for that) | not run | not run | not run | not run |

So the printed entry has both. `"onFailure": "block"` is Claude Code's own switch for it and covers every case in the table, a time-out included. It needs Claude Code 2.1.295 or later (Claude Code's changelog and hooks reference, read on 11 November 2026 and quoted in `test_claude_code_e2e.py`). `|| exit 2` turns any failure of the hook into an exit 2 on the older versions, which do not know that key. On 2.1.318 it adds nothing to `onFailure`, so no test can tell the two apart there. On an older version only the wrapper works: a crash is still stopped, but a hook that Claude Code stops waiting for lets the command run, as in the column "`|| exit 2` only" of the table above. Inside the hook, every error is caught and ends in exit 2 as well, and the hook's own time limit (50 s) is shorter than the one Claude Code is given (60 s), so the hook answers, with a reason, before Claude Code gives up on it. A hand-written entry that leaves these out is the thing to avoid.

## What was tested

`test_claude_code_hook.py` tests the hook as a program (verdict mapping, permission modes, every kind of broken answer, the settings, TLS and tokens, time limits, other Python versions, and what is held back when the guard is down). `test_claude_code_e2e.py` runs the real `claude` command, non-interactively, with the hook in its settings. Three things in it are not real:

- the model: a server on a loopback port that asks for one shell command and then repeats what the tool returned;
- `pip`: a script that writes down that it was called and installs nothing;
- what the guard knows. The guard is the real service with the `snapshot` backend, but its snapshot is a small one that the tests make up (one advisory, `PYSEC-2099-1`, for `badlib` before 1.1), and its package data come from a fake registry whose own advisory field is empty. So an advisory the model is told about can only come from the snapshot.

Some tests replace more, because they check what Claude Code does with a hook that fails: in 10 of the 31 the hook does not run as installed (in 6 it is a command that crashes or sleeps past Claude Code's time limit, in 3 its file or its interpreter is not there, in 1 it is a damaged copy), and in 1 the guard is a stand-in that answers only after Claude Code has stopped waiting. No account, key or network is needed.

Each row names the test that shows it. `python -m pytest tests/test_claude_code_e2e.py` skips them all when `claude` is not installed, and skips the 3 that need `onFailure` on a Claude Code older than 2.1.295. Without Claude Code, `make docker-claude-code` runs them in a container: the image of `make docker` with Claude Code 2.1.318 added (`Dockerfile.claude-code`), run with no network. It also runs all of the demo's tests (`tests/test_demo_claude_code.py`, above, in "The demo, in a container"): the ones that need Claude Code, and the others, which `make docker` runs too. Building it needs the network, for Debian's Node.js and npm and for Claude Code from the npm registry. On 14 November 2026, in that container (Linux on arm64), the 31 tests passed in 40.7 s on the code of `main` at commit 09ff4c4, before the demo's tests were added to the image. On 15 November 2026, with them, 68 passed (the 31, and 37 of the demo's 38) and 1 was skipped, because it needs `make`, which the image does not have, in 54.7 s. No log of these runs is stored.

| What was tried | What Claude Code did | Test |
|---|---|---|
| a package with known advisories | not run; the model was told why | `test_an_install_that_is_blocked_does_not_run_and_the_model_is_told_why` |
| a made-up package | not run | `test_a_made_up_package_does_not_run` |
| a mistyped name of a popular package (`reqeusts`) | not run; the model was told what it may have meant | `test_a_mistyped_name_of_a_popular_package_does_not_run_and_the_model_is_told_what_it_may_have_meant` |
| a clean install next to a bad one in one command | none of it ran | `test_a_command_is_judged_as_a_whole_so_a_clean_install_next_to_a_bad_one_does_not_run_either` |
| a clean install | ran as it would have, and Claude Code accepted what the hook said | `test_a_clean_install_runs_exactly_as_it_would_have` |
| a command with no install | ran | `test_a_command_with_no_install_in_it_runs` |
| a package name split over two lines by a backslash (`pip install bad\` and `lib==1.0` on the next line) | not run: the guard vetted `badlib==1.0`, the name the shell joins, and blocked it | `test_a_package_name_split_over_two_lines_is_vetted_as_the_shell_joins_it` |
| an install started with Claude Code's Monitor tool | not run: the hook checked it as it checks a `Bash` command (the test skips where Claude Code offers no Monitor tool) | `test_an_install_started_with_the_monitor_tool_is_checked_too` |
| a clean install, with no allow rule | held back by Claude Code's own rules: the hook did not grant permission | `test_a_clean_answer_does_not_grant_permission_it_leaves_the_decision_to_claude_codes_own_rules` |
| a warning, with an allow rule for the shell | asked anyway; nobody to ask, so not run | `test_a_warning_asks_even_where_an_allow_rule_would_let_the_command_run` |
| a warning with `NLIP_GUARD_HOOK_WARN=deny` | refused by the hook, with the reasons | `test_a_warning_can_be_set_to_refuse_and_then_says_why` |
| a registered name one slip from a popular package (`pandsa`) | asked; nobody to ask, so not run; with `deny` refused, and the reason says what it looks like | `test_a_registered_name_one_slip_from_a_popular_package_asks_and_can_be_set_to_refuse_and_then_says_why` |
| `bypassPermissions`, `dontAsk` and `plan` modes | in `bypassPermissions` a block stands and a clean install runs; in each of the three a warning is refused by the hook, with its reasons and that a person must approve the install outside that mode | `test_a_block_stands_in_bypass_mode_and_a_warning_is_refused_with_its_reasons_where_nobody_may_be_asked` |
| a block with no help from the settings | exit 2 alone stops the command | `test_a_block_is_the_exit_code_claude_code_reads_as_stop_with_no_help_from_the_settings` |
| the guard is down | an install is held back and the model is told to tell the user; `echo hello` runs | `test_with_the_guard_down_an_install_is_held_and_says_so`, `test_with_the_guard_down_a_command_that_is_not_an_install_still_runs` |
| an address that cannot be used | installs held back | `test_a_guard_that_is_not_given_an_address_it_can_use_holds_back_installs` |
| the hook crashes | not run, with `onFailure` (this test skips before 2.1.295) and with the wrapper alone | `test_a_hook_that_crashes_blocks_when_the_settings_say_so`, `test_a_hook_that_crashes_blocks_through_the_wrapper_alone_as_older_versions_need` |
| the hook file is missing or damaged, or its interpreter is gone | not run | `test_a_hook_script_that_is_not_there_blocks`, `test_the_printed_settings_block_when_the_hook_file_is_damaged`, `test_the_printed_settings_block_when_the_interpreter_they_name_is_gone` |
| Claude Code gives up waiting for the hook | not run (both tests need `onFailure`, so they skip before 2.1.295) | `test_the_printed_settings_block_when_claude_code_gives_up_waiting_for_the_hook`, `test_a_hook_that_takes_too_long_blocks_when_the_settings_say_so` |
| a crash, a time-out, or an interpreter that is gone, with the entry lacking the switch that covers it | the command ran: the reason for the settings above. These four skip if a newer Claude Code blocks by itself | `test_without_onfailure_a_crashing_hook_does_not_stop_the_command_which_is_why_the_settings_have_it`, `test_without_onfailure_a_hook_that_times_out_does_not_stop_the_command_either`, `test_the_wrapper_alone_does_not_cover_a_time_out_which_is_why_the_settings_have_onfailure_too`, `test_with_neither_a_hook_whose_interpreter_is_gone_does_not_stop_the_command` |
| the settings in the person's own settings file; the guard's address in its `"env"` | worked | `test_the_settings_in_the_users_own_settings_file_are_enough`, `test_the_guards_address_can_be_given_in_the_settings_file_itself` |
| the entry that `--print-settings` prints | worked as printed | `test_the_settings_that_the_hook_prints_work_as_printed` |

To see that these tests can fail, we put one deliberate fault at a time into the hook (a warning answered `allow`, a block that exits 1 or 0, a block that says nothing, the command read from another field, the wrong tool name in the matcher, an install passed when the guard is down, and others) and ran the tests: every one is noticed. So are the printed entry without `onFailure` (by the time-out test) and without both switches (by the missing-interpreter test). The one that is not noticed is the entry without `|| exit 2` alone, for the reason given above.

## What it costs

About 70 ms for each shell command in our container, with the guard on the same machine and the registry answers replayed from a fake (12 ms of it is Python starting). A command whose packages the guard has not seen adds the registry time of a cold decision (median 44 ms for one package, 0.9 s for sixteen or more: section 9 of the interface document). Claude Code waits for the hook, so the cost is paid before the command, never during it.

## What it does not do

- **It reads the command line and nothing else.** A command that runs a file (`bash setup.sh`, `make deps`, `python install_deps.py`, `curl ... | sh`) is not looked into, so an agent that writes a script with a `pip install` in it and runs the script gets past the hook. The hook is a control at the tool boundary, not a sandbox: it belongs next to the permission rules and a sandbox, not instead of them.
- **It sees the shell tools only.** A package installed by another tool (a server that installs packages, an editor integration) is not seen. Claude Code's Monitor tool also runs shell commands, in the background. The printed entry names it next to `Bash` and `PowerShell`, and the hook checks its commands the same way (`test_an_install_started_with_the_monitor_tool_is_checked_too`).
- **It vets PyPI packages, in the commands the guard reads.** The guard reads installs by `pip`, `python -m pip`, `uv pip`, `uv add`, `pipx install` and `poetry add`, and by PyPI's other tools (`pdm`, `pipenv`, `rye`, `pip-sync`, `pip download`, `pip wheel`); commands that fetch a package and run it at once (`uvx`, `uv tool install`, `uv run --with`, `pipx run`, `npx`); `npm`, `yarn`, `pnpm` and `bun` for npm; `cargo add` and `cargo install`; `go get` and `go install`; and `conda`, `mamba`, `micromamba` and `pixi`. `evaluation/install_forms.py` lists the forms it was scored on, and `evaluation/results/install_forms.json` holds the result. With the default backend, only PyPI packages are vetted. For npm, crates, Go modules and conda packages the guard answers warn ("ecosystem 'npm' is not supported by backend snapshot+pypi-json"), so the person is asked (or, in `bypassPermissions`, `dontAsk` or `plan` mode, in a mode the hook does not know, or with `NLIP_GUARD_HOOK_WARN=deny`, the command is refused). An install from a project's own files (`uv sync`, `poetry install`, `npm ci`, a bare `yarn`, `python setup.py install`) is a warn too, because the guard cannot see what those files list. Installers of other systems, such as `gem`, `apt` and `brew`, are not read: the guard finds no install in them, and the hook lets them run. Nor is a command whose installer or verb is only a shell variable (`${p} install x`, `pip $VERB x`): neither the guard nor the hook's own check takes it for an install.
- **With the guard down, the hook's own check is wider than the guard.** When the guard cannot be asked, the hook holds back every command that looks like an install to its own check (`looks_like_install` in `claude_code_hook.py`): every form above, and more. Some of these extra commands are installs that the guard does not read, so while the guard is up they run with no check: `pipx upgrade`, `pipx reinstall`, `uv tool upgrade` and `p=pip; $p install x`, as `guard.requests_from_text` read them on 12 November 2026. The check matches words, so with the guard down it also holds back some commands that only name an installer (`pip list | grep wheel`).
- **It finds known problems.** A package that no advisory covers and no feed lists as malicious is allowed (see the guard's own limits, section 11 of the interface document).
- **The question to the person was not tried by hand.** In a non-interactive run it is answered "no" at once, which is what the tests show. In a terminal session in `default`, `acceptEdits` or `auto` mode, Claude Code shows the reasons and asks, as its documentation says. Where a program answers Claude Code's questions instead of a person, that program decides a warn: a program built on the Claude Agent SDK answers them with its `canUseTool` callback (the Agent SDK's page on permissions, read on 12 November 2026). Next to another `PreToolUse` hook that answers `defer`, a Claude Code older than 2.1.321, 2.1.318 among them, could lose the hook's question when the other hook finished first (its changelog, under 2.1.321, read on 12 November 2026); the tests run the hook alone.
- **Whoever can edit the settings can remove the hook.** That includes a command the agent runs, when it runs as the same user as Claude Code, as in the demo. For a team, Claude Code has settings that an administrator manages and that a project file cannot override (`allowManagedHooksOnly`); we have not tried them. A mod installed in Claude Code (an extension that answers its `tool.check` event) can approve a command that the hook blocked or would ask about, unless the session has managed settings, a `managed-mcp.json` file or a Team or Enterprise login (Claude Code's page on permissions, "Precedence among rules, hooks, and mods", read on 12 November 2026).
- **Tested with Claude Code 2.1.318, on Linux, in a container.** Other versions and systems are not reported here. Not tried on Windows (the shell tool there is `PowerShell`, which the hook is registered for, and the `|| exit 2` wrapper needs a shell that has it).
