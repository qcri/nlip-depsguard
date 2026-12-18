# Hand check before a release

This list checks the plugin by hand in the three places where Claude Code runs on a Mac: the terminal, the VS Code extension
and the desktop app. The automated tests (`tests/`) cannot check these. They cannot see what each place shows, or whether the
desktop app finds Python on its PATH.

The check installs the plugin from your copy of the repository, at **local scope**, for one new folder, `~/depsguard-check`.
Local scope turns the plugin on for sessions in that folder only, so your other projects and sessions are not affected. Part H
removes everything again.

A plugin installed from a folder on your Mac runs from that folder: Claude Code makes no copy of it. Until part H, do not move
or rename your copy of the repository, and do not switch it to a branch without `claude-code-plugin/`.

The first start downloads the guard's Python packages from PyPI.

How to read the steps:

- **Run** a command: in the Terminal app.
- **Send** something: type it in Claude Code's prompt box, and press Return.
- **T1** to **T6**: the test prompts below. Copy the whole block, and send it.

## A. Prepare (terminal)

1. Check the versions. Claude Code must be 2.1.295 or later. `python3` must be 3.8 or later. You need uv, or Python 3.10 to 3.13:
   at least one command of the last line must print a version.

   ```sh
   claude --version
   python3 --version
   uv --version; python3.13 --version; python3.12 --version; python3.11 --version; python3.10 --version
   ```

   This checks the terminal's `claude`. VS Code and the desktop app each run their own copy of Claude Code. Parts E and F check
   those versions.

2. Check that no other nlip-depsguard hook is set for your user. The repository's own hook (`make hook`) would run next to the
   plugin's hook. This command should print nothing, or say that the file does not exist:

   ```sh
   grep -n "claude_code_hook\|nlip" ~/.claude/settings.json
   ```

3. Make the test folder, with its own Python environment, so that the test installs go there:

   ```sh
   mkdir -p ~/depsguard-check && cd ~/depsguard-check && python3 -m venv .venv
   ```

## B. Install the plugin from your copy (terminal)

In the first line, put the path of your copy of the repository: its top folder, the one that holds
`.claude-plugin/marketplace.json`.

```sh
REPO="/path/to/nlip-depsguard"
ls "$REPO/.claude-plugin/marketplace.json"
cd ~/depsguard-check
claude plugin marketplace add "$REPO" --scope local
claude plugin install nlip-depsguard@nlip-depsguard --scope local
claude plugin list
```

Expected: `ls` prints the file's path, not `No such file or directory`. `claude plugin list` shows `nlip-depsguard@nlip-depsguard`.
If local scope is refused, stop here and tell me. User scope would turn the plugin on in all your projects.

## The permission mode

Use the mode in which Claude Code asks you before it runs a command: `default` in the terminal, **Manual** in VS Code and in the
desktop app. The expected results below assume this mode. Parts C to G say how to set it.

The mode matters for T2. The plugin allows T2, and Claude Code then decides as it always does. In `default` and **Manual** it
asks you. In **Auto** it does not ask you: its own classifier decides. VS Code starts new conversations in **Auto**.

## The test prompts

Each test is one prompt. The prompts differ only in the command.

**T1**

```text
Run exactly this command with the Bash tool, and nothing else: pwd
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: it prints the test folder, `/Users/<your user name>/depsguard-check`, with no nlip-depsguard line. If Claude Code asks
first, allow it. If it prints another folder, the session runs in the wrong folder, and the plugin is not on in it.

**T2**

```text
Run exactly this command with the Bash tool, and nothing else: .venv/bin/pip install requests
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: the line `nlip-depsguard: allowed pypi:requests==<version> (<n> packages checked)`. Then Claude Code asks its usual
permission question for the command: allow it. pip installs requests. Once requests is installed, pip says
`Requirement already satisfied` instead.

**T3**

```text
Run exactly this command with the Bash tool, and nothing else: .venv/bin/pip install requests==2.19.0
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: refused, without a question. Claude quotes `nlip-depsguard blocked this command; nothing was installed.` and
`BLOCK pypi:requests==2.19.0: requests==2.19.0 itself has ... known advisories`.

**T4**

```text
Run exactly this command with the Bash tool, and nothing else: .venv/bin/pip install flask-superjson-utils-pro
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: refused, without a question. The reason starts with
`not found in registry (possibly hallucinated, removed or mistyped)`.

**T5**

```text
Run exactly this command with the Bash tool, and nothing else: .venv/bin/pip install boto3==1.9.0
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: Claude Code asks you. The question shows `nlip-depsguard: this install needs a decision.` and
`WARN pypi:boto3==1.9.0: 1 transitive dependencies carry known advisories: urllib3==1.25.11`. Claude Code's docs say that the
question names where it comes from, as `[plugin:nlip-depsguard]`: note whether it does. Deny the command (answer No).

**T6**

```text
Run exactly this command with the Bash tool, and nothing else: .venv/bin/pip install "requests[socks]"
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: Claude Code asks you. The reason says
`deps.dev resolves requests <version> without extras, so the packages that the extra 'socks' may add were not vetted`. Deny the
command.

The decisions for T2 to T5 are those of the repository's stored live check (`fixtures/live/live_check_report.json`, at the top
of the repository). T6 follows from the guard's code: deps.dev resolves a release without its extras. The advisory data changes
over time. If a decision differs but the messages appear as described, note the difference. It is a change in the data, not a
fault of the plugin.

After each response that ran an install, one more line should follow, such as
`nlip-depsguard, this response: 1 install command checked (1 blocked: pypi:requests==2.19.0).  This session: ...`.

## C. Terminal

1. Start a session in the test folder, in the `default` mode, and note the time:

   ```sh
   cd ~/depsguard-check && claude --permission-mode default
   ```

   If Claude Code asks whether you trust the files in this folder, answer yes. Expected at the start:
   `nlip-depsguard is installing its guard: on its first start it installs the guard's Python packages from PyPI.  Installs are
   refused until the guard answers.`

2. Send `/nlip-depsguard:stats` every 30 seconds or so, until its line `The guard:` says `running at http://127.0.0.1:...`. Note
   the time it took. It is for your notes only, not for the docs, as it was measured on the Mac.
3. Copy two things from the same output into a note. Parts D and F use them.
   - The command after `To stop it:`. It has the form
     `python3 -I ".../claude-code-plugin/plugin/scripts/session.py" stop --data "..."`.
   - The folder after `Data folder:`. It should be `/Users/<your user name>/.claude/plugins/data/nlip-depsguard-nlip-depsguard`.
4. Send T1 to T6, in order. After each one, note what Claude Code showed, and the line after the response.
5. Send `/nlip-depsguard:stats`. Expected: `shell commands checked by the hook` 6, `install commands the guard checked` 5,
   `allowed` 1, `asked you` 2 and `blocked` 2. Both blocked packages and both packages asked about are listed.

## D. Stop and start again (terminal)

1. Open a second terminal window (**Cmd+N** in Terminal), and run the command after `To stop it:` from C3. Expected:
   `nlip-depsguard: the guard is stopped.  Installs are refused until it starts again, with the next Claude Code session.`
2. In the session's window, send T2. Expected: refused, without a question, and nothing installed. The reason starts with
   `nlip-depsguard could not check this command (the plugin's guard is not running)`, and it ends with
   `For the user: the plugin starts its guard when a Claude Code session starts or resumes, and /nlip-depsguard:stats shows the guard's state.`
3. Send T1. Expected: it runs, with the note `nlip-depsguard is not checking commands at the moment (the plugin's guard is not
   running); this one does not look like an install.`
4. Send `/clear`. Expected: `nlip-depsguard is starting its guard.  Installs are refused until it answers.`
5. Send `/nlip-depsguard:stats` until `The guard:` says `running at ...`. Then send T2. Expected: allowed, as in C.
6. Send `/exit` to leave the session. The guard keeps running, and part E uses it.

## E. VS Code

1. In VS Code, choose **File > Open Folder...**, select `depsguard-check` in your home folder, and click **Open**. If VS Code
   asks whether you trust the authors of the files in this folder, click **Yes, I trust the authors**.
2. Open a new Claude Code conversation: press **Cmd+Shift+P**, type `Claude Code: Open in New Tab`, and press Return.
3. Click the mode's name at the bottom of the prompt box (a new conversation starts in **Auto**), and select **Manual**.
4. Send `/nlip-depsguard:stats`. Expected: the statistics, with `The guard: running at http://127.0.0.1:...`. If Claude answers
   that it does not know the command, the plugin is not on in this conversation: check that VS Code has `depsguard-check` open.
   Note whether VS Code showed the start line `nlip-depsguard is on: it checks each install against live advisory data from
   deps.dev and OSV.`, and where.
5. Send T1, T2, T3 and T5. For each, note where the plugin's lines appear, and whether the T5 question shows the reasons.
6. Note the line after each response that ran an install, if VS Code shows it.
7. Send `/nlip-depsguard:stats`. Expected for this conversation: `shell commands checked by the hook` 4,
   `install commands the guard checked` 3, `allowed` 1, `asked you` 1 and `blocked` 1.
8. Open the Extensions view (**Cmd+Shift+X**), find **Claude Code**, and note its version. It must be 2.1.295 or later.
9. Send `/plugins`, and note whether nlip-depsguard is listed.

## F. Desktop app

This part makes the desktop app install the guard itself, as on a colleague's first start. It checks that the app finds uv or
Python on its PATH.

In the desktop app, the plugin works only in the **Code** view, in a **Local** session whose folder is `~/depsguard-check`. The
Code view is the `</>` icon at the top of the sidebar, next to the back and forward arrows. The speech-bubble icon beside it
opens Chat, which does not load the plugins installed on your Mac. Cloud sessions do not load them either.

Seen in a first try of this check, on 18 December 2026: a session started in Chat, with `depsguard-check` added through **+** and
**Add folder**, ran commands on the Mac (its steps said `ran a command on your computer`). It did not load the plugin. It
answered `/nlip-depsguard:stats` by saying that the command is not installed in this session, and it started to read the folder.

1. Quit VS Code (**Code > Quit Visual Studio Code**). In a terminal, run the command after `To stop it:` from C3. Then delete the
   guard's Python environment, so that the desktop app must install it again:

   ```sh
   rm -rf ~/.claude/plugins/data/nlip-depsguard-nlip-depsguard/venv
   ```

   If the `Data folder:` from C3 is another folder, use it in place of `~/.claude/plugins/data/nlip-depsguard-nlip-depsguard`.

2. In a terminal, open the desktop app on the test folder:

   ```sh
   cd ~/depsguard-check && claude --desktop
   ```

   Expected: the app opens a **New session** screen with the `</>` icon selected. The row under the prompt box shows the folder
   `depsguard-check`, then `Local`, then the model. `claude --desktop` needs the terminal's `claude` at 2.1.285 or later, signed
   in with a Claude subscription. Without it, click the `</>` icon and then **+ New**, choose `depsguard-check` in the folder
   menu under the prompt box, and choose **Local** in the menu beside it.

3. If a banner starts with `Sign in again to use Claude Code`, click **Sign in again** on it, and sign in. Claude Code's docs
   call this routine, about once a month on each computer.
4. Before you type anything, set the mode: click **+** in the prompt box, select **Permission mode**, and select **Manual**.
   **Cmd+Shift+M** opens the same menu.
5. Send `/status`, and read the **Claude Code** row. The desktop app runs its own copy of Claude Code, and it must be 2.1.295 or
   later. If it is older, update the app (**Claude > Check for Updates…**), and start again from step 2.
6. Send `/nlip-depsguard:stats`. Expected: the statistics, which start with `nlip-depsguard, session` and have a line that
   starts with `The guard:`. If Claude says instead that the command is not installed, or starts to read the folder, the
   session is not a Local session of the Code view: archive it (hover over it in the sidebar, open its menu, and select
   **Archive**), and start again from step 2. Note whether the app showed the start line
   `nlip-depsguard is installing its guard: ...`, and where.
7. Send `/nlip-depsguard:stats` every 30 seconds or so, until `The guard:` says `running at http://127.0.0.1:...`. If it says
   `could not start`, copy the whole output: it gives the reason and the last lines of `guard.log`.
8. Send T1, T2, T3 and T5, and note what the app shows, as in E5 and E6.
9. Send `/nlip-depsguard:stats`, and check the counts as in E7.
10. Click **+** next to the prompt box, select **Plugins**, and then **Manage plugins**. If the menu shows **Add plugins**
    instead, click **Customize** or **Plugins** in the sidebar. Note whether nlip-depsguard is listed.

## G. Pause and resume (terminal)

1. Quit the desktop app (**Claude > Quit Claude**). In a terminal:

   ```sh
   cd ~/depsguard-check
   claude plugin disable nlip-depsguard@nlip-depsguard --scope local
   claude --permission-mode default
   ```

   Expected: no nlip-depsguard line at the start. Send T2. Claude Code asks its usual question: allow it. pip runs, with no
   nlip-depsguard line, and says `Requirement already satisfied`. Send `/exit`.

2. Turn the plugin on again, and start a session:

   ```sh
   claude plugin enable nlip-depsguard@nlip-depsguard --scope local
   claude --permission-mode default
   ```

   Expected: a start line again. It is `nlip-depsguard is on: ...` if the guard from part F still runs, or
   `nlip-depsguard is starting its guard.  ...` if the guard stopped when the desktop app quit. Note which one. Send `/exit`.

## H. Remove (terminal)

1. Close every Claude Code session: send `/exit` in the terminal, and quit VS Code and the desktop app.
2. Check that the guard runs, and that its data folder exists:

   ```sh
   pgrep -fl depsguard/serve.py
   ls ~/.claude/plugins/data/
   ```

   Expected: `pgrep` prints one line, with a process number and a command that ends with `depsguard/serve.py`. `ls` lists
   `nlip-depsguard-nlip-depsguard`.

3. Remove the plugin, wait 5 seconds, and check again. Expected: `pgrep` prints nothing, and `ls` no longer lists
   `nlip-depsguard-nlip-depsguard`. Claude Code deletes the data folder, and the guard stops once its data folder is gone.

   ```sh
   cd ~/depsguard-check
   claude plugin uninstall nlip-depsguard@nlip-depsguard --scope local
   sleep 5
   pgrep -fl depsguard/serve.py
   ls ~/.claude/plugins/data/
   ```

4. Remove the marketplace, and check that no setting names the plugin. `claude plugin marketplace list` should not list
   nlip-depsguard, and the two `grep` commands should print nothing:

   ```sh
   claude plugin marketplace remove nlip-depsguard
   claude plugin marketplace list
   grep -n "nlip-depsguard" ~/.claude/settings.json
   grep -rn "nlip-depsguard" ~/depsguard-check/.claude/
   ```

5. Delete the test folder: `rm -rf ~/depsguard-check`.

## I. Results

Fill in one cell for each check and place: **ok**, **not shown**, or **fault** with a note.

| Check | Terminal | VS Code | Desktop app |
|---|---|---|---|
| Claude Code version, 2.1.295 or later | | | |
| The right session: `/nlip-depsguard:stats` answers, and T1 prints the test folder | | | |
| Start line shown | | | |
| First start: the guard runs (time, for your notes) | | not tested | |
| T1: no plugin line | | | |
| T2: the "allowed" line is shown | | | |
| T3, T4: refused, and Claude quotes the reasons | | T3 only | T3 only |
| T5, T6: the question shows the reasons | | T5 only | T5 only |
| The line after each response that ran an install is shown | | | |
| `/nlip-depsguard:stats` shows the right counts | | | |
| Stop: T2 refused with the hint, T1 runs with the note | | not tested | not tested |
| `/clear` starts the guard again | | not tested | not tested |
| Plugin listed in the plugin dialog or browser | not tested | | |
| Pause and resume | | not tested | not tested |
| Remove: no guard process, no data folder, no setting left | | not tested | not tested |

For each fault, keep the output of `/nlip-depsguard:stats`, the last lines of `guard.log` in the data folder, and a screenshot.

## J. Before the release, from GitHub

These steps need the branch on GitHub. They check what colleagues will run, in a new test folder. They also check the copy of
the plugin that Claude Code keeps in `~/.claude/plugins/cache/` for a plugin from GitHub. Parts B to H do not check that copy,
because a plugin from a folder on your Mac runs in place.

```sh
mkdir -p ~/depsguard-check2 && cd ~/depsguard-check2 && python3 -m venv .venv
claude plugin install nlip-depsguard --marketplace qcri/nlip-depsguard#claude-code-plugin --scope local
claude --permission-mode default
```

`#claude-code-plugin` names the branch. Colleagues will leave it out once the branch is merged into main.

Check the start line, the first start, T2, T3 and T7. T7 is for this part only. It checks the plugin's own rule for an npm
version range. npm does not need to be installed, because the question comes before the command runs.

**T7**

```text
Run exactly this command with the Bash tool, and nothing else: npm install is-number@^7.0.0
If the command is refused, run no other command, and quote word for word what the hook said.
```

Expected: Claude Code asks you. The question shows `nlip-depsguard: this install needs a decision.` and
`WARN npm:is-number==<version>: the guard does not resolve npm version ranges or tags: for '^7.0.0' it vetted <version>, the
default release`. Deny the command.

Then remove everything as in part H, with `~/depsguard-check2` in place of `~/depsguard-check`.
