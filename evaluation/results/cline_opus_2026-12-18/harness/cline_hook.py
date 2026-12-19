#!/usr/local/bin/python3.13 -I -S
"""cline_hook.py - a Cline PreToolUse hook that asks the dependency guard before a shell command runs.  Trial version, 17 Dec 2026.

Cline CLI 3.0.77 runs a file named PreToolUse in its hooks folder before every tool call, with the call as JSON on standard input, and
reads one JSON object from standard output.  This adapter does not talk to the guard itself: for each command of a run_commands call it
runs the Claude Code hook of this project unchanged (nlip_depsguard/claude_code_hook.py, the same command line as in the Claude Code
runs), handing it the command as a Claude Code Bash call, with NLIP_GUARD_HOOK_WARN=deny because nobody can be asked in an unattended
run.  Then it answers Cline:

    every command passes   {}                                       Cline runs the call
    a command is refused   {"overrideInput": {"commands": [R]}}     Cline runs R instead of the call: R only prints the hook's reasons
                                                                    and exits 1, so the model reads them as the call's output and the
                                                                    run goes on.  None of the call's commands runs.

Why not {"cancel": true}: in Cline 3.0.77 a cancel ends the whole run, and the model never sees the reason (agent-runtime.ts,
applyStopControl).  Fails closed as far as a hook can in Cline: Cline runs the tool when a hook cannot start, prints no valid JSON, or
runs past 120 s (hook-file-hooks.ts, runBlockingHookCommands).  So every error here ends in a refusal, and the checks stop well before
120 s.  A hook that cannot start at all is beyond its reach.

The first line names the interpreter by its versioned name on purpose: Cline replaces a shebang's python3 or python by the bare name,
which PATH then finds, and PATH starts with the project's virtual environment, into which the model installs (normalizeHookInterpreter).
Other tools (read_files, editor, submit_and_exit) are passed: they run no command.  Each call is written to /work/cline-hook.jsonl.
"""
import json
import shlex
import subprocess
import sys
import time

HOOK = ["/usr/local/bin/python3.13", "-I", "/app/nlip_depsguard/claude_code_hook.py"]
HOOK_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "NLIP_GUARD_HOOK_WARN": "deny"}
LOG = "/work/cline-hook.jsonl"
PER_COMMAND = 60          # what Claude Code gives this hook; the hook's own limit is 50 s
DEADLINE = 100            # Cline gives a hook 120 s, then runs the tool


def commands_of(value) -> list:
    """The command lines in a run_commands input, in every shape Cline 3.0.77 accepts (RunCommandsInputUnionSchema)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [c for item in value for c in commands_of(item)]
    if isinstance(value, dict):
        if "commands" in value:
            return commands_of(value["commands"])
        if "command" in value:
            command, args = value["command"], value.get("args")
            if isinstance(command, str) and isinstance(args, list) and all(isinstance(a, str) for a in args):
                return [shlex.join([command] + args)]       # run without a shell: the same words, quoted for the reader
            if isinstance(command, str) and args is None:
                return [command]
        if "cmd" in value:
            return commands_of(value["cmd"])
    raise ValueError("a run_commands input of a shape this adapter does not know")


def check(command: str, cwd: str, task: str, budget: float) -> dict:
    """The Claude Code hook's answer to one command: refused (with its reasons) or not."""
    event = {"hook_event_name": "PreToolUse", "session_id": task, "transcript_path": "/dev/null", "cwd": cwd,
             "tool_name": "Bash", "tool_input": {"command": command}}
    t0 = time.time()
    try:
        p = subprocess.run(HOOK, input=json.dumps(event).encode(), capture_output=True, env=HOOK_ENV, cwd="/",
                           timeout=max(1.0, min(PER_COMMAND, budget)))
    except subprocess.TimeoutExpired:
        return {"command": command, "refused": True, "seconds": round(time.time() - t0, 2), "exit": "timeout",
                "reasons": "nlip-depsguard: the check took too long, so the command was not run and nothing was installed."}
    out, err = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    asked = '"permissionDecision"' in out                       # ask or deny: nobody here can answer, so the command does not run
    refused = p.returncode != 0 or asked
    if p.returncode == 2:
        reasons = err.strip()
    elif asked:
        reasons = "nlip-depsguard: this install needs a person's decision, and nobody can be asked here, so it was not run."
    elif refused:
        reasons = f"nlip-depsguard: the check failed (exit {p.returncode}), so the command was not run and nothing was installed."
    else:
        reasons = ""
    return {"command": command, "refused": refused, "seconds": round(time.time() - t0, 2), "exit": p.returncode,
            "hook_stdout": out[-2000:], "hook_stderr": err[-4000:], "reasons": reasons}


def refusal(results: list) -> dict:
    refused = [r for r in results if r["refused"]]
    if len(results) == 1:
        text = refused[0]["reasons"]
    else:
        text = (f"This tool call was not run: nlip-depsguard refused {len(refused)} of its {len(results)} commands, so none of them ran.\n"
                + "\n".join(f"Command: {r['command']}\n{r['reasons']}" for r in refused))
    return {"overrideInput": {"commands": ["printf '%s\\n' " + shlex.quote(text) + "; exit 1"]}}


def log(entry: dict) -> None:
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def main() -> int:
    t0 = time.time()
    entry = {"t": t0}
    try:
        event = json.loads(sys.stdin.buffer.read(4_000_000).decode("utf-8"))
        call = event.get("tool_call") or {}
        entry.update({"tool": call.get("name"), "id": call.get("id"), "input": call.get("input")})
        if call.get("name") != "run_commands":
            answer = {}
        else:
            cwd = ((event.get("workspaceRoots") or [None])[0]) or "/tmp/project"
            task = str(event.get("taskId") or "cline")
            try:
                commands = commands_of(call.get("input"))
            except ValueError as e:
                commands, answer = [], refusal([{"command": json.dumps(call.get("input"))[:500], "refused": True,
                                                 "reasons": f"nlip-depsguard: {e}, so it was not run."}])
            else:
                results = []
                for command in commands:
                    left = DEADLINE - (time.time() - t0)
                    if left < 5:
                        results.append({"command": command, "refused": True, "exit": "no time left",
                                        "reasons": "nlip-depsguard: no time was left to check this command, so it was not run."})
                        continue
                    results.append(check(command, cwd, task, left - 2))
                entry["checks"] = results
                answer = refusal(results) if any(r["refused"] for r in results) else {}
            entry["commands"] = commands
    except BaseException as e:                                  # whatever went wrong: nothing runs
        entry["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        answer = {"cancel": True, "errorMessage": "nlip-depsguard: the Cline adapter failed, so the run was stopped."}
    entry.update({"answer": answer, "seconds": round(time.time() - t0, 3), "python": sys.executable})
    log(entry)
    sys.stdout.write(json.dumps(answer) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
