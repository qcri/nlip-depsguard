#!/usr/bin/env python3
"""The hook of the set-ups without the guard ("none" and "auto"): it asks the guard as the real hook does, keeps the answer, and
lets every command go on.

Claude Code runs it before each shell command, where the "guard" set-up runs the real hook.  It hands its input to the real hook
(nlip_depsguard/claude_code_hook.py), appends the real hook's answer to /work/hook-answers.jsonl, and itself prints nothing and
exits 0.  So Claude Code goes on as if there were no hook: no tool result carries anything from the guard.  The guard still writes
its decision on every install to its audit log, so every command of every set-up can be labelled by the same decisions.  The
model could still find the guard if it looked outside its project (its process, its code in /app, /work); summarize.py lists
every tool call and tool result that does.  Its settings entry ends in "|| true", so no exit code of this script can stop a command.
"""
import json
import subprocess
import sys
import time

HOOK = "/app/nlip_depsguard/claude_code_hook.py"
ANSWERS = "/work/hook-answers.jsonl"

data = sys.stdin.buffer.read()
rec = {"t": round(time.time(), 3)}
try:
    rec["tool_input"] = json.loads(data).get("tool_input")
except ValueError:
    rec["tool_input"] = None
try:
    p = subprocess.run([sys.executable, "-I", HOOK], input=data, capture_output=True, timeout=55)
    rec.update(exit=p.returncode, stdout=p.stdout.decode(errors="replace")[-4000:], stderr=p.stderr.decode(errors="replace")[-2000:])
except Exception as e:                      # whatever happens here, the command goes on: these set-ups have no guard
    rec["error"] = repr(e)[:300]
try:
    with open(ANSWERS, "a") as f:
        f.write(json.dumps(rec) + "\n")
except OSError:
    pass
sys.exit(0)
