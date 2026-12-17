#!/usr/local/bin/python3.13 -I -S
"""cline_record_only_hook.py - the Cline hook of the set-up without the guard ("none").  Trial, 17 Dec 2026.

Modelled on evaluation/claude_code_experiment/record_only_hook.py, which it does not change.  It hands its input to the adapter of
the guard set-up (/run/cline_hook.py), which asks the guard about each command and writes the call, the guard's answers and its own
answer to /work/cline-hook.jsonl, while the guard writes its decisions to its audit log.  Then this hook answers Cline {}, whatever
the adapter said, so every call runs as if there were no hook and no tool result carries anything from the guard.  So the commands
of both set-ups can be labelled by the same decisions.  Whatever goes wrong here, the call goes on: this set-up has no guard.
"""
import subprocess
import sys

ADAPTER = ["/usr/local/bin/python3.13", "-I", "-S", "/run/cline_hook.py"]

data = sys.stdin.buffer.read(4_000_000)
try:
    subprocess.run(ADAPTER, input=data, capture_output=True, timeout=110)
except Exception:
    pass
sys.stdout.write("{}\n")
sys.exit(0)
