---
name: stats
description: Show what nlip-depsguard checked in this Claude Code session (shell commands, install commands, packages, and what was allowed, asked about or blocked) and whether its guard is running.
disable-model-invocation: true
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/session.py" stats *)
---

!`python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/session.py" stats --data "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}"`

Show the report above to the user exactly as it is, in a code block. Add nothing to it, and run no command.
