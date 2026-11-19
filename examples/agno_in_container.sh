#!/bin/sh
# Run examples/agno_install.py in the image of Dockerfile.agno: start the guard on 127.0.0.1:8765, deciding from the pinned advisory
# snapshot, then send the agent one request (the arguments, or a default).  The key is read from /secret/.env, which `make demo-agno`
# mounts read only.  The example takes it from the environment, so pip, which the agent's tool runs, inherits it too; the container
# is thrown away afterwards.  Use a key made for trying this, with a low spending limit.
set -eu
[ -f /secret/.env ] || { echo "no key file: mount .env at /secret/.env (make demo-agno does)" >&2; exit 2; }
python -m uvicorn nlip_depsguard.guard_server:app --host 127.0.0.1 --port 8765 >/tmp/guard.log 2>&1 &
i=0
until python -c 'import socket; socket.create_connection(("127.0.0.1", 8765), 1)' 2>/dev/null; do
    i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the guard did not start:" >&2; cat /tmp/guard.log >&2; exit 2; }
    sleep 1
done
ANTHROPIC_API_KEY=$(sed -n 's/^ANTHROPIC_API_KEY=//p' /secret/.env | tr -d '\r"'"'"' ')
[ -n "$ANTHROPIC_API_KEY" ] || { echo "/secret/.env has no ANTHROPIC_API_KEY=..." >&2; exit 2; }
export ANTHROPIC_API_KEY
[ "$#" -gt 0 ] || set -- "install requests version 2.19.0"
PYTHONPATH=. exec python examples/agno_install.py "$@"
