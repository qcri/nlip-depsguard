"""
serve.py - run the plugin's guard: on 127.0.0.1, on a port that the system picks, with the plugin's defaults.

`session.py host` starts it in the guard's own Python (venv/ in the plugin's data folder), with DEPSGUARD_DATA set to that folder
and DEPSGUARD_VERSION to the plugin's version.  The guard listens on this machine only.  Once it answers, serve.py writes its state
"running", its address and its process id into guard.json in the data folder, where the hook reads them; when it stops, the state
"stopped".  A guard that cannot start writes "failed" and why.

It stops by itself when the data folder is deleted (Claude Code deletes it when the plugin is removed), and when guard.json names
another process (another version of the plugin has started its own guard, or `session.py stop` was run).

The defaults that it sets, unless the environment sets them: NLIP_GUARD_BACKEND=depsdev (live advisory data from deps.dev and OSV)
and NLIP_GUARD_AUDIT=<data folder>/audit.jsonl.  The other settings of guard_server.py apply as they are.
"""
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent           # the plugin's folder
GUARD_FILE = "guard.json"                               # as in scripts/hook.py and scripts/session.py
WATCH_EVERY = 2.0                                       # seconds between two looks at the data folder
START_WAIT = 120.0                                      # seconds that the guard may take to start answering


def read_state(data: Path) -> dict:
    try:
        info = json.loads((data / GUARD_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return info if isinstance(info, dict) else {}


def write_state(data: Path, **fields) -> None:
    """Replace guard.json in one step, as session.py does."""
    fields.setdefault("time", int(time.time()))
    tmp = data / f".{GUARD_FILE}.{os.getpid()}"
    tmp.write_text(json.dumps(fields, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(data / GUARD_FILE))


def watch(server, data: Path, about: dict) -> None:
    """Write "running" once the guard answers; then stop it when the data folder goes, or when guard.json names another process.
    A state that cannot be written stops it too: the data folder was deleted while the guard started (the plugin was removed), and
    a guard that this thread no longer watches would run on."""
    end = time.monotonic() + START_WAIT
    while not server.started and not server.should_exit and time.monotonic() < end:
        time.sleep(0.05)
    if not server.started:
        server.should_exit = True
        return
    try:
        write_state(data, state="running", **about)
    except OSError:
        server.should_exit = True
        return
    while not server.should_exit:
        time.sleep(WATCH_EVERY)
        if not data.is_dir() or read_state(data).get("pid") != os.getpid():
            server.should_exit = True


def main() -> int:
    data = Path(os.environ["DEPSGUARD_DATA"])
    os.environ["NLIP_GUARD_BACKEND"] = (os.environ.get("NLIP_GUARD_BACKEND") or "").strip().lower() or "depsdev"
    os.environ.setdefault("NLIP_GUARD_AUDIT", str(data / "audit.jsonl"))
    about = {"version": os.environ.get("DEPSGUARD_VERSION", ""), "root": str(ROOT), "pid": os.getpid(),
             "backend": os.environ["NLIP_GUARD_BACKEND"]}
    sys.path.insert(0, str(ROOT))                       # `python -I` puts no folder on the path: the plugin's folder holds depsguard
    try:
        import uvicorn
        from depsguard import guard_server             # builds the service: a setting that cannot work stops it here
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(guard_server.app, log_level="info", access_log=False, lifespan="on"))
    except Exception as e:
        write_state(data, state="failed", why=f"the guard did not start: {type(e).__name__}: {e}"[:300], **about)
        raise
    about["url"] = f"http://127.0.0.1:{sock.getsockname()[1]}"
    threading.Thread(target=watch, args=(server, data, about), daemon=True).start()
    # uvicorn stops on SIGTERM and, once stopped, raises the signal again with the handler that was set before it ran.  This handler
    # takes it, so that the lines below record the stop and the guard ends with code 0.
    signal.signal(signal.SIGTERM, lambda signum, frame: None)
    server.run(sockets=[sock])
    if data.is_dir() and read_state(data).get("pid") == os.getpid():
        if server.started:
            write_state(data, state="stopped", **about)
        else:
            write_state(data, state="failed", why=f"the guard did not start; {data / 'guard.log'} says why", **about)
    return 0 if server.started else 1


if __name__ == "__main__":
    sys.exit(main())
