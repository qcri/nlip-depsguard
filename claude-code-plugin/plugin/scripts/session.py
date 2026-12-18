#!/usr/bin/env python3
"""
session.py - the nlip-depsguard plugin's own commands: it starts the plugin's guard, reports what the hook checked, and stops the
guard.  Claude Code runs `start` and `after-response` as hooks (hooks/hooks.json); /nlip-depsguard:stats runs `stats`.

    python3 -I session.py start             SessionStart hook: check that the guard answers, and start it in the background if not
    python3 -I session.py after-response    Stop hook: one line on the installs checked during the last response, if there were any
    python3 -I session.py stats [--session ID] [--json]   what the hook did in one session (default: the latest), and the guard's state
    python3 -I session.py stop              stop the plugin's guard; it starts again with the next session
    python3 -I session.py host              run by `start`: install the guard's packages if needed, then run the guard

Every command takes --data DIR, the plugin's data folder.  Its default is CLAUDE_PLUGIN_DATA, which Claude Code sets for the
plugin's hooks.  Like hook.py, this file needs Python 3.8 or newer and nothing else.  It runs the guard on macOS and Linux only.

What the plugin keeps in its data folder (Claude Code keeps the folder across updates and deletes it when the plugin is removed):
    guard.json     the guard's state: installing, starting, running (with its address and process id), failed (with why), stopped
    host.lock      held by the one process that installs or runs the guard
    venv/          the guard's Python packages: requirements.txt, at the versions in constraints.txt, installed on the first start
    guard.log      what the installer and the guard printed; the one before is kept as guard.log.1
    audit.jsonl    the guard's tamper-evident record of each decision (depsguard/auditlog.py)
    sessions/      the hook's counts, one file per session (hook.py), and how far the line after each response has read (.seen)
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent           # the plugin's folder (CLAUDE_PLUGIN_ROOT)
PYTHONS = ("python3.13", "python3.12", "python3.11", "python3.10")    # for the guard: the versions constraints.txt was made for
CHECK_WAIT = 3                                          # seconds that `start` waits for the guard to answer
STOP_WAIT = 10                                          # seconds that a stopped guard has to let go of the lock
INSTALL_WAIT = 900                                      # seconds that each step of installing the guard's packages may take
LOG_KEEP = 1 << 20                                      # guard.log is moved to guard.log.1 when it is larger than this
READY = ".depsguard-ready"                              # in venv/: the hash of the files that the packages were installed from
SHOWN_ROWS = 8                                          # blocked and asked-about packages that `stats` lists
DATA_WORDS = {"depsdev": "live advisory data from deps.dev and OSV", "pypi": "the advisory data on PyPI"}


def load_hook():
    """hook.py as a module.  `python3 -I` puts no folder on the import path, so the file is loaded by its name."""
    spec = importlib.util.spec_from_file_location("nlip_depsguard_plugin_hook", str(Path(__file__).with_name("hook.py")))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hook = load_hook()


def version() -> str:
    return json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]


# ---- the guard's state ------------------------------------------------------------------------------------------------------

def read_state(data: Path) -> dict:
    try:
        info = json.loads((data / hook.GUARD_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return info if isinstance(info, dict) else {}


def write_state(data: Path, **fields) -> None:
    """Replace guard.json in one step, so that the hook never reads half of it.  serve.py writes it the same way."""
    fields.setdefault("time", int(time.time()))
    tmp = data / f".{hook.GUARD_FILE}.{os.getpid()}"
    tmp.write_text(json.dumps(fields, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(data / hook.GUARD_FILE))


def take_lock(data: Path):
    """The lock of the process that installs or runs the guard, as an open file descriptor; None when another process holds it."""
    import fcntl
    fd = os.open(str(data / "host.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def hosted(data: Path) -> bool:
    """Whether a process installs or runs the guard at this moment: it holds the lock, which the system lets go of when it ends."""
    if not data.is_dir():
        return False
    fd = take_lock(data)
    if fd is None:
        return True
    os.close(fd)
    return False


def check(data: Path):
    """(True, address) when the guard answers a message that has no install in it, as the hook would ask it; else (False, why)."""
    env = dict(os.environ, NLIP_GUARD_HOOK_TIMEOUT=str(CHECK_WAIT), CLAUDE_PLUGIN_DATA=str(data))
    try:
        cfg = hook.settings(env)
        body = hook.read_verdict(hook.post(cfg, "echo nlip-depsguard check", cfg["wait"]))
        if body["applicable"]:
            raise hook.Unavailable("the guard found an install in a command that has none")
    except hook.Unavailable as e:
        return False, hook.clean(e, 200)
    return True, cfg["shown_url"]


def command_line(pid: int) -> str:
    """The command line of a process: from /proc on Linux, else from `ps` (macOS).  Empty when neither can tell."""
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        pass
    try:
        return subprocess.run(["ps", "-p", str(pid), "-o", "command="], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def is_our_guard(pid: int) -> bool:
    """Whether the process runs this plugin's guard or its installer, so that a process id that the system has given to another
    program since is never stopped."""
    line = command_line(pid)
    return os.path.join("depsguard", "serve.py") in line or ("session.py" in line and " host" in line)


def stop_guard(data: Path, state: dict) -> bool:
    """Stop the guard that guard.json names, and wait until it has let go of the lock."""
    pid = state.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1 or not is_our_guard(pid):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        return False
    end = time.monotonic() + STOP_WAIT
    while hosted(data):
        if time.monotonic() > end:
            return False
        time.sleep(0.1)
    return True


# ---- installing and running the guard -----------------------------------------------------------------------------------------

def wanted() -> str:
    """The hash of the files that the guard's packages are installed from: when it changes, they are installed again."""
    h = hashlib.sha256()
    for name in ("requirements.txt", "constraints.txt"):
        h.update((ROOT / name).read_bytes())
    return h.hexdigest()


def venv_python(data: Path) -> Path:
    return data / "venv" / "bin" / "python"


def venv_ready(data: Path) -> bool:
    try:
        return (data / "venv" / READY).read_text(encoding="utf-8").strip() == wanted() and venv_python(data).exists()
    except OSError:
        return False


def base_python(version=None) -> str:
    """A Python for the guard's environment: the newest of PYTHONS on the path, else the one that runs this file if it is one of them."""
    for name in PYTHONS:
        found = shutil.which(name)
        if found:
            return found
    if (3, 10) <= tuple(version or sys.version_info[:2]) < (3, 14):
        return sys.executable
    raise RuntimeError("no Python 3.10 to 3.13 was found and uv is not installed: install one of them, then start a new session")


class Stopped(BaseException):
    """The host was told to stop (SIGTERM, as `session.py stop` sends it) while it installed the guard's packages."""


def stopped(signum, frame):
    raise Stopped()


def run(cmd) -> None:
    """One step of the install, in a process group of its own.  When the step takes too long, or the host is told to stop, the step
    and every process that it started are ended, and the host waits until the step has ended.  So no installer still writes into
    venv/ once the host has let go of the lock, where the next host would delete it and make it again."""
    print("$ " + " ".join(cmd), flush=True)
    step = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        code = step.wait(timeout=INSTALL_WAIT)
    except BaseException:
        try:
            os.killpg(step.pid, signal.SIGKILL)
        except OSError:
            pass
        while step.returncode is None:
            try:
                step.wait()
            except Stopped:                                          # told to stop again: the step is ending already
                pass
        raise
    if code:
        raise subprocess.CalledProcessError(code, cmd)


def ensure_venv(data: Path, v: str) -> Path:
    """The Python of the guard's own environment, venv/ in the data folder.  It is made on the first start, and again when
    requirements.txt or constraints.txt change: with uv when it is installed, else with the venv module and pip."""
    if venv_ready(data):
        return venv_python(data)
    write_state(data, state="installing", version=v, root=str(ROOT), pid=os.getpid())
    venv = data / "venv"
    shutil.rmtree(str(venv), ignore_errors=True)
    req, con = str(ROOT / "requirements.txt"), str(ROOT / "constraints.txt")
    uv = shutil.which("uv")
    if uv:
        run([uv, "venv", "--quiet", "--python", ">=3.10,<3.14", str(venv)])
        run([uv, "pip", "install", "--quiet", "--python", str(venv_python(data)), "-r", req, "-c", con])
    else:
        run([base_python(), "-m", "venv", str(venv)])
        run([str(venv_python(data)), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", req, "-c", con])
    (venv / READY).write_text(wanted() + "\n", encoding="utf-8")
    return venv_python(data)


def spawn_host(data: Path) -> None:
    """Start `session.py host` on its own: in a new session, so that it outlives the hook, and with its output in guard.log, so
    that Claude Code does not wait for it."""
    log = data / "guard.log"
    try:
        if log.stat().st_size > LOG_KEEP:
            os.replace(str(log), str(data / "guard.log.1"))
    except OSError:
        pass
    fd = os.open(str(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "host", "--data", str(data)], stdin=subprocess.DEVNULL,
                         stdout=fd, stderr=fd, cwd=str(data), start_new_session=True, close_fds=True)
    finally:
        os.close(fd)


def host(data: Path) -> int:
    """Install the guard's packages if needed, then become the guard (serve.py), which keeps the lock for as long as it runs.
    Told to stop while it installs, the host ends the installer and waits for it (run), and only then lets go of the lock."""
    fd = take_lock(data)
    if fd is None:
        return 0                                                     # another process installs or runs the guard
    v = version()
    signal.signal(signal.SIGTERM, stopped)
    try:
        python = ensure_venv(data, v)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)                # from here on no installer runs: SIGTERM ends the host at once
    except Stopped:
        os.close(fd)
        return 0
    except Exception as e:
        write_state(data, state="failed", version=v, root=str(ROOT), pid=os.getpid(),
                    why=hook.clean(f"installing the guard's packages failed ({e}); guard.log has the installer's output", 300))
        os.close(fd)
        return 1
    write_state(data, state="starting", version=v, root=str(ROOT), pid=os.getpid())
    env = {k: x for k, x in os.environ.items() if not k.startswith("PYTHON")}
    env.update(DEPSGUARD_DATA=str(data), DEPSGUARD_VERSION=v)
    os.set_inheritable(fd, True)
    try:
        os.execve(str(python), [str(python), "-I", str(ROOT / "depsguard" / "serve.py")], env)
    except OSError as e:
        write_state(data, state="failed", version=v, root=str(ROOT), pid=os.getpid(), why=hook.clean(f"the guard did not start ({e})", 300))
        os.close(fd)
        return 1


def starting_words(data: Path) -> str:
    if venv_ready(data):
        return "nlip-depsguard is starting its guard.  Installs are refused until it answers."
    return ("nlip-depsguard is installing its guard: on its first start it installs the guard's Python packages from PyPI.  "
            "Installs are refused until the guard answers.")


def on_words(state: dict) -> str:
    data = DATA_WORDS.get(state.get("backend"), "the advisory data of backend " + hook.clean(state.get("backend"), 20))
    return f"nlip-depsguard is on: it checks each install against {data}.  /nlip-depsguard:stats shows what it checked."


def start(data: Path) -> str:
    """The SessionStart hook: make sure that a guard answers, and say so in one line."""
    url = (os.environ.get("NLIP_GUARD_URL") or "").strip()
    if url:
        ok, said = check(data)
        if ok:
            return f"nlip-depsguard is on: it asks the guard at {said} (NLIP_GUARD_URL)."
        return f"nlip-depsguard: the guard at NLIP_GUARD_URL does not answer ({said}).  Installs are refused until it does."
    try:
        import fcntl  # noqa: F401  (the plugin runs its own guard only where this module exists)
    except ImportError:
        return ("nlip-depsguard cannot run its own guard on this system: it runs on macOS and Linux.  Installs are refused unless "
                "NLIP_GUARD_URL names a guard.")
    data.mkdir(parents=True, exist_ok=True)
    state = read_state(data)
    if hosted(data):
        if state.get("state") == "running" and (state.get("version"), state.get("root")) != (version(), str(ROOT)):
            if not stop_guard(data, state):                          # the guard of another version of the plugin: replace it
                return ("nlip-depsguard: the guard of another version of the plugin is running and could not be stopped.  "
                        "/nlip-depsguard:stats shows its state.")
        elif state.get("state") == "running":
            ok, said = check(data)
            if ok:
                return on_words(state)
            return f"nlip-depsguard: its guard does not answer ({said}).  Installs are refused until it does; /nlip-depsguard:stats shows more."
        else:
            return starting_words(data)
    spawn_host(data)
    return starting_words(data)


def stop(data: Path) -> str:
    state = read_state(data)
    if not hosted(data):
        return "nlip-depsguard: the guard is not running."
    if not stop_guard(data, state):
        return "nlip-depsguard: the guard could not be stopped.  guard.json names its process: " + str(data / hook.GUARD_FILE)
    if read_state(data).get("state") not in ("stopped",):
        write_state(data, state="stopped", version=state.get("version"), root=state.get("root"))
    return "nlip-depsguard: the guard is stopped.  Installs are refused until it starts again, with the next Claude Code session."


# ---- the counts -------------------------------------------------------------------------------------------------------------

def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def lines_of(raw: bytes) -> list:
    """The lines that hook.py wrote, in order.  A line that cannot be read is left out."""
    lines = []
    for text in raw.decode("utf-8", "replace").splitlines():
        try:
            line = json.loads(text)
        except ValueError:
            continue
        if isinstance(line, dict) and line.get("kind") in hook.KINDS and isinstance(line.get("packages"), list):
            lines.append(line)
    return lines


def tally(lines) -> dict:
    kinds = [line["kind"] for line in lines]
    count = {k: kinds.count(k) for k in hook.KINDS}
    return {"commands": len(lines),
            "installs": count["allowed"] + count["asked"] + count["refused-warning"] + count["blocked"],
            "packages": sum(len(line["packages"]) + int(line.get("more_packages") or 0) for line in lines),
            "allowed": count["allowed"], "asked": count["asked"], "refused_warning": count["refused-warning"],
            "blocked": count["blocked"],
            "not_checked": count["unchecked-passed"] + count["unchecked-asked"] + count["unchecked-refused"],
            "installs_refused_unchecked": count["unchecked-refused"],
            "errors": count["unreadable"] + count["failed"]}


def blocked_names(lines, limit=3) -> list:
    names = []
    for line in lines:
        for p in line["packages"]:
            if isinstance(p, dict) and p.get("decision") == "block" and p.get("package") not in names:
                names.append(hook.clean(p.get("package"), 80))
    return names[:limit] + (["..."] if len(names) > limit else [])


def session_path(data: Path, session_id) -> Path:
    path = hook.session_file({"CLAUDE_PLUGIN_DATA": str(data)}, {"session_id": session_id})
    return Path(path) if path else None


def after_response(data: Path, event: dict):
    """The Stop hook's line: the installs that the hook checked since the last line, if any, and the session's totals."""
    path = session_path(data, event.get("session_id") if isinstance(event, dict) else None)
    if path is None or not path.is_file():
        return None
    seen = path.with_suffix(".seen")
    try:
        start_at = int(seen.read_text(encoding="utf-8").strip() or 0)
    except (OSError, ValueError):
        start_at = 0
    raw = path.read_bytes()
    if not 0 <= start_at <= len(raw):
        start_at = 0
    end = start_at + raw[start_at:].rfind(b"\n") + 1                 # whole lines only: a hook may be writing one now
    tmp = seen.with_suffix(f".seen.{os.getpid()}")
    tmp.write_text(str(end), encoding="utf-8")
    os.replace(str(tmp), str(seen))
    new = tally(lines_of(raw[start_at:end]))
    if new["installs"] + new["not_checked"] + new["errors"] == 0:
        return None
    parts = [f"{new[k]} {word}" for k, word in (("allowed", "allowed"), ("asked", "asked you"),
                                               ("refused_warning", "refused (a warning, and nobody to ask)"), ("blocked", "blocked"))
             if new[k]]
    blocked = blocked_names(lines_of(raw[start_at:end]))
    text = f"nlip-depsguard, this response: {new['installs']} install command{'s' if new['installs'] != 1 else ''} checked"
    text += (" (" + ", ".join(parts) + (": " + ", ".join(blocked) if blocked else "") + ")") if parts else ""
    if new["not_checked"]:
        text += f"; {new['not_checked']} command{'s' if new['not_checked'] != 1 else ''} not checked: the guard could not be asked"
    if new["errors"]:
        text += f"; {new['errors']} tool call{'s' if new['errors'] != 1 else ''} the hook could not read"
    total = tally(lines_of(raw[:end]))
    return text + f".  This session: {total['installs']} checked, {total['blocked']} blocked.  /nlip-depsguard:stats for more."


def guard_words(data: Path) -> str:
    url = (os.environ.get("NLIP_GUARD_URL") or "").strip()
    if url:
        ok, said = check(data)
        return f"the guard at NLIP_GUARD_URL {'answers' if ok else 'does not answer (' + said + ')'}."
    state = read_state(data)
    name = state.get("state")
    if not hosted(data):
        if name == "failed":
            return f"could not start: {hook.clean(state.get('why'), 300)}{log_tail(data)}"
        return "not running.  It starts with the next Claude Code session (or when this one is resumed)."
    if name == "running":
        ok, said = check(data)
        if not ok:
            return f"running (process {state.get('pid')}) but it does not answer: {said}{log_tail(data)}"
        backend = DATA_WORDS.get(state.get("backend"), hook.clean(state.get("backend"), 20))
        return f"running at {said} (process {state.get('pid')}), with {backend}; plugin version {hook.clean(state.get('version'), 20)}."
    return "installing its Python packages (its first start)." if name == "installing" else "starting."


def log_tail(data: Path, n=5) -> str:
    try:
        lines = (data / "guard.log").read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return ""
    return "\n  The last lines of " + str(data / "guard.log") + ":\n" + "\n".join("    " + hook.clean(x, 200) for x in lines)


def stats(data: Path, session_id, as_json: bool) -> str:
    folder = data / "sessions"
    files = sorted(folder.glob("*.jsonl"), key=lambda p: p.stat().st_mtime) if folder.is_dir() else []
    path = session_path(data, session_id) if session_id else (files[-1] if files else None)
    lines = lines_of(path.read_bytes()) if path is not None and path.is_file() else []
    mine = tally(lines)
    everything = tally([line for p in files for line in lines_of(p.read_bytes())])
    rows = {"block": [], "warn": []}
    for line in lines:
        for p in line["packages"]:
            if isinstance(p, dict) and p.get("decision") in rows:
                row = {k: hook.clean(p.get(k), 200) for k in ("package", "reason", "looks_like") if p.get(k)}
                if row not in rows[p["decision"]]:
                    rows[p["decision"]].append(row)
    if as_json:
        return json.dumps({"session": path.stem if path else None, "this_session": mine, "blocked": rows["block"],
                           "asked": rows["warn"], "all_sessions": dict(everything, sessions=len(files)),
                           "guard": read_state(data), "data_folder": str(data)}, indent=2)
    out = [f"nlip-depsguard, session {path.stem[:12] if path else '(none yet)'}:"]
    if not lines:
        out.append("  No shell command has been checked in this session yet.")
    else:
        table = (("shell commands checked by the hook", "commands", ""),
                 ("install commands the guard checked", "installs", f"({plural(mine['packages'], 'package')} named)"),
                 ("  allowed", "allowed", ""), ("  asked you", "asked", ""),
                 ("  refused: a warning, nobody to ask", "refused_warning", ""), ("  blocked", "blocked", ""),
                 ("commands not checked (no guard)", "not_checked", f"({plural(mine['installs_refused_unchecked'], 'install')} refused)"),
                 ("tool calls the hook could not read", "errors", ""))
        out += [f"  {label:<36}{mine[key]:>5}" + (f"   {note}" if note else "") for label, key, note in table]
        for key, title in (("block", "Blocked"), ("warn", "Asked about")):
            if rows[key]:
                out.append(f"  {title}:")
                for row in rows[key][:SHOWN_ROWS]:
                    like = f" (looks like {row['looks_like']})" if row.get("looks_like") else ""
                    out.append(f"    {row.get('package', '?')}: {row.get('reason', '')}{like}")
                if len(rows[key]) > SHOWN_ROWS:
                    out.append(f"    ... and {len(rows[key]) - SHOWN_ROWS} more")
    out.append("The guard: " + guard_words(data))
    if hosted(data) and not (os.environ.get("NLIP_GUARD_URL") or "").strip():
        out.append(f'  To stop it: python3 -I "{Path(__file__).resolve()}" stop --data "{data}"')
    out.append(f"All sessions: {plural(len(files), 'session')}, {plural(everything['installs'], 'install command')} checked, "
               f"{everything['blocked']} blocked.")
    out.append(f"Data folder: {data}")
    return "\n".join(out)


# ---- the command line -------------------------------------------------------------------------------------------------------

def read_event() -> dict:
    """The hook's input from Claude Code.  A person who runs the command in a terminal gives none, and is not waited for."""
    try:
        if sys.stdin is None or sys.stdin.isatty():
            return {}
        event = json.loads(sys.stdin.buffer.read(1 << 20).decode("utf-8"))
    except (OSError, ValueError, AttributeError):
        return {}
    return event if isinstance(event, dict) else {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="session.py", description=__doc__.split("\n\n")[0].strip())
    ap.add_argument("command", choices=("start", "after-response", "stats", "stop", "host"))
    ap.add_argument("--data", help="the plugin's data folder (default: CLAUDE_PLUGIN_DATA)")
    ap.add_argument("--session", help="stats: the session id (default: the session that the hook wrote to last)")
    ap.add_argument("--json", action="store_true", help="stats: as JSON")
    a = ap.parse_args(argv)
    folder = a.data or hook.data_folder(os.environ)
    if a.command in ("start", "after-response"):                     # hooks: one line for the person, never a failure
        event = read_event()
        try:
            if not folder:
                raise RuntimeError("no data folder: CLAUDE_PLUGIN_DATA is not set")
            text = start(Path(folder)) if a.command == "start" else after_response(Path(folder), event)
        except Exception as e:
            text = f"nlip-depsguard: {a.command} failed ({hook.clean(type(e).__name__ + ': ' + str(e), 200)})"
        if text:
            print(json.dumps({"systemMessage": text}, ensure_ascii=True))
        return 0
    if not folder:
        print("nlip-depsguard: no data folder: give --data, or set CLAUDE_PLUGIN_DATA", file=sys.stderr)
        return 2
    data = Path(folder)
    if a.command == "host":
        return host(data)
    if a.command == "stop":
        print(stop(data))
        return 0
    print(stats(data, a.session, a.json))
    return 0


if __name__ == "__main__":
    sys.exit(main())
