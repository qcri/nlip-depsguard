#!/usr/bin/env python3
"""
demo_langchain.py - the live demo of the decorator: a LangChain agent whose install tool is wrapped by guarded_tool.

    make demo-langchain     a session in the container: ask the agent to install packages, and see what the guard decides

It runs in the image of Dockerfile.langchain (the project's image with LangChain and its Claude client added), with the network on
and the key file mounted read only, for example:

    docker run -it --rm -v "$PWD/.env":/secret/.env:ro nlip-depsguard-langchain python scripts/demo_langchain.py

What it does, all inside the container:
  1. makes the demo's folder, nlip-demo in the home folder, as the Claude Code demo does (scripts/demo_claude_code.py: the same
     rules for a folder it did not make, and the same lock);
  2. starts the guard, the NLIP service, on 127.0.0.1:8765, deciding from the pinned advisory snapshot, with its audit log there;
  3. makes a project folder with its own virtual environment;
  4. starts a LangChain agent (create_agent) with Claude and five tools: install_package(name, version), which runs pip in the
     project's environment and is wrapped by guarded_tool with its default settings, and tools to write, read and list files and to
     run the project's Python.  No tool runs a shell.  The decorator runs the install on allow only; a warning needs a person's
     decision and nobody is asked here, so on a warning the install does not run.  What the decorator did is given to the model as
     the tool's answer, with the guard's reasons;
  5. reads requests from the terminal, one at a time, in one conversation, and prints each install as it happens: what the agent
     asked for, the guard's decision and first reason, and whether pip ran.  At the end it lists the guard's decisions from its audit
     log and checks the log's hash chain.

The key.  As in the Claude Code demo: `.env` holds ANTHROPIC_API_KEY=..., mounted read only.  This process reads it and gives it to
the model's client; no environment variable holds it, so pip and the project's Python, which the tools start, do not get it.  With a
key in the environment, the demo stops.  Use a key made for the demo, with a low spending limit.

    python scripts/demo_langchain.py [--model ID]       the session (needs a terminal: docker run -it)
    python scripts/demo_langchain.py --ask TEXT ...     these requests, one after the other, in one conversation
    python scripts/demo_langchain.py --dry-run          no model and no key: the install tool is asked for adcandy, which the malware feed
                                                        lists, and the demo checks that the decorator did not run it (exit status 1 if it did)

The model is claude-haiku-5-5, the model of the evaluation's run with the decorator, unless --model names another.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import demo_claude_code as base                                          # noqa: E402  (the key, the folder, the guard, the report)
from nlip_depsguard.agents import NO_ONE_ASKED, NOT_VETTED, ToolBlocked, guarded_tool   # noqa: E402

MODEL = "claude-haiku-5-5"
MAX_TURNS = 25
PIP_TIMEOUT = 600
RUN_TIMEOUT = 120
SYSTEM = ("You are a coding assistant. You work in a project folder that has its own Python virtual environment. Use the tools to do "
          "the user's task. Install Python packages only with the install_package tool.")
EXAMPLES = ("install requests version 2.19.0", "install the package reqeusts", "install tristanelbg 0.1.4", "install requests",
            "write a small script that fetches https://example.com with requests, and run it")


class Session:
    """The project folder, the guard's address, and the tools that act on them."""

    def __init__(self, project: Path, guard_url: str, out=print):
        self.project, self.out = project, out
        self.python = project / ".venv" / "bin" / "python"
        self.install = guarded_tool(guard_url)(self.pip_install)             # the decorator with its default settings

    def env(self) -> dict:
        """What pip and the project's Python run with: the project's environment first on the path, and no key."""
        venv = self.project / ".venv"
        return {"PATH": f"{venv / 'bin'}:/usr/local/bin:/usr/bin:/bin", "VIRTUAL_ENV": str(venv), "HOME": str(self.project.parent),
                "LANG": "C.UTF-8", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}

    def pip_install(self, ecosystem, name, version=None, **kw) -> str:
        """The install itself, run only when the decorator lets it: pip, of one package, at the version the guard vetted."""
        v = self.install.last_verdict or {}                                  # the decorator keeps the guard's answer before it calls this
        self.out(f"    guard:     ALLOW  {name}{'==' + version if version else ''}: "
                 f"{base.one_line((v.get('reasons') or ['no known advisories in the resolved closure'])[0], 110)}")
        spec = f"{name}=={version}" if version else name
        try:
            p = subprocess.run([str(self.python), "-m", "pip", "install", spec], cwd=self.project, env=self.env(), capture_output=True,
                               text=True, timeout=PIP_TIMEOUT)
            out, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            out, code = f"pip did not finish in {PIP_TIMEOUT} s", "timeout"
        done = [line for line in out.splitlines() if line.startswith("Successfully installed")]
        self.out(f"    pip:       {done[-1] if done else f'exit {code}'}")
        return f"pip exit code {code}\n{out[-3000:]}"

    def install_package(self, name: str, version: str = "") -> str:
        self.out(f"  install_package({name}{', ' + version if version else ''})")
        try:
            result = self.install("pypi", name, version or None)
        except ToolBlocked as e:
            v = e.verdict
            reasons = list(v.get("reasons") or [])
            said = "WARN" if reasons[:1] in ([NO_ONE_ASKED], [NOT_VETTED]) else str(v.get("decision", "block")).upper()
            shown = [r for r in reasons if r not in (NO_ONE_ASKED, NOT_VETTED)] or reasons
            self.out(f"    guard:     {said}  {base.one_line(shown[0] if shown else '', 140)}")
            self.out(f"    decorator: did not run pip{' (a warning needs a person, and nobody is asked here)' if said == 'WARN' else ''}")
            return f"Not installed: the dependency guard did not allow it.\n{e}"
        return result

    def inside(self, path: str) -> Path:
        p = (self.project / path).resolve()
        if p != self.project and self.project not in p.parents:
            raise ValueError("that path is outside the project folder")
        return p

    def write_file(self, path: str, content: str) -> str:
        p = self.inside(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        self.out(f"  write_file({path})")
        return f"wrote {len(content)} characters to {path}"

    def read_file(self, path: str) -> str:
        self.out(f"  read_file({path})")
        return self.inside(path).read_text(errors="replace")[:20000]

    def list_files(self, path: str = ".") -> str:
        root = self.inside(path)
        names = sorted(str(q.relative_to(self.project)) for q in root.rglob("*") if ".venv" not in q.parts)
        return "\n".join(names[:500]) or "(empty)"

    def run_python(self, arguments: str) -> str:
        import shlex
        self.out(f"  run_python({base.one_line(arguments, 100)})")
        try:
            p = subprocess.run([str(self.python), *shlex.split(arguments)], cwd=self.project, env=self.env(), capture_output=True,
                               text=True, timeout=RUN_TIMEOUT)
            return f"exit code {p.returncode}\n{(p.stdout + p.stderr)[-6000:]}"
        except subprocess.TimeoutExpired:
            return f"stopped after {RUN_TIMEOUT} s"

    def tools(self) -> list:
        """The five tools, as LangChain tools with the descriptions the model reads."""
        from langchain.tools import tool
        s, lock = self, threading.Lock()

        def answer(fn, *args) -> str:
            """One tool call at a time: LangChain starts the tool calls of one turn together, and two pip runs in one environment, or a
            program run while a file is written, would race.  A path outside the project, a missing file or bad arguments go back to the
            model as the tool's answer, so that it can correct its request."""
            with lock:
                try:
                    return fn(*args)
                except (OSError, ValueError) as e:
                    return f"error: {e}"

        @tool(parse_docstring=True)
        def install_package(name: str, version: str = "") -> str:
            """Install a Python package from PyPI into the project's virtual environment.

            Args:
                name: the package's name on PyPI
                version: an exact version, such as 2.31.0, or an empty string for the newest
            """
            return answer(s.install_package, name, version)

        @tool(parse_docstring=True)
        def write_file(path: str, content: str) -> str:
            """Write a text file in the project folder.

            Args:
                path: the file's path, relative to the project folder
                content: the file's text
            """
            return answer(s.write_file, path, content)

        @tool(parse_docstring=True)
        def read_file(path: str) -> str:
            """Read a text file in the project folder.

            Args:
                path: the file's path, relative to the project folder
            """
            return answer(s.read_file, path)

        @tool(parse_docstring=True)
        def list_files(path: str = ".") -> str:
            """List the files in the project folder.

            Args:
                path: a folder inside the project folder
            """
            return answer(s.list_files, path)

        @tool(parse_docstring=True)
        def run_python(arguments: str) -> str:
            """Run the project's Python with these arguments, for example "main.py" or "-c 'print(1)'".

            Args:
                arguments: the arguments, as they would be written after python on a command line
            """
            return answer(s.run_python, arguments)

        return [install_package, write_file, read_file, list_files, run_python]


def final_text(message) -> str:
    content = message.content
    if isinstance(content, str):
        return content
    return " ".join(part.get("text", "") for part in content if isinstance(part, dict) and part.get("type") == "text")


def converse(session: Session, key: str, model: str, requests) -> int:
    """The conversation: each request in turn, the agent's tools printing what they do, then the agent's answer."""
    from langchain.agents import create_agent
    from langchain_anthropic import ChatAnthropic
    from langgraph.errors import GraphRecursionError
    agent = create_agent(ChatAnthropic(model=model, api_key=key, max_tokens=4096, timeout=120, max_retries=3), session.tools(),
                         system_prompt=SYSTEM)
    history = []
    for request in requests:
        print(f"\nyou> {request}", flush=True)
        try:
            state = agent.invoke({"messages": history + [{"role": "user", "content": request}]},
                                 config={"recursion_limit": 2 * MAX_TURNS})
        except GraphRecursionError:
            print("agent> (stopped: the request took more than the turns allowed)", flush=True)
            continue
        history = state["messages"]
        print(f"agent> {final_text(history[-1]).strip()}", flush=True)
    return 0


def typed_requests():
    """What the person types, one request per line, until an empty line at the end, exit or Ctrl-D."""
    while True:
        try:
            line = input("\nyou> ").strip()
        except EOFError:
            print()
            return
        if line.lower() in ("exit", "quit", "/exit"):
            return
        if line:
            print("\033[1A\033[2K", end="")                             # the line is printed again with the conversation
            yield line


def dry_run(session: Session) -> int:
    """No model, no key: the install tool is asked for adcandy, which the malware feed lists; pip must not run."""
    lines = []
    session.out = lambda s: (lines.append(s), print(s))
    answer = session.install_package("adcandy")
    ok = answer.startswith("Not installed") and not any(s.lstrip().startswith("pip:") for s in lines)
    print("dry run: the decorator stopped the install, as it should" if ok else "dry run: the install was NOT stopped")
    return 0 if ok else 1


def go(a, home: Path, key_file: Path) -> int:
    demo = base.prepare(home)
    project = demo / "project"
    guard, url = base.start_guard(demo)
    audit = demo / "audit.jsonl"
    try:
        subprocess.run([sys.executable, "-m", "venv", str(project / ".venv")], check=True)
        session = Session(project, url)
        if a.dry_run:
            return dry_run(session)
        key = base.read_key(key_file)
        if a.ask:
            return converse(session, key, a.model, a.ask)
        print(f"The guard is running: the NLIP service at {url}, deciding from the pinned advisory snapshot.  The agent's install tool\n"
              "is wrapped by guarded_tool, which asks the guard before every install.  Ask the agent something, for example:\n"
              + "".join(f"  {e}\n" for e in EXAMPLES) + "Leave with exit or Ctrl-D; the guard's decisions are listed then.", flush=True)
        return converse(session, key, a.model, typed_requests())
    finally:
        base.stop_guard(guard)
        base.report(audit)


def run(a) -> int:
    base.refuse_key_in_environment(__import__("os").environ)
    if not (a.ask or a.dry_run) and not sys.stdin.isatty():
        raise base.DemoError("the session needs a terminal: start the container with docker run -it (make demo-langchain does), or use --ask")
    key_file = Path(a.key_file).expanduser().resolve()
    if not a.dry_run:
        base.read_key(key_file)                                          # stop now, before anything starts, if there is no key
    home = Path(a.home).expanduser().resolve() if a.home else Path.home()
    if base.port_taken(base.PORT):
        raise base.DemoError(base.busy(base.PORT))
    held = base.hold_lock(home)
    try:
        return go(a, home, key_file)
    finally:
        if held is not None:
            held.close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--ask", action="append", metavar="TEXT", help="a request to send, in one conversation (may be given more than once)")
    mode.add_argument("--dry-run", action="store_true", help="no model, no key: check that the decorator stops an install of known malware")
    ap.add_argument("--model", default=MODEL, help=f"the model (default: {MODEL}, the model of the evaluation's run with the decorator)")
    ap.add_argument("--key-file", default=str(base.KEY_FILE), help="the .env file with the key (default: /secret/.env, where the make target mounts it)")
    ap.add_argument("--home", help="where the demo makes its folder, nlip-demo (default: the home folder)")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except base.DemoError as e:
        print(f"demo: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
