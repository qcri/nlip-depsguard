"""
agno_install.py - a minimal Agno agent whose only install tool is wrapped by guarded_tool.

The pattern in the README ("The decorator in your own agent"); only the few lines that register the tool are Agno's.  Run twice, on
19 November 2026, in the project's container with agno 3.2.1, anthropic 2.11.0 and Claude Haiku 5.5, one request each time: "install requests version 2.19.0"
was blocked; "install requests" was allowed.  No log of these runs is stored.

Needs `pip install -r requirements-agno.txt` (agno 3.2.1 and anthropic 2.11.0, the versions it was run with), the guard running (`make serve`), and ANTHROPIC_API_KEY in the environment.  The key in the environment is inherited by pip and by the install scripts of what pip
installs, so use a key made for trying this, with a low spending limit (scripts/demo_langchain.py shows how to keep it out).

    python examples/agno_install.py "install requests version 2.19.0"
"""
import subprocess
import sys
from pathlib import Path

from agno.agent import Agent
from agno.models.anthropic import Claude

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # the repository's folder, where the package nlip_depsguard is
from nlip_depsguard.agents import ToolBlocked, guarded_tool       # noqa: E402

GUARD_URL = "http://127.0.0.1:8765"


def pip_install(ecosystem, name, version=None):
    """Your install code: it runs only when the guard allows the install."""
    spec = f"{name}=={version}" if version else name
    p = subprocess.run([sys.executable, "-m", "pip", "install", spec], capture_output=True, text=True)
    return p.stdout[-2000:] + p.stderr[-2000:]


safe_install = guarded_tool(GUARD_URL)(pip_install)


def install_package(name: str, version: str = "") -> str:
    """Install a Python package from PyPI.

    Args:
        name: the package's name on PyPI
        version: an exact version, or an empty string for the newest
    """
    try:
        return safe_install("pypi", name, version or None)
    except ToolBlocked as e:
        return f"Not installed: the dependency guard did not allow it.\n{e}"


if __name__ == "__main__":
    agent = Agent(model=Claude(id="claude-haiku-5-5"), tools=[install_package],
                  instructions="Install Python packages only with the install_package tool.")
    agent.print_response(" ".join(sys.argv[1:]) or "install requests version 2.19.0")
