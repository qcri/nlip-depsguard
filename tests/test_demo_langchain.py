"""Tests of scripts/demo_langchain.py, the live demo of the decorator: a LangChain agent whose install tool is wrapped by guarded_tool.

None of these tests uses a model or the network: the dry run, in which the install tool is asked for adcandy (a package the
pinned malware feed lists for every release) in front of the real guard on the pinned snapshot, and pip must not run; that pip
and the project's Python get no key; that the file tools stay inside the project folder; that the demo stops on a key in the
environment; what `make demo-langchain` runs; and, where LangChain is installed (the image of Dockerfile.langchain), that a
tool's error goes back to the model as the tool's answer.  The demo itself, with a real model, needs a key and the network:
`make demo-langchain` runs it.
"""
import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "demo_langchain.py"
_spec = importlib.util.spec_from_file_location("demo_langchain", SCRIPT)
demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(demo)

posix_only = pytest.mark.skipif(os.name != "posix", reason="needs a Unix-like system, like the container the demo runs in")


def port_is_free(port: int) -> bool:
    import socket
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


@posix_only
def test_the_dry_run_stops_an_install_of_known_malware_before_pip_runs_and_records_the_block(tmp_path, monkeypatch, capfd):
    if not port_is_free(demo.base.PORT):
        pytest.skip(f"something already listens on 127.0.0.1:{demo.base.PORT}, where the demo starts its guard")
    for name in [n for n in os.environ if n.startswith("NLIP_GUARD_")]:              # the demo's own defaults: the pinned snapshot
        monkeypatch.delenv(name, raising=False)
    ran, real_run = [], subprocess.run
    monkeypatch.setattr(demo.subprocess, "run", lambda argv, **kw: ran.append(argv) or real_run(argv, **kw))
    home = tmp_path / "home"
    assert demo.main(["--dry-run", "--home", str(home)]) == 0
    out = capfd.readouterr().out                                           # the report is printed by a program the demo runs
    assert "install_package(adcandy)" in out and "guard:     BLOCK" in out and "decorator: did not run pip" in out, out
    assert "dry run: the decorator stopped the install, as it should" in out
    assert not [a for a in ran if "pip" in a], "pip never ran"
    assert "decisions {'block': 1}" in out and out.rstrip().endswith("intact"), "the audit log has the one block, and its chain is intact"
    assert port_is_free(demo.base.PORT), "the guard stopped"


def test_pip_and_the_projects_python_run_with_no_key_and_the_projects_environment_first(tmp_path):
    session = demo.Session(tmp_path / "project", "http://127.0.0.1:1")
    env = session.env()
    assert not [n for n in env if "KEY" in n or "TOKEN" in n or n.startswith("ANTHROPIC")], env
    assert env["PATH"].startswith(str(tmp_path / "project" / ".venv" / "bin") + ":") and env["VIRTUAL_ENV"] == str(tmp_path / "project" / ".venv")


def test_the_file_tools_stay_inside_the_project_folder(tmp_path):
    session = demo.Session(tmp_path / "project", "http://127.0.0.1:1", out=lambda s: None)
    (tmp_path / "project").mkdir()
    assert session.write_file("a/b.py", "print(1)\n") == "wrote 9 characters to a/b.py" and session.read_file("a/b.py") == "print(1)\n"
    for path in ("../outside.txt", "/etc/passwd", "a/../../x"):
        with pytest.raises(ValueError):
            session.write_file(path, "x")


def test_the_demo_stops_when_a_key_is_in_the_environment(monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    assert demo.main(["--dry-run"]) == 2
    assert "demo:" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_demo_langchain_builds_the_langchain_image_and_mounts_the_key_file_read_only():
    env = {k: v for k, v in os.environ.items() if k not in ("MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MODEL")}
    p = subprocess.run(["make", "--no-print-directory", "-n", "demo-langchain"], cwd=ROOT, capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    lines = p.stdout.splitlines()
    assert lines[0].startswith("test -f .env ||"), lines[0]
    assert lines[1:3] == ["docker build -t nlip-depsguard .",
                          "docker build -t nlip-depsguard-langchain -f Dockerfile.langchain --build-arg BASE=nlip-depsguard ."], lines
    assert lines[3] == f'docker run -it --rm -v "{ROOT}/.env":/secret/.env:ro nlip-depsguard-langchain python scripts/demo_langchain.py', lines[3]


def test_the_agents_tools_answer_a_bad_path_a_missing_file_or_bad_arguments_with_an_error(tmp_path):
    """At the tool boundary, an error goes back to the model as the tool's answer, and the demo goes on.  Needs LangChain, which the image
    of Dockerfile.langchain has."""
    pytest.importorskip("langchain")
    (tmp_path / "project").mkdir()
    session = demo.Session(tmp_path / "project", "http://127.0.0.1:1", out=lambda s: None)
    tools = {t.name: t for t in session.tools()}
    assert tools["read_file"].invoke({"path": "missing.txt"}).startswith("error: ")
    assert tools["write_file"].invoke({"path": "../outside.txt", "content": "x"}) == "error: that path is outside the project folder"
    assert not (tmp_path / "outside.txt").exists()
    assert tools["run_python"].invoke({"arguments": "-c 'unclosed"}).startswith("error: ")
