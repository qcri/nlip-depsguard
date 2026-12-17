# One command for a reviewer:  make docker
#
# It builds a container on Python 3.13 (the Dockerfile), installs the packages of requirements*.txt at the exact versions of
# constraints.txt and, inside it with no network, replays every committed result and runs the whole test suite.  Nothing of the
# machine's own Python is used, which is what makes the results the same everywhere.  Only Docker is needed.
#
# Without Docker, on Linux or macOS (on another system run the commands of the README's quick start by hand):
#
#   make reproduce        makes .venv with this machine's Python (3.10 or newer), installs the same packages at the same versions,
#                         replays every committed result and runs the tests
#   make reproduce-uv     the same in .venv-uv, with a Python 3.13 that uv fetches itself: it needs uv, not a Python
#
# The install is the only step that needs the network; nothing in the repository is changed.
#
#   make reproduce PYTHON=python3.12      to choose the Python that makes the environment
#
# The live demo: Claude Code 2.1.318 and a real model, with the guard in front of its shell, installing from PyPI, in the image of
# `make docker` with Claude Code added (Dockerfile.claude-code), with the network on.  It needs an Anthropic API key in .env (copy
# .env.example).  The container gets that file, read only, when it starts, so the key is never
# part of an image (scripts/demo_claude_code.py says how the key is kept away from the commands the agent runs):
#
#   make demo-claude                      a Claude Code session in the container: ask it to install packages and see what the guard decides
#   make demo-claude-check                four fixed installs, with nobody asked: what the guard decided and what pip installed
#   make demo-claude MODEL=sonnet         another model (the demo uses haiku unless MODEL is given on the command line)
#
# The same for the decorator: a LangChain agent whose install tool is wrapped by guarded_tool, in the image of `make docker` with
# LangChain added (Dockerfile.langchain), with the same key file:
#
#   make demo-langchain                   a session in the container: ask the agent to install packages and see what the guard decides
#
# The minimal Agno example (examples/agno_install.py), in the image of `make docker` with Agno added (Dockerfile.agno):
#
#   make demo-agno                        one request, install requests 2.19.0, which the guard blocks
#   make demo-agno ASK="install requests" another request

PYTHON ?= python3
VENV   ?= .venv
PY      = $(VENV)/bin/python
UVPY   ?= 3.13
UVVENV ?= .venv-uv
IMAGE  ?= nlip-depsguard
INSTALL = -c constraints.txt -r requirements.txt -r requirements-validate.txt pytest

.PHONY: help docker demo-claude demo-claude-check demo-langchain demo-cline demo-agno reproduce reproduce-uv test serve hook constraints clean
.DEFAULT_GOAL := help

help:
	@echo "make docker              build a container on Python 3.13 and, in it with no network, replay every committed result and run the tests (needs Docker only)"
	@echo "make reproduce           the same without Docker: .venv from this machine's Python (3.10 or newer), then replay everything and run the tests (about three minutes)"
	@echo "make reproduce-uv        the same in .venv-uv with a Python 3.13 that uv fetches itself (needs uv, not a Python)"
	@echo "make test                the test suite only (after make reproduce, or any other set-up)"
	@echo "make serve               the NLIP service on 127.0.0.1:8765, deciding from the pinned advisory snapshot"
	@echo "make hook                print the entry that puts the guard in front of Claude Code's shell"
	@echo "make demo-claude         the live demo: Claude Code 2.1.318 and a real model in a container, with the guard in front of its shell (needs .env with an Anthropic API key)"
	@echo "make demo-claude-check   the same container: four fixed installs with nobody asked; prints what the guard decided and what pip installed (needs .env too)"
	@echo "make demo-langchain      the live demo of the decorator: a LangChain agent and a real model in a container, its install tool wrapped by guarded_tool (needs .env too)"
	@echo "make demo-cline          the live demo in Cline: the Cline CLI 3.0.77 and a real model in a container, with the guard in front of its shell; opens a shell there, or sends ASK=\"a request\" (needs .env too)"
	@echo "make demo-agno           the minimal Agno example in a container: one request to an Agno agent whose install tool is wrapped by guarded_tool (needs .env too)"
	@echo "make constraints         for maintainers: pin the version of every package again (needs uv and the network)"
	@echo "make clean               remove the environments and the caches"

docker:
	docker build -t $(IMAGE) .
	docker run --rm --network none $(IMAGE)

# The key file is checked first: when the file to mount is missing, Docker makes an empty folder in its place.
NEED_ENV = @test -f .env || { echo "make $@ needs the file .env with your Anthropic API key: cp .env.example .env, then put the key in it" >&2; exit 2; }
# The model only when given on the command line: make would also take a MODEL that the shell happens to export.
DEMO_MODEL = $(if $(filter command line,$(origin MODEL)), --model $(MODEL))

demo-claude:
	$(NEED_ENV)
	docker build -t $(IMAGE) .
	docker build -t $(IMAGE)-claude-code -f Dockerfile.claude-code --build-arg BASE=$(IMAGE) .
	docker run -it --rm -v "$(CURDIR)/.env":/secret/.env:ro $(IMAGE)-claude-code python scripts/demo_claude_code.py$(DEMO_MODEL)

demo-claude-check:
	$(NEED_ENV)
	docker build -t $(IMAGE) .
	docker build -t $(IMAGE)-claude-code -f Dockerfile.claude-code --build-arg BASE=$(IMAGE) .
	docker run --rm -v "$(CURDIR)/.env":/secret/.env:ro $(IMAGE)-claude-code python scripts/demo_claude_code.py --check$(DEMO_MODEL)

demo-langchain:
	$(NEED_ENV)
	docker build -t $(IMAGE) .
	docker build -t $(IMAGE)-langchain -f Dockerfile.langchain --build-arg BASE=$(IMAGE) .
	docker run -it --rm -v "$(CURDIR)/.env":/secret/.env:ro $(IMAGE)-langchain python scripts/demo_langchain.py$(DEMO_MODEL)

demo-cline:
	$(NEED_ENV)
	docker build -t $(IMAGE) .
	docker build -t $(IMAGE)-cline --build-arg BASE=$(IMAGE) evaluation/cline_experiment
	docker run -it --rm -v "$(CURDIR)/.env":/secret/.env:ro -v "$(CURDIR)/evaluation/cline_experiment/cline_hook.py":/run/cline-config/hooks/PreToolUse:ro \
		--tmpfs /work:mode=1777 $(IMAGE)-cline python scripts/demo_cline.py$(DEMO_MODEL)$(if $(ASK), --ask "$(ASK)")

demo-agno:
	$(NEED_ENV)
	docker build -t $(IMAGE) .
	docker build -t $(IMAGE)-agno -f Dockerfile.agno --build-arg BASE=$(IMAGE) .
	docker run --rm -v "$(CURDIR)/.env":/secret/.env:ro $(IMAGE)-agno sh examples/agno_in_container.sh $(if $(ASK),"$(ASK)")

$(VENV)/.installed: requirements.txt requirements-validate.txt constraints.txt
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else "Python 3.10 or newer is needed; use make docker or make reproduce-uv (neither needs a Python), or try: make reproduce PYTHON=python3.12")'
	$(PYTHON) -m venv $(VENV)
	$(PY) -m pip install --quiet --disable-pip-version-check $(INSTALL)
	@touch $@

reproduce: $(VENV)/.installed
	$(PY) evaluation/reproduce.py --tests

$(UVVENV)/.installed: requirements.txt requirements-validate.txt constraints.txt
	uv venv --allow-existing --managed-python --python $(UVPY) $(UVVENV)
	uv pip install --python $(UVVENV)/bin/python $(INSTALL)
	@touch $@

reproduce-uv: $(UVVENV)/.installed
	$(UVVENV)/bin/python evaluation/reproduce.py --tests

test: $(VENV)/.installed
	$(PY) -m pytest -q

# make serve keeps the guard's hash-chained record of every decision (auditlog.py) outside the repository, so that it never ends up in
# a commit or in the image: in $XDG_STATE_HOME/nlip-depsguard/, or ~/.local/state/nlip-depsguard/ when that is not set (or not an
# absolute path, which the XDG Base Directory specification says to ignore).
#   make serve NLIP_GUARD_AUDIT=/path/audit.jsonl      another file (an exported NLIP_GUARD_AUDIT is used too)
#   make serve NLIP_GUARD_AUDIT=                       no record
serve: NLIP_GUARD_AUDIT ?= $(or $(filter /%,$(XDG_STATE_HOME)),$(HOME)/.local/state)/nlip-depsguard/audit.jsonl
serve: $(VENV)/.installed
	@[ -z "$(NLIP_GUARD_AUDIT)" ] || mkdir -p -m 700 "$$(dirname "$(NLIP_GUARD_AUDIT)")"
	NLIP_GUARD_BACKEND=snapshot NLIP_GUARD_AUDIT="$(NLIP_GUARD_AUDIT)" $(PY) -m uvicorn nlip_depsguard.guard_server:app --host 127.0.0.1 --port 8765

hook: $(VENV)/.installed
	$(PY) -I nlip_depsguard/claude_code_hook.py --print-settings

constraints:
	printf 'pytest\n' | uv pip compile - requirements.txt requirements-validate.txt --universal --python-version 3.10 --no-annotate --custom-compile-command "make constraints" -o constraints.txt

clean:
	rm -rf $(VENV) $(UVVENV) .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
