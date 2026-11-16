# nlip-depsguard in a sealed container: every committed result, then the whole test suite, on a recent Python.
#
#   docker build -t nlip-depsguard .
#   docker run --rm --network none nlip-depsguard
#
# Nothing of the machine it runs on is used, not even its Python: the image brings Python 3.13, and constraints.txt fixes the
# version of every package.  (The tag follows the patch releases of Python 3.13; the committed results come out the same on 3.10,
# 3.12 and 3.13, so a newer patch release does not change them.)  The build needs the network once (pip install).  The run needs
# none: it replays the recorded registry answers and the pinned advisory snapshot, so --network none is safe and shows that nothing
# is fetched.
#
# What is skipped in here, because the tool is not in the image: the test of the demo that needs the `claude` command (the demo's image,
# Dockerfile.claude-code, has it), the tests that read the Makefile through `make`, the one that makes a certificate with the `openssl`
# command, and the one that tries the hook on several Pythons (the image has one).  Each skip says so.  Everything else runs.
#
# It runs as root inside the container, which has no network and nothing mounted from the machine: only its own copy of the code.
# (A non-root user would make the result depend on the file permissions of the machine that built the image.)
#
# That copy holds only what the replay and the tests read, each folder and file named below, never the whole build folder, so whatever
# else lies in a working copy (a key file, notes, the records of a run) does not get in.  The tests read the Makefile, both Dockerfiles,
# the ignore files and .env.example, the key file's template.  requirements-build.txt is left out: only a rebuild of the advisory
# snapshot needs it, with the network.  Inside the named folders, .dockerignore leaves out caches, key, token and audit files, and the
# runs with a real model (their scripts and records), which nothing in the image reads.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

COPY requirements.txt requirements-validate.txt constraints.txt ./
RUN pip install -c constraints.txt -r requirements.txt -r requirements-validate.txt pytest

COPY nlip_depsguard nlip_depsguard/
COPY snapshot_data snapshot_data/
COPY scripts scripts/
COPY evaluation evaluation/
COPY fixtures fixtures/
COPY validation validation/
COPY docs docs/
COPY tests tests/
COPY LICENSES LICENSES/
COPY README.md LICENSE Makefile pytest.ini Dockerfile Dockerfile.claude-code .dockerignore .gitignore .gitattributes .env.example ./

CMD ["python", "evaluation/reproduce.py", "--tests"]
