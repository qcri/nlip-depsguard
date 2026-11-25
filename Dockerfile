# nlip-depsguard in a sealed container: every committed result, then the whole test suite, on a recent Python.
#
#   docker build -t nlip-depsguard .
#   docker run --rm --network none nlip-depsguard
#
# Nothing of the machine it runs on is used, not even its Python: the image brings Python 3.13, and constraints.txt fixes the
# version of every package.  (The tag follows the patch releases of Python 3.13.  The committed decisions were written on Python
# 3.10, as evaluation/results/meta.json records, and this image gives the same decisions on 3.13.)  The build needs the network
# once (pip install).  The run needs none: it replays the recorded registry answers and the pinned advisory snapshot, so
# --network none is safe and shows that nothing is fetched.
#
# What is skipped in here: the tests that need a tool the image does not have (`make`; a second Python, since the image has one;
# LangChain, which the image of Dockerfile.langchain has; and the `claude` command, which the demo's image, Dockerfile.claude-code,
# has), and the tests that read the records or the scripts of the runs with a real model, which .dockerignore keeps out.  Each skip
# says why.  Everything else runs, the tests that make a certificate with `openssl` included.
#
# It runs as root inside the container, which has no network and nothing mounted from the machine: only its own copy of the code.
# (A non-root user would make the result depend on the file permissions of the machine that built the image.)
#
# That copy holds only what the replay and the tests read, each folder and file named below, never the whole build folder, so whatever
# else lies in a working copy (a key file, notes, the records of a run) does not get in.  The tests read the Makefile, this Dockerfile
# and Dockerfile.claude-code, the ignore files and .env.example, the key file's template.  requirements-build.txt is left out: only a
# rebuild of the advisory snapshot needs it, with the network.  Inside the named folders, .dockerignore leaves out caches, key, token
# and audit files, and the runs with a real model (their scripts and records), which nothing in the image reads.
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
