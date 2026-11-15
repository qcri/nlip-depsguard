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
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

COPY requirements.txt requirements-validate.txt constraints.txt ./
RUN pip install -c constraints.txt -r requirements.txt -r requirements-validate.txt pytest

COPY . .

CMD ["python", "evaluation/reproduce.py", "--tests"]
