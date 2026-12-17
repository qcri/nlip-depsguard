# The image of the Cline runs (run_all_cline.sh): the project's image (the repository's Dockerfile, tag nlip-depsguard) with Node.js,
# git and the Cline CLI 3.0.77 added, as Dockerfile.claude-code adds Claude Code.  From the repository's folder:
#
#   docker build -t nlip-depsguard .
#   docker build -t nlip-depsguard-cline --build-arg BASE=nlip-depsguard evaluation/cline_experiment
#
# The build needs the network: Debian's nodejs, npm and git, and Cline from the npm registry.  Node.js only runs Cline's launcher; the
# launcher starts a compiled program with Bun inside.  git is there because Cline's checkpoints use it.  The runs mount the repository's
# nlip_depsguard/ and snapshot_data/ over an empty /app, as the Claude Code runs do, so the guard's code is the repository's.
# The runs are made as an ordinary user, not root, so nothing the agent runs can change the code or the hook.
ARG BASE=nlip-depsguard
FROM ${BASE}

RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs npm git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && CLINE_NO_AUTO_UPDATE=1 CLINE_TELEMETRY_DISABLED=1 npm install -g --no-fund --no-audit cline@3.0.77 \
 && node --version && CLINE_NO_AUTO_UPDATE=1 CLINE_TELEMETRY_DISABLED=1 cline --version

RUN useradd -m tester
USER tester
