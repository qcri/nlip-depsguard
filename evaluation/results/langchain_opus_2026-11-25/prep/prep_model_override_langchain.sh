#!/bin/sh
# Prepare an empty OUT folder for evaluation/real_model_langchain/run_all.sh with RESUME=1, for a model other than the one that
# tasks.json names.  It does what run_all.sh does before its first run (make the folders and mode.txt, copy the harness; in a
# container, write one file per task, model.txt and the plan from tasks.json), using the plan code of run_all.sh itself, and then
# writes MODEL to OUT/model.txt, the file from which run_all.sh takes the model.  Nothing in the repository is changed.  It is the
# LangChain counterpart of evaluation/results/real_model_run_opus_2026-11-22/prep/prep_model_override.sh.
#
#   OUT=/empty/folder MODEL=claude-opus-5-5 [TASKS=...] [SETUPS=...] [REPS=...] [IMAGE=...] sh prep_model_override_langchain.sh REPO
#   OUT=/empty/folder KEY=/path/to/realrun.env RESUME=1 sh REPO/evaluation/real_model_langchain/run_all.sh
set -eu
REPO=$(cd "${1:?usage: OUT=... MODEL=... sh prep_model_override_langchain.sh REPO}" && pwd -P)
HERE="$REPO/evaluation/real_model_langchain"
IMAGE=${IMAGE:-nlip-depsguard-langchain}
: "${OUT:?OUT must name an empty folder outside the repository}"
: "${MODEL:?MODEL must name the model id}"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
case "$OUT/" in "$REPO"/*) echo "OUT is inside the repository" >&2; exit 1 ;; esac
[ -z "$(ls -A "$OUT")" ] || { echo "OUT is not empty" >&2; exit 1; }
mkdir "$OUT/harness" "$OUT/tasks" "$OUT/w" "$OUT/t" "$OUT/runs" "$OUT/prep"
echo "model" > "$OUT/mode.txt"
cp "$HERE/run_all.sh" "$HERE/run_one.py" "$HERE/agent.py" "$HERE/summarize.py" "$HERE/tasks.json" "$HERE/README.md" "$OUT/harness/"
cp "$HERE/tasks.json" "$OUT/tasks.json"
# The plan code: the lines of run_all.sh's here-document, run as run_all.sh runs it
sed -n "/python -I -B - <<'EOF'\$/,/^EOF\$/p" "$HERE/run_all.sh" | sed '1d;$d' > "$OUT/prep/plan-code.py"
[ -s "$OUT/prep/plan-code.py" ] || { echo "could not find the plan code in run_all.sh" >&2; exit 1; }
docker run -i --rm --network none --mount "type=bind,src=$OUT/harness/tasks.json,dst=/in/tasks.json,readonly" -v "$OUT":/out \
    -e TASKS="${TASKS:-}" -e SETUPS="${SETUPS:-}" -e REPS="${REPS:-}" "$IMAGE" python -I -B - < "$OUT/prep/plan-code.py"
NAMED=$(cat "$OUT/model.txt")
printf '%s\n' "$MODEL" > "$OUT/model.txt"
cp "$0" "$OUT/prep/prep_model_override_langchain.sh"
{ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) prepared by prep/prep_model_override_langchain.sh: model $MODEL in place of $NAMED, the model that tasks.json names"
  echo "  plan: $(wc -l < "$OUT/plan.txt" | tr -d ' ') runs; TASKS='${TASKS:-}' SETUPS='${SETUPS:-}' REPS='${REPS:-}'"; } >> "$OUT/provenance.txt"
echo "prepared $OUT: $(wc -l < "$OUT/plan.txt" | tr -d ' ') runs, model $MODEL"
