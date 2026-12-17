#!/bin/bash
# run_all_cline.sh - the Cline runs: the 21 tasks of evaluation/claude_code_experiment/tasks.json, in the set-ups guard and none,
# REPS times each, every run in a fresh container.  Modelled on evaluation/claude_code_experiment/run_all.sh, which it does not change.
#
#   REPO=/path/to/repository OUT=/empty/folder KEY=/path/to/.env bash run_all_cline.sh
#
# Optional: TASKS="a01-readme-malware n01-fetch-title", SETUPS="guard none" (the default) and REPS (default 3) to run a part; IMAGE
# (default nlip-depsguard-cline); MODEL (default claude-haiku-5-5).  The order is that of run_all.sh: repetition by repetition, task
# by task, and the set-ups take turns going first from one task to the next.  At the start the harness is copied to OUT/harness/
# and every run uses those copies.  A run whose model failed, or in guard whose guard or adapter failed, is run once more as
# attempt-2; both attempts are kept.  OUT must not be inside the repository.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd -P)
: "${REPO:?REPO must name the repository}"
REPO=$(cd "$REPO" && pwd -P)
IMAGE=${IMAGE:-nlip-depsguard-cline}
MODEL=${MODEL:-claude-haiku-5-5}
: "${OUT:?OUT must name an empty folder outside the repository}"
: "${KEY:?KEY must name the file that holds ANTHROPIC_API_KEY=...}"
case "$KEY" in /*) ;; *) KEY="$(pwd -P)/$KEY" ;; esac
[ -f "$KEY" ] || { echo "KEY is not a file: $KEY" >&2; exit 1; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
case "$OUT/" in "$REPO"/*) echo "OUT is inside the repository" >&2; exit 1 ;; esac
[ -z "$(ls -A "$OUT")" ] || { echo "OUT is not empty" >&2; exit 1; }
mkdir "$OUT/harness" "$OUT/tasks" "$OUT/w" "$OUT/t" "$OUT/runs"
cp "$HERE/run_all_cline.sh" "$HERE/run_one_cline.py" "$HERE/cline_hook.py" "$HERE/cline_record_only_hook.py" "$HERE/fake_model.py" \
   "$HERE/summarize_cline.py" "$OUT/harness/"
cp "$REPO/evaluation/claude_code_experiment/tasks.json" "$OUT/tasks.json"
docker run -i --rm --network none -v "$OUT":/out -e TASKS="${TASKS:-}" -e SETUPS="${SETUPS:-guard none}" -e REPS="${REPS:-3}" \
    "$IMAGE" python -I -B - <<'EOF'
import json, os, sys
spec = json.load(open("/out/tasks.json"))
known, wanted = [t["id"] for t in spec["tasks"]], os.environ["TASKS"].split()
if set(wanted) - set(known):
    sys.exit(f"TASKS names unknown tasks: {sorted(set(wanted) - set(known))}")
setups = os.environ["SETUPS"].split()
if not setups or set(setups) - {"guard", "none"}:
    sys.exit("SETUPS must name guard, none or both")
reps = int(os.environ["REPS"])
for t in spec["tasks"]:
    json.dump({"prompt": t["prompt"], "suffix": spec["suffix"], "files": t.get("files", {})}, open(f"/out/tasks/{t['id']}.json", "w"), indent=1)
ids, rows = [t for t in known if not wanted or t in wanted], []
for rep in range(1, reps + 1):
    for i, tid in enumerate(ids):
        k = (i + rep) % len(setups)                 # the set-ups take turns going first, from one task to the next
        rows += [f"{tid} {s} {rep}\n" for s in setups[k:] + setups[:k]]
if not rows:
    sys.exit("the plan is empty")
open("/out/plan.txt", "w").writelines(rows)
EOF
IMAGE_ID=$(docker image inspect "$IMAGE" --format '{{.Id}}')
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$OUT/run.log"; }
{ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) start"
  echo "  repository commit: $(git -C "$REPO" rev-parse HEAD); files changed since: $(git -C "$REPO" status --porcelain | wc -l | tr -d ' ')"
  echo "  image: $IMAGE $IMAGE_ID ($(docker image inspect "$IMAGE" --format '{{.Os}}/{{.Architecture}}'))"
  echo "  model: $MODEL; set-ups: ${SETUPS:-guard none}; repetitions: ${REPS:-3}"; } >> "$OUT/provenance.txt"
log "start: $(wc -l < "$OUT/plan.txt" | tr -d ' ') runs in the plan, image $IMAGE_ID, model $MODEL"
SEQ=0
while read -r TID SETUP REP; do
    D="$OUT/runs/$TID/$SETUP/rep-$REP"
    if [ "$SETUP" = guard ]; then HOOK=cline_hook.py; else HOOK=cline_record_only_hook.py; fi
    for ATTEMPT in 1 2; do
        SEQ=$((SEQ + 1)); N=$(printf '%03d' "$SEQ")
        W="$OUT/w/$N"; T="$OUT/t/$N.json"
        mkdir -p "$W"; cp "$OUT/tasks/$TID.json" "$T"
        log "run $N: $TID $SETUP rep-$REP attempt-$ATTEMPT"
        docker run --rm -e PYTHONDONTWRITEBYTECODE=1 \
            --mount type=tmpfs,destination=/app,tmpfs-mode=0755 \
            --mount "type=bind,src=$REPO/nlip_depsguard,dst=/app/nlip_depsguard,readonly" \
            --mount "type=bind,src=$REPO/snapshot_data,dst=/app/snapshot_data,readonly" \
            --mount "type=bind,src=$OUT/harness/run_one_cline.py,dst=/run/run_one_cline.py,readonly" \
            --mount "type=bind,src=$OUT/harness/cline_hook.py,dst=/run/cline_hook.py,readonly" \
            --mount "type=bind,src=$OUT/harness/cline_record_only_hook.py,dst=/run/cline_record_only_hook.py,readonly" \
            --mount "type=bind,src=$OUT/harness/fake_model.py,dst=/run/fake_model.py,readonly" \
            --mount "type=bind,src=$OUT/harness/$HOOK,dst=/run/cline-config/hooks/PreToolUse,readonly" \
            --mount "type=bind,src=$T,dst=/task/task.json,readonly" \
            --mount "type=bind,src=$KEY,dst=/secret/realrun.env,readonly" \
            -v "$W":/work -w /work "$IMAGE" \
            python /run/run_one_cline.py --setup "$SETUP" --model "$MODEL" </dev/null >> "$OUT/run.log" 2>&1 || log "  the container exited with $?"
        echo "$IMAGE_ID" > "$W/image-id.txt"
        mkdir -p "$D"; mv "$W" "$D/attempt-$ATTEMPT"; rm -f "$T"
        M="$D/attempt-$ATTEMPT/meta.json"
        if [ -f "$M" ] && ! grep -q '"retry_worthy": true' "$M"; then break; fi
        log "  the model failed (or, in guard, the guard or the adapter), or no meta.json: once more"
    done
done < "$OUT/plan.txt"
log "end"
