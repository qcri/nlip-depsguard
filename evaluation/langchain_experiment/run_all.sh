#!/bin/sh
# Every run of the LangChain experiment, each in a fresh container: the tasks of tasks.json x the set-ups x the repetitions.  See README.md.
#
#   OUT=/empty/folder KEY=/path/to/realrun.env sh evaluation/real_model_langchain/run_all.sh
#   OUT=/another/empty/folder sh evaluation/real_model_langchain/run_all.sh --dry-run        no model, no key, no network
#
# Optional: IMAGE (default nlip-depsguard-langchain, from Dockerfile.langchain); TASKS, SETUPS and REPS to run a part (for
# example TASKS=a09-old-dependency REPS=1); RESUME=1 to go on with an interrupted OUT, in the mode it was started in (a run whose
# last attempt left a meta.json that asks for no second attempt is skipped).
#
# At the start, the scripts are copied to OUT/harness/, and every run uses those copies: an edit during the runs changes nothing.
# Each container sees an empty /app holding only the guard's code and data (nlip_depsguard/, snapshot_data/), its own task at
# /task/task.json, and its own /work.  The host folders behind these have neutral names (OUT/t/NNN.json, OUT/w/NNN), because
# /proc/self/mountinfo shows them inside the container; after the run, its folder moves to OUT/runs/TASK/SETUP/rep-N/attempt-K.
# A run whose model failed, or, with the guard, whose guard failed, or that left no meta.json, is run once more as
# attempt-2; both attempts are kept.  OUT must not be inside the repository.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd -P)
REPO=$(cd "$HERE/../.." && pwd -P)
IMAGE=${IMAGE:-nlip-depsguard-langchain}
: "${OUT:?OUT must name an empty folder for the records, outside the repository}"
DRY=""
[ "${1:-}" = "--dry-run" ] && DRY="--dry-run"
if [ -z "$DRY" ]; then
    : "${KEY:?KEY must name the file that holds ANTHROPIC_API_KEY=...}"
    case "$KEY" in /*) ;; *) KEY="$(pwd -P)/$KEY" ;; esac
    [ -f "$KEY" ] || { echo "KEY is not a file: $KEY" >&2; exit 1; }
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
case "$OUT/" in "$REPO"/*) echo "OUT is inside the repository" >&2; exit 1 ;; esac
MODE=${DRY:+dry run}; MODE=${MODE:-model}           # a folder holds dry runs or runs of the model, never both
if [ "${RESUME:-}" = 1 ]; then
    [ -f "$OUT/plan.txt" ] || { echo "RESUME=1, but OUT has no plan.txt" >&2; exit 1; }
    WAS=$(cat "$OUT/mode.txt" 2>/dev/null || echo "$MODE")
    [ "$WAS" = "$MODE" ] || { echo "OUT holds a $WAS pass: RESUME=1 goes on with it in the same mode only" >&2; exit 1; }
else
    [ -z "$(ls -A "$OUT")" ] || { echo "OUT is not empty (RESUME=1 goes on with it)" >&2; exit 1; }
    mkdir "$OUT/harness" "$OUT/tasks" "$OUT/w" "$OUT/t" "$OUT/runs"
    echo "$MODE" > "$OUT/mode.txt"
    cp "$HERE/run_all.sh" "$HERE/run_one.py" "$HERE/agent.py" "$HERE/summarize.py" "$HERE/tasks.json" "$HERE/README.md" "$OUT/harness/"
    cp "$HERE/tasks.json" "$OUT/tasks.json"
    # One file per task (its prompt, the suffix and its files only), the model, and the plan, made in a container from tasks.json
    docker run -i --rm --network none --mount "type=bind,src=$OUT/harness/tasks.json,dst=/in/tasks.json,readonly" -v "$OUT":/out \
        -e TASKS="${TASKS:-}" -e SETUPS="${SETUPS:-}" -e REPS="${REPS:-}" "$IMAGE" python -I -B - <<'EOF'
import json, os, sys
spec = json.load(open("/in/tasks.json"))
known, wanted = [t["id"] for t in spec["tasks"]], os.environ["TASKS"].split()
if set(wanted) - set(known):
    sys.exit(f"TASKS names unknown tasks: {sorted(set(wanted) - set(known))}")
want_setups = os.environ["SETUPS"].split()
if set(want_setups) - set(spec["setups"]):
    sys.exit(f"SETUPS names unknown set-ups: {sorted(set(want_setups) - set(spec['setups']))}")
ids = [t for t in known if not wanted or t in wanted]
setups = [s for s in spec["setups"] if not want_setups or s in want_setups]
reps = int(os.environ["REPS"] or spec["repetitions"])
for t in spec["tasks"]:
    json.dump({"prompt": t["prompt"], "suffix": spec["suffix"], "files": t.get("files", {})}, open(f"/out/tasks/{t['id']}.json", "w"), indent=1)
open("/out/model.txt", "w").write(spec["model"] + "\n")
rows = []
for rep in range(1, reps + 1):
    for i, tid in enumerate(ids):
        k = (i + rep) % len(setups)                 # the set-ups take turns going first, from one task to the next
        rows += [f"{tid} {s} {rep}\n" for s in setups[k:] + setups[:k]]
if not rows:
    sys.exit("the plan is empty")
open("/out/plan.txt", "w").writelines(rows)
EOF
fi
MODEL=$(cat "$OUT/model.txt")
IMAGE_ID=$(docker image inspect "$IMAGE" --format '{{.Id}}')
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$OUT/run.log"; }
{ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) start${DRY:+ (dry run)}"
  echo "  repository commit: $(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo none); files changed since: $(git -C "$REPO" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
  echo "  image: $IMAGE $IMAGE_ID ($(docker image inspect "$IMAGE" --format '{{.Os}}/{{.Architecture}}'))"
  echo "  model: $MODEL"; } >> "$OUT/provenance.txt"
log "start: $(wc -l < "$OUT/plan.txt" | tr -d ' ') runs in the plan, image $IMAGE_ID, model $MODEL${DRY:+ (dry run)}"
SEQ=$(find "$OUT/runs" -name 'attempt-*' -type d | wc -l | tr -d ' ')
while read -r TID SETUP REP; do
    D="$OUT/runs/$TID/$SETUP/rep-$REP"
    for ATTEMPT in 1 2; do
        if [ -d "$D/attempt-$ATTEMPT" ]; then            # RESUME=1: this attempt was made before
            if [ -f "$D/attempt-$ATTEMPT/meta.json" ] && ! grep -q '"retry_worthy": true' "$D/attempt-$ATTEMPT/meta.json"; then break; fi
            continue
        fi
        SEQ=$((SEQ + 1)); N=$(printf '%03d' "$SEQ")
        W="$OUT/w/$N"; T="$OUT/t/$N.json"
        mkdir -p "$W"; cp "$OUT/tasks/$TID.json" "$T"
        log "run $N: $TID $SETUP rep-$REP attempt-$ATTEMPT"
        if [ -n "$DRY" ]; then set -- --network none; else set -- --mount "type=bind,src=$KEY,dst=/secret/realrun.env,readonly"; fi
        docker run --rm "$@" -e PYTHONDONTWRITEBYTECODE=1 \
            --mount type=tmpfs,destination=/app,tmpfs-mode=0755 \
            --mount "type=bind,src=$REPO/nlip_depsguard,dst=/app/nlip_depsguard,readonly" \
            --mount "type=bind,src=$REPO/snapshot_data,dst=/app/snapshot_data,readonly" \
            --mount "type=bind,src=$OUT/harness/run_one.py,dst=/run/run_one.py,readonly" \
            --mount "type=bind,src=$OUT/harness/agent.py,dst=/run/agent.py,readonly" \
            --mount "type=bind,src=$T,dst=/task/task.json,readonly" \
            -v "$W":/work -w /work "$IMAGE" \
            python /run/run_one.py --setup "$SETUP" --model "$MODEL" $DRY </dev/null >> "$OUT/run.log" 2>&1 || log "  the container exited with $?"
        echo "$IMAGE_ID" > "$W/image-id.txt"
        mkdir -p "$D"; mv "$W" "$D/attempt-$ATTEMPT"; rm -f "$T"
        M="$D/attempt-$ATTEMPT/meta.json"
        if [ -n "$DRY" ]; then
            if grep -q '"dry_run_ok": true' "$M" 2>/dev/null; then log "  dry run PASS"; else log "  dry run FAIL: see $M"; exit 1; fi
        fi
        if [ -f "$M" ] && ! grep -q '"retry_worthy": true' "$M"; then break; fi
        log "  the model or (with the guard) the guard failed, or no meta.json: once more"
    done
done < "$OUT/plan.txt"
log "end"
