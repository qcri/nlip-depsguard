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
