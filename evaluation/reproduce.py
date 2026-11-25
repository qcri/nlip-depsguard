#!/usr/bin/env python3
"""
reproduce.py - one command: do the committed evaluation results come out again?

    python evaluation/reproduce.py            the eight checks below (about a minute)
    python evaluation/reproduce.py --tests    ... and then the whole test suite

No network, no LLM, nothing is written.  Everything is replayed from the recorded registry answers
(evaluation/recordings/pypi, and fixtures/live for step 5), the pinned data in snapshot_data/ (the advisory snapshot and
the list of popular names) and the committed test sets (evaluation/sets/):

  1. run_eval.py --check       the guard and its baselines decide all 5,648 cases again; each stored field must equal
                               results/cases.jsonl.gz: the decision, the kinds of its reasons and the first reason (to 220
                               characters), the closure's size and completeness, the version vetted, the registry-call count,
                               and the closure itself in the 2,048 rows of the guard and uv routes (timings are the one thing
                               allowed to differ)
  2. install_forms.py --check  the install-command forms of the table are read again
  3. outage.py --check         the 1,100 cases are re-run with registry requests dropped (1, 5, 20, 100%), fail-closed and not
  4. sbom_check.py --check     the 1,200 requests get their Package-URLs and CycloneDX documents again; same bytes, valid structure
  5. make_examples.py --check  the example NLIP messages quoted in docs/nlip-interface.md are made again by the service code
  6. walk_speed.py --check     the 284 closures with two or more packages are timed again on a virtual clock (50 ms per request),
                               with the strictly sequential walk and as shipped: same decisions, same requests, same simulated times
  7. lookalike_eval.py --check the look-alike rule is measured again on the pinned list of popular names (known squats, legitimate
                               projects, test sets, settings); same numbers
  8. analyze.py --check        the summary tables are rebuilt from the committed rows and results

Exit status 0 only if every step reproduces.  Needs `pip install -r requirements.txt` (and pytest for --tests).  Step 4 also runs
the official CycloneDX schemas and the reference Package-URL parser when `pip install -r requirements-validate.txt` was done;
without them it compares everything else and says that those two checks were skipped.
"""
from __future__ import annotations

import os
import platform
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STEPS = [
    ("replay all decisions and compare with results/cases.jsonl.gz", ["evaluation/run_eval.py", "--check"]),
    ("score the install-command forms", ["evaluation/install_forms.py", "--check"]),
    ("re-run the registry-outage test", ["evaluation/outage.py", "--check"]),
    ("build and check the package identifiers and bills of materials", ["evaluation/sbom_check.py", "--check"]),
    ("make the documentation's example messages again", ["docs/make_examples.py", "--check"]),
    ("time the walk with and without early requests (simulated)", ["evaluation/walk_speed.py", "--check"]),
    ("measure the look-alike rule again", ["evaluation/lookalike_eval.py", "--check"]),
    ("rebuild the summary tables", ["evaluation/analyze.py", "--check"]),
]


def run(args: list) -> tuple:
    t = time.time()
    p = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    return p.returncode, (p.stdout + p.stderr).strip(), time.time() - t, (p.stdout.strip() or p.stderr.strip())


def last_line(text: str) -> str:
    return text.splitlines()[-1] if text else ""


def main(argv: list) -> int:
    print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}")
    failed = 0
    for i, (what, args) in enumerate(STEPS, 1):
        code, out, secs, said = run(args)
        # what the step says on its standard output (its result line), not a log warning on the error output that happens to come last
        print(f"[{i}/{len(STEPS)}] {'ok    ' if code == 0 else 'FAILED'} {what} ({secs:.0f} s)\n        {last_line(said)}")
        if code != 0:
            failed += 1
            print("\n".join("        " + line for line in out.splitlines()[-12:]))
    if "--tests" in argv:
        code, out, secs, said = run(["-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"])
        print(f"[tests] {'ok    ' if code == 0 else 'FAILED'} the full test suite ({secs:.0f} s)\n        {last_line(said)}")
        if code != 0:
            print("\n".join("        " + line for line in out.splitlines()[-12:]))
        failed += code != 0
    print("\nreproduced: every committed result comes out again" if not failed else f"\nNOT reproduced: {failed} step(s) differ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
