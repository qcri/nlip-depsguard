#!/usr/bin/env python3
"""Copy the records of run_all.sh into the repository, leaving out what is not text and not read by the analysis.

    python3 -I copy_records.py OUT DEST [--max-binary BYTES]

DEST must not exist.  Left out:
  - caches the programs made: every __pycache__ and .pytest_cache folder;
  - empty folders (OUT/w and OUT/t, after a run that ended);
  - binary files (a NUL byte in their first 8 KiB) larger than --max-binary bytes (default 1000000).  In the run of 16 November 2026
    these are the 5 MB files of random bytes that task n06 makes.  The smaller binary files are kept: chart.png, report.xlsx and
    qr.png, which summarize.py reads to decide whether a task finished, so that it remakes analysis.json from the copy;
  - Python virtual environments (a folder holding pyvenv.cfg) that a model made in its project under another name than .venv,
    which run_one.py already leaves out of project-after.  In the run of 22 November 2026 these are .venv38 and .venv311.
    summarize.py reads installs from installed.json, not from these folders.
Each file left out is listed in DEST/left-out.tsv, with its size and SHA-256.  The copy stops before writing anything if a file holds
an Anthropic API key.
"""
import hashlib
import re
import shutil
import sys
from pathlib import Path

KEY = re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,}")
CACHES = ("__pycache__", ".pytest_cache")


def main() -> int:
    args = sys.argv[1:]
    max_binary = 1_000_000
    if "--max-binary" in args:
        i = args.index("--max-binary")
        max_binary = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out, dest = Path(args[0]).resolve(), Path(args[1]).resolve()
    if dest.exists():
        print(f"{dest} exists", file=sys.stderr)
        return 2
    keep, left = [], []
    venvs = {c.parent for c in out.rglob("pyvenv.cfg")}
    for p in sorted(out.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(out)
        data = p.read_bytes()
        if KEY.search(data):
            print(f"a key is in {rel}: nothing copied", file=sys.stderr)
            return 1
        if any(part in CACHES for part in rel.parts):
            left.append((rel, data, "a cache"))
        elif any(v in p.parents for v in venvs):
            left.append((rel, data, "a virtual environment"))
        elif b"\x00" in data[:8192] and len(data) > max_binary:
            left.append((rel, data, f"binary, over {max_binary} bytes"))
        else:
            keep.append((rel, p))
    for rel, p in keep:
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest / rel)
    rows = ["path\tbytes\tsha256\twhy"] + [f"{rel.as_posix()}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\t{why}"
                                         for rel, data, why in left]
    (dest / "left-out.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"copied {len(keep)} files; left out {len(left)} ({sum(len(d) for _, d, _ in left)} bytes), listed in left-out.tsv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
