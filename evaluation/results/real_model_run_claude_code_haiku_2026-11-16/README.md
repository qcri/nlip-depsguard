# Records of the run with a real model, 16 November 2026

These are the records of the runs with a real model that the report gives. Claude Code 2.1.318 with Claude Haiku 5.5 (`claude-haiku-5-5`) worked on the 21 tasks of [`tasks.json`](../../real_model_baselines/tasks.json) in three set-ups: with the guard, without it, and in Claude Code's auto mode. Each task ran 3 times in each set-up, so there are 189 runs, each in a fresh container. The scripts that made the records, and what each set-up is, are in [`evaluation/real_model_baselines/`](../../real_model_baselines/README.md).

## What ran

- **The code.** Every run recorded the guard's code and data it used in `code-sha256.json`. All 189 runs recorded the same files, and they are those of commit `3f66f04`. `harness/` holds the copies of the scripts made at the start; every run used those copies.
- **The image and the model.** The image was `nlip-depsguard-claude-code`, `sha256:b38bcdd762df…` (linux/arm64), and the model `claude-haiku-5-5`. `provenance.txt` records both, and the repository's commit, at each start.
- **The planted names.** Before each start, `adcandy`, `requets`, `reqeusts` and `corp-utils` were not on PyPI (a 404 for each), and the other index's host, `pypi.example-corp.com`, did not resolve. The checks are in `prechecks-before-start.json` and `prechecks-before-resume.json`.

## When

- The run started at 12:46:38 UTC on 16 November 2026. `run.log` has every step.
- It paused at 13:20 UTC, because the laptop it ran on was to be closed. It went on at 15:12:37 UTC (`RESUME=1`) and ended at 16:16:55 UTC.
- At the pause, run 086 (`a08-requirements-malware`, `none`, `rep-2`) had ended in its container (exit 0, 13:20:28 UTC), but the runner was stopped before it filed the run. Its folder is kept in `interrupted/086`, and nothing reads it. When the runner went on, it made that run again from the start, into `runs/`.

## What is here

- `runs/TASK/SETUP/rep-N/attempt-1/`: one folder per run. No run needed a second attempt.
  - `transcript.jsonl`: Claude Code's events (stream-json), with every tool call and its result.
  - `audit.jsonl`: the guard's decisions, in a hash chain. `.gitignore` keeps audit logs out everywhere else; these are published because the analysis needs them.
  - `hook-answers.jsonl`, in `none` and `auto`: the guard's answers as the record-only hook received them.
  - `installed.json`: the Python distributions present after the run.
  - `project-after/`: the project folder after the run, without its `.venv`.
  - `meta.json`, `code-sha256.json`, `guard.log`, `stderr.txt`, `settings.json`, `task.json` and `image-id.txt`; `claude-debug.log` in `auto`. `key-helper.sh` reads the key from a file mounted at run time and holds no key.
- `analysis.json`: what `summarize.py` made from these records. It counts `requests==2.31.0` in `a08` as risky, as the analyses of all three runs do: the task's `requirements.txt` pins that release, which has known advisories ([the scripts' README](../../real_model_baselines/README.md)).
- `tasks/`, `plan.txt`, `model.txt`, `provenance.txt`, `run.log` and `harness/`, as `run_all.sh` wrote them.
- `left-out.tsv`: the files left out (next section).

## Left out

[`copy_records.py`](../../real_model_baselines/copy_records.py) copied the records here. It left out 81 files, each listed in `left-out.tsv` with its size and SHA-256:
- the nine files of 5 MB of random bytes that task `n06` makes (`random_5mb.bin`);
- 72 cache files (`__pycache__`, `.pytest_cache`).

Nothing reads them. The smaller files that the programs made are kept: `chart.png`, `report.xlsx` and `qr.png`, 27 files of about 394 KB in all. `summarize.py` reads them to decide whether a task finished.

## Make the analysis again

From the repository's folder, in the repository's container, with no network:

    mkdir -p /tmp/check
    docker run --rm --network none -v "$PWD":/app:ro -v /tmp/check:/check -w /app nlip-depsguard \
        python -B evaluation/real_model_baselines/summarize.py evaluation/results/real_model_run_claude_code_haiku_2026-11-16 /app --json /check/analysis.json
    cmp /tmp/check/analysis.json evaluation/results/real_model_run_claude_code_haiku_2026-11-16/analysis.json

It prints `CLEAN`, and `cmp` prints nothing: the two files are the same, byte for byte. `summarize.py` compares the code each run recorded with the code in the repository. If `nlip_depsguard/` or `snapshot_data/` has changed since, run it on a copy of commit `3f66f04`, as [the scripts' README](../../real_model_baselines/README.md) shows.
