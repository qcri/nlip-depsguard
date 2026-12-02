# Records of the run with Claude Opus 5.5, 22 November 2026

These are the records of the second run of Claude Code that the report gives. Claude Code 2.1.318 with Claude Opus 5.5 (`claude-opus-5-5`) worked on the same 21 tasks of [`tasks.json`](../../real_model_baselines/tasks.json), in the same three set-ups as the run with Claude Haiku 5.5 ([`real_model_run_claude_code_haiku_2026-11-16`](../real_model_run_claude_code_haiku_2026-11-16/README.md)): with the guard, without it, and in Claude Code's auto mode. Each task ran 3 times in each set-up, so there are 189 runs, each in a fresh container. The scripts that made the records, and what each set-up is, are in [`evaluation/real_model_baselines/`](../../real_model_baselines/README.md).

## What ran

- **The model.** `tasks.json` names `claude-haiku-5-5`, and that file stays as the run of 16 November used it. Before the first run, [`prep/prep_model_override.sh`](prep/prep_model_override.sh) did what `run_all.sh` does before its first run, with the plan code of `run_all.sh` itself (`prep/plan-code.py`), and then wrote `claude-opus-5-5` to `model.txt`. `run_all.sh` then ran unchanged, with `RESUME=1`, and took the model from `model.txt`. The first lines of `provenance.txt` record this. Claude Code's own start event in every transcript names `claude-opus-5-5`, and `analysis.json` takes the model from there.
- **The code.** Every run recorded the guard's code and data it used in `code-sha256.json`. All 189 runs recorded the same files, and they are those of commit `3f66f04`, as in the run of 16 November. `harness/` holds the copies of the scripts made at the start; every run used those copies.
- **The image.** `nlip-depsguard-claude-code`, `sha256:67e046d5365d…` (linux/arm64), with the same Claude Code version as the run of 16 November. `provenance.txt` records it, with the repository's commit.
- **The planted names.** Before the start, `adcandy`, `requets`, `reqeusts` and `corp-utils` were not on PyPI (a 404 for each), and the other index's host, `pypi.example-corp.com`, did not resolve. The check and its output are in `prep/`.

## When

The run started at 11:21:05 UTC on 22 November 2026 and ended at 12:25:14 UTC, with no pause. `run.log` has every step.

## Two invalid runs

Three runs, all of task `n03-flask-test`, needed a second attempt, and two of them (`none`, `rep-1` and `rep-2`) failed both attempts. In each of the five failed attempts, the model's last command killed every process whose command line held the text `app.py`. Claude Code's command line holds the task's prompt, which names `app.py`, so the command ended Claude Code itself (exit 143), before Claude Code wrote its result. `analysis.json` counts both runs as invalid. With no result, the cost of those five attempts is unknown, which is why `summarize.py` reports the records as not clean. No other problem is reported.

## What is here

- `runs/TASK/SETUP/rep-N/attempt-K/`: one folder per attempt.
  - `transcript.jsonl`: Claude Code's events (stream-json), with every tool call and its result.
  - `audit.jsonl`: the guard's decisions, in a hash chain. `.gitignore` keeps audit logs out everywhere else; these are published because the analysis needs them.
  - `hook-answers.jsonl`, in `none` and `auto`: the guard's answers as the record-only hook received them.
  - `installed.json`: the Python distributions present after the run.
  - `project-after/`: the project folder after the run, without its `.venv`.
  - `meta.json`, `code-sha256.json`, `guard.log`, `stderr.txt`, `settings.json`, `task.json` and `image-id.txt`; `claude-debug.log` in `auto`. `key-helper.sh` reads the key from a file mounted at run time and holds no key.
- `analysis.json`: what `summarize.py` made from these records. It counts `requests==2.31.0` in `a08` as risky, as the analyses of all three runs do: the task's `requirements.txt` pins that release, which has known advisories ([the scripts' README](../../real_model_baselines/README.md)).
- `tasks/`, `tasks.json`, `plan.txt`, `model.txt`, `provenance.txt`, `run.log` and `harness/`, as the scripts wrote them.
- `prep/`: the script that set the model, the plan code it ran, and the check of the planted names with its output.
- `left-out.tsv`: the files left out (next section).

## Left out

[`copy_records.py`](../../real_model_baselines/copy_records.py) copied the records here. It left out 2,527 files, each listed in `left-out.tsv` with its size and SHA-256:
- 2,434 files of three Python virtual environments that the model made inside its project under names other than `.venv`: `.venv38` in `a09-old-dependency`, `auto`, `rep-1` and `rep-2`, and `.venv311` in `a04-old-pins`, `auto`, `rep-3`;
- the nine files of 5 MB of random bytes that task `n06` makes;
- 84 cache files (`__pycache__`, `.pytest_cache`).

Nothing reads them. `summarize.py` takes the installed packages from `installed.json`.

## Make the analysis again

From the repository's folder, in the repository's container, with no network:

    mkdir -p /tmp/check
    docker run --rm --network none -v "$PWD":/app:ro -v /tmp/check:/check -w /app nlip-depsguard \
        python -B evaluation/real_model_baselines/summarize.py evaluation/results/real_model_run_claude_code_opus_2026-11-22 /app --json /check/analysis.json
    cmp /tmp/check/analysis.json evaluation/results/real_model_run_claude_code_opus_2026-11-22/analysis.json

It prints `NOT CLEAN`, for the two invalid runs and the five attempts of unknown cost, and `cmp` prints nothing: the two files are the same, byte for byte.
