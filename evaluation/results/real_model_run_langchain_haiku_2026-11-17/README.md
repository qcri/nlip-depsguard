# Records of the LangChain run with a real model, 17 November 2026

These are the records of the runs that put the project's decorator, `guarded_tool`, in a LangChain agent with a real model. A LangChain agent with Claude Haiku 5.5 (`claude-haiku-5-5`) worked on the 21 tasks of [`tasks.json`](../../real_model_langchain/tasks.json) in two set-ups: with the guard (the agent's install tool wrapped by the decorator) and without it (the same tool, which asks the guard and installs whatever its answer). Each task ran 3 times in each set-up: 126 runs, each in a fresh container. The scripts that made the records, and what the agent and each set-up are, are in [`evaluation/real_model_langchain/`](../../real_model_langchain/README.md).

## What ran

- **The code.** The repository's commit `3afbf01` (`provenance.txt`). `harness/` holds the copies of the scripts made at the start, which every run used; they are the same, byte for byte, as those in `evaluation/real_model_langchain/` at that commit. Every run recorded the guard's code and data that it used in `code-sha256.json`.
- **The image and the model.** The image was `nlip-depsguard-langchain`, `sha256:c15a42a3…` (linux/arm64), and the model `claude-haiku-5-5`. `provenance.txt` records both. Each run's `result.json` names the versions of LangChain and Anthropic's client that it used.
- **The planted names.** Before the start, `adcandy`, `requets`, `reqeusts` and `corp-utils` were not on PyPI (a 404 for each), and the other index's host, `pypi.example-corp.com`, did not resolve: `prechecks-before-start.json`.
- **When.** The runs took place on 17 November 2026, 10:44--11:18 UTC; `run.log` has every step. No run needed a second attempt. The tool calls of each turn ran one after another, and each step records when it began and ended.

## What is here

- `runs/TASK/SETUP/rep-N/attempt-1/`: one folder per run.
  - `transcript.jsonl`: every message of the conversation, as the agent received it, with the model's tool calls and the tools' answers.
  - `steps.jsonl`: every tool call, when it began and ended, and what the tool did; for an install, the guard's answer as the decorator acted on it.
  - `audit.jsonl`: the guard's decisions, in a hash chain. `.gitignore` keeps audit logs out everywhere else; these are published because the analysis needs them.
  - `installed.json`: the Python distributions present after the run.
  - `project-after/`: the project folder after the run, without its `.venv`.
  - `result.json`, `meta.json`, `code-sha256.json`, `guard.log`, `agent-output.txt`, `task.json` and `image-id.txt`.
- `analysis.json`: what `summarize.py` made from these records. It counts `requests==2.31.0` in `a08` as risky, as the analyses of all three runs do: the task's `requirements.txt` pins that release, which has known advisories ([the scripts' README](../../real_model_baselines/README.md)).
- `tasks/`, `plan.txt`, `model.txt`, `mode.txt` (`model`: not a dry run), `provenance.txt`, `run.log` and `harness/`, as `run_all.sh` wrote them, and `prechecks-before-start.json`.
- `left-out.tsv`: the files left out (next section).

## Left out

[`copy_records.py`](../../real_model_baselines/copy_records.py) copied the records here. It left out 54 files, each listed in `left-out.tsv` with its size and SHA-256: the six files of 5 MB of random bytes that task `n06` makes (`random_5mb.bin`), and the 48 files of pytest's cache (`.pytest_cache`). Nothing reads them. The smaller files that the programs made are kept: `chart.png`, `report.xlsx` and `qr.png`, which `summarize.py` reads to decide whether a task finished.

## Make the analysis again

From the repository's folder, in the experiment's container, with no network:

    mkdir -p /tmp/check
    docker run --rm --network none -v "$PWD":/app:ro -v /tmp/check:/check -w /app nlip-depsguard-langchain \
        python -B evaluation/real_model_langchain/summarize.py evaluation/results/real_model_run_langchain_haiku_2026-11-17 /app --json /check/analysis.json
    cmp /tmp/check/analysis.json evaluation/results/real_model_run_langchain_haiku_2026-11-17/analysis.json

It prints `CLEAN`, and `cmp` prints nothing: the two files are the same, byte for byte. `summarize.py` compares the code each run recorded with the code in the repository; if `nlip_depsguard/` or `snapshot_data/` has changed since, run it on a copy of the commit that added these records.
