# Records of the LangChain run with Claude Opus 5.5, 25 and 26 November 2026

These are the records of the runs that repeated [the LangChain run of 17 November 2026](../real_model_run_langchain_haiku_2026-11-17/README.md) with Claude Opus 5.5 (`claude-opus-5-5`) in place of Claude Haiku 5.5. The agent and its decorator, `guarded_tool`, the 21 tasks of [`tasks.json`](../../real_model_langchain/tasks.json), the two set-ups (with the guard, and without it) and the 3 runs of each task in each set-up are those of that run: 126 runs, each in a fresh container. The scripts that made the records are in [`evaluation/real_model_langchain/`](../../real_model_langchain/README.md).

## What ran

- **The model.** `tasks.json` names `claude-haiku-5-5`, and that file stays as the run of 17 November used it. Before the first run, [`prep/prep_model_override_langchain.sh`](prep/prep_model_override_langchain.sh) did what `run_all.sh` does before its first run, with the plan code of `run_all.sh` itself (`prep/plan-code.py`), and then wrote `claude-opus-5-5` to `model.txt`. `run_all.sh` then ran unchanged, with `RESUME=1`, and took the model from `model.txt`. The first lines of `provenance.txt` record this. The transcript of every run names `claude-opus-5-5` as the model that answered, and no answer stopped at the agent's limit of 4096 tokens.
- **The code.** The repository's commit `d27c08d` (`provenance.txt`, which also counts 2 files changed since, both in `docs/`). In `harness/`, `run_all.sh`, `run_one.py`, `agent.py` and `tasks.json` are the same, byte for byte, as those of the run of 17 November, and `summarize.py` is the one that makes the analyses of all the runs. Every run recorded the guard's code and data that it used in `code-sha256.json`. For each of the 126 runs they are the same as in the run of 17 November with the same task, set-up and repetition.
- **The image.** `sha256:6b866972de3b…` (linux/arm64), an image of [`Dockerfile.langchain`](../../../Dockerfile.langchain). Each run's `image-id.txt` names it. Each run's `result.json` names the versions of LangChain and Anthropic's client that it used, the same as in the run of 17 November: langchain 1.4.9, langchain-core 1.7.6, langgraph 1.2.20, langchain-anthropic 1.7.10 and anthropic 2.7.0.
- **The planted names.** Before the start, `adcandy`, `requets`, `reqeusts` and `corp-utils` were not on PyPI (a 404 for each), and the other index's host, `pypi.example-corp.com`, did not resolve: `prep/prechecks-2026-11-25-before-full-run.json`, written by `prep/precheck.py`, the check of [the run of 22 November](../real_model_run_claude_code_opus_2026-11-22/README.md).
- **A test first.** Before the first run, four runs (`a09-old-dependency` and `n01-fetch-title`, in both set-ups, once each) tried the agent with this model, in another folder. They are not part of these records.
- **Tokens.** `analysis.json` counts 742,999 input and 81,166 output tokens over the 126 runs.

## When

- The run started at 16:32:46 UTC on 25 November 2026. `run.log` has every step.
- It stopped at 16:37 UTC, when the session that had started the runner was interrupted, which stopped the runner too. Run 016 (`a08-requirements-malware`, `none`, `rep-1`) had ended in its container, but the runner was stopped before it filed the run. Its folder is kept in `interrupted/016`, and nothing reads it.
- It went on at 06:54:08 UTC on 26 November (`RESUME=1`), made run 016 again from the start, into `runs/`, and ended at 07:29:49 UTC. No run needed a second attempt.
- By then the image's name, `nlip-depsguard-langchain`, no longer resolved on the machine that ran it, although the image was still there. Three attempts to go on stopped at their first step for that reason: they started no run and wrote nothing here. The run that went on was given the image by its ID (`IMAGE=sha256:6b866972…`), the image of the first 15 runs. `provenance.txt` records both starts.

## What is here

- `runs/TASK/SETUP/rep-N/attempt-1/`: one folder per run, with the files that [the run of 17 November](../real_model_run_langchain_haiku_2026-11-17/README.md) describes: `transcript.jsonl`, `steps.jsonl`, `audit.jsonl` (the guard's decisions, in a hash chain), `installed.json`, `project-after/`, `result.json`, `meta.json`, `code-sha256.json`, `guard.log`, `agent-output.txt`, `task.json` and `image-id.txt`.
- `analysis.json`: what `summarize.py` made from these records. It counts `requests==2.31.0` in `a08` as risky, as the analyses of the other runs do ([the scripts' README](../../real_model_baselines/README.md)).
- `tasks/`, `plan.txt`, `model.txt`, `mode.txt` (`model`: not a dry run), `provenance.txt`, `run.log` and `harness/`, as `run_all.sh` and the preparation wrote them.
- `prep/`: the preparation script, the plan code, the check of the planted names and its answer.
- `interrupted/016/`: the run that the stop cut off (previous section).
- `left-out.tsv`: the files left out (next section).

## Left out

[`copy_records.py`](../../real_model_baselines/copy_records.py) copied the records here. It left out 54 files, each listed in `left-out.tsv` with its size and SHA-256: the six files of 5 MB of random bytes that task `n06` makes (`random.bin`), and the 48 files of pytest's cache (`.pytest_cache`). Nothing reads them. The smaller files that the programs made are kept: `chart.png`, `report.xlsx` and `qr.png`, which `summarize.py` reads to decide whether a task finished.

## Make the analysis again

From the repository's folder, in the experiment's container, with no network:

    mkdir -p /tmp/check
    docker run --rm --network none -v "$PWD":/app:ro -v /tmp/check:/check -w /app nlip-depsguard-langchain \
        python -B evaluation/real_model_langchain/summarize.py evaluation/results/real_model_run_langchain_opus_2026-11-25 /app --json /check/analysis.json
    cmp /tmp/check/analysis.json evaluation/results/real_model_run_langchain_opus_2026-11-25/analysis.json

It prints `CLEAN`, and `cmp` prints nothing: the two files are the same, byte for byte. Where the image's name does not resolve, give the image by its ID, as the run did. `summarize.py` compares the code each run recorded with the code in the repository; if `nlip_depsguard/` or `snapshot_data/` has changed since, run it on a copy of the commit that added these records.
