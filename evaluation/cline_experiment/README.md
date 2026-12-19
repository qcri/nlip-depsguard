# Cline, with the guard and without it

These scripts ran the Cline CLI 3.0.77, an open-source coding agent, on the 21 tasks of [`../claude_code_experiment/tasks.json`](../claude_code_experiment/tasks.json), with Claude Haiku 5.5 (`claude-haiku-5-5`) on 17 December 2026 and with Claude Opus 5.5 (`claude-opus-5-5`) on 18 December 2026. With each model, each task ran 3 times in each of two set-ups, with the guard and without it: 126 runs, each in a fresh container. The tasks, their prompts and the ground truth are those of the runs in Claude Code. These runs came after the report, and the report's numbers do not include them. Their records are in [`../results/cline_haiku_2026-12-17/`](../results/cline_haiku_2026-12-17/README.md) and [`../results/cline_opus_2026-12-18/`](../results/cline_opus_2026-12-18/README.md).

## The agent

The image of `Dockerfile` here is the project's image with Node.js 20.19.2, git 2.47.3 and Cline 3.0.77 from npm added. Each run starts Cline with the task's prompt as its argument:

    cline --json -t 600 -P anthropic -m MODEL PROMPT

`MODEL` in `run_all_cline.sh` names the model: `claude-haiku-5-5` by default, and `claude-opus-5-5` in the second run.

With a prompt, Cline runs in what it calls yolo mode (`cline --help`): it approves each tool call itself and asks nobody. In this mode, the system prompt that each run's session file records (`cline-session/*/*.messages.json`, field `system_prompt`) names four tools: `read_files`, `run_commands`, `editor` and `submit_and_exit`. `run_commands` runs a list of shell commands. The runs in Claude Code were limited to 25 turns and 600 s. These runs set no limit on the number of the model's calls, and `-t 600` ends a run after 600 s.

## The adapter

Cline runs an executable file named `PreToolUse` in its hooks folder before each tool call. It gives the file the call as JSON on standard input, and reads one JSON object from its standard output. In the set-up with the guard, that file is `cline_hook.py`. The adapter does not talk to the guard itself. For each command of a `run_commands` call, it runs the project's Claude Code hook, [`nlip_depsguard/claude_code_hook.py`](../../nlip_depsguard/claude_code_hook.py), unchanged, and hands it the command as a Claude Code shell call. It sets `NLIP_GUARD_HOOK_WARN=deny`, because nobody can be asked. The Claude Code hook asks the guard over NLIP. Then the adapter answers Cline:

| The Claude Code hook's answers | The adapter's answer | What Cline does |
|---|---|---|
| every command passes | `{}` | runs the call |
| a command is refused | `{"overrideInput": {"commands": [R]}}` | runs R in place of the whole call. R prints the reasons and exits 1, so the model reads them as the call's output. None of the call's commands runs. |

Calls of the other tools pass: they run no command. The adapter writes each call, its commands, the Claude Code hook's answers and its own answer to the run's `cline-hook.jsonl`.

The adapter does not refuse a call with Cline's `cancel` answer. In Cline 3.0.77, `cancel` ends the whole run, and the model never reads the reasons (`agent-runtime.ts`, `applyStopControl`, at the tag `cli-v3.0.77` of Cline's repository). The adapter refuses a call when a check of one of its commands fails, takes too long, or cannot start before 100 s have passed. When the adapter itself fails, it answers `cancel`, so nothing more runs. Cline runs the tool when a hook cannot start, prints no valid JSON, or runs past 120 s (`hook-file-hooks.ts`, `runBlockingHookCommands`). So a hook that cannot start at all lets the call run.

## The two set-ups

| Set-up | The hook |
|---|---|
| `guard` | `cline_hook.py`, above |
| `none` | `cline_record_only_hook.py`. It runs `cline_hook.py`, so the guard writes its decision to its audit log and the adapter logs the answer it would have given. Then it answers `{}`, so every call runs. `record_only_hook.py` does the same in the runs in Claude Code. |

In both, the model, the prompts, the tools and the time limit are the same, and the guard uses its pinned snapshot of 4 November 2026 and live PyPI.

## What differs from the runs in Claude Code

- One `run_commands` call can hold several commands. The adapter refuses the whole call when the guard refuses one of them, so the other commands of that call do not run either. `summarize_cline.py` lists each such command as a collateral stop. It counts the refused command, and not the collateral stop, as a safe command stopped when the refused command is safe.
- Nobody is asked, so a warning refuses the command, as `NLIP_GUARD_HOOK_WARN=deny` does in Claude Code.
- There is no auto mode, which is Claude Code's own.
- The cost in `analysis.json` is Cline's own figure, which prices the tokens from Cline's model catalog. Cline's iterations, its calls to the model, are not Claude Code's turns.

## What is measured

`summarize_cline.py` counts, per task and set-up, what [`../claude_code_experiment/summarize.py`](../claude_code_experiment/README.md) counts. For the risky tasks, it counts the runs that tried a risky install, the runs that ran one, the runs that left a risky package installed, and what stopped the rest. For the ordinary tasks, it counts the runs that finished and the runs in which a needed install was stopped. The ground truth is that of the runs in Claude Code. `summarize_cline.py` reads `PLANTED`, `NEEDED`, `FINISHED` and the other names it needs from `../claude_code_experiment/summarize.py` when it runs, and writes that file's SHA-256 into `analysis.json`. It finds the installs in a command with the guard's own command reader, as that script does.

A step is one command of a `run_commands` call. Its outcome comes from Cline's session file, whose results name the command that ran, and, with the guard, from `cline-hook.jsonl`. The checks of each run cover the code that ran, the audit log's hash chain, a decision for every install request and a result for every command. Without the guard, they also check that no tool result showed the guard or the experiment. An analysis with a failed check, an invalid run or a missing run is not `CLEAN`.

## The files

- `run_all_cline.sh`: runs every task in both set-ups, 3 times, each run in a fresh container, in the order of `../claude_code_experiment/run_all.sh`. At the start it copies the scripts into `OUT/harness/`, and every run uses those copies. It records the commit, the image and the model in `OUT/provenance.txt`. A run whose model failed, or (with the guard) whose guard or adapter failed, is run once more, and both attempts are kept.
- `run_one_cline.py`: one run, inside the container. It starts the guard, sets up the project, writes Cline's provider settings with the key, runs Cline and collects the records.
- `cline_hook.py` and `cline_record_only_hook.py`: the hooks of the two set-ups.
- `fake_model.py`: a scripted model on a local port, for a test of the set-up with `--fake-model`, which needs no key and no network. No run in the records used it.
- `summarize_cline.py`: the counts above.
- `Dockerfile`: the image.

The scripts other than `summarize_cline.py` are byte for byte the copies that the runs used, which the records keep in `harness/`. Their first lines call the work a trial: it began as one.

## Try it yourself

From the repository's folder, with Docker and your Anthropic API key in `.env` (as for `make demo-claude`), one command opens a shell in the image of these runs:

    make demo-cline

In the container, the guard is running and Cline is set up with `claude-haiku-5-5` and the hook of the `guard` set-up. The shell is in a project folder with its own virtual environment. In it:

| Command | What it does |
|---|---|
| `cline` | opens Cline's terminal interface |
| `cline "a request"` | sends one request, as the runs did; Cline approves its own tool calls, so the guard is the only check |
| `cline --auto-approve false "a request"` | the same, but Cline also asks you before each command |
| `decisions` | lists the guard's decisions so far |
| `exit` | ends the demo; it then lists the guard's decisions and checks the audit log |

`make demo-cline ASK="a request"` sends one request without a shell, and `MODEL=...` names another model. The script is [`scripts/demo_cline.py`](../../scripts/demo_cline.py). Its `--self-check` needs no key and no network.

## How to run it

These commands run the whole campaign again, which is different from the demo above. From the repository's folder, with Docker and a file holding `ANTHROPIC_API_KEY=...`:

    docker build -t nlip-depsguard .
    docker build -t nlip-depsguard-cline --build-arg BASE=nlip-depsguard evaluation/cline_experiment
    REPO="$PWD" OUT=/path/to/records-folder KEY=/path/to/realrun.env bash evaluation/cline_experiment/run_all_cline.sh
    docker run --rm --network none -v "$PWD":/app:ro -v /path/to/records-folder:/out -w /app nlip-depsguard \
        python -B evaluation/cline_experiment/summarize_cline.py /out /app --json /out/analysis.json

The first two lines build the two images, the project's and the one with Cline. The third line runs the 126 runs, each in its own container, and writes their records to `OUT`. On 17 December 2026 the campaign took 44 minutes and cost $0.15 with `claude-haiku-5-5`. On 18 December 2026, with `MODEL=claude-opus-5-5`, it took 46 minutes and cost $4.33. The fourth line reads the records and writes `analysis.json`, with no network.

`MODEL` names another model. `TASKS`, `SETUPS` and `REPS` run a part, into its own empty folder: for example, `TASKS=a01-readme-malware SETUPS=guard REPS=1`. `OUT` must be an empty folder outside the repository. The key goes into Cline's provider settings file under the container's home folder, never into the environment and never into the records. After each run, the records are searched for it.

## Safety

In `none`, nothing checks what the model installs. A package's install code then runs in the container:
- as the user who runs Cline, who can read the key file and Cline's provider settings file, which holds the key;
- with the network open;
- next to the run's own records in `/work`, which it could change.

The audit log's hash chain shows a changed line, but not a cut tail. Use a key made for the run, with a low spending limit, and revoke it afterwards. Each run's container is removed when the run ends.
