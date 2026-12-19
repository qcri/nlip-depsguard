# Evaluation

How well does the dependency guard do its job, what does it cost, and what does it not cover? This folder holds two kinds
of results.

The report's results come from four dated runs with a real model, 630 runs in all.
[`claude_code_experiment/`](claude_code_experiment/README.md) holds the scripts of the two Claude Code runs, with Claude Haiku 5.5
and with Claude Opus 5.5, each with the guard's hook, with no guard and in auto mode.
[`langchain_experiment/`](langchain_experiment/README.md) holds the scripts of the two runs of a LangChain agent, with Claude
Haiku 5.5 and with Claude Opus 5.5, each with the decorator and with no guard. The records and the `analysis.json` of each
run are in `results/claude_code_*/` and `results/langchain_*/`, and
[`../docs/per-task-results.md`](../docs/per-task-results.md) gives the outcome of every run. "Reproducing the paper's results"
in the [repository's README](../README.md#reproducing-the-papers-results) rebuilds the four analyses from the records, with no
network. Two kinds of files keep the folders' earlier names (`real_model_baselines/`, `real_model_langchain/`,
`real_model_run_*`) inside them: the records, which stay as the runs wrote them, and the files that ran the runs (both
`run_all.sh` scripts and the LangChain `tasks.json`), which stay byte for byte as the runs copied them.
Two later runs, which the report does not give, put the guard in front of the Cline CLI 3.0.77: with Claude Haiku 5.5 in 126
runs, 63 of them with the guard, and with Claude Opus 5.5 in 126 runs, 63 of them with the guard.
[`cline_experiment/`](cline_experiment/README.md) holds their scripts, and `results/cline_haiku_2026-12-17/` and
`results/cline_opus_2026-12-18/` hold their records and `analysis.json` files.

Everything else here is replayed from recorded registry answers and can be re-run offline with one command:

```
docker build -t nlip-depsguard . && docker run --rm --network none nlip-depsguard    # all of the below, in a container on Python 3.13 (run from the repository root)
pip install -c constraints.txt -r requirements.txt -r requirements-validate.txt pytest    # or here, with Python 3.10 or newer (requirements-validate.txt adds the two independent validators, see below; pytest runs the tests of --tests)
python evaluation/reproduce.py            # no network, nothing written
python evaluation/reproduce.py --tests    # and then the whole test suite
```

`reproduce.py` replays the recorded registry answers through the guard and its baselines and checks that all 5,648
decisions, the install-command table, the outage runs, the package identifiers and bills of materials, the example NLIP
messages quoted in [`docs/`](../docs/), the simulated time saved by fetching side by side, the look-alike measurements and the summary tables come out exactly as committed. Only the timings may
differ. The committed decisions were written on Python 3.10.12 on Linux aarch64 (`results/meta.json`), and `make docker`
replays and compares them on Python 3.13, in a container with no network.

## What is measured

| Question | Test set | Compared against |
|---|---|---|
| Are invented or mistyped names refused? | `made_up`: 200 names PyPI did not have (100 composed such as `urllib3-proxy`, 100 one-keystroke slips of popular names) | existence check only; PyPI's own advisory field |
| Are known-malicious packages refused, also before PyPI takes them down? | `malicious`: 300 entries of the OpenSSF malware data (200 pinned releases, 100 whole packages); run against the registry as it is, and against a simulated registry that still lists them | same two |
| Are other spellings of real names wrongly called unknown? | `real_name_variants`: 100 (case, `_`, `.`) | n/a |
| How often does an install that should go through raise an alert? | `clean_current`: newest release of the 300 most downloaded projects. `old_pins`: the newest release before 2023 that Python 3.12 can install from a wheel, for the 300 most downloaded projects that have one (ranks 1 to 338; 269 of them are also in `clean_current`). This is what an agent writes when it pins a version it remembers | PyPI's advisory field; root package only (no dependency closure); existence check only |
| Is the dependency closure right? | the 600 cases above | `uv pip compile` (Python 3.12, x86_64 Linux, wheels only) as an independent resolver |
| Does it read install commands the way agents write them? | `install_forms.py`: 394 forms, 312 of them added after the review of our code on 10 November 2026. The set covers pip in many spellings, the other Python installers (uv, uvx, poetry, pipx, pdm, pipenv, rye), installs inside longer shell lines, notebooks and code, other ecosystems (npm, cargo, Go, conda), installs whose packages cannot be read (requirements, lock and project files, URLs, other indexes, packages chosen when the command runs, updates), and commands that are not installs | what a careful reviewer would expect |
| Does it stay safe when the registry cannot be reached? | the 1,100 cases of `made_up`, `malicious`, `clean_current` and `old_pins` with 1, 5, 20 and 100% of registry requests dropped (the same requests on every run) | the same guard with its fail-closed switch off |
| Does every decision come with valid package identifiers and a valid, stable bill of materials? | `sbom_check.py`: the 1,200 requests of the five sets above, each vetted twice | the official CycloneDX JSON schemas (versions 1.6 and 1.7) and the reference Package-URL parser, when installed |
| Does it notice a name that is one slip from a popular one (`reqeusts`)? | `lookalike_eval.py`: the 11,950 PyPI names the pinned malware feed lists (known malicious packages), 5,000 legitimate projects held out of the list of popular names, the committed sets and the name pool (849 names made up by fixed rules, `sets/made_up_pool.json`; 42 were registered on PyPI on 4 Nov 2026). `lookalike_index.py`: the 916,870 other names PyPI has registered (a dated live count) | the same names at other settings: how many names are protected, how short a name may be |
| How long does a decision take? | replay (decision time without network) and a dated live run | n/a |
| What does it save to fetch dependencies side by side? | `walk_speed.py`: the 284 closures with two or more packages, replayed with 50 ms per request on a virtual clock | the same walk through the dependency tree, strictly one request after another |

Names, versions and the seed are fixed ([`sets/`](sets/), seed 20261104). The most-downloaded list is
[hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages) at commit `29c0d4c`. The list ranks projects by their
downloads in one calendar month, October 2026, in the public ClickHouse PyPI dataset. The header of `sets/top_pypi.json`
still says "the last 30 days" and "BigQuery". The file is kept as recorded, and
`build_sets.py` now writes the right words. Advisory data is the pinned snapshot `8fd3fbe55c23`. Registry
answers for every case were recorded once on 4 Nov 2026 and are stored in [`recordings/pypi/`](recordings/pypi/), 1,825 exchanges in 3.4 MB.
They are reduced to the fields the guard reads, plus a few small ones it does not read, such as the upload time of each file.
They hold no author names or emails. Replaying them needs no network.

## Results

Full tables with confidence intervals: [`results/summary.md`](results/summary.md). Headline numbers:

| | Result |
|---|---|
| Invented or mistyped names | 200 of 200 blocked. An existence check does the same here, because the set holds only names PyPI did not have. 5 of the 200 turned out to be names the malware feed lists (removed malicious packages). For 3 of them the guard answers "known malicious package" from the feed, before any registry lookup. For the other 2 it says "not found" and adds that the malware feed lists the name. |
| Known-malicious, registry as it is | 300 of 300 blocked (the existence check misses 4 that PyPI still lists) |
| Known-malicious, before takedown (simulated) | guard 300 of 300 (matched from the local snapshot before any registry lookup: the 100 whole packages by name, the 200 releases by name and version); existence check 0 of 300; PyPI's advisory field 0 of 300 |
| Spelling variants of real names | 0 of 100 wrongly called unknown |
| Newest release of popular projects | 299 allow, 1 warn, 0 block (the warn names an advisory in a dependency) |
| Old pins of popular projects | 207 allow, 17 warn, 76 block: 73 blocks for an advisory on the package itself, 3 for a critical advisory in a dependency |
| Value of checking the dependency closure | root-only checking misses 20 of the 93 alerts on old pins (and 1 of 1 on current releases) |
| Closures against uv | current releases 300 of 300 identical; old pins 243 of 248 identical (52 pins uv cannot resolve without building from source are not compared); all 5 differences are flagged "closure may be incomplete" (warn), none passes silently; the guard is never weaker than the same rules on uv's closure |
| Install-command table | 394 of 394 exact, no install passed unnoticed. "Exact" means the same packages, each with the same pinned version or range, extras and pre-release setting, and the same installs flagged as ones the guard cannot inspect, each with the same kind (remote, which the policy blocks, or local, which it warns about). |
| Registry outage | fail-closed: no decision became weaker at any drop rate, every changed decision says "intel backend unavailable"; known-malicious names stay blocked with no registry at all. With the switch off, 3, 38, 88 and 273 decisions become weaker at 1, 5, 20 and 100% |
| Package identifiers and bills of materials | 1,200 requests, each vetted twice: every package is named by a Package-URL (3,099 identifiers, all accepted by the reference parser and written back unchanged); the CycloneDX document lists exactly the verdict's closure and advisories (1,200 of 1,200); 1,200 of 1,200 valid against the official schemas for version 1.6 and for 1.7; 1,200 of 1,200 byte-identical on the second run. Size: median 1.3 to 1.8 KB per set, 95th percentile up to 11.1 KB, largest 46 KB. 332 closures have two or more packages (2,391 dependency edges in all) |
| Names one slip from a popular one | a warning, never a block. 5.8% of the 11,950 names the malware feed lists are flagged, against 0.5% of 5,000 legitimate projects held out of the list of popular names: 12.1 times as often. Of the 916,870 other registered PyPI names, 1,724 (1 in 532) are flagged. In the name pool, 9 of the 35 registered one-keystroke slips; the 26 it misses are all slips of names shorter than 6 characters. All 5,648 decisions above are unchanged with the rule on |
| Decision time | replayed (no network), for the two sets of popular projects: median 1 to 2 ms cold, 0.005 to 0.04 ms warm, p95 19 to 27 ms. Live, from a datacenter network on 4 Nov 2026 with the guard of that date: median 44 ms for a single-package closure, 0.23 s for 6 to 15 packages, 0.91 s for 16 or more (max 1.7 s); about two registry requests per package, started side by side |
| Fetching side by side (simulated) | The guard's walk through the dependency tree starts the registry requests it is about to need early and side by side, and still decides in its own order. Replayed with 50 ms per request on a virtual clock, the 284 closures with two or more packages take 122.6 s in total instead of 230.7 s (1.88x). Median per closure: 2 to 5 packages 250 ms both ways, 6 to 15 packages 850 ms to 400 ms, 16 or more 2.40 s to 1.15 s. All 284 give the same decision, closure, notes and number of requests both ways |

## What the numbers do not show

Read these before quoting a result.

- **The malicious set comes from the feed the guard uses.** 300 of 300 shows the matching and the decision path work, not
  that the feed is complete. Real-world recall is bounded by how quickly entries reach the feed; nothing here measures
  malware nobody has reported yet. The "before takedown" case is a simulation: a registry that returns clean metadata, no
  dependencies and no advisories for every listed release.
- **Look-alike names get a warning, and the rule sees one kind of squat.** A name PyPI has registered passes an existence
  check, so the guard also asks whether it is one slip from one of the 1,000 most downloaded projects (names of 6 or more
  characters) without being among the 15,000 most downloaded itself, and warns if so (`lookalike_eval.py`, section 8 of
  [`results/summary.md`](results/summary.md)). There is no ground truth for "is this registered name a squat", so the rule is scored against two
  stand-ins. The names the malware feed lists are malicious packages that someone found, under any kind of name (5.8% are flagged; the other 94% are not one slip from
  a protected name: composed names, dependency-confusion names, short names). The feed already blocks the names it lists, so the 5.8% says
  what share of known malicious packages has a name of this kind, not what the rule adds. The legitimate stand-in is the list itself, cut at rank
  10,000, so that ranks 10,001 to 15,000 are strangers to it (0.5% are flagged). Those projects are more popular than a typical small
  project, so the 0.5% need not hold for small projects. The live count over all of PyPI, which holds small projects and
  squats alike, is lower: 1,724 of the 916,870 registered names outside the list are flagged (1 in 532, counted live on 4 Nov). None of
  them is in the feed, because malware is mostly removed from PyPI. How many of the 1,724 are squats nobody has found is not
  known. In the name pool, 9 of the 35 registered one-keystroke slips are flagged and the other 26 are all slips of names
  shorter than 6 characters (`numpy`, `flask`, `click`), which the rule leaves alone on purpose. Going from 6 to 5
  characters adds 33 feed names and 11 legitimate ones. Allowing for the size of each set, a feed name is then only 1.3 times
  as likely to be flagged as a legitimate one, close to the 1 that chance would give, so the extra flags would tell a squat
  from a harmless project hardly better than chance. A composed name that sounds plausible (`requests-client`) is not a slip of
  anything and is not flagged (0 of 7 registered). Vetted live on 4 Nov, the 42 registered look-alikes of the pool: without the
  rule the guard allowed 23, warned on 12 and blocked 7 (6 registered names with no installable release, 1 critical advisory
  in a dependency); with it, 19, 16 and 7. That run used the guard as it was before the review of our code.
  The code just before the review looked at the 8 newest releases of a package for one that installs on Python 3.12, and we
  assume that the run of 4 Nov did the same. The guard now looks at up to 100 (`MAX_TRIED` in `nlip_depsguard/guard.py`), so the 6 names
  might now get another reason or another decision. Whether a registered look-alike is a harmless
  project or a squat cannot be told from a name or from advisories.
- **Invented names are synthetic.** They come from fixed rules (`build_sets.py`), not from a language model, so the shares
  describe the generator, not what a model hallucinates.
- **Advisory data is checked against itself.** The guard and the labels use the same snapshot, so these results do not
  show whether the snapshot's advisories and affected versions are right.
- **A frozen snapshot is a trade-off.** It makes every decision reproducible and lets the guard run offline, and it does not
  know advisories published after 2026-11-04. `python -m nlip_depsguard.snapshot reproduce` rebuilds it from the pinned commits.
- **The resolver is greedy, with a fixed environment** (Python 3.12, Linux x86_64) and no backtracking. It matched uv on 543
  of the 548 closures uv could resolve (300 of 300 newest releases, 243 of 248 old pins). The five that differ are all old
  pins in the Google and protobuf family, where a later requirement (such as `protobuf<5`) forces an earlier choice to
  change; each is flagged incomplete and the decision (warn) is the same as on uv's closure. Releases uploaded as source only, with no dependency metadata, also leave a closure
  incomplete (a warning).
- **The old-pin set requires a wheel that Python 3.12 accepts by `requires-python`, not one that matches the platform
  tags.** For 52 of the 300 there is no wheel for Python 3.12 on Linux x86_64, so uv, told not to
  build anything, cannot resolve them. They are left out of the comparison with uv and vetted by the guard like the others.
- **A bill of materials shows what the resolver found, not what is installed.** Its dependency edges are the requirements the
  resolver followed, so they have the resolver's limits (above), and the verdict marks a closure that may be incomplete. The
  two independent validators (the CycloneDX schemas and the Package-URL parser) run only when `requirements-validate.txt` is
  installed. Without them the structure, content and stability checks still run.
- **Reading shell text is best effort.** The 394-form table was extended and the guard's install-command reader fixed until it was all exact, so it
  is a regression suite for the forms we thought of, not an estimate for forms we did not. A command that the guard takes
  for an install but whose packages it cannot read is flagged, not passed. A command it does not take for an install is not
  seen at all (in Claude Code it runs with no check). The guard reads one command at a time, so an index set by an earlier
  command (an exported `PIP_INDEX_URL`) or written into a configuration file by other means cannot be seen. Text that only
  mentions an install can still be read as one, a false alarm: in `echo "pip install README.md" > notes.txt`, which only
  writes a note, the guard finds an install of a package named `README.md`.
  The 28 commands of the table that are not installs stay silent (`grep -rn "pip install" README.md` among them), but how
  often such false alarms happen in everyday use was not measured.
- **Timings.** Replayed timings leave out the network. Live timings were taken from one datacenter network on one
  afternoon, one decision at a time; a home connection will be slower per request. A first check of a large tree takes
  about a second. A later check of the same release, within the cache's 10 minutes, is answered from the cache: in the live
  run in 0.1 ms or less at the median and 2.3 ms at most. The cache holds at most 2,048 decisions (`CACHE_MAX` in
  `guard.py`), so under heavy use the oldest go sooner. Two other live runs that day were not kept, because the network of the machine they ran on stalled for seconds at random (even a one-package decision took 2 s). That is why what the early requests save is measured on a virtual clock (`walk_speed.py`), where it is exact and counts registry time
  only; the live run's 16-or-more bucket has just 4 cases.

## Files

```
reproduce.py        one command: replay everything and compare with the committed results
run_eval.py         the guard and its baselines over the sets (replay; --check; --record fetches missing registry answers)
analyze.py          decisions -> tables (results/summary.md, summary.json); --check compares with the committed ones
install_forms.py    the 394 install-command forms and their scoring (packages, versions, ranges, extras, pre-releases, flags)
outage.py           the registry-outage test
sbom_check.py       package identifiers and CycloneDX bills of materials for the 1,200 requests (results/sbom.json)
live_latency.py     timing against the live registry (a dated measurement, not reproduced)
walk_speed.py       what it saves to fetch dependencies side by side, on a virtual clock (results/walk_speed.json)
lookalike_eval.py   what the look-alike rule flags among known malicious packages and legitimate projects, at which settings (results/lookalike.json; --check)
lookalike_index.py  how many of all registered PyPI names it flags (dated live count, not reproduced)
lookalikes_live.py  what the guard says about look-alike names that are already registered, without and with the rule (dated, not reproduced)
build_sets.py       builds the sets from pinned public data (needs network); name_pool.py counts registered candidates
oracle_uv.py        the independent resolver (needs uv); its answers are in sets/oracle_uv.json
sets/               test sets, uv answers, name pool
recordings/pypi/    recorded registry answers (one gzip-compressed JSON file per exchange)
results/            cases.jsonl.gz (5,648 decisions), summary.md/json, install_forms.json, outage.json, sbom.json,
                    live_latency.json, lookalike.json, lookalike_index.json, lookalikes_live.json, walk_speed.json, meta.json;
                    claude_code_haiku_2026-11-16/, claude_code_opus_2026-11-22/,
                    langchain_haiku_2026-11-17/, langchain_opus_2026-11-25/: the dated records
                    of the four runs with a real model, each with its analysis.json (reproduce.py does not replay them)
claude_code_experiment/
                    the scripts of the two Claude Code runs with a real model: with the guard's hook, with no guard, in auto mode
langchain_experiment/
                    the scripts of the two LangChain runs: install_package wrapped by guarded_tool, and the same tool without it
../docs/            the interface description, the ECMA-434 proposal, the page on Claude Code, and per-task-results.md (the
                    outcome of every run with a real model, made by ../docs/make_per_task_results.py); ../docs/make_examples.py
                    makes the example NLIP messages in ../docs/examples/ from recorded answers (step 5 of reproduce.py)
```

Baselines in `results/cases.jsonl.gz` (`route` column): `guard` (the guard with its default settings), `pypi_adv` (the same guard on PyPI's own
advisory field), `root_only` (requested package only), `existence` (allow if the release exists), `oracle` (the guard's
rules on uv's closure). The routes that are the guard itself (`guard`, `root_only`, `oracle`) also run the look-alike rule;
`pypi_adv` and `existence` stand for other tools and do not.

To redo a step instead of checking it: `python evaluation/run_eval.py` (rewrites `results/cases.jsonl.gz`, then
`python evaluation/analyze.py`), `python evaluation/install_forms.py`, `python evaluation/outage.py`,
`python evaluation/sbom_check.py`, `python evaluation/walk_speed.py`, `python evaluation/lookalike_eval.py`, `python docs/make_examples.py`. To rebuild the
inputs: `build_sets.py all`, `oracle_uv.py`, `run_eval.py --record` (all need network). The results reported here come from the committed sets and recordings, not from rebuilt ones.
