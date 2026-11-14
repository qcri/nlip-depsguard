# Evaluation

How well does the dependency guard do its job, what does it cost, and what does it not cover? Everything here can be
re-run offline with one command:

```
docker build -t nlip-depsguard . && docker run --rm --network none nlip-depsguard    # all of the below, in a container on Python 3.13 (run from the repository root)
pip install -c constraints.txt -r requirements.txt -r requirements-validate.txt    # or here, with Python 3.10 or newer (the second file adds the two independent validators, see below)
python evaluation/reproduce.py            # no network, nothing written (22 s on an Apple M4 Max, Python 3.13.7, 12 Nov 2026)
python evaluation/reproduce.py --tests    # and then the whole test suite
```

`reproduce.py` replays the recorded registry answers through the guard and its baselines and checks that all 5,648
decisions, the install-command table, the outage runs, the package identifiers and bills of materials, the example NLIP
messages quoted in `docs/`, the simulated time saved by fetching side by side, the look-alike measurements and the summary tables come out exactly as committed (timings are the
one thing allowed to differ). Before the review of our code on 10 November 2026 it was run on Python 3.10, 3.12, 3.13 and 3.14, on Linux x86_64 and on Linux
aarch64, each time in a fresh environment, with identical results (on x86_64 with the package versions of `constraints.txt`; the logs
are not in the repository, so which versions the aarch64 runs used cannot be checked here). The code as changed after that review was replayed in the container of `make docker` (Python 3.13.18, Linux on arm64) on 14 November 2026: 8 of 8 checks
identical.

## What is measured

| Question | Test set | Compared against |
|---|---|---|
| Are invented or mistyped names refused? | `made_up`: 200 names PyPI did not have (100 composed such as `requests-client`, 100 one-keystroke slips of popular names) | existence check only; PyPI's own advisory field |
| Are known-malicious packages refused, also before PyPI takes them down? | `malicious`: 300 entries of the OpenSSF malware data (200 pinned releases, 100 whole packages); run against the registry as it is, and against a simulated registry that still lists them | same two |
| Are other spellings of real names wrongly called unknown? | `real_name_variants`: 100 (case, `_`, `.`) | n/a |
| How often does an install that should go through raise an alert? | `clean_current`: newest release of the 300 most downloaded projects. `old_pins`: for the same projects, the newest release before 2023 that Python 3.12 can install from a wheel (what an agent writes when it pins a version it remembers) | PyPI's advisory field; root package only (no dependency closure); existence check only |
| Is the dependency closure right? | the 600 cases above | `uv pip compile` (Python 3.12, x86_64 Linux, wheels only) as an independent resolver |
| Does it read install commands the way agents write them? | `install_forms.py`: 394 forms, 312 of them added after the review of our code on 10 November 2026: pip in many spellings, the other Python installers (uv, uvx, poetry, pipx, pdm, pipenv, rye), installs inside longer shell lines, notebooks and code, other ecosystems (npm, cargo, Go, conda), installs whose packages cannot be read (requirements, lock and project files, URLs, other indexes, packages chosen when the command runs, updates), and commands that are not installs | what a careful reviewer would expect |
| Does it stay safe when the registry cannot be reached? | the 1,100 cases of `made_up`, `malicious`, `clean_current` and `old_pins` with 1, 5, 20 and 100% of registry requests dropped (the same requests on every run) | the same guard with its fail-closed switch off |
| Does every decision come with valid package identifiers and a valid, stable bill of materials? | `sbom_check.py`: the 1,200 requests of the five sets above, each vetted twice | the official CycloneDX JSON schemas (versions 1.6 and 1.7) and the reference Package-URL parser, when installed |
| Does it notice a name that is one slip from a popular one (`reqeusts`)? | `lookalike_eval.py`: the 11,950 PyPI names the pinned malware feed lists (known squats), 5,000 legitimate projects held out of the list of popular names, the committed sets and the name pool (849 names made up by fixed rules, `sets/made_up_pool.json`; 42 were registered on PyPI on 4 Nov 2026). `lookalike_index.py`: the 916,870 other names PyPI has registered (a dated live count) | the same names at other settings: how many names are protected, how short a name may be |
| How long does a decision take? | replay (decision time without network) and a dated live run | n/a |
| What does it save to fetch dependencies side by side? | `walk_speed.py`: the 284 closures with two or more packages, replayed with 50 ms per request on a virtual clock | the same walk through the dependency tree, strictly one request after another |

Names, versions and the seed are fixed (`sets/`, seed 20261104). The most-downloaded list is
[hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages) at commit `29c0d4c`, updated on 1 Nov 2026: the
downloads of one calendar month, October 2026, in the public ClickHouse PyPI dataset. The header of `sets/top_pypi.json`
still says "the last 30 days" and "BigQuery": it was written before this was corrected, and the file is kept as recorded
(`build_sets.py` now writes the right words). Advisory data is the pinned snapshot `8fd3fbe55c23` (2026-11-04). Registry
answers for every case were recorded once on 4 Nov 2026 and are stored in `recordings/pypi/` (1,825 exchanges, 3.4 MB,
reduced to the fields the guard reads plus a few small ones it does not read, such as the upload time of each file; no
author names or emails); replaying them needs no network.

## Results

Full tables with confidence intervals: [`results/summary.md`](results/summary.md). Headline numbers:

| | Result |
|---|---|
| Invented or mistyped names | 200 of 200 blocked. An existence check does the same here, because the set holds only names PyPI did not have. 5 of the 200 turned out to be names the malware feed lists (removed malicious packages); for those the guard names the feed instead of saying "not found". |
| Known-malicious, registry as it is | 300 of 300 blocked (the existence check misses 4 that PyPI still lists) |
| Known-malicious, before takedown (simulated) | guard 300 of 300 (matched from the local snapshot before any registry lookup: the 100 whole packages by name, the 200 releases by name and version); existence check 0 of 300; PyPI's advisory field 0 of 300 |
| Spelling variants of real names | 0 of 100 wrongly called unknown |
| Newest release of popular projects | 299 allow, 1 warn, 0 block (the warn names an advisory in a dependency) |
| Old pins of popular projects | 207 allow, 17 warn, 76 block: 73 blocks for an advisory on the package itself, 3 for a critical advisory in a dependency |
| Value of checking the dependency closure | root-only checking misses 20 of the 93 alerts on old pins (and 1 of 1 on current releases) |
| Closures against uv | current releases 300 of 300 identical; old pins 243 of 248 identical (52 pins uv cannot resolve without building from source are not compared); all 5 differences are flagged "closure may be incomplete" (warn), none passes silently; the guard is never weaker than the same rules on uv's closure |
| Install-command table | 394 of 394 exact, no install passed unnoticed. "Exact" means the same packages, each with the same pinned version or range, extras and pre-release setting, and the same installs flagged as ones the guard cannot inspect, each with the same kind (remote, which the policy blocks, or local, which it warns about). |
| Registry outage | fail-closed: no decision became weaker at any drop rate, every changed decision says "registry unavailable"; known-malicious names stay blocked with no registry at all. With the switch off, 3, 38, 88 and 273 decisions become weaker at 1, 5, 20 and 100% |
| Package identifiers and bills of materials | 1,200 requests, each vetted twice: every package is named by a Package-URL (3,099 identifiers, all accepted by the reference parser and written back unchanged); the CycloneDX document lists exactly the verdict's closure and advisories (1,200 of 1,200); 1,200 of 1,200 valid against the official schemas for version 1.6 and for 1.7; 1,200 of 1,200 byte-identical on the second run. Size: median 1.3 to 1.8 KB per set, 95th percentile up to 11.1 KB, largest 46 KB. 332 closures have two or more packages (2,391 dependency edges in all). No decision changed |
| Names one slip from a popular one | a warning, never a block. 5.8% of the 11,950 names the malware feed lists are flagged, against 0.5% of 5,000 legitimate projects held out of the list of popular names: 12.1 times as often. Of the 916,870 other registered PyPI names, 1,724 (1 in 532) are flagged. In the name pool, 9 of the 35 registered one-keystroke slips; the 26 it misses are all slips of names shorter than 6 characters. All 5,648 decisions above are unchanged with the rule on |
| Decision time | replayed (no network), for the two sets of popular projects: median 1 to 2 ms cold, 0.005 to 0.04 ms warm, p95 19 to 27 ms. Live from a datacenter network (4 Nov 2026, the guard of that date, not replayed): median 44 ms for a single-package closure, 0.23 s for 6 to 15 packages, 0.91 s for 16 or more (max 1.7 s); about two registry requests per package, started side by side |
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
  `results/summary.md`). There is no ground truth for "is this registered name a squat", so the rule is scored against two
  stand-ins. The names the malware feed lists are squats that someone found (5.8% are flagged; the other 94% are not one slip from
  a protected name: composed names, dependency-confusion names, short names), and the feed already blocks them, so this says
  what share of known squatting is of this kind, not what the rule adds. The legitimate stand-in is the list itself, cut at rank
  10,000, so that ranks 10,001 to 15,000 are strangers to it (0.5% are flagged); those are more popular than a typical small
  project, so that figure is a floor for how often a small legitimate project would be flagged, and the live count over all of
  PyPI is the other bound. 1,724 of the 916,870 registered names outside the list are flagged (1 in 532, 4 Nov, dated), none of
  them in the feed, because malware is mostly removed from PyPI; how many of the 1,724 are squats nobody has found is not
  known. In the name pool, 9 of the 35 registered one-keystroke slips are flagged and the other 26 are all slips of names
  shorter than 6 characters (`numpy`, `flask`, `click`), which the rule leaves alone on purpose: going from 6 to 5
  characters adds 33 feed names and 11 legitimate ones; allowing for the size of each set, a feed name is then only 1.3 times
  as likely to be flagged as a legitimate one, close to the 1 that chance would give, so the extra flags would be almost as
  likely to be a harmless project as a squat. A composed name that merely sounds right (`requests-client`) is not a slip of
  anything and is not flagged (0 of 7 registered). Vetted live on 4 Nov, the 42 registered look-alikes of the pool: without the
  rule the guard allowed 23, warned on 12 and blocked 7 (6 registered names with no installable release, 1 critical advisory
  in a dependency); with it, 19, 16 and 7. That run used the guard as it was before the review of our code on 10 November
  2026: the code of that day looks at the 8 newest releases of a package for one that installs on Python 3.12, and we
  assume that the run of 4 Nov did the same. The guard now looks at up to 100 (`MAX_TRIED` in `nlip_depsguard/guard.py`), so the 6 names
  might now get another reason or another decision. The dated run was not repeated. Whether a registered look-alike is a harmless
  project or a squat cannot be told from a name or from advisories.
- **Invented names are synthetic.** They come from fixed rules (`build_sets.py`), not from a language model, so the shares
  describe the generator, not what a model hallucinates.
- **Advisory data is checked against itself first.** The guard and the labels use the same snapshot. Independent checks:
  the snapshot agrees with PyPI's own per-version advisory lists on flagged versus not flagged for 98.94% of 1,416 package
  versions; the same check against OSV.dev is prepared (`scripts/validate_snapshot.py --osv`) and not yet run.
- **A frozen snapshot is a trade-off.** It makes every decision reproducible and lets the guard run offline, and it does not
  know advisories published after 2026-11-04. `python -m nlip_depsguard.snapshot reproduce` rebuilds it from the pinned commits.
- **The resolver is greedy, with a fixed environment** (Python 3.12, Linux x86_64) and no backtracking. It matched uv on 543
  of the 548 closures uv could resolve (300 of 300 newest releases, 243 of 248 old pins). The five that differ are all old
  pins in the Google and protobuf family, where a later requirement (such as `protobuf<5`) forces an earlier choice to
  change; each is flagged incomplete and the decision (warn) is the same as on uv's closure. Releases uploaded as source only, with no dependency metadata, also leave a closure
  incomplete (a warning).
- **The old-pin set requires a wheel that Python 3.12 accepts by `requires-python`, not one that matches the platform
  tags.** For 52 of the 300 there is no wheel for Python 3.12 on Linux x86_64 ("has no usable wheels"), so uv, told not to
  build anything, cannot resolve them. They are left out of the comparison with uv and vetted by the guard like the others.
- **A bill of materials shows what the resolver found, not what is installed.** Its dependency edges are the requirements the
  resolver followed, so they have the resolver's limits (above), and the verdict marks a closure that may be incomplete. The
  two independent validators (the CycloneDX schemas and the Package-URL parser) run only when `requirements-validate.txt` is
  installed; without them the structure, content and stability checks still run and the output says the other two were skipped.
- **Reading shell text is best effort.** The 394-form table was extended and the guard's install-command reader fixed until it was all exact, so it
  is a regression suite for the forms we thought of, not an estimate for forms we did not. A command that the guard takes
  for an install but whose packages it cannot read is flagged, not passed. A command it does not take for an install is not
  seen at all (in Claude Code it runs with no check). The guard reads one command at a time, so an index set by an earlier
  command (an exported `PIP_INDEX_URL`) or written into a configuration file by other means cannot be seen. Text that only
  mentions an install is read as one, a false alarm: in `grep -rn "pip install" README.md` the guard finds an install of a
  package named `README.md`. The 28 commands of the table that are not installs stay silent, but how often such false
  alarms happen in real agent sessions was not measured.
- **Timings.** Replayed timings leave out the network. Live timings were taken from one datacenter network on one
  afternoon, one decision at a time; a home connection will be slower per request. A first check of a large tree takes
  about a second. A later check of the same release, within the cache's 10 minutes, is answered from the cache: in the live
  run in 0.1 ms or less at the median and 2.3 ms at most. The cache holds at most 2,048 decisions (`CACHE_MAX` in
  `guard.py`), so under heavy use the oldest go sooner. Two other live runs that day were not kept: the network of the machine they ran on
  stalled for seconds at random (even a one-package decision took 2 s), which says nothing about the guard. That is why
  what the early requests save is measured on a virtual clock (`walk_speed.py`), where it is exact and counts registry time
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
lookalike_eval.py   what the look-alike rule flags among known squats and legitimate projects, at which settings (results/lookalike.json; --check)
lookalike_index.py  how many of all registered PyPI names it flags (dated live count, not reproduced)
lookalikes_live.py  what the guard says about look-alike names that are already registered, without and with the rule (dated, not reproduced)
build_sets.py       builds the sets from pinned public data (needs network); name_pool.py counts registered candidates
oracle_uv.py        the independent resolver (needs uv); its answers are in sets/oracle_uv.json
sets/               test sets, uv answers, name pool
recordings/pypi/    recorded registry answers (one gzip-compressed JSON file per exchange)
results/            cases.jsonl.gz (5,648 decisions), summary.md/json, install_forms.json, outage.json, sbom.json,
                    live_latency.json, lookalike.json, lookalike_index.json, lookalikes_live.json, walk_speed.json, meta.json
../docs/            the interface description and the ECMA-434 proposal; ../docs/make_examples.py makes the example NLIP
                    messages in ../docs/examples/ from recorded answers (step 5 of reproduce.py)
```

Baselines in `results/cases.jsonl.gz` (`route` column): `guard` (as shipped), `pypi_adv` (the same guard on PyPI's own
advisory field), `root_only` (requested package only), `existence` (allow if the release exists), `oracle` (the guard's
rules on uv's closure). The routes that are the guard itself (`guard`, `root_only`, `oracle`) also run the look-alike rule;
`pypi_adv` and `existence` stand for other tools and do not.

To redo a step instead of checking it: `python evaluation/run_eval.py` (rewrites `results/cases.jsonl.gz`, then
`python evaluation/analyze.py`), `python evaluation/install_forms.py`, `python evaluation/outage.py`,
`python evaluation/sbom_check.py`, `python evaluation/walk_speed.py`, `python evaluation/lookalike_eval.py`, `python docs/make_examples.py`. To rebuild the
inputs: `build_sets.py all`, `oracle_uv.py`, `run_eval.py --record` (all need network; the committed sets and recordings
are the record of the run reported here).
