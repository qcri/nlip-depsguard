# Recorded registry answers

[`pypi/`](pypi/) holds PyPI's answers, recorded on 4 November 2026, to the requests the guard makes when it vets the test sets
in [`../sets/`](../sets/), dependencies included. Each file is one request and its answer, as gzip-compressed JSON, named by a
hash of the request ([`nlip_depsguard/replay.py`](../../nlip_depsguard/replay.py)). Each answer keeps the fields the guard
reads and a few small ones, such as the upload time of each file. Long descriptions, file hashes, and author names and emails
are dropped.

[`../reproduce.py`](../reproduce.py) replays the guard's decisions against these answers, with no network. The steps that read
this folder are `run_eval.py`, `outage.py`, `sbom_check.py` and `walk_speed.py`. So the decisions in
[`../results/cases.jsonl.gz`](../results/cases.jsonl.gz), the tables built from them, and `outage.json`, `sbom.json` and
`walk_speed.json` come out the same whatever PyPI says today. If this folder were lost, a new recording would capture a
different PyPI, and those results could stop matching.
