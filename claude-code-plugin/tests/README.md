# The plugin's tests

Run them from the top of the repository, in the project's Docker image, with no network:

```sh
docker run --rm --network none -v "$PWD":/app:ro -w /app/claude-code-plugin nlip-depsguard \
    python -m pytest -q -p no:cacheprovider tests
```

The image has the guard's packages and pytest installed (`make docker` builds it). The tests use the loopback interface only.
They start the guard in its own process, and they replace PyPI, deps.dev and OSV with fakes.

## What each file tests

`test_plugin.py` tests what the plugin adds to the copied code:

- how the hook finds the plugin's own guard through `guard.json`;
- the per-session counts that the hook writes;
- the commands in `scripts/session.py` (start, the line after each response, stats, stop, and the host that installs and runs the guard);
- the guard process that `depsguard/serve.py` runs, including how it stops when the plugin's data folder is deleted;
- the one rule in which the plugin's guard differs from the repository's: an npm version range or tag gets at least a warn;
- the files that Claude Code reads: `plugin.json`, `hooks/hooks.json`, `skills/stats/SKILL.md` and the marketplace file at the top of the repository.

The other test files are copies of the repository's own tests (`tests/`) for the parts of the code that the plugin keeps. Their
imports name the plugin's copy of the code (`depsguard`, `scripts/hook.py`). `install_forms.py` is test data: the table of install
commands from `evaluation/install_forms.py`, without its scoring code.

| Plugin's file | Copied from | Test functions | What changed |
|---|---|---|---|
| `test_hook.py` | `tests/test_claude_code_hook.py` | 59 of 63 kept, 3 new | The tests of `--print-settings` and of the settings it prints became tests of `hooks/hooks.json`. The test of the Makefile's help was dropped: the plugin has no Makefile. One test no longer compares with the stored result `evaluation/results/install_forms.json`. |
| `test_access.py` | `tests/test_access.py` | 44 of 58 kept, 3 new | The plugin has no snapshot backend, no `make serve`, no Python client (`nlip_clients.py`) and no decorator or egress check (`agents.py`). The 14 tests of those parts were dropped. 2 of the kept tests were rewritten for the plugin's two backends, and 3 new tests check that live data is the default and that `NLIP_GUARD_SNAPSHOT` stops the service. |
| `test_lookalike.py` | `tests/test_lookalike.py` | 41 of 47 kept | 6 tests read the evaluation's files, the docs or the snapshot, and were dropped. `test_plugin.py` checks the shipped list of popular names instead. |
| `test_reader_gaps.py` | `tests/test_reader_gaps.py` | 105 of 110 kept | The 5 tests "with the real service and the hook" decide from the snapshot's malware records, and were dropped. `test_plugin.py` runs the real service with live-data answers instead. |
| `test_offline.py` | `tests/test_offline.py` | 8 of 10 kept | The record-and-replay test (`replay.py`) and the egress check (`agents.py`) were dropped. |
| `test_nlip_facts.py` | `tests/test_nlip_facts.py` | 5 of 5 kept | The service runs with the plugin's default backend, and the check of message labels uses the hook's reader. |
| `test_auditlog.py`, `test_limits.py`, `test_live_fixes.py`, `test_resolver_ahead.py` | the files of the same names | all kept (29, 19, 14 and 6) | Only the imports and the paths. |

The repository has other test files, and none of them was copied:

- `test_sbom.py`, `test_extras.py` and `test_resolver_gaps.py` mostly test against the pinned snapshot. Their other parts could be copied later.
- `test_live_replay.py` replays recorded live answers (`fixtures/live`) through `scripts/live_check.py`.
- The rest test parts that the plugin does not have: the snapshot, the agents, the evaluation, the demos and the documents.

The plugin's copy of the guard decides as the repository's guard does, except for one rule. For an npm version range or tag, such
as `lodash@^3.0.0` or `lodash@next`, both guards vet the release that deps.dev marks as the default, and the plugin's guard then
answers at least warn (`Guard._npm_range` in `depsguard/guard.py`). `test_plugin.py` tests that rule. A later change that makes
the two guards differ needs tests of its own here too.
