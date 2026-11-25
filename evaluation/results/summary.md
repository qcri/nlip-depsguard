# Evaluation summary

Advisory snapshot `8fd3fbe55c23` (as of 2026-11-04T10:50:15Z); registry answers recorded 1825; 5648 decisions. Decisions are the same on every machine; timings are from Linux aarch64, Python 3.10.12.

## 1. Names that must be refused

| set | n | guard blocks | PyPI-advisories blocks | exists-only blocks |
|---|---|---|---|---|
| invented or mistyped names (not on PyPI) | 200 | 100.0% (200/200; 95% CI 98.1-100.0) | 100.0% (200/200; 95% CI 98.1-100.0) | 100.0% (200/200; 95% CI 98.1-100.0) |
| known-malicious releases, registry as it is now | 300 | 100.0% (300/300; 95% CI 98.7-100.0) | 100.0% (300/300; 95% CI 98.7-100.0) | 98.7% (296/300; 95% CI 96.6-99.5) |
| known-malicious releases, registry still lists them | 300 | 100.0% (300/300; 95% CI 98.7-100.0) | 0.0% (0/300; 95% CI 0.0-1.3) | 0.0% (0/300; 95% CI 0.0-1.3) |

Other spellings of real names (case, `_`, `.`): 100 vetted, 0 wrongly called unknown.

Why the guard blocked the invented names: {'not-found': 197, 'feed-name-match': 2, 'feed-malicious': 3}.

These names are the ones PyPI did not have. The generator produced 849 candidates (asked on 2026-11-04); 42 (4.9%) were already registered: 7 of 399 composed names and 35 of 450 one-keystroke slips. A registered look-alike passes an existence check. The guard then decides it by advisories, the malware feed, the dependency closure and the look-alike rule of section 8, which only warns. 24 of the unregistered candidates are removed packages that the malware feed lists. Vetted against the live registry on 2026-11-04 with the look-alike rule off (results/lookalikes_live.json, not part of the reproduction; section 8 gives the decisions with the rule on): 23 of the 42 registered look-alikes allowed, 12 warned, 7 blocked (block reasons {'incomplete': 1, 'not-found': 6, 'transitive-critical': 1}; warn reasons {'incomplete': 11, 'transitive-advisories': 2}).

## 2. Installs that should mostly go through

| set | n | route | allow | warn | block |
|---|---|---|---|---|---|
| newest release of popular projects | 300 | guard | 299 | 1 | 0 |
| newest release of popular projects | 300 | PyPI-advisories | 299 | 1 | 0 |
| newest release of popular projects | 300 | root-only | 300 | 0 | 0 |
| newest release of popular projects | 300 | exists-only | 300 | 0 | 0 |
| old pins of popular projects | 300 | guard | 207 | 17 | 76 |
| old pins of popular projects | 300 | PyPI-advisories | 207 | 20 | 73 |
| old pins of popular projects | 300 | root-only | 227 | 0 | 73 |
| old pins of popular projects | 300 | exists-only | 300 | 0 | 0 |

`clean_current`: 1 alert of 300; 1 rest on a known advisory, 0 only on an incomplete closure or an extrapolated range. Blocks by cause: {}. The closure check makes 1 decision stronger than root-only. Reasons seen: {'transitive-advisories': 1}.

`old_pins`: 93 alerts of 300; 90 rest on a known advisory, 3 only on an incomplete closure or an extrapolated range. Blocks by cause: {'root-advisory': 73, 'transitive-critical': 3}. The closure check makes 20 decisions stronger than root-only. Reasons seen: {'transitive-advisories': 19, 'root-advisory': 73, 'transitive-critical': 4, 'incomplete': 7}.

## 3. Dependency closures against uv

uv is run on Python 3.12, x86_64 Linux, wheels only; "uv failed" are pins it cannot resolve that way (no usable wheel), which are not compared. "Decision same / weaker / stronger" compares the guard with the same rules applied to uv's closure.

| set | cases | uv failed | compared | identical | not identical | of those, guard says incomplete | guard lacks a package | guard has an extra | mean Jaccard | decision same | guard weaker | guard stronger |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| clean_current | 300 | 0 | 300 | 300 | 0 | 0 | 0 | 0 | 1.0 | 300 | 0 | 0 |
| old_pins | 300 | 52 | 248 | 243 | 5 | 5 | 1 | 2 | 0.995 | 248 | 0 | 0 |

Closures that differ from uv's without the guard saying so (a quiet error): 0.

## 4. Time

| set | n | cold median ms | cold p95 ms | cold max ms | warm median ms | registry calls median / p95 / max |
|---|---|---|---|---|---|---|
| clean_current | 300 | 2.1 | 26.5 | 102.4 | 0.036 | 3.0 / 36 / 143 |
| old_pins | 300 | 1.3 | 19.3 | 76.1 | 0.005 | 2.0 / 31 / 119 |
| made_up | 200 | 0.5 | 0.6 | 0.8 | 0.001 | 1.0 / 1 / 1 |
| malicious | 300 | 0.0 | 0.0 | 0.1 | 0.012 | 0.0 / 0 / 0 |
| real_name_variants | 100 | 2.0 | 15.0 | 71.1 | 0.034 | 3.0 / 23 / 51 |

Cold = a fresh guard with no cache, registry answers replayed from disk (decision time without network). By closure size: 1: n=316, median 1.1 ms, p95 2.0 ms, 2.0 calls; 2-5: n=167, median 3.2 ms, p95 8.1 ms, 5 calls; 6-15: n=87, median 11.0 ms, p95 21.8 ms, 17 calls; 16+: n=30, median 31.0 ms, p95 76.1 ms, 48.0 calls

### Against the live registry

Measured 2026-11-04T18:54:33Z from: cloud container (datacenter network), run 2: dependency requests started early (Linux x86_64, Python 3.13.18, httpx 0.28.1). A dated measurement that is not part of the reproduction: the network and the registry's load change it. 184 decisions (every 6th case of clean_current, old_pins, made_up, malicious), one at a time, each with a fresh guard and no cache, one connection pool kept open. 184 of 184 decisions equal the replayed ones; 0 had the registry unavailable.

| set | n | cold median ms | cold p95 ms | cold max ms | warm median ms | registry calls median / max |
|---|---|---|---|---|---|---|
| clean_current | 50 | 84.0 | 489.1 | 1686.5 | 0.1 | 3.0 / 143 |
| made_up | 34 | 91.7 | 124.8 | 135.4 | 0.0 | 1.0 / 1 |
| malicious | 50 | 0.0 | 0.1 | 0.1 | 0.0 | 0.0 / 0 |
| old_pins | 50 | 77.7 | 440.0 | 1183.1 | 0.0 | 4.0 / 82 |

By closure size (clean_current and old_pins): 1: n=48, median 43.9 ms, p95 81.4 ms, max 94.2 ms; 2-5: n=27, median 100.3 ms, p95 257.3 ms, max 400.5 ms; 6-15: n=21, median 228.5 ms, p95 489.1 ms, max 889.8 ms; 16+: n=4, median 911.2 ms, p95 1686.5 ms, max 1686.5 ms

## 5. Install commands as an agent writes them

394 command forms (312 of them added after the review of 10 November 2026). "Exact" = the same packages were picked out, each with the same pinned version or range, extras and pre-release setting, and the same installs were flagged as not inspectable, each with the same kind (remote or local), as a careful reviewer would want. 394 of 394 are exact; outcomes: {'exact': 394}. Installs that went by with no request and no flag: 0. The table was extended and the reader fixed until it was all exact, so it is a regression suite for the forms we thought of, not an estimate for forms we did not.

| kind of command | forms | exact |
|---|---|---|
| pip, pip3, python -m pip, pip by a path or in quotes, pip download and wheel: flags, extras, pins, several packages | 70 | 70 |
| other Python installers: uv, uvx, poetry, pipx, pdm, pipenv, rye, easy_install | 44 | 44 |
| inside a longer shell line or text: sudo, &&, ;, bash -c, python -c, a line split in PowerShell or cmd | 36 | 36 |
| inside notebooks and code: !pip, %pip, os.system, subprocess, pip.main, spawn | 19 | 19 |
| other ecosystems: npm, pnpm, yarn, bun, npx, cargo, go, conda, mamba, pixi | 45 | 45 |
| installs that cannot be inspected (requirements, lock and project files, paths, URLs, git, other indexes, packages chosen when the command runs, updates): must be flagged | 152 | 152 |
| commands that are not installs: must stay silent | 28 | 28 |

## 6. When the registry cannot be reached

1100 decisions (clean_current, old_pins, made_up, malicious). A fixed share of the registry requests is dropped (the same requests on every run, seed 20261104). "Unavailable" = the guard said so (a block when fail-closed, a warning when that one setting is off). "Other change" = the decision changed without that statement (it should not happen). "Weaker" = weaker than in the undisturbed run, which a security control must never allow. Known-malicious names come from the local snapshot, so they stay blocked with no registry at all.

| policy | requests dropped | unchanged | unavailable | other change | weaker | known-malicious blocked |
|---|---|---|---|---|---|---|
| fail-closed | 1% | 1081 | 19 | 0 | 0 | 300/300 |
| fail-closed | 5% | 889 | 211 | 0 | 0 | 300/300 |
| fail-closed | 20% | 704 | 396 | 0 | 0 | 300/300 |
| fail-closed | 100% | 303 | 797 | 0 | 0 | 300/300 |
| fail-open | 1% | 1081 | 19 | 0 | 3 | 300/300 |
| fail-open | 5% | 889 | 211 | 0 | 38 | 300/300 |
| fail-open | 20% | 704 | 396 | 0 | 88 | 300/300 |
| fail-open | 100% | 303 | 797 | 0 | 273 | 300/300 |

## 7. Package identifiers and bill of materials

Every verdict names the package by its Package-URL (ECMA-427) and carries the dependency tree the guard resolved; `sbom.py` turns a verdict into a CycloneDX (ECMA-424) bill of materials. Each of the 1200 requests of sections 1 to 2 was vetted twice (a fresh guard each time) and its document checked: "structure" = no dangling reference, no repeated bom-ref; "content" = it lists exactly the verdict's closure and exactly the advisories the verdict found; "stable" = the second run gives the same bytes. The document carries no clock reading, so equal verdicts give equal bytes. Edges are the requirements the resolver followed; "unreachable" counts closure members that no longer have a path from the root.

| set | requests | structure ok | content matches | stable | closures of 2+ packages | with edges | unreachable | size median / p95 / max (bytes) |
|---|---|---|---|---|---|---|---|---|
| clean_current | 300 | 300 | 300 | 300 | 144 | 144 | 0 | 1298 / 4653 / 22605 |
| made_up | 200 | 200 | 200 | 200 | 0 | 0 | 0 | 1401 / 1437 / 1810 |
| malicious | 300 | 300 | 300 | 300 | 0 | 0 | 0 | 1773 / 1939 / 2012 |
| old_pins | 300 | 300 | 300 | 300 | 140 | 140 | 0 | 1498 / 11093 / 46460 |
| real_name_variants | 100 | 100 | 100 | 100 | 48 | 48 | 0 | 1302 / 3062 / 5942 |

Independent validators: official CycloneDX JSON schema, strict (cyclonedx-python-lib 11.12.0): version 1.6: 1200 of 1200 valid, version 1.7: 1200 of 1200 valid; reference Package-URL parser (packageurl-python 0.17.6): 3099 of 3099 identifiers parse and are written back unchanged.

## 8. Names one slip from a popular name

A name that is registered passes an existence check. The guard warns (never blocks) when a name is one slip from one of the 1000 most downloaded PyPI projects with at least 6 characters (one letter more, fewer or different, two side by side swapped, or only the hyphens differ) and is not itself among the 15,000 most downloaded projects (list `511773fcf8af`). Everything in this section except the two dated live measurements is worked out offline from files in the repository (`lookalike_eval.py`, reproduced by `reproduce.py`).

| names asked about | asked | flagged |
|---|---|---|
| names the pinned malware feed lists (not in the popular list) | 11950 | 5.8% (694/11950; 95% CI 5.4-6.2) |
| legitimate projects the list does not know (ranks 10001 to 15000, with the list cut at rank 10000) | 5000 | 0.5% (24/5000; 95% CI 0.3-0.7) |

With the list cut at the same place for both, a name from the malware feed is flagged 12.1 times as often as a legitimate project. The 694 flagged feed names differ from the popular name by {'deletion': 176, 'insertion': 278, 'substitution': 85, 'transposition': 155}; most imitated: requests (49), requests-toolbelt (43), colorama (42), websocket-client (40), prompt-toolkit (32), pycodestyle (32), progressbar2 (31), scikit-learn (30), pillow (29), beautifulsoup4 (28). The feed already blocks these names; the figure says what share of known malicious names is of a kind the rule can see at all. It is a share of names a feed has listed, so it describes malicious packages that someone noticed; the other 94% are not one slip from a protected name.

| protected names | shortest name | list cut at rank | feed names flagged | legitimate flagged |
|---|---|---|---|---|
| top 300 | 6 | 10000 | 4.3% (516/11951; 95% CI 4.0-4.7) | 0.1% (6/5000; 95% CI 0.1-0.3) |
| top 1000 (shipped) | 6 | 10000 | 5.8% (694/11951; 95% CI 5.4-6.2) | 0.5% (24/5000; 95% CI 0.3-0.7) |
| top 3000 | 6 | 10000 | 6.9% (820/11951; 95% CI 6.4-7.3) | 1.4% (68/5000; 95% CI 1.1-1.7) |
| top 1000 | 4 | 10000 | 6.2% (737/11951; 95% CI 5.7-6.6) | 0.8% (41/5000; 95% CI 0.6-1.1) |
| top 1000 | 5 | 10000 | 6.1% (727/11951; 95% CI 5.7-6.5) | 0.7% (35/5000; 95% CI 0.5-1.0) |
| top 1000 | 7 | 10000 | 5.3% (628/11951; 95% CI 4.9-5.7) | 0.4% (19/5000; 95% CI 0.2-0.6) |
| top 1000 | 8 | 10000 | 4.7% (562/11951; 95% CI 4.3-5.1) | 0.3% (14/5000; 95% CI 0.2-0.5) |
| top 1000 | 6 | 1000 | 5.8% (694/11958; 95% CI 5.4-6.2) | 0.7% (91/14000; 95% CI 0.5-0.8) |
| top 1000 | 6 | 5000 | 5.8% (694/11952; 95% CI 5.4-6.2) | 0.6% (57/10000; 95% CI 0.4-0.7) |

What a step down in the shortest protected name adds (flags among the same feed names and the same legitimate projects): 8 to 7 characters: 66 feed names and 5 legitimate (ratio 5.5); 7 to 6 characters: 66 feed names and 5 legitimate (ratio 5.5); 6 to 5 characters: 33 feed names and 11 legitimate (ratio 1.3); 5 to 4 characters: 10 feed names and 6 legitimate (ratio 0.7). Below 6 characters the added flags tell squats from legitimate projects hardly better than chance, which is why the shipped rule stops at 6.

| set | names | in the popular list | flagged |
|---|---|---|---|
| clean_current | 300 | 300 | 0 |
| made_up | 200 | 0 | 78 |
| malicious | 300 | 1 | 11 |
| old_pins | 300 | 300 | 0 |
| real_name_variants | 100 | 100 | 0 |

Name pool (849 generated candidates, `sets/made_up_pool.json`): the rule flags 351 of the 450 one-keystroke slips and 0 of the 399 composed names (`requests-client`: not a slip of anything). Of the 35 slips that PyPI had registered, 9 are flagged; the others were not flagged: 26 because the name it slips has fewer than 6 characters.

Vetted live on 2026-11-04 (`lookalikes_live.py`, not part of the reproduction), the 42 registered look-alikes of the pool: without the rule {'allow': 23, 'block': 7, 'warn': 12}, with it {'allow': 19, 'block': 7, 'warn': 16} (9 flagged; decisions moved: {'allow to warn': 4}).

Against PyPI's whole list of project names (index serial 43208324, 2026-11-04, `lookalike_index.py`, not part of the reproduction): 931,863 projects, 14,993 of them in the popular list, 916,870 asked, 1,724 flagged (0.19%, one in 532); 0 of the flagged names are in the malware feed (259 of all 916,870, because malware is mostly removed). By kind: {'deletion': 235, 'insertion': 533, 'separator': 2, 'substitution': 933, 'transposition': 21}.
