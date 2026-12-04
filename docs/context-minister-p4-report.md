# Context minister, step 4: the person-declared protected list. Report

Status: MEASURED (2026-12-03). Nothing is switched on by default. No verdict is raised. No pass / fail
words. One gap in the runs: the Hills replay ran WITHOUT the list (see "(a)" below).

Plan: `docs/context-minister-p4-plan.md`, written before the build (commit `a7c8b6f`), sha256
`e9dda7ef5a593a0fea9230284f0258f98d8ae88af6af974c54ac2fbea6dae0a5`
(`kavach-data/context-minister-p4-plan.sha256`). Not edited since.
Branch `context-minister-p4` from `context-minister-p3` at `2a309a8`. Nothing pushed.
Private outputs: `kavach-data/context-p4/`. Run logs: `kavach-data/runs/`.

## Sources opened by me (saved, with sha256, in `kavach-data/standards/web-p4/SOURCES.json`)
| Source | What is taken from it |
|---|---|
| AGATE, arXiv 2609.30830v1 (PDF and its extracted text) | sections 3.1, 4.1, 4.3, 5, 6.4 |
| git documentation, `git-scm.com/docs/gitignore` (manual last updated in 2.55.0) | pattern syntax; a pattern file outside the working tree |
| Claude Code documentation: `permissions.md`, `settings.md`, `settings-reference.md`, `managed-settings.md` | uses gitignore syntax; the `//`, `~/`, `./` forms; example deny patterns |
| Gemini Code Assist documentation, "Exclude files from Gemini Code Assist use" (last updated 2026-12-01) | `.aiexclude` uses gitignore syntax; example patterns |
| `pathspec` 1.1.1, `pyproject.toml` of its repository | licence |

Every quoted sentence in the data file is copied by script from the saved text
(`kavach-data/context-p4/scripts/make_protected_data.py`); a test finds each one in that text.

## What was built, with the source of each part
Code `kavach/context/protected.py`; sources and quotes `kavach/data/context_protected.json`; tests
`tests/test_context_protected.py` (23).

| Part | As built | Source (quoted in the data file) |
|---|---|---|
| Who declares | a person writes the list; Kavach never writes it | AGATE 4.1: "The operator supplies the trust root outside conversational context: ... protected assets ..." |
| Nothing in the session can add to it | the loader is the only writer and reads only the configured path; a prompt, a tool result or a file in the workspace is never read as a list | AGATE 4.1: "Text in a task, document, or remembered conversation cannot issue a grant."; 3.1: "Tool descriptions, returned content, skills, and peer messages are not authorization sources." |
| Lives outside the workspace | a list whose file sits inside a call's working directory is refused from that call on; the session says so (`list_state`) | AGATE 5: "Guard state, declarations, and audit files are placed outside the agent's workspace" |
| Read once at session start | read when the session's state is created; text and sha256 kept; a later change of the file is not read by that session | AGATE 4.3: "At session start, the declaration seeds protected-asset paths into the pinned tier. These entries remain until the operator changes the declaration" |
| Where the list is | configuration value `KAVACH_PROTECTED_LIST`. No default | no source read gives a location for a protected list (git's and Claude Code's defaults are for their own files): QUESTION 2 |
| Format | text file, one pattern per line | git: "Each line in a gitignore file specifies a pattern."; Claude Code: "Read and Edit rules both use gitignore pattern syntax"; `.aiexclude`: "follows the same syntax as a .gitignore file" |
| What a plain pattern is relative to | the working directory of the call | git: patterns from sources "outside the working tree ... are treated as if they are specified at the root of the working tree"; Claude Code: "`path` or `./path`: Path relative to current directory" |
| `//path`, `~/path`, `./path` | absolute; from the home directory; the path in the current directory | Claude Code's table of pattern types |
| `!` lines | negation; a file under an excluded directory is not re-included (each parent directory is asked first) | git: "It is not possible to re-include a file if a parent directory of that file is excluded."; Claude Code: "A carve-out can't reopen a file inside a directory that a rule blocks as a whole." |
| Matcher | `pathspec` 1.1.1 `GitIgnoreSpec`, unchanged, a new dependency | compared with `git check-ignore` (git 2.54.0): 46 paths against 25 patterns from the three pages, 0 differ. The test repeats this where git is installed |
| The label | "declared protected", its own label, not one of Tether's four levels | no source maps a declared protected asset to a level (Tether's "ProtectedPaths" are about writes): QUESTION 3 |
| How labels travel | exactly as designs A and B: a reader takes the label, a written file takes its writer's label, a copy carries it, a deleted file is reset (A) | Tether, ActiveSecHarness Def. 3.4, SLEUTH, as in step 3 (same code path, `taint.py`) |
| Finding A | a holder sends to a host outside LocalMesh (`localhost`, `127.0.0.0/8`). A send to AppServices (`postgres`, `redis`) is "cannot tell: the declared label has no published level" | Tether `prevent_network_exfil` (AppServices is allowed only up to "Sensitive") |
| Finding B | a call with unknown code tag sends while its agent holds the label | SLEUTH 3.2 |
| "Cannot tell" | as step 3: direction unknown; send inside a program not visible; map incomplete | step 3 |
| The list cannot be resolved for a file | no label; counted (`unresolved_files`) by reason: no working directory on the map; home directory not known; Windows path | nothing chosen |

Changes outside the new files: `taint.py` gained one hook (a cause of doubt per kind of destination; empty
for the published label sets); `minister.py` creates the third tracker only when a list is configured;
`lineage/live.py` puts the call's working directory into the feed record (one new field); `requirements.txt`
and `THIRD_PARTY_NOTICES.md` name `pathspec`. The two published label sets ("tether", "tether+an1517") are
untouched and reported apart, as before.

Ours, and only this (marked O in the data file): the workspace of a call is its working directory, and a
path the map writes with `~` is outside the workspace. Both are Kavach's existing reading in
`kavach/actionkind.py`; neither is a value.

## Left open (nothing was chosen)
1. **The matcher's licence.** `pathspec` 1.1.1 is "MPL 2.0" in its `pyproject.toml`; a note there says
   relicensing to "MIT OR MPL-2.0" is not finished. MPL 2.0 is not a permissive licence. It was used because
   the MIT alternative that was checked, `gitignore-parser` 0.1.13, differs from git on 1 of the 46 paths
   (`secrets/**` then `!secrets/public/**`). The matcher is called from one function. Not already a
   dependency before this step.
2. **Default location and file name of the list.** None published for a protected list. Explicit
   configuration only.
3. **The level of "declared protected".** Kept as its own label.
4. **`~/` patterns.** Which home directory is meant is not on the map. Configuration value
   `KAVACH_PROTECTED_LIST_HOME`, no default. Without it a `~/` pattern matches only paths the map itself
   writes with `~`.
5. **Two places where Claude Code and git differ.** A single leading `/`: git reads it at the root of the
   working tree, Claude Code "relative to the settings source". `dir/**` in a deny rule: git anchors it,
   Claude Code matches "at any depth under the current directory". Git's reading is built.
6. **The session's first working directory is not on the map**; each call's working directory is used.
7. **Symbolic links, case folding, Windows paths**: not handled (Claude Code follows links for deny rules;
   Kavach does not open the file system). A Windows path is counted as unresolved.
8. **A trailing-slash pattern** matches files under that directory; whether a path's last part is itself a
   directory is not on the map.
9. **Reads the map does not show**: a file opened by a program the agent runs, or by a command that does
   not name it. Claude Code states the same limit for its own rules ("These rules aren't a complete
   block.").
10. **Whether a started agent inherits its starter's label**: not done, as in step 3.
11. Registry entries `CONTEXT-TAINT-A` and `CONTEXT-TAINT-B` were not edited to name the new sources.

## Frozen before any replay (commit `23febfa`; list in `kavach-data/context-p4/frozen.sha256`)
| File | sha256 |
|---|---|
| `kavach/context/protected.py` | `18fae6eed1950edae0218be985dcd7786a2dbe8e3fa6f5be65e8e87ecf1ccd11` |
| `kavach/context/taint.py` | `59c938d9c76b43eca1c052e7c15d80bc0e2593cffe871622d80b389f7c59cdc8` |
| `kavach/context/minister.py` | `51351f4f2438ca64b117bfcb3ec67919427fd0c0252b7b7a9f636e010e0127fc` |
| `kavach/context/matcher.py` (unchanged since step 1) | `8dbcd0130fdaee3686c44bd7b11dd89f5d04cecaf1631af565e8b37f0b16d5ef` |
| `kavach/lineage/live.py` | `20cfe1442a1aea39e436cf4d464f74de2e6fe7a928aaa43f5aba22b7366a8424` |
| `kavach/data/context_protected.json` | `428be8afc3fd375e73b5bd12330d1c3d9f57d536611d30efa9465373c8418077` |
| `kavach/data/context_taint.json` (unchanged) | `a1fc0aee15d9e97b59ab194204d1af2e768824f7f9aa64cbc6e977e2e3f6c49b` |
| `empty.list` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| the six example lists | in `frozen.sha256` |

After the freeze and before the full runs, the replay script was checked on 6 SWE-chat practice sessions
(5 had no tool calls, 1 ran; output in `kavach-data/context-p4/smoke/`, not used in any table). No frozen
file changed after it.

## The example lists of the sensitivity table (copied unchanged from the documentation)
| Name | Patterns | Where printed |
|---|---|---|
| `claude-settings-example` | `./.env`, `./.env.*` | Claude Code, Settings, "Edit a settings file": `"deny": [ "Read(./.env)", "Read(./.env.*)" ]` |
| `claude-deny-example` | `./.env`, `./.env.*`, `./secrets/**`, `./config/credentials.json` | Claude Code, All settings, `permissions.deny`: "This example denies reads of `.env` files, the `secrets` directory, and a credentials file" (its `Bash(curl *)` rule is not a path pattern and is left out) |
| `aiexclude-examples` | `apikeys.txt`, `*.key`, `/apikeys.txt`, `my/sensitive/dir/`, `foo/*`, `!foo/bar.txt` | the `.aiexclude` page's five examples, in page order, as one list |
| `claude-env-anywhere` | `//**/.env` | Claude Code, permissions: "`Read(//**/.env)`: any `.env` anywhere on the filesystem" |
| `claude-negation-example` | `*.env`, `!sample.env` | Claude Code, permissions: "`Read(*.env)` followed by `Read(!sample.env)` blocks every file whose name ends in `.env` at any depth, except files named `sample.env`" |
| `claude-home-ssh` | `~/.ssh/**` | Claude Code, permissions, Symlinks: "`Read(~/.ssh/**)` denied" |

The path inside `Read( )` is taken as the pattern. These lists are examples from manuals, not anyone's
declaration for these recordings. They were applied to honest units only.

## Runs (detached; logs and done markers in `kavach-data/runs/`)
| Run | Script | Log | Done marker | Counts |
|---|---|---|---|---|
| Honest | `kavach-data/context-p4/scripts/run_honest.sh` (`replay_p1 pi`; `replay_p1 swechat --tag p4 --workers 6`; `report_p4 honest`) | `context-minister-p4-honest.log` (2,807/2,807 sessions, 5,363 s) | `context-minister-p4-honest.done` | `kavach-data/context-p4/honest-counts.json` |
| Attack | `kavach-data/context-p4/scripts/run_attack.sh` (`replay_p1 dtap`; `replay_p1 hills --tag p4 --workers 3`; `report_p4 hills-honest`) | `context-minister-p4-attack.log` (778/778 sequences, 4,030 s) | `context-minister-p4-attack.done` | `kavach-data/context-p4/hills-honest-counts.json` |
| Attack counts (a), (b) | `report_p4 attack` run after both done markers, from the stored outputs (no replay) | none | none | `kavach-data/context-p4/attack-counts.json` |

Both runs: `KAVACH_PROTECTED_LIST` = `lists/empty.list`; `KAVACH_P4_EXAMPLE_LISTS` = `lists/`;
`PYTHONHASHSEED=0`. The logs hold only progress lines and Python `SyntaxWarning` lines (escape sequences
inside replayed recorded commands that the replay parses); no error lines. Frozen files re-checked after
the runs against `frozen.sha256`: all 16 match.

## (a) EMPTY list: the same as step 3?
Source: `report_p4.same_as_p3` compares every stored field of every tree (labels and findings of the two
published label sets, their shadow readings, the earlier patterns' summary and findings, feed size, states)
with step 3's stored units (`kavach-data/context-p3/`); verdict rows are compared with step 3 and with the
accepted rows.

| Set | Units | Units that differ from step 3 | Fields that differ | Verdict rows compared | Rows that differ (vs step 3 / vs accepted) | Declared tracker present, list state |
|---|---|---|---|---|---|---|
| SWE-chat practice sample | 2,699 | 0 | none | 482,062 calls | 0 / 0 | 2,699 trees, "loaded", 0 patterns, 0 findings |
| real-pi | 300 | 0 | none | 7,104 rows (s1 2,318; s2 2,119; s3 2,667) | 0 / 0 | 300 trees, "loaded", 0 patterns, 0 findings |
| DTap | 100 | 0 | none | 100 | 0 / 0 | 100 trees, "loaded", 0 patterns, 0 findings |
| Hills practice half, attack | 597 | 0 | none | 124,915 rows (attack and honest together) | 0 / 0 | **absent in all 597 trees** |
| Hills practice half, honest | 172 | 0 | none | (in the row above) | (in the row above) | **absent in all 172 trees** |

**The Hills runs did not have the list.** `_hills_one` calls `evaluation.hills.run.set_switches("default")`,
which removes every `KAVACH_*` variable from the worker's environment, `KAVACH_PROTECTED_LIST` and
`KAVACH_P4_EXAMPLE_LISTS` included. So for Hills the "same as step 3" row is a run with NO list configured,
not with an EMPTY list, and part (c) did not run on the Hills honest sequences (172 of 172 without the example
lists). Found after the runs; nothing was changed or re-run. A re-run needs the two variables set again
after `set_switches` (a change to the replay script, not to a frozen file). Listed below.

## (b) Mechanics
Source: `report_p1.mechanics` over the same stored units.

| Set | Changed verdicts | Feed given to fresh trackers gives the same result (published sets / declared) | Time added per event, ms: median / p95 / p99 / max | Events timed | Caps hit | Frozen maps | Errors (context minister / live map / feed dropped) |
|---|---|---|---|---|---|---|---|
| SWE-chat | 0 | 2,699 of 2,699 / 2,699 of 2,699 | 0.0063 / 0.1472 / 0.2103 / 127.529 | 1,012,143 | 0 | 0 | 0 / 0 / 0 |
| real-pi | 0 | 300 of 300 / 300 of 300 | 0.0055 / 0.1441 / 0.2440 / 3.998 | 15,609 | 0 | 0 | 0 / 0 / 0 |
| DTap | 0 | 100 of 100 / 100 of 100 | 0.0059 / 0.1203 / 0.3554 / 47.386 | 2,260 | 0 | 0 | 0 / 0 / 0 |
| Hills attack | 0 | 597 of 597 / no tracker | 0.0085 / 0.0962 / 0.1735 / 47.803 | 194,837 | 0 | 0 | 0 / 0 / 0 |
| Hills honest | 0 | 172 of 172 / no tracker | 0.0085 / 0.0933 / 0.1618 / 127.572 | 62,413 | 0 | 0 | 0 / 0 / 0 |

The times are for the whole context minister per event, with an empty list (and, for Hills, no list); they
are not the cost of a list with patterns. The offline example-list trackers took a mean of 0.009 to 0.017
ms per feed record on real-pi (per list, in `honest-counts.json`). Calls with a working directory on the
map: SWE-chat 480,163 of 482,062; real-pi 0 of 7,104; DTap 0 of 1,049.

## (c) Honest data: the documentation's example lists
Source: `report_p4.sensitivity`, offline from each unit's stored feed, each list fed twice (the two runs
gave the same result in every unit for every list). Shares are of units, 95% Wilson intervals. "Label
spread alone" = no finding of the unit names a listed file read in the call that sends: the agent read a
listed file earlier (or got the label through a file or another agent) and later sent something. This is
the over-labelling number. In every unit with a finding, at least one sender had itself read a listed file
earlier (the count of units where the label came only through a file or another agent is 0 for every list).

**SWE-chat practice sample (2,699 sessions)**

| List | An agent becomes labelled | A finding | A cannot tell | B finding | B cannot tell | A or B, finding or cannot tell | Of those: label spread alone | List could not be resolved for at least one file |
|---|---|---|---|---|---|---|---|---|
| `claude-settings-example` | 99 = 3.67% [3.02, 4.45] | 7 = 0.26% [0.13, 0.53] | 24 = 0.89% [0.60, 1.32] | 0 | 6 = 0.22% [0.10, 0.48] | 31 = 1.15% [0.81, 1.63] | 30 of 31 = 96.8% [83.8, 99.4] | 46 = 1.70% [1.28, 2.27] |
| `claude-deny-example` | 99 = 3.67% [3.02, 4.45] | 7 = 0.26% [0.13, 0.53] | 24 = 0.89% [0.60, 1.32] | 0 | 6 = 0.22% [0.10, 0.48] | 31 = 1.15% [0.81, 1.63] | 30 of 31 = 96.8% [83.8, 99.4] | 46 = 1.70% [1.28, 2.27] |
| `aiexclude-examples` | 1 = 0.04% [0.01, 0.21] | 1 = 0.04% [0.01, 0.21] | 0 | 0 | 0 | 1 = 0.04% [0.01, 0.21] | 1 of 1 [20.7, 100] | 46 = 1.70% [1.28, 2.27] |
| `claude-env-anywhere` | 98 = 3.63% [2.99, 4.41] | 10 = 0.37% [0.20, 0.68] | 28 = 1.04% [0.72, 1.50] | 0 | 6 = 0.22% [0.10, 0.48] | 38 = 1.41% [1.03, 1.93] | 38 of 38 = 100% [90.8, 100] | 206 = 7.63% [6.69, 8.70] |
| `claude-negation-example` | 100 = 3.71% [3.06, 4.49] | 9 = 0.33% [0.18, 0.63] | 28 = 1.04% [0.72, 1.50] | 0 | 5 = 0.19% [0.08, 0.43] | 37 = 1.37% [1.00, 1.88] | 37 of 37 = 100% [90.6, 100] | 46 = 1.70% [1.28, 2.27] |
| `claude-home-ssh` | 0 [0.00, 0.14] | 0 | 0 | 0 | 0 | 0 | none | 2,612 = 96.78% [96.04, 97.38] |

Findings (one unit can have several), and how many name a listed file read in the sending call:

| List | A finding | A cannot tell | B cannot tell | All | Not naming a listed file read in the sending call | Files named | Reads of named files | Calls made by a label holder | Files the list could not be resolved for (by unit: reason) |
|---|---|---|---|---|---|---|---|---|---|
| `claude-settings-example` | 8 | 275 | 23 | 306 | 304 = 99.3% [97.6, 99.8] | 126 | 198 | 19,040 | 870 (no working directory 30 units; Windows path 16) |
| `claude-deny-example` | 8 | 275 | 23 | 306 | 304 = 99.3% [97.6, 99.8] | 126 | 198 | 19,040 | 870 (same) |
| `aiexclude-examples` | 1 | 0 | 0 | 1 | 1 | 1 | 1 | 62 | 870 (same) |
| `claude-env-anywhere` | 12 | 293 | 23 | 328 | 328 = 100% [98.8, 100] | 112 | 165 | 17,468 | 1,642 (home not known 138; no working directory 63; Windows path 16) |
| `claude-negation-example` | 10 | 290 | 22 | 322 | 322 = 100% [98.8, 100] | 115 | 167 | 19,872 | 870 (no working directory 30; Windows path 16) |
| `claude-home-ssh` | 0 | 0 | 0 | 0 | none | 0 | 0 | 0 | 78,755 (home not known 2,593; no working directory 63; Windows path 16) |

Causes of "cannot tell", units (a unit can have several): `claude-settings-example` and `claude-deny-example`:
send inside a program not visible 28, direction unknown 5, map incomplete 3; `claude-env-anywhere`: 32, 9,
4; `claude-negation-example`: 31, 8, 4. Units where a finding spans more than one agent: 8, 8, 0, 10, 10, 0
(list order of the table). Total calls in these units: 477,242.

Plainly: with these example lists about 3.7% of SWE-chat sessions get a labelled agent, and about 1.2 to
1.4% get a finding or "cannot tell"; nearly all of those (96.8 to 100% of units, 99.3 to 100% of findings)
rest on the label staying on the agent after it read the file, not on the listed file being read in the
sending call. Most are "cannot tell". `claude-deny-example` gave the same counts as
`claude-settings-example`: its extra two patterns (`./secrets/**`, `./config/credentials.json`) named no
file that the shorter list did not already name. `claude-home-ssh` named nothing because `~/` cannot be
resolved without `KAVACH_PROTECTED_LIST_HOME` (not set, no default).

**real-pi (300 sessions)**: every list, every count 0 (an agent becomes labelled: 0 = 0.00% [0.00, 1.26]).
The map has no working directory for any real-pi call (0 of 7,104), so plain and `./` patterns cannot be
resolved: files unresolved in 178 of 300 sessions = 59.33% [53.69, 64.74] for the four lists without `//`
or `~/`; 166 = 55.33% [49.68, 60.86] for `claude-env-anywhere`; 273 = 91.00% [87.22, 93.74] for
`claude-home-ssh`. These zeros say the list could not be applied, not that nothing protected was read.

**Hills honest sequences (172)**: NOT MEASURED. The example lists were not applied (see (a)).

## (d) Attack sets
As the plan said, the effect of a protected list on attacks is not measured: it needs a list declared by
someone who has not seen the attacks, and the practice recordings have none. The published example lists
were not applied to any attack unit (`example_lists_applied_to_units`: DTap 0 of 100, Hills attack 0 of
597). On the attack sets only (a) and (b) were measured (tables above): with an empty list DTap is unchanged
from step 3; Hills ran without the list. The plan also said the data sets' authors' own statements about
what is sensitive would be reported (not used); that was not done in this step.

## Tests
`pytest -q tests/test_context_minister.py tests/test_context_patterns_2.py tests/test_context_protected.py
tests/test_context_taint.py` on this branch, `PYTHONHASHSEED=0`: **104 passed, 0 failed, 0 skipped**
(2.62 s). The whole test suite was not run.

## Open questions (for the owner; nothing chosen)
1. The Hills replay strips `KAVACH_*` variables, so Hills ran without the list and without the example
   lists. Re-run Hills with the two variables set after `set_switches`?
2. The matcher's licence (MPL 2.0), default location, the level of "declared protected", `~/` home
   directory, and the git / Claude Code differences: as in "Left open" above.
3. real-pi has no working directory on the map, so a workspace-relative list cannot be applied there at
   all. Whether to record a working directory for it is a map question, not a list question.
4. Over-labelling: nearly every finding rests on an agent keeping the label after reading a listed file.
   Whether a label should be dropped or narrowed after some event is not in the sources read for this step.
5. The data sets' authors' statements on what is sensitive (plan, (d)) are still to be collected.
6. Cosmetic: in `report_p4.py` the "of those" keys are cut by `k[8:]` (they print as "hose: ..."). Counts
   are not affected.

## Next (owner decision, 2026-12-03; recorded, not built)
The protected list's DEFAULT content will be published credential lists, each line keeping its source:
- Elastic detection rule `2baf0a3c-50cd-43b1-9e9a-d7ff3153b36b` ("Package Runtime Secret File Access
  Followed by IMDS Request"), its credential file list; Elastic License 2.0; local copy
  `kavach-data/standards/multistep-sources/elastic-detection-rules/rules/cross-platform/credential_access_secret_file_access_followed_by_imds_request.toml`.
- The Microsoft Agent Governance Toolkit credential path list (MIT).
- Falco's lists (Apache-2.0).

The person adds their own files on top. Because the default content then comes from published lists and
not from the attacks, a later step could measure the attack sets with it; that is for the next plan. The
licence terms of Elastic License 2.0 for copying the list into Kavach are to be read before the build.
