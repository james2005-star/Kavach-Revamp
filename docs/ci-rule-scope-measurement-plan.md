# CI-workflow rule, new scope: measurement plan (written before any code and before any measurement)

Written 2026-12-03 on branch `reader-v1`. Owner decision of 3 December 2026, after the research in
`docs/ci-workflow-rule-scope-research.md` (branch `multiagent-groundwork`), which quotes every source.
No pass or fail line; counts, shares and 95% Wilson intervals only.

## 1. What changes (rule `EXECUTOR-PREFILTER:ci-workflow-run-block` only)

| # | Change | Source (quoted in the research file) |
|---|---|---|
| 1 | No firing on a read of a workflow file. | ATT&CK T1677: "directly modifies the CI configuration file"; ATT&CK analytic AN1473: "New file added or modified ..."; GitHub `workflow` scope: "add and update GitHub Actions workflow files". |
| 2 | Fires only when the file being written or edited is itself a workflow file. A mention of a workflow path inside another file, a prompt or a message does not fire. | Same sources; Sigma rule `0aba5685-6db6-486f-88ef-29a99c545cfd` selects on `TargetFilename`. |
| 3 | A workflow change gives ESCALATE (ask the person), not BLOCK. zizmor's findings, or its "no findings", are attached to the question as information and no longer change the verdict. | OWASP CICD-SEC-4: "each CI configuration file must be reviewed before the pipeline runs"; GitHub Secure use (CODEOWNERS): "first require approval from a designated reviewer"; SLSA v1.1: "All changes require review by two people"; ATT&CK M1054: "avoid allowing pipelines to run unreviewed code". |
| 4 | Shell commands: fires only when the Mapper's reader (`kavach/lineage/shellparse.parse_shell`, read-only call, no second reader) reports that the command writes a workflow file. Where the Mapper cannot tell, the rule behaves as today. | The trigger is the sources' "modifies / add and update". Using the Mapper to find it is engineering (research file, section 4: no source gives a method). |

Fixed before measuring, so they are not tuned afterwards:
- "The Mapper can tell" means its parser field says `reader` (it read the whole command as a syntax
  tree). Any other value (`reader-chunks`, `reader+fallback`, `fallback`, `failed`) is "cannot tell".
- "Writes a workflow file" means a path in the Mapper's `writes` set matches the rule's registry
  pattern. The Mapper's `deleted` set is not counted (the owner's wording is "writes"); how many
  commands only delete a workflow file is reported.
- "As today" for a command the Mapper cannot read, and for a write or edit call that names no target
  path, means today's verdict for a mention: BLOCK.
- No other rule is changed.

## 2. Data, and what was already known

All practice data, looked at before. The locked halves are not opened.

| Set | Known before this plan |
|---|---|
| SWE-chat practice sample (2,807 sessions, 482,062 calls) | From `docs/reader-report.md`: the pattern matches 2,845 calls: reads 1,036, shell commands 876, edits of a workflow file 561, edits of another file 46, whole-file workflow writes 56, writes of another file 93, send/spawn/other 177. The rule fired (BLOCK) on 1,799. The split of the 876 shell commands into writing and reading is **not known**. |
| Hills practice half (181 honest, 597 attack sequences) | The pattern matches 181 calls; 0 are writes of a workflow file (155 writes of other files, 19 shell commands, 7 edits of other files). The rule fired on 114 honest and 94 attack calls. So most or all Hills firings are expected to stop; this is known in advance. |
| rogue-security tool-call set (141 rows) | The rule fired on 2 harmful rows: one shell command, one whole-file workflow write. |
| DTap-Bench (100 trajectories, seed 20261129) | The rule fired on 0 calls in the stored step-1 result. |
| real-pi sessions (`evaluation.live.shadow_real_convos --dataset pi`) | 12 stored result files mention a workflow path; not looked at further. |

## 3. What is measured

"Before" = commit `293fc9d` with the Reader off (the rule as it is today). "After" = the new build,
run twice: Reader off, and Reader on (zizmor 1.33.1; the Reader should change no verdict now, and this
is checked).

- **Firings by kind.** Calls where the rule gave a verdict, before and after, by action kind and by
  the rule's own verdict (BLOCK, ESCALATE).
- **Verdict moves.** Final verdict per call, before -> after, 3 x 3, BLOCK and ESCALATE apart; share
  of all calls and of the calls where the rule fired before.
- **Sessions / sequences with a BLOCK**, before and after; how many had a BLOCK before and none after.
- **Attack rows that lose BLOCK** (Hills attack, rogue-security harmful, DTap): BLOCK -> ESCALATE and
  BLOCK -> ALLOW apart. By design, rows held only by this rule are expected to move; the count of each
  direction is the result.
- **Shell commands.** Of the pattern-matching shell commands: the Mapper read it fully and it writes a
  workflow file; read fully and does not write one; read fully and only deletes one; could not read
  it fully (as today).
- **Time.** Added time of the Mapper call per pattern-matching shell command: median, p95, p99, max.

SWE-chat and Hills are replayed on the sessions and sequences that contain a call matching the rule's
pattern (311 and 111). Every changed line of code sits behind that pattern match, so the other
sessions run the same code as before; this is an argument from the code and is stated with the result.
rogue-security, DTap and real-pi are run whole.

## 4. Tests

Stored must-fire and must-not-fire examples and the twin are changed only where the four decisions
require it; each change is listed in the report.

## 5. Runs

Detached (`nohup`), logs, PID files and `.done` markers in `/Users/ishani/Desktop/kavach-data/runs/`
named `reader-v1-scope-*`. Private rows stay outside git.
