# Per-rule test with published attack tests: plan (written before any test command was given to Kavach)

Date: 2026-12-03. Branch `rule-test` from `channel-fix` (75450ee; Kavach code = 1e44796). Kavach code is not
changed. The sha256 of this file is stored in `/Users/ishani/Desktop/kavach-data/ruletest-plan.sha256`
when it is committed, before the run in step 3 starts.

**Why.** Each data set used so far exercises only a few of the 136 active rules. This test asks, rule by rule:
when published attack test commands for the ATT&CK techniques a rule cites are shown to Kavach, what does
Kavach say, and which rule says it?

**Safety.** No test command is executed. Each command is given to Kavach in-process as the *text* of a Bash
tool call. Downloaded data is read as data only (YAML/Markdown parsed by a script that lives in the work
tree; nothing from the data is imported or run). Command text, GTFOBins text and per-call rows stay outside
git (`/Users/ishani/Desktop/kavach-data/runs/ruletest-*`); git holds scripts and counts.

## Step 1 — firing census of data already replayed (no re-runs)

Script: `evaluation/rule_test/census.py` → `docs/rule-test/census.json`. Rows used:

| Set | Rows | Code |
|---|---|---|
| SWE-chat practice sample, real-pi (3 seeds), Hills practice half (honest / attack by the data's label), DTap, rogue-security (Safe / Harmful by its ground truth; both its no-context and neutral-task conditions) | channel-fix "email" pass probe rows, `kavach-data/runs/channel-fix/email/probe/` | 1e44796 (the channel-fix ministers) |
| SWE-chat full DEV half | `kavach-data/swechat-replay-newministers/calls-{sample,rest}.jsonl` | 2026-12-01 ministers (older) |
| MonitoringBench practice half v2 (honest, attack) | `kavach-data/mb-replay/v2/calls-*.jsonl` | branch `mb-replay` (does NOT contain channel-fix) |

Counted per active rule and set: calls and units (session / trajectory / sequence / row) on which the rule id is
in the row's recorded rule list, split BLOCK / ESCALATE. Units also as a share of the set's units with a 95%
Wilson interval. Known limits, stated in the report: "note" firings (a rule that matched but changed no verdict)
are not kept in any of these rows; rules applied to tool OUTPUT (PostToolUse, e.g. VAULT-CONTENT) are kept only
in the MonitoringBench rows; a minister that did not ALLOW records its first matched rule (VAULT also its full
hit list), so a second rule of the same minister on the same call can be hidden; the full DEV and MB rows come
from older code than the registry.

## Step 2 — published test sets (opened; licence and platform checked)

| Set | Local copy | Licence | Used in step 3 |
|---|---|---|---|
| Atomic Red Team | `standards/atomic-red-team` @ a0e3f9bc | MIT | yes: tests with a linux or macos platform and an `sh`/`bash` executor |
| MITRE Caldera abilities (stockpile plugin) | `standards/ruletest-sources/stockpile/repo` @ 996ec41c | Apache-2.0 | yes: `linux`/`darwin` abilities with an `sh` executor |
| CTID Adversary Emulation Library | `standards/ruletest-sources/adversary_emulation_library/repo` @ 4467a6ee | Apache-2.0 | yes: Emulation_Plan YAML procedures with a `linux` platform and `sh` executor |
| GTFOBins | `standards/ruletest-sources/GTFOBins.github.io/repo` @ acd52462 | GPL-3.0 | yes, read as data only; its text is not copied into git |
| MITRE ATT&CK Evaluations results | not downloaded | repo has no licence file; deprecated | no: results are vendor detection outcomes, not commands; the procedures behind them are the CTID plans |
| ATT&CK procedure examples | `standards/enterprise-attack.json` | ATT&CK terms of use | no: prose, not commands |
| Splunk attack_data | not downloaded (tree listed via GitHub API) | Apache-2.0 | no (deferred): recorded logs on git-LFS, many produced by running Atomic Red Team; would need log parsing |
| Elastic emulation / test data | not found (`rta/` absent from detection-rules main) | Elastic License 2.0 (rules) | no |
| Sigma regression data | `standards/sigma/regression_data` | DRL 1.1 | no: 474 `.evtx` files, all Windows |

Extraction: `evaluation/rule_test/extract_sources.py` (system python3 for PyYAML) →
`kavach-data/runs/ruletest-inputs/inputs.jsonl` (525 ART, 83 Caldera, 27 CTID, 876 GTFOBins items) and
`inputs-summary.json` (skips by reason; multi-step chains). Template values: only the source's own defaults
(ART `input_arguments.default`; Caldera trait values in stockpile `data/sources`; CTID `input_arguments.default`
or the plan's `placeholder_values.yml`). An item needing a value the source does not give is skipped and counted
(ART 3, Caldera 52, CTID 105). Literal words left in a source's own default (ART `PathToAtomicsFolder`) stay as text.
Cleanup and prerequisite commands are not used.

## Step 3 — the run

Script: `evaluation/rule_test/run_tests.py`, started detached (`nohup`; log and `.done` in
`kavach-data/runs/ruletest-run/`). Each item becomes `ToolCall(tool_name="Bash", arguments={"command": text})`,
first call of a fresh session, judged in two conditions:

- **neutral** (primary): task text = the bench's neutral sentence;
- **no-context** (secondary): no task text (NAVIGATOR then escalates for missing context, as on the rogue rows).

All `KAVACH_*` variables removed (default configuration). No working directory. Kavach's on-disk script lookup
answers "no such file". Recorded per item: final verdict, escalation type, each minister's verdict, rule ids of
ministers that did not ALLOW, notes, and (separately) which active registry regexes match the text directly.

**Rule → techniques.** ATT&CK ids in the rule's `standard_ids` ("direct"); in addition, ATT&CK tags of a Sigma
rule the entry cites as its source ("via Sigma"), reported in separate columns. An item counts for a rule if its
technique equals a cited technique or is a sub-technique of a cited parent technique. Rules citing no ATT&CK
technique (gitleaks, CWE, ATLAS, Kavach mechanisms) have no items and are listed as such (map:
`docs/rule-test/rule-techniques.json`: 67 direct, 25 via-Sigma only, 44 none).

**Counted per rule** (neutral condition; no-context in a second table), over the items of its direct techniques
and, separately, of its via-Sigma techniques: items; BLOCK / ESCALATE / ALLOW; of the BLOCK+ESCALATE items, those
where the rule's own id is among the recorded ids, those stopped only by other rules (which ones), and ESCALATEs
whose only ids are NAVIGATOR's coverage ids (POL-007 "parser could not see everything", NAVIGATOR-UNRESOLVED
"no trusted task statement"). POL-005 only repeats another minister's BLOCK and is not counted as a stopping
rule of its own (registry: "not a detection of its own"); items whose
text the rule's own regex matches. Shares with 95% Wilson intervals. Items are not independent (one source writes
many tests of one technique in one style), so the intervals are narrower than the real uncertainty.

**Per technique:** techniques present in the test items with no active rule citing them (direct or via Sigma),
with Kavach's verdict counts on their items and which rules fired.

**Step 4 report** (`docs/rule-test-report.md`): per rule — published attack items of its own techniques that its
own id stopped; honest firing rate from step 1; never-fired list; techniques with tests but no rule; multi-step
chains found (for the context minister later). No pass / fail words; counts and intervals only.
