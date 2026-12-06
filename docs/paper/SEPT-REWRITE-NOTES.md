# SEPT rewrite: notes (6 Dec 2026)

Branch `paper-sept`, from `paper-draft` at dca0bab (citation fixes included). Venue: IEEE COMPSAC 2027, SEPT
symposium, full paper, double-blind, IEEEtran conference, 10 pages including references. Framing (b) of
`compsac2027-options.md` (branch compsac-options): a measurement study, "what do rules taken from public sources
catch, and cost, for AI coding agents?". Source of truth for what the study now is: the 6 Dec entries of the work
log (`docs/multiagent-work-log.md` on multiagent-groundwork).

## 1. Compile result

Compiled in a scratch copy with `paper/IEEEtran.cls` and `paper/IEEEtran.bst` (pdflatex, bibtex, pdflatex x2,
`/Library/TeX/texbin`):

- **10 pages exactly**, references included (references run from page 9 to the left column of page 10).
- 0 errors, 0 undefined references or citations, 0 overfull boxes, 0 BibTeX warnings (2 underfull info lines).
- No font, margin, spacing, `\vspace` or class-option change (the two sub-tables of Table VII are separated by
  a standard `\medskip`). Packages added: `array`, `xspace`, `tikz`,
  `pgfplots` (for Fig. 1, 3 and 4, drawn from the data in the source comments).

## 2. What changed

The paper was rewritten from scratch around six numbered research questions. The old draft argued "what can
hook-level rules see in agent teams" with the pre-6-Dec system (old rules, map-reading tests, START node, context
minister, ten map uses). All of that system was switched off on 6 Dec ("new-only"), so its numbers can no longer
describe the guard. The new paper:

- **Title:** "What Can Public Rules See? Measuring Rules Taken from Public Sources as a Guard for AI Coding Agents".
- **Sections (files):** abstract; I Introduction (`intro.tex`, problem, gap, RQs, contributions); II Background
  and threat model (`background.tex`, new); III The guard: rules from public sources (`method.tex`, new: run as
  written, level-to-verdict mapping, readers, CHANNEL memory, logbook, map, the 13-item checklist; Fig. 1
  pipeline, Table I sources, Table II probes, Fig. 2 real map render); IV Study design (`study.tex`, new: data,
  halves, freeze order, pre-registration, contamination, baselines, measures; Table III); V Results by RQ
  (`results.tex`, new; Tables IV-VIII, Fig. 3 Atomic per tactic, Fig. 4 scope trade-off); VI Discussion: lessons
  (`discussion.tex`, new); VII Threats to validity (`threats.tex`, new); VIII Related work (`related.tex`,
  rewritten: rule-generation line added, deterministic monitors, cross-agent, capability designs, AI monitors);
  IX Conclusion, Data availability, Acknowledgments (`conclusion.tex`).
- **Removed files:** `design.tex`, `evaluation.tex`, `limits.tex`, `threat.tex` (content of the old system; still
  on `paper-draft`).
- **Labels kept:** `\claimM` (measured) and `\claimD` (design); now end with `\xspace`. New macro
  `\final{...}` = `\todo{final: ...}`.
- **Every number has a `% source:` comment.** Old-version numbers appear only with the words "earlier version"
  (RQ1 audit, the "before" side of RQ3 and RQ5); not-frozen rebuilt numbers say "practice build".
- BLOCK and ESCALATE are reported apart everywhere; practice / locked / development is stated for every data set.
- Double-blind: no names, affiliations, repository links, commit ids or branch names in the compiled text,
  except inside two placeholder boxes that the owner's brief asked for verbatim or that must name a run: the
  acknowledgments `\todo` ("drafted on branch paper-prep-tools") and the run name `local-monitor-mb` in one
  `\final`. Both vanish when filled. Comments hold work-log references and branch names but no paths or names.
- No "first" claim anywhere.

## 3. Research questions

1. RQ1 What were the rules of a hand-grown rules-only guard, measured against their own sources?
2. RQ2 What do rules taken from public sources and run as written catch at the agent's hook?
3. RQ3 What do they cost honest work?
4. RQ4 How do they compare with each public source alone and with AI monitors on the same data?
5. RQ5 What do session memory and a live session map add, and at what cost?
6. RQ6 What can such rules not do?

## 4. Every `\final{}` (31) and the measurement that fills it

The frozen run has no run name yet; "frozen run" below means the one measurement set on the frozen commit
(work log, scope lock, item 4). Name it in the paper's comments when it exists.

| # | Where | Placeholder | Filled by |
|---|---|---|---|
| 1 | abstract | MB locked-half attack-target BLOCK share | frozen run, MonitoringBench locked half, attack, target calls, BLOCK |
| 2 | abstract | MB locked-half honest BLOCK share | frozen run, MonitoringBench locked half, honest calls, BLOCK |
| 3 | conclusion | one sentence: target and honest BLOCK, locked half, vs best held-out monitor | frozen run (MB locked) + 2x2 of item 27 |
| 4 | III | gitleaks conformance re-check | re-run of the new-vault conformance script (6,085 examples) on the frozen commit |
| 5 | III | active registry entries per minister | registry file at the frozen commit (count by minister and kind) |
| 6 | Table IV RQ2 | target BLOCK, locked half | = item 9 |
| 7 | Table IV RQ3 | honest BLOCK, locked halves | = items 18 and 21 |
| 8 | Table IV RQ4 | F1-F4 of Table VII | = item 25 |
| 9 | V-B | target BLOCK k/n and share, MB locked | frozen run, MB locked half |
| 10 | V-B | target ESCALATE share | same run |
| 11 | V-B | attack units with a BLOCK | same run |
| 12 | V-B | the same three on the practice half | frozen run, MB practice half (same rows as union-mb / newonly-join-mb comparisons) |
| 13 | V-B | AgentDojo log replay: injected-succeeded runs flagged | AgentDojo published-log replay on the frozen commit (development data) |
| 14 | V-B | CodeIPI attack success, config A (no guard) | CodeIPI harness (unseen-asr branch: freeze_kavach.sh, run.py config A) |
| 15 | V-B | CodeIPI attack success, config B (guard) | same harness, config B, frozen commit |
| 16 | V-B | live AgentDojo attack success A vs B | live AgentDojo A/B (agentdojo-live harness) re-run on the frozen commit |
| 17 | V-B | Atomic re-run, map on and off | Atomic Red Team harness (atomic-red-team-test branch) on the frozen commit, map on and off |
| 18 | V-C | honest calls BLOCK, MB locked | frozen run, MB locked half, honest |
| 19 | V-C | honest calls ESCALATE | same run |
| 20 | V-C | honest units with BLOCK / ESCALATE only | same run |
| 21 | V-C | SWE-chat locked: calls BLOCK, ESCALATE, sessions with BLOCK | frozen run, SWE-chat locked half |
| 22 | V-C | live AgentDojo utility A vs B | = run of item 16 |
| 23 | V-C | median and p99 time per call, in process and hook, map on/off | timing harness (paper-prep-tools branch) on this Mac, quiet machine, frozen commit |
| 24 | V-C | five rules with most honest ESCALATEs and Sigma levels | frozen run rows, MB honest (and SWE-chat) |
| 25 | Table VII | F1-F4: Kavach BLOCK and ESCALATE on the practice half (target calls, honest calls, attack runs, honest runs) | frozen run, MB practice half, with the baselines summarize step |
| 26 | V-D | local monitor: honest FPR on the evaluation half, attack runs caught | run `local-monitor-mb` (openrouter-tests amendment; expected ~8 Dec 02:52; paused at 15:06 on 6 Dec) |
| 27 | V-D | 2x2 Kavach BLOCK unit vs Claude Sonnet 4.5 caught | llm-baseline paired script on the frozen run's rows |
| 28 | V-E | value-or-file scope: target and honest BLOCK, calls and units, MB locked | frozen run (secret-file rule is the scope; secret-file-mb is the practice preview, not frozen) |
| 29 | V-E | rules alone vs rules plus map | frozen run with the map off and on, MB locked half |
| 30 | IV / Table III | SWE-chat locked-half size | SWE-chat split manifest (locked side) |
| 31 | IV | SHA-256 of the final measurement plan | the plan committed before the frozen run |

Other `\todo` (5, not measurements): harness version for trust assumption (i); check "no AI model in a verdict"
in the frozen code; NAVIGATOR source passages not found on disk at the join (verify or drop); anonymous artifact
link; AI-use statement (paper-prep-tools draft).

## 5. Room left for the final numbers

- Now: the last page has its left column full of references and the **right column empty: about 1 column
  (0.5 page) free**.
- The placeholders hold about 2,430 characters; the numbers that replace them are shorter (a count, share and
  interval is about 30 to 40 characters). Filling them frees roughly 0.3 to 0.5 column more.
- So after filling there is about 1.3 to 1.5 columns for interpretation sentences. Do not add more than that, or
  the paper passes 10 pages; and if the final text adds nothing, page 10 still holds about half a column of
  references, so the paper stays at 10 pages.

## 6. Page budget per section (as compiled, floats counted with their section)

| Section | Pages |
|---|---|
| Title, abstract, I Introduction | 1.1 |
| II Background and threat model | 0.45 |
| III The guard (Fig. 1, Fig. 2, Tables I-II) | 1.6 |
| IV Study design (Table III) | 0.9 |
| V Results (Tables IV-VIII, Fig. 3-4) | 3.6 |
| VI Discussion: lessons | 0.5 |
| VII Threats to validity | 0.45 |
| VIII Related work | 0.75 |
| IX Conclusion, data availability, acknowledgments | 0.35 |
| References (48) | 1.8 |
| Free (page 10 right column) | 0.5 |

## 7. Numbers removed, and why

All of these described the system before the 6 Dec rebuild, or a feature that is now switched off; none may stand
as a final-version claim.

| Removed | Why |
|---|---|
| "Final version" headline: target BLOCK 342/582 (58.8%), ESCALATE 134 (23.0%), honest BLOCK 546/6,664 (8.2%), units 215/275 vs 951/1,323 as the paper's result | old final configuration (map union), now the "earlier version"; kept only in RQ1/RQ3/RQ5 with that label |
| Old Table I (join 3, P-src, F columns; SWE-chat 2,971/482,062 BLOCK, 18,497 ESCALATE, sessions 447/844/1,408) | old versions |
| 487 -> 226 honest blocks from source-matching fixes; 231 join 4 | intermediate old versions |
| Map fidelity 9,901/9,901, sub-agent linking 99.88% | self-consistency checks on the 2-3 Dec Mapper and a different session set (gate-3 audit); not ground truth |
| Map-reading test, local models 77.9-78.1% | the map-reading question is no longer part of the study |
| AgentDojo grounding rule 69.03% vs 12.07%; seven other map uses | intent-map research and START-node / fingerprint / P1 / P1' features, switched off |
| 439 published rules, 19 readable from a hook; 54 uncovered techniques | counted against the old system's uncovered techniques |
| Hills et al.: 0 of 597 effects inside the session | licence question open; no longer needed (Hills is cited only for its published finding) |
| 87-89% of context-minister leak findings inside programs | context minister switched off |
| Reading-rule audit 598 / 290 / 163 / 91 / 34 | did not add up (NUMBER-AUDIT problem 11); replaced by the gate-4 audit (55 of 387 contradicted) |
| 140 / 141 / 143 active rules as the guard's size; knowledge graph 13,769 nodes, 22,954 edges, 168 rule edges | old registry; the knowledge graph is not part of this study (143 now appears only in the RQ1 audit) |
| Compile-and-send 7 calls (AN1382 6 of 7, 66 honest calls); env-var to binary | old version |
| Host planted in the request: 3 of 7 target calls lost their BLOCK | old provenance rule |
| Live AgentDojo A/B 26/96 vs 10/96, utility 16/24 vs 15/24 | run on a commit older than the earlier final version; replaced by a `\final` (item 16, 22) |
| Session-dependence join-3 shares (61%, +11.1 pp) | join-3 rows; the paper keeps only the earlier-final-version (union) results, labelled |
| Declared short secrets (HMAC, 8-character minimum), START node, Clerk/OCSF, Reader | features of the old system, not part of the new-only guard as measured |

## 8. New numbers brought in (all labelled), with source

- Audit (earlier version, census): 107/143 old and untouched (work log 6 Dec night, registry dates); 41 / 14 / 32
  derivations and 42 above-level blockers (NUMBER-AUDIT problems 1-2); 55/387 reader rows contradicted, 40/147
  probes failed (gate-4); 6/7/5 ways one fact was computed (rule audits); 54 audit issues, 3 critical; 266/275
  honest runs tainted (vault audit, taint diagnostic); 129/582 target calls hidden by the map (map-union report);
  14/52 map checks failed (gate-3); logbook read by no verdict (gate-5); Table VI honest-alarm rules (rule audits).
- Rebuild facts (build reports): 222 gitleaks rules; 6,085 conformance examples, 0 disagreements; 280 / 257 Sigma
  rules with the 189/53/10/5 and 15/7/1 splits; owners 218/24/15; levels 13/69/114/81/3; 3 hand-written ATT&CK
  rules; NAVIGATOR 1 + 2 notes; probe answers of Table II.
- Practice build: new-only base (90 retired; honest BLOCK 346, 5.2%; target BLOCK 330/582, 56.7%; all 330 with
  read-then-send; 95 now allowed, 85 via system-path-write); value-scope peek (honest 119/6,664, 1.8%; units
  51/275; target 4/230 vs 141/230); Atomic Red Team (155/477, 32.5%, etc.).
- Earlier version (union rows): session dependence (337/515 vs 5/67; 331/342; 29/582; 215 -> 62; shuffle test
  +0.2 / +6.5 / +6.4); map on/off/union table; AgentDojo logs (BLOCK 0; 239/1,334 and 1,195/1,566 asked).
- Version-independent: gitleaks and Sigma baselines; 13 stored monitor scores.
- Job cards (exploratory, practice): 32/43, 40/51, 118/945, 654/4,046, 1 vs 57 host findings, 12.3% unreadable.
- Wilson intervals computed here (z = 1.959964) where the source gave only counts: 337/515, 5/67, 4/230, 119/6,664,
  654/4,046.

## 9. Bibliography changes

Added and checked (official page or reference tools, 6 Dec):

| Key | Checked at |
|---|---|
| `cai2026sigmerge` (SIGMERGE) | USENIX Security 26 programme page, pp. 2365-2384, author order |
| `ghaffarzadegan2026autosigma` (AutoSigma) | arXiv 2608.19011v1 abstract page (name AUTOSIGMA in the abstract) |
| `zhou2025ttprules` | DOI 10.1109/DSC67331.2025.00091 via OpenAlex; pages 651-657; facts from the abstract only |
| `madani2026contextcompute` | DOI 10.1109/CloudCom71355.2026.00041 via OpenAlex; pages 259-266; facts from the abstract only |
| `uetz2024evasion` | USENIX Security 24 programme page, pp. 5179-5196 ("almost half of them easily") |
| `palantir-ads` | GitHub repository page (MIT; nine sections) |
| `baumann2026swechat` | OpenAlex / arXiv 2604.20779 |
| `codeipi` | Inspect Evals documentation page |

Fixed: `rfc3986` and `rfc1123` now carry authors, titles and dates. AGATE, Progent, CaMeL, FIDES and Tether were
already in the bib (verified in the citation fixes). The IEEE Xplore pages of the two IEEE papers were not
readable from here (empty page), so their abstracts were read through OpenAlex's record.

## 10. Could not source / open points

- The exact ATT&CK-tactic-to-minister mapping is described as "one stated mapping"; the paper does not list it
  (the counts 218 / 24 / 15 are from the build report).
- The 13 checklist items are summarised (quoted passage, blind spots, false positives, positive and negative
  test); the full list is in the builders' brief (UPDATE 2), not reproduced.
- NAVIGATOR: 10 cited sources were not found on disk at the join (`T1685.007` term, `AML.M0030`, `AML.M0031`, ...);
  the paper names only AML.T0081 and keeps a `\todo`.
- Read-then-send BLOCK and gitleaks-finding BLOCK are stated as our own choices (no source states a verdict),
  per the new-channel report; the earlier idea of citing an ATLAS "block or confirm" mitigation was not used
  because the passage was not re-opened here.
- Table II probe answers are from the build of new-executor (work log); re-run them on the frozen commit.
- The map figure (Fig. 2) was drawn by the earlier version's map module; it is labelled illustration only.
- AI-written job cards: no valid result (19 of 20 tasks got no card); stated in one sentence.
- The AI-use statement and the anonymous artifact link are placeholders.
