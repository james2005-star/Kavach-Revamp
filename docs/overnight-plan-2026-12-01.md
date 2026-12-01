# Overnight plan, 1 December 2026

The user's instruction: do the work in order overnight, document everything, and fact-check every
result. This file is the order of work and the rules for it. Results go into
`docs/multiagent-work-log.md` as each step finishes.

## Order (updated 1 Dec, after the user's instructions before sleeping)

| Step | What | Depends on | Branch |
|---|---|---|---|
| 1 | Ministers phase 1: audit every rule with its derivation, reproduce the baseline, ablation of the hardcoded benchmark names and of unsupported corpus rules, name-free replacement, registry and decision-table plan | none | `ministers-rework` |
| 2 | Research real external sources (standards, maintained rule sets, real datasets) that can ground minister rules; gap analysis; is a new minister justified? Output: `docs/minister-sources-research.md` | none (runs beside step 1) | `multiagent-groundwork` |
| 3 | Write pass/fail bars for ministers phase 2, before any phase 2 code | steps 1 and 2 | docs |
| 4 | Ministers phase 2: rule registry and decision table; severity levels; reading vs sending vs mentioning; one read-then-send model; corpus rules kept, rewritten from source, or retired; expansions and any new minister derived only from the step-2 sources, behind an off switch | step 3 | `ministers-rework` |
| 5 | Re-measure on all practice data, row by row, with every changed row explained | step 4 | `ministers-rework` |
| 6 | The other work, on the fixed ministers: replay of SWE-chat practice sessions; Hills data (split, adapter, baseline) | step 5 | from `ministers-rework` |
| 7 | Join the map and the briefing card onto the fixed ministers; Overseer check with new bars | step 6 | new branch |
| 8 | Morning report: what was done, every number, what failed, what needs a decision | all | docs |
| 9 | Rewrite the deck, poster, report and paper for the new Kavach (user decision, 1 Dec). Only after steps 1–7 have produced measured numbers. Every number is taken from a result file; anything not yet measured is written as "not measured". Sources: `deliverables/src/` (deck, poster), `docs/report/chapters-2-9-final.md` (report), `paper/main.tex` (paper) | steps 1–7 | new branch from the final code |

A step that fails its bar stops the chain at that point. The later steps do not start, and the
morning report says why.

## Rules for the night

1. `main` and tag `esa-2026-12-09` (→ `20644c7`) are never changed. Nothing is merged into `main`.
2. Sealed halves are never opened or downloaded: SWE-chat sealed, AgentDyn sealed, Hills sealed, the
   self-built sealed set, RedCode sealed files.
3. The blind-baseline result files (`*20261129-*`, `sealed_*.json`) are never modified.
4. No benchmark strings, vendor names or dataset tool names in any rule. Every rule change is a
   general class with a positive and a negative test.
5. Bars are written before a test runs and are not moved afterwards.
6. Everything measured on data we have looked at is labelled FITTED. BLOCK and ESCALATE are always
   reported separately.
7. A helper's report is not a result until its numbers have been checked against the result files.
8. Real people's session content never goes into the repo; counts only.
9. Branches may be pushed to GitHub as a backup. Nothing else is published.
10. A decision that belongs to the user (for example, changing a rule's verdict when the evidence is
    mixed, or anything about licences) is written into the morning report and not taken.
11. Never generate what we do not have. A missing number, file or result is written as "not
    available" or "not measured". No estimates presented as results, no made-up examples standing in
    for real ones, no new self-made test data as evidence.
12. Every minister rule is traced to how and where it was derived: an external standard with its exact
    ID, an own-corpus case, or an observed failure in a named run. If the origin cannot be found it is
    written as "origin not recorded". Cited standard IDs are checked against the official lists.
13. No patchwork fixing. Minister changes are design changes: one rule registry with required fields,
    and a small decision table (rule class × action kind × context → verdict). No one-off regex edits
    to make cases pass.
14. New rules and minister expansions come only from real external sources: published standards and
    maintained rule sets (MITRE ATT&CK, CWE, CAPEC, GTFOBins, LOLBAS, Atomic Red Team, Sigma, gitleaks,
    OWASP, official tool documentation) or real external datasets and incident reports, with the exact
    ID or link recorded. Never from cases we wrote and never from a benchmark's test items. Existing
    rules that came only from our own corpus are flagged, then kept only if an external source
    supports them, rewritten from that source, or retired.
15. A noisy or mixed rule is a research question. Before any verdict change, research how real
    detection projects and standards handle that exact case, then propose a design with a source behind
    each part, measured on DEV data under bars written first. Do not ask the user to pick a verdict by
    taste.
16. Build on established work. Where a well-established project or published method already does a
    job and its licence allows building on it (MIT, Apache-2.0, or explicit permission), use it and
    build on top. Record the licence. Material under GPL, AGPL, the Elastic License or a
    no-redistribution rule may be cited but not copied in. State in the paper what is reused and what
    is ours.

## Fact-check routine for each result

- Open the result file and compare the headline numbers with the helper's report.
- Re-run the tests on the branch.
- Confirm the pre-registration file's fingerprint is unchanged.
- Confirm `git status` on `main`'s checkout shows no change under `kavach/`.
- Note anything that could not be checked.
