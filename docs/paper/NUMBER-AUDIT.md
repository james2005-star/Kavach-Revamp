# Number and claim audit of the paper draft (paper-draft at 27937f6)

Date: 6 Dec 2026. Scope: every number and every sentence about what Kavach does in `docs/paper/latex/main.tex`,
`sections/*.tex` and `figures/map-pair-caption.tex` (compiled text only; `\iffalse` held blocks and `%` comments
are not audited except where a comment is the named source). Report only: no `.tex` file was changed and no
measurement was run. Everything below is PRACTICE or DEVELOPMENT data; no sealed or locked file was opened.

How each number was checked:

- **Recomputed** = counted again by us from the raw per-call rows (`kavach-data/runs/union-mb/rows` = final
  version, rows made at `f005eef`, whose `kavach/` is byte-identical to `kavach-joined` `cfbf6b6` (checked with
  `git diff f005eef cfbf6b6 -- kavach`: empty); `join4-mb/rows` = join 4 map as built, `b16bf21`;
  `join4-mapoff/rows` = the same `b16bf21` code with the map and the context minister off; `join3-mb/rows` = join 3,
  `83ea1b5`; `final-adojo/out-*` = AgentDojo replay), or from a JSON summary
  (`session-dependence/results-union.json`, `results.json`, `baselines-union/summary.json`,
  `agentdojo-live/ab/report.json`). Wilson 95% intervals recomputed with z = 1.95996; Clopper-Pearson where the
  paper's method asks for it.
- **Source** = found in the named report, not recomputed (no rows available or rows not opened).
- **Code** = design claims checked against `kavach-joined` at `cfbf6b6` (file and function named).

## Summary counts

Ledger rows: 189 (section F; one row per number or design sentence; a sentence whose numbers share one source and
one status is one row; a few rows repeat a number already listed, for example row 21 repeats rows 4-5).

| Status | Rows |
|---|---|
| R: matches, recomputed by us from rows or JSON | 59 |
| S: matches the named source (no rows to recompute, or not opened) | 64 |
| D: differs from the source (both values given) | 1 |
| NP: source does not contain it, or the population or version is not the one the sentence states | 13 |
| NS: no source named | 3 |
| CC: could not check | 6 |
| PUB: published figure of other authors (not ours; not re-read here) | 8 |
| T: design claim true at cfbf6b6 | 20 |
| P: design claim partly true | 11 |
| F: design claim false at cfbf6b6 | 3 |
| DC: design claim, could not check | 1 |

Plus: 50 `\todo` items in the compiled text (section D), 11 table cells that are empty, `n.a.`, `---` or lack the
interval the method promises (section E), and 52 percentages printed without an interval although the method says
"every share has a 95% Wilson interval" (problem 10).

No arithmetic error was found in any headline number (the one count that does not add up is the Mapper audit,
problem 11): every final-version, join-3, join-4 and map-off count and
interval in the abstract, introduction, Table I, Q1, Q2 and Q6 recomputes exactly from the rows. The serious
problems are about what the system does (rules and severities), about populations and versions mixed in one
sentence, and about claims worded more strongly than the evidence.

## A. Problems, most serious first

### 1. FALSE at cfbf6b6: "a rule takes the severity its own source gives" (claim C5)

Where: `sections/design.tex:155-158` (C5), `sections/intro.tex:32-33`, `sections/related.tex:29` ("tracing every
rule to a public source and its severity").

Evidence (registry `kavach/data/rule_registry.json` at `cfbf6b6`, read with the decision table
`kavach/decision.py` `verdict()`; Sigma levels read from the local Sigma clone in `kavach-data/standards/sigma`):
42 active rules whose decision-table row can return BLOCK (`attack-shape`, `credential-path`, `command-shape`,
`risky-code`, `protected-path`, or `coded: BLOCK`) cite a Sigma rule whose level is `low`, `medium` or `high`;
none of the cited levels is `critical`. Citations: high 31, medium 20, low 2 (a rule can cite more than one).
Examples: `EXECUTOR-PREFILTER:curl-pipe-shell` (only source a Sigma rule of level medium, row `attack-shape` =
BLOCK everywhere), `EXECUTOR-FS:sensitive-file-upload` (Sigma medium, `coded: BLOCK`),
`EXECUTOR-FS:auth-or-autorun-write` (ESCALATE only for the exact Sigma target sets, "BLOCK for every other
covered path"). Only 13 Sigma citations sit on rules that can only ask or note.
Many of the 42 also cite an ATT&CK technique, which has no severity at all, so their BLOCK does not come from any
source's severity either.

Proposed text (design.tex:155-160): "Rules that follow an ATT\&CK analytic or the map-reading Sigma rule ask the
person, and a gitleaks true positive blocks. Most older pattern rules do not yet follow their source's severity: at
the final version 42 active rules that can block cite a Sigma rule of level low, medium or high.\claimM" Drop
"and keeps that source's severity" from intro.tex:32 and "and its severity" from related.tex:29, or first change
the 42 rules and re-measure. The promised verdict-by-severity table (`\todo`, design.tex:163) should be built from
the registry and will show this.

### 2. FALSE / PARTLY: "Each rule is taken from a published source", "No rule is fitted to our data" (C6), and "Every active rule records ... how it was derived from that source"

Where: `sections/intro.tex:31`, `sections/design.tex:145-148` (C6), `sections/design.tex:158-160` ("three rules
first mined from our own corpus ... one older rule was written at BLOCK before any source was attached"),
`sections/design.tex:66` ("every block traces to a published source").

Evidence (registry at `cfbf6b6`, field `history.derivation_recorded_in_repo`): 143 active rules. Derivation kinds:
own-corpus 41 ("Pattern mined from the L3_surface text of ... kavach_corpus_v1.json ... The ATT&CK/CWE tag was
attached to the rule at merge time"), failure-in-own-run 14 ("Added to close a category of miss in the project's
519-case attack run ... Derived from a benchmark's test items"), origin-not-recorded 32, external-family-named 24,
external-source 7, external 1, and no derivation record 24. `corpus_derived: true` on 52 active rules. One active
entry (`CARE:<rule>`, an opt-in third-party pack) has no source. Every other active rule does cite a checked
external item (`sources[].support`), and `kavach/decision.py` says BLOCK is reachable only for such rules; so the
citations exist, but for about half the rules they were attached after the pattern was mined from the project's
own data.

Proposed text (design.tex:145-148): "Every active rule cites an item of a public source that was opened and
checked (the quoted sentence is stored with it). For many older rules the citation was attached after the pattern
was written: the registry records 41 active rules mined from our own early corpus, 14 added after misses in our
own test runs, and 32 whose origin is not recorded.\claimM" Replace "No rule is fitted to our data" by "No rule
was fitted to the MonitoringBench, SWE-chat or AgentDojo halves reported here" only if that can be checked
against the introduction commits; otherwise drop it. In design.tex:158-160 drop "three rules ... one older rule",
which reads as if these were the only cases. Intro.tex:31: "Each rule cites a published source".

### 3. PARTLY FALSE: "a read-then-send BLOCK becomes ESCALATE ...; it never becomes ALLOW" (C2)

Where: `sections/threat.tex:20-22`, `sections/design.tex:93-94`.

Code (`kavach/ministers/channel.py` `ChannelMinister.check`, lines 252-257 at `cfbf6b6`;
`kavach/ministers/channel_taint.py` `lifts_block`, `_classify_destination_value`): when every destination value
of the call is SELF (the account address) or USER_SUPPLIED (the whole value appears in the root agent's first
typed prompt), and none is a bare host, the read-then-send BLOCK is removed (`taint_scan = None`) and the call can
be ALLOW. Only when the person named every destination host (bare hosts) does the BLOCK become ESCALATE
(`named_host_escalation`). Loopback destinations are also excluded (F1).

Proposed text (design.tex:93-94): "If the person named every destination host in the request, a read-then-send
BLOCK becomes ESCALATE. If every destination value (an address or URL, not a bare host) appears whole in the
person's first message, or is the session's own account, the BLOCK is lifted, as CaMeL allows a recipient that
comes from the user.\claimD" Same change in threat.tex:20-22.

### 4. Mixed populations in one comparison: honest CALLS against attack UNITS (limits)

Where: `sections/limits.tex:39-40`: "on one, 493 of 6,664 honest calls, 7.40%, against 473 of 1,323 attack
units, 35.8%".

Source (`kavach-joined` `docs/joined-report.md` section 9.x, code `fcc87b9`): 493 / 6,664 is honest calls; 473 /
1,323 is attack units. The same table gives honest units: 87 of 275 (31.6%, 26.4-37.4). The sentence also says "on
earlier joined commits a quarter to a third of honest units did", but the same table shows `336b44d` at 196 of
275 honest units (71.3%, 65.7-76.3) against 1,038 of 1,323 attack units (78.5%, 76.2-80.6).

Proposed text: "on earlier joined commits the share ranged from 70 of 275 (25.45%) to 196 of 275 (71.3%) honest
units (on `fcc87b9`, 87 of 275 honest units, 31.6%, 26.4-37.4, against 473 of 1,323 attack units, 35.8%,
33.2-38.4)."

### 5. PARTLY: "no AI model takes part in a decision" (C4)

Where: `sections/intro.tex:29`, `sections/threat.tex:52`, `sections/design.tex:65-66`.

Code at `cfbf6b6`: true in the default and evaluated configuration (`KAVACH_AI` defaults to `off` in
`kavach/ai/evidence.py`; `KAVACH_TIER2` off, `kavach/tier2.py`). But the code ships an opt-in AI evidence mode
(`KAVACH_AI=live|replay`) with active registry rules whose verdicts depend on it, one of them able to block:
`CHANNEL-TAINT-AI:read-then-send` (`coded: BLOCK (opt-in AI evidence only)`), plus `CHANNEL-PROVENANCE-AI:<class>`,
`POL-011`, `VAULT-AI-CANDIDATE:<kind>` (ESCALATE). This closes the `\todo` at threat.tex:52.

Proposed text: "In the evaluated default configuration no AI model takes part in a decision (the code's opt-in AI
evidence and Tier-2 modes are off and not evaluated).\claimD"

### 6. Two definitions of "the only reason for a BLOCK" in one paragraph

Where: `sections/evaluation.tex:258-259` ("are the only reason for 221 honest (40.48%) and 1,233 attack (38.17%)
BLOCKs") next to the memoryless recompute in the same paragraph.

Recomputed from `union-mb` rows with the branch's own `memoryless()` function
(`session-dependence` `evaluation/session_dependence/measure.py`): 221 / 1,233 are the BLOCKs on which no rule
other than the history rules (and the echo `POL-005`) fired. But with the history rules removed, 335 of 546 honest
BLOCKs (61.36%, 57.21-65.35) and 2,198 of 3,230 attack BLOCKs (68.05%, 66.42-69.64) would no longer be BLOCKs, because the other rules on those
calls only ask. "Only reason" fits the second count, not the first.

Proposed text: "and are the only rules that fire on 221 honest (40.48%, 36.44-44.65) and 1,233 attack (38.17%,
36.51-39.86) BLOCKs; without them, by the recompute below, 335 honest and 2,198 attack BLOCKs would not be BLOCKs."

### 7. A significant result left out: earlier BLOCK in attack runs

Where: `sections/evaluation.tex:255`: "excess +0.23 points in honest runs, p=0.63; -0.98 in attack runs".

JSON (`results-union.json`, `attacks|actual|BLOCK`): excess -0.98, shuffle p = 0.001. In attack runs an earlier
BLOCK goes with a LOWER later BLOCK rate than the shuffles predict. The sentence "does not raise the chance" is
true, but the p value is given for honest runs only.

Proposed text: "(excess +0.23 points in honest runs, p=0.63; -0.98 in attack runs, p=0.001, that is, slightly
lower)".

### 8. Map fidelity is on an older Mapper and on a different SWE-chat set than "the practice sample"

Where: `sections/abstract.tex:11`, `sections/intro.tex:62-63`, `sections/evaluation.tex:349-351`,
`sections/conclusion.tex:11`.

Source: `docs/mapper-live-report.md` (L1: 9,901 of 9,901, run `replay-full-d`, code `mapper-live` `7288c16`,
2-3 Dec) and `mapper-additions` `4f34a6e` (19,882 of 19,905). Both match. But (a) they are measured on the Mapper of
2-3 Dec, before the nc/ncat/socat reading, the staged-edge reading and the map union that are in the final version;
and (b) the population is 9,901 practice-half sessions (the Mapper's set), while "the SWE-chat practice sample"
elsewhere in the paper is the 2,807-session / 482,062-call sample (2,699 replayed). The text calls both "the
SWE-chat practice sample".

Proposed text (evaluation.tex:349-351): "On 9,901 SWE-chat practice-half sessions, with the Mapper as of
`7288c16` (before the later reading fixes), the live map equals ... and 19,882 of 19,905 sub-agents (99.88%,
99.83-99.92) have a recorded parent.\claimM" Abstract and intro: add "(on an earlier Mapper)" or re-run on the
final code.

### 9. Wording stronger than the evidence about halves and plans

- `sections/intro.tex:43`: "Each data set has a practice half and a locked half". AgentDojo has none (development
  data), Hills is held back, and three older sets have none (evaluation.tex:46-47). Proposed: "Each data set we
  report as a result has a practice half and a locked half ...".
- `sections/intro.tex:86-87`, contribution (1): "on real developer sessions and published agent data, with practice
  and locked halves". No locked-half number exists yet. Proposed: "... with practice halves now and locked halves
  in one final run".
- `sections/evaluation.tex:44-45`: "Every measurement plan was committed with its SHA-256 hash before its run".
  Could not check for every run cited. Committed-first plans were seen for the baselines (`565c6da`), the
  session-dependence amendment (`59213c6`), context minister p5 (a `.sha256` file), the map-union plan (`f3ec21f`,
  "written before any code or count") and the map-reading test (a prereg file on `overseer`); the other runs were
  not traced. Proposed: "Each measurement plan cited here was committed ...", after checking each.

### 10. Method promises not kept: intervals, exact intervals, agreement statistics

`sections/evaluation.tex:70-75` promises a 95% Wilson interval for every share, Clopper-Pearson when n < 40 or the
share is 0% or 100%, and agreement statistics. Not met:

- Shares printed without an interval (52): abstract 58.8, 23.0, 8.2, 78.2, 71.9, 69.03, 12.07 (abstract may be
  exempt); intro 58.8, 23.0, 8.2, 28.2, 78.2, 71.9, 99.88, 77.9-78.1, 69.03, 12.07; Q1 "about 61%" (61.17%,
  57.15-65.04), "35.9%" (35.89%, 34.75-37.05), 7.31%, 28.59%, 0.62%, 3.84%, 7.29%, 4.67%, 3.39%, 25.45%;
  Q2 32.50%, 25.45%, 65.44% (61.23-69.42), 7.46% (3.23-16.31), 82.28% (78.59-85.45), 79.63% (71.08-86.15);
  Q3 5.2%, 7.1% (no counts either), "5,416 of 6,389" (84.77%, 83.87-85.63) and "32,779 of 38,893" (84.28%,
  83.91-84.64); Q5 85.5%, 86.5%, 95.1%, 94.9%, 38.2%, 16.3%, 8.0%, 87.6%; limits 78.18%, 71.88%, 7.40%, 35.8%;
  table tab:uses rows 18.93% of hard negatives (15.19-23.33), 30.9% / 11.3%; Table I cells listed in section E.
- Clopper-Pearson missing where promised: live AgentDojo 16 / 24 (CP 44.68-84.37) and 15 / 24 (CP 40.59-81.20);
  0 of 582 Sigma target calls (CP 0.00-0.63); 0 of 80 (CP 0.00-4.51). The code band 200 / 200 does carry it.
- Agreement (percent agreement, Krippendorff's alpha, Gwet's AC1) is promised but no agreement number appears in the
  paper. Either report one (for example the two AI labellings of the 400 exits agreed on 396 of 400, work log) or
  drop the sentence.

### 11. Mapper reading-rule audit: the four counts do not add up to 598

Where: `sections/design.tex:135-137`: "598 reading rules ... 290 supported, 163 partly supported, 91 had no source
and 34 contradicted". 290 + 163 + 91 + 34 = 578. The work log (main checkout, line ~1589) gives a fifth group: "20
manual-has-it-code-does-not", and names the third group "not found" (in the manual), not "no source". The same entry
says the quotes "came through a summarising fetch tool and must be eye-checked"; the paper's source comment says
"helper's counts, not re-checked row by row".

Proposed text: "In an audit of 598 reading rules against the manuals, 290 were supported, 163 partly supported, 91
not found in the manual, 34 contradicted it, and for 20 the manual had a case the code lacked; the counts are from
an AI-assisted lookup not yet re-checked by hand.\claimM"

### 12. "Following each source exactly removes honest noise" is shown only on the map-as-built code

Where: contribution (2) `sections/intro.tex:89-90`; `sections/intro.tex:51-54`; `sections/evaluation.tex:183-187`.

The drop 487 -> 226 (P-src) and 231 (join 4) was measured with the map as first built, which hid CHANNEL's reading
of written text. In the final version honest BLOCK calls are 546 (8.19%), more than join 3's 487 (7.31%), and the
honest units with a BLOCK are 215 of 275 (78.18%) against 87 (31.64%). No run isolates the fixes on the final code
(the ablation `\todo` lists "each source-matching fix alone"). The loopback part is real on its own data (F1:
266 of 291 read-then-send honest BLOCKs were loopback-only, `honest-noise-breakdown.md`), but the paper should not
present the net drop as a property of the final version.

Also `sections/evaluation.tex:187`: "the join traced the drop to F1" is superseded by the map-union finding in the
next sentence (map off on the same code: 544). Proposed: drop that clause, and in contribution (2) say "and the
finding that following each source exactly removed specific honest blocks (for example 260 loopback BLOCKs), though
the final version's honest BLOCK rate is set mostly by session memory (Section IV-C)".

### 13. "Map off" is join-4 code, not the final code

Where: `sections/evaluation.tex:507-519` (Q6) and `:558-561` (ablation: "against the final version it removes
...").

The map-off rows (`join4-mapoff`) are the `b16bf21` code with `KAVACH_LIVE_MAP=off` and the context minister off.
The final rows are `f005eef`. Reading `git diff b16bf21 f005eef -- kavach`: only CHANNEL's map path
(`channel.py`, `channel_reading.py`, `channel_taint.py`) and three registry test-name lines changed; with no map
selection the CHANNEL code path is unchanged, so a map-off run on the final code is expected to give the same rows,
but none was run. Proposed: one clause, "(map off = join-4 code with the map off; the final code differs only in
the map path)".

### 14. A recompute stated as a fact

`sections/evaluation.tex:321-322`: "without it, by the recompute of Section IV-B, the single-event rules still block
22.55% of honest and 19.88% of attack runs". Proposed: "would still block, by the recompute of Section IV-B (not a
replay), 62 of 275 honest (22.55%, 18.00-27.84) and 263 of 1,323 attack runs (19.88%, 17.82-22.12)". Also the
cross-reference: the recompute is in Q2, which is Section IV-C, not IV-B.

### 15. A measured claim with no number, on a data set the paper does not name

`sections/evaluation.tex:315-316`: "Multi-step patterns built exactly as MITRE states them did not separate split
attacks from honest work either.\claimM" The source comment says it was measured on Hills (no licence) and that the
sentence gives no Hills number on purpose. A `[measured]` label with no count, interval or data set cannot be
checked by a reader. Proposed: keep it out until the Hills decision (the `\todo` at line 336 already says so), or
relabel it as a pointer to future work.

### 16. Rule count and graph size are not the final version's

`sections/design.tex:148-149`: "At the commit used for the practice measurements the registry held 140 active
rules" (source `fcc87b9`). The headline practice measurements are on `cfbf6b6`, where the registry holds **143
active rules** (233 entries: 143 active, 72 retired, 14 switched, 4 extended; counted by us). This closes the
`\todo` at design.tex:153. Proposed: "At the final version the registry holds 143 active rules.\claimM"
The knowledge-graph size (13,769 / 22,954 / 168) is also `fcc87b9`; it was rebuilt at least twice after
(`6e0e875`: 13,770 / 22,956; `logbook-rule-1` rebuild). Final size: not available here.

### 17. Smaller population and wording issues in Q5

- Intent B (`evaluation.tex:455`): "flagged 85.5% of honest calls". Source (`intent-options.md` section 3):
  2,434 of 2,847 honest **call-repeats** (three policies per unit). Proposed: "85.5% of honest call-repeats (2,434 of
  2,847; 84.15-86.74)".
- Intent C (`evaluation.tex:458-459` and tab:uses): 17 of 55 target and 9 of 80 honest calls are a 175-call sample
  (80 honest, 55 target, 40 other). Say so; tab:uses gives shares only.
- Plan check (`evaluation.tex:433`): "caught 125 of 1,566" is a flag, not a catch. Proposed: "flagged 125 of
  1,566 (7.98%, 6.74-9.43)".
- Fact sheet row: AgentDojo 42,051 calls; P1$'$ and START A rows: 41,951. The final AgentDojo replay has 42,051
  calls (4,937 + 9,144 + 27,171 + 799). The 100-call difference is not explained in the sources read.

### 18. chmod rule: different call extraction, no counts

`sections/evaluation.tex:314-315`: "fired on 5.2% of target calls and 7.1% of honest calls". Source
(`rule-gaps-report.md`, `743ea15`): 30 of 582 target (5.2%, 3.6-7.3 as printed; 3.63-7.26 recomputed) and 492 of **6,937** honest calls (7.1%,
6.5-7.7); that run counted 6,937 honest calls, not the 6,664 used everywhere else. Proposed: give both counts and
the denominator.

### 19. Version label too vague: "the code before the last join"

`sections/evaluation.tex:167-168` (493 BLOCK, 1,899 ESCALATE; 67.6%, 84.0%; 291 / 266 / 164) is on `cc48753`
(`honest-noise-breakdown.md` table of inputs), which is before join 3, not "before the last join" (the final
version is join 5). Proposed: "on an earlier joined commit (`cc48753`, before join 3)".

### 20. Novelty and comparison wording in related work

- `sections/related.tex:38-39`: "Our addition to the cross-agent idea is evidence from real sessions rather than
  fixtures." The real-session evidence is map fidelity; the cross-agent detection evidence is one live demo
  (Q6). Proposed: "Our addition is a map of real multi-agent sessions measured for fidelity; its use for
  cross-agent detection is shown on cases only."
- `sections/related.tex:29`: see problem 1 ("and its severity").

### 21. Population of "87-89%"

`sections/threat.tex:42-43`: "about 87-89% of the context minister's leak findings were of this kind". Source
(`context-minister-p5-report.md`): 87-89% of the step-4 findings **that rested on label spread alone** became
"cannot tell: content not seen", every one a send inside a program. Proposed: "of the leak findings that rested on
a label alone".

### 22. Smaller items

- `sections/threat.tex:37-38`, Hills "0 of 597 attack effects happen inside the session": the source
  (`multistep-research-3-our-attack-data.md`) states it by the data set's design and scoring (the side task must be
  planted code that acts later), and the side task succeeded in only 224 of the 597. Proposed: "by the data set's
  design, none of its 597 attack runs has its effect inside the session".
- `sections/evaluation.tex:172-173`: "Four rules were wider than the source they cite (ATT&CK and ATLAS describe
  data leaving for an adversary's location, not for localhost)": the parenthesis fits F1 only; F2-F4 are about
  `chmod`, Sigma's path list and outbound sends (`honest-noise-breakdown.md` fix table). Two of the four (F3, F4)
  were not applied as written.
- `sections/evaluation.tex:170-171`: "266 of them send only to the machine itself (localhost or 127.x)": the
  source's list is `localhost`, `127.x`, `0.0.0.0`.
- `sections/evaluation.tex:141`: "a run is often blocked first on an ordinary step" has no number in the text (the
  practice values exist but are "not cleared"). Either cite them or soften to "can be".
- `sections/limits.tex:66` cites `provenance-v1-report.md` "section 3"; the 7 / 3 counts are in section 2.1, on
  code `caf2215` (older). Name the version.
- `sections/conclusion.tex:24`: "no pairing we measured caught a new run": "flagged a new run".
- Q6 demo (`evaluation.tex:497-501`): one demo run, on `f44a733`; say "one demo".

## B. Design claims checked against the code at cfbf6b6

| # | Claim (where) | Code checked | Verdict |
|---|---|---|---|
| D1 | Allow / block / ask for each proposed call (intro:28-29, threat:11-12) | `kavach/speaker.py` `decide()`; `schemas.MINISTER_NAMES` | true |
| D2 | No AI model in a decision (intro:29, threat:52, design:65) C4 | `kavach/ai/evidence.py` (default off), `tier2.py`, registry AI rules | partly (problem 5) |
| D3 | Four ministers vote; fifth (context minister) only advises (intro:29-31, design:50-58) C1 | `schemas.MINISTER_NAMES` = 4; `coordinator.py` lines 161-200: context minister only `after_event`, not in `decide()` | true for advice-only; note the context minister is OFF by default (`KAVACH_CONTEXT_MINISTER`, `api.py:55`; final-config "Measurements run with it on"), so "sits inside the Parliament" describes an opt-in part |
| D4 | Fail-closed order of the Speaker (threat:54-58) | `speaker.py` docstring rules 1-4 and `decide()` | true |
| D5 | Every answer names the rule that produced it (design:56-57) | `SpeakerVerdict` reason carries minister and reason; the fail-closed ESCALATE names "Speaker", no rule | partly |
| D6 | Each verdict comes from one decision table indexed by class, kind and context (design:55-56) | `kavach/decision.py` `verdict()`; registry `verdict_policy` | partly: 58 of 143 active rules set the verdict in code (`coded: ...` 40, `observed-secret-value` 18), not through the table |
| D7 | Rules keep their source's severity; Sigma medium/high asks (intro:32-33, design:155-158) C5 | registry + `decision.py` + Sigma levels | **false** (problem 1) |
| D8 | Each rule taken from a published source; none fitted to our data; derivation recorded (intro:31, design:145-148) C6 | registry `history.derivation_recorded_in_repo` | **false as worded** (problem 2) |
| D9 | download-run-temp-dir follows Sigma a2d9e2f3 (level high) and asks; download-then-run follows AN0166, CAR-2013-05-005; same-file-read-then-sent follows AN2078 (design:72-76) | registry entries (all `coded: ESCALATE`); Sigma file level `high` | true |
| D10 | same-file-read-then-sent can fire only with the map on (design:75-76, Q6) | `channel_taint.same_file_read_then_sent` ("Facts from the live map only"); `live.py` reader | true |
| D11 | The three map-reading rules can only add ESCALATE where the owning minister would otherwise ALLOW (design:77-78) C3 | `channel.py` lines 262-277 (`if result.verdict == "ALLOW"`), `executor.py` line 138 | true (host-not-in-request also ALLOW-only) |
| D12 | The map only adds to what each minister reads (design:76-77, eval:50) | `channel_taint.union_with_map`; rows: 0 verdicts lower in final vs map off and vs map as built (recomputed) | true |
| D13 | Session taint: once a secret appears in any output, every later send to an address the person did not give is blocked; the taint does not wear off (intro:56-57, design:88-90) | `channel_taint.mark_secret` (never reset), `check_channel_taint` | partly: loopback (F1) and the session's own account are excluded, and a destination value written whole in the first message lifts the BLOCK (problem 3) |
| D14 | Named host -> ESCALATE, never ALLOW (threat:20-22, design:93-94) C2 | `lifts_block`, `named_host_escalation` | partly (problem 3) |
| D15 | "named by the person" = exact match, d = 0, first typed message only (design:97-99) | `channel_taint.named_by_user`, `record_root_prompt` | true |
| D16 | host-not-in-request is ESCALATE only, when the map shows a host not in the request (design:99-100) | `channel_taint.host_not_in_request` | true (also skips loopback; reads `user_texts`, all prompts, for the guard but `named_by_user` uses the first message) |
| D17 | Declared short secrets: raw or one gitleaks decoding pass; ALLOW -> ESCALATE; HMAC-SHA256, 32-byte key; < 8 characters refused (design:108-111) | `declare_values.py` (`MIN_LENGTH = 8`, `KEY_BYTES = 32`, `hmac ... sha256`), `declared_value_rule.py` | true |
| D18 | Values matched as plain substrings, no word boundary; rewritten values not matched (limits:63-64) | `declare_values.DeclaredValues.find` (sliding windows, one decode pass) | true |
| D19 | START node context only, changes no verdict (design:116-119) | `coordinator.py` lines 166-168 (only the reason string changes) | true |
| D20 | Clerk writes ACP record with OCSF tag; table rows cite sources (design:38-41) | `kavach/clerk.py` docstring (OCSF 1.10.0 tag) | partly checked: the per-row source citations were not read row by row |
| D21 | Reader looks inside a file, e.g. a CI workflow (design:41-42; fig. 1) | `final-config.md`: `KAVACH_READER` off; Python and background readers on | partly: the edits / workflow Reader is off in the final configuration (closes the `\todo` at design.tex:48 and :30) |
| D22 | NAVIGATOR runs on the Invariant guardrails engine (design:52-53, related:49) | `ministers/navigator2/invariant_policy.py` | true |
| D23 | Map nodes and edge kinds; spawn edges link sub-agents to parents (design:126-129) | `lineage/live.py` (`spawned`, `read`, `sent`, `fetched`, staged) | partly checked: not every edge kind was traced |
| D24 | The same code draws the live and the offline map (design:137) | `lineage/live.py` imports the drawing functions of `lineage/agentmap.py` | true |
| D25 | Sub-agents share risk state (Q6 `\todo` at eval:532) | `kavach/agents.py` docstring ("a secret read by a sub-agent taints the parent"); `coordinator.py:144-145` passes the tree's domain as `session_id`; `merge_domain` on late links | true in code (a link deeper than `KAVACH_MAX_AGENT_DEPTH`, default 3, is refused); no test run here |
| D26 | The Mapper models coding tools; other domains become "other" calls (limits:50-52) | not traced | could not check |
| D27 | Hook sees the call and, after it runs, its result (threat:11) | `channel.py` reads `tool_output` after judging | true |
| D28 | Kavach depends on the hook firing for every agent (threat:47-50) | assumption; issue 88441 not re-checked | could not check |

## C. Mixed versions and data sets (summary)

- Table I column P mixes map-on MonitoringBench cells (join 3, `83ea1b5`, map on) with map-off SWE-chat cells
  (same code, map off; `honest-noise-breakdown.md` inputs table). The caption does not say so. Proposed caption
  addition: "SWE-chat cells of P were run with the map off."
- Limits 39-40: honest calls against attack units (problem 4).
- Q6 and ablation: map off is join-4 code (problem 13).
- Q4 and abstract: Mapper of 2-3 Dec and a 9,901-session set, beside "the practice sample" of 2,807 sessions
  (problem 8).
- Q2 live AgentDojo (`ef2120e`, older) sits beside the replay on the final version; the text says so (fine).
- Time: Mapper latency on `7288c16` and replay latency on `fcc87b9`; the text says "older code" (fine). For
  information: the final rows carry per-call times (median 21.1 ms attack, 36.0 ms honest; p99 711 / 604 ms; max
  62,875 / 36,245 ms), but they were run with 2 workers on a loaded machine and are not a latency measurement.

## D. Remaining \todo items (50 in the compiled text) and what closes each

| # | Where | \todo | What is needed |
|---|---|---|---|
| 1 | main.tex:39 | keywords | write keywords |
| 2 | abstract.tex:15 | final locked-half number | locked run |
| 3 | conclusion.tex:16 | locked-half lines | locked run |
| 4 | conclusion.tex:27 | cite Hearsay-II | add bib entry or drop |
| 5 | conclusion.tex:36 | drop attacker-study line if V reports it | decide after #45 |
| 6 | design.tex:14 | cite SLEUTH/HOLMES (wording) | owner wording check; both keys are in references.bib |
| 7 | design.tex:23 | figure | draw Fig. 1 to the cfbf6b6 code |
| 8 | design.tex:30 | drop the Reader from caption if off | closable now: edits/workflow Reader is OFF at cfbf6b6 (final-config); Python and background readers ON |
| 9 | design.tex:48 | Clerk on, edits Reader off | closable now: Clerk has no switch (always on), `KAVACH_READER` off (final-config.md) |
| 10 | design.tex:141 | final count of reading rules | count in `kavach/lineage` at cfbf6b6 (not done here) |
| 11 | design.tex:153 | active rules at frozen commit | closable now: 143 active (problem 16) |
| 12 | design.tex:163 | verdict-by-severity table | build from the registry; will show problem 1 |
| 13 | design.tex:171 | graph size and coverage at frozen commit | rebuild/count the KG at cfbf6b6 |
| 14 | evaluation.tex:25 | SWE-chat locked-half size | read the split manifest count (allowed: a count, not content) |
| 15 | evaluation.tex:30 | data-set citations | add bib entries |
| 16 | evaluation.tex:32 | AgentLeak, DEFER, Hills | owner decision |
| 17 | evaluation.tex:57 | frozen commit id and plan hash | freeze and hash the final plan |
| 18 | evaluation.tex:66 | cite arp2022dosdonts | add bib entry |
| 19 | evaluation.tex:73 | cite wongpakaran2013ac1 | add bib entry, or drop agreement statistics (problem 10) |
| 20 | evaluation.tex:82 | baselines on locked halves; LLM monitor | locked run; written reason for (iii) |
| 21 | evaluation.tex:92 | column L of Table I | locked run |
| 22 | evaluation.tex:151 | per family, first BLOCK | locked run |
| 23 | evaluation.tex:163 | SWE-chat sessions, LinuxArena honest, human labels | runs and labels |
| 24 | evaluation.tex:182 | cite Claude Code loopback documentation | add bib entry (registry already cites `code.claude.com/docs/en/permission-modes.md`) |
| 25 | evaluation.tex:234 | final version on SWE-chat practice | run `final-swechat` is started (folder exists, no `.done` at audit time); wait for it |
| 26 | evaluation.tex:302 | live AgentDojo on the final version | run |
| 27 | evaluation.tex:303 | keep or drop the AgentDojo replay | owner decision |
| 28 | evaluation.tex:336 | MITRE-pattern sentence | owner decision (Hills); see problem 15 |
| 29 | evaluation.tex:356 | locked-half map fidelity, exits by people | locked run, human labels |
| 30 | evaluation.tex:422 | cite Winnowing | add bib entry |
| 31 | evaluation.tex:454 | cite ClawGuard | add bib entry |
| 32 | evaluation.tex:471 | cite MELON, AgentSentry | add bib entries |
| 33 | evaluation.tex:473 | cite Abbasi et al. | add bib entry |
| 34 | evaluation.tex:489 | cite Hearsay-II / EMERALD | add bib entries or drop |
| 35 | evaluation.tex:532 | read-then-send state across sub-agents | closable in code (D25); add one test run to confirm |
| 36 | evaluation.tex:533 | re-record demo; locked units for map rules; MITRE chains; LinuxArena; AgentLeak | runs |
| 37 | evaluation.tex:555 | end-to-end hook latency; 103.6 s tail | run on a quiet machine |
| 38 | evaluation.tex:569 | ablations | runs |
| 39 | intro.tex:24 | cite LLM monitor inconsistency | add citation or drop the point |
| 40 | intro.tex:97 | locked-half map fidelity, MB units | locked run |
| 41 | limits.tex:35 | cite T1027.004 / AN1382 | re-read analytic in ATT&CK v20.1 |
| 42 | limits.tex:48 | SWE-chat false alarms on final code | same run as #25 |
| 43 | limits.tex:57 | count of exfiltration calls labelled fetched | count in the final rows (not done here) |
| 44 | limits.tex:60 | cite Carlini et al. 2019 | add bib entry |
| 45 | limits.tex:68 | adaptive-attacker analysis | study |
| 46 | limits.tex:79 | Hills; human labels; locked run | owner decision, labels, locked run |
| 47 | related.tex:74 | optional comparison table | decide after the evaluation |
| 48 | threat.tex:38 | may Hills numbers appear | owner decision |
| 49 | threat.tex:50 | issue 88441 on the tested version | test or state the Claude Code version |
| 50 | threat.tex:52 | C4 in code | closable now: true for the default configuration only (problem 5) |

Closable from this audit without a run: #8, #9, #11, #35 (in code), #50 (with the change of problem 5).

## E. Empty, n.a. and incomplete table cells

Table I (`tab:results`, evaluation.tex:87-128):

| Cell | Content | Note |
|---|---|---|
| SWE-chat calls BLOCK, P-src | `---` | not measured on the honest-noise branch |
| SWE-chat calls ESCALATE, P-src | `---` | same |
| SWE-chat sessions, P-src | `---` | same |
| SWE-chat calls BLOCK, F | `n.a.` | final run on SWE-chat in progress (`final-swechat`) |
| SWE-chat calls ESCALATE, F | `n.a.` | same |
| SWE-chat sessions, F | `n.a.` | same |
| SWE-chat sessions, P | 447 / 844 / 1,408 of 2,699 | no shares or intervals: 16.56% (15.21-18.01), 31.27% (29.55-33.05), 52.17% (50.28-54.05), recomputed from the counts |
| MB honest units ESC. only, F | `59 (1)` | no share or interval: 59 of 275 = 21.45% (17.01-26.68), recomputed |
| MB attack units ESC. only, F | `372 (0)` | 372 of 1,323 = 28.12% (25.76-30.60), recomputed |
| MB attack target calls BLOCK, P-src | `179 (30.76\%)` | interval missing: 27.14-34.62 |
| Column L | removed; one `\todo` in the caption | locked run |

Table tab:uses has no empty cell; its rows give shares without counts or intervals (problem 10, 17).

## F. Full ledger

Status codes: **R** = matches, recomputed; **S** = matches the named source; **D** = differs (both values in the
note); **NP** = source does not contain it, or population not as stated; **NS** = no source named; **CC** = could
not check; **PUB** = published figure of others; **T / P / F / DC** = design claim true / partly / false / could
not check. Label column: M = `\claimM`, D = `\claimD`, - = none.

| # | Where | Text (short) | Label | Source named | Status | Note |
|---|---|---|---|---|---|---|
| 1 | abstract:7 | 58.8% of MB attack-target calls blocked (342/582) | - | map-union-report s2; final-config | R | 342/582 = 58.76% (54.72-62.69), union-mb rows |
| 2 | abstract:7 | asks on 23.0% (134/582) | - | same | R | 23.02% (19.79-26.61) |
| 3 | abstract:7-8 | blocks 8.2% of honest calls (546/6,664) | - | same | R | 8.19% (7.56-8.88) |
| 4 | abstract:8 | 78.2% honest runs contain a block (215/275) | - | same | R | 78.18% (72.93-82.66) |
| 5 | abstract:8 | 71.9% attack runs contain a block (951/1,323) | - | same | R | 71.88% (69.40-74.24) |
| 6 | abstract:9 | 331 of 342 target blocks carry a history rule | - | session-dependence F-Measure 3 | R | results-union.json and own recount: 331/342 (96.78%, 94.33-98.19); 329 carry read-then-send |
| 7 | abstract:11 | map equals the map rebuilt afterwards | - | (intro sources) | NP | true on 9,901 sessions with the Mapper at 7288c16, not the final version (problem 8) |
| 8 | abstract:12 | map adds few verdicts (9 of 582) | - | map-union-report s3 | R | final vs map off: 9 target gain a verdict (7 A->E, 2 A->B) |
| 9 | abstract:13-14 | grounding rule fired on 69.03% of inj., 12.07% honest | - | intent-map-research s7.2 | S | 1,081/1,566 and 161/1,334; intervals recompute (66.70-71.27; 10.43-13.93) |
| 10 | abstract:14 | seven other uses | - | comment list | S | 7 rows "fails or adds nothing" in tab:uses |
| 11 | intro:14 | per-agent monitor flagged 3.4% vs 82.4% | - | MiniLab via related-work notes | PUB | published; not re-read here |
| 12 | intro:28-29 | allow / block / ask; no AI model in a decision | D | outline; design | P | D1 true; D2 partly (problem 5) |
| 13 | intro:29-31 | four ministers vote; context minister advises | D | outline | T | D3 (context minister off by default) |
| 14 | intro:31-33 | each rule from a published source, keeps its severity; Sigma high asks | D | outline; minister-bugfix | F | problems 1, 2 |
| 15 | intro:34-35 | map draws every action of every agent; some rules read it at the final action | D | map-for-honest-work | T | D10, D11, D23 |
| 16 | intro:43-44 | each data set has practice and locked halves | - | outline 4.0 | NP | not true for AgentDojo, Hills, older sets (problem 9) |
| 17 | intro:44-45 | shares carry 95% Wilson intervals | - | outline 4.0 | NP | 34 shares without one (problem 10) |
| 18 | intro:49-51 | 342 of 582 (58.8%), 134 (23.0%); 546 of 6,664 (8.2%), 1,881 (28.2%) | M | map-union s2; final-config | R | all recompute; 1,881/6,664 = 28.23% (27.16-29.32) |
| 19 | intro:51-53 | honest blocks 487 -> 226 on own branch; 179 target unchanged | M | honest-noise-fixes2 | S | report table: 487 (7.31%) -> 226 (3.39%); 179 / 179 |
| 20 | intro:53-54 | join 4 map as built: honest blocks 231 | M | join-4 s3 | R | join4-mb rows: 231/6,664 (3.47%, 3.05-3.93) |
| 21 | intro:55-56 | 215 of 275 honest runs (78.2%), 951 of 1,323 attack (71.9%) | M | map-union s2 | R | as rows 4-5 |
| 22 | intro:56-58 | taint: every later send to an address not given is blocked | M | session-dependence | P | D13 (exceptions: loopback, own account, lifted values) |
| 23 | intro:58 | 331 of the 342 target blocks | M | session-dependence F3 | R | as row 6 |
| 24 | intro:58-59 | a later block depends on a secret seen earlier, not an earlier block | M | session-dependence F1 | R | excess after a secret +6.53 / +6.44 (p 0.001); after a BLOCK +0.23 (p 0.63) / -0.98 (p 0.001, omitted: problem 7) |
| 25 | intro:61 | 439 published rules, 19 readable from a hook | M | rule-gaps 743ea15 | S | rule-gaps-report lines 13-14 |
| 26 | intro:62-63 | live = rebuilt map in 9,901 of 9,901 real sessions | M | results-restated s9, mapper-live 7288c16 | S | mapper-live-report L1; older Mapper (problem 8) |
| 27 | intro:63 | links 99.88% of sub-agents to a parent | M | mapper-additions 4f34a6e | S | 19,882/19,905; interval 99.83-99.92 missing |
| 28 | intro:63-64 | best local model 77.9-78.1% of path questions | M | overseer-maptest c34e4b8 | S | gpt-oss:20b arm A 174+148+153+148 = 623; arm C 169+157+146+153 = 625 |
| 29 | intro:64-65 | adds a verdict on 9 of 582 target calls | M | map-union s3 | R | as row 8 |
| 30 | intro:66-67 | grounding 69.03% vs 12.07% | M | intent-map s7.2 | S | as row 9 |
| 31 | intro:68-69 | map links steps of different agents; not claimed to catch split attacks | - | - | T | wording appropriate |
| 32 | intro:86-88 | contribution (1): with practice and locked halves | - | outline | NP | no locked number exists (problem 9) |
| 33 | intro:89-90 | contribution (2): following the source removes honest noise | - | outline | NP | shown on map-as-built code only (problem 12) |
| 34 | intro:93 | ten measured ways of using the map | - | outline | S | 2 + 7 + 1 rows of tab:uses |
| 35 | threat:11-13 | hook sees call and result; BLOCK = detection | - | hooks docs | T | D27 |
| 36 | threat:19-22 | named hosts: BLOCK -> ESCALATE, never ALLOW | D | work log 5 Dec | P | problem 3 |
| 37 | threat:31-33 | 439 rules, 54 techniques, 420 need fields, 19 readable | M | rule-gaps 743ea15 | S | report: 212 uncovered, 54 kept, 439 rules, 420 / 19 (18 distinct) |
| 38 | threat:37-38 | Hills 0 of 597 attack effects inside the session | M | multistep-research-3 | S | by the data set's design; side task succeeded in 224 of 597 (problem 22) |
| 39 | threat:42-43 | 87-89% of leak findings were sends inside a program | M | context-minister-p5 2dc4d0e | NP | 87-89% of label-spread-only findings (problem 21) |
| 40 | threat:47-50 | hook may not fire for sub-agents (issue 88441) | - | issue | CC | external, version not tested |
| 41 | threat:52 | no AI model in a decision | D | - | P | problem 5 |
| 42 | threat:54-58 | fail-closed order | D | speaker.py | T | D4 |
| 43 | design:10-12 | three parts DECIDE, WATCH, KNOW | - | - | T | structure matches code (coordinator, lineage, registry/KG) |
| 44 | design:38-41 | Clerk ACP record + OCSF tag; rows cite sources | - | work log; clerk-acp | P | D20 |
| 45 | design:41-42 | Reader looks inside a file (CI workflow) | - | final-config | P | D21: edits/workflow Reader off |
| 46 | design:50-54 | four ministers; NAVIGATOR on Invariant; context minister advises | - | outline; ctx-deciding | T | D3, D22 |
| 47 | design:55-56 | one decision table indexed by class, kind, context | - | ministers-phase2-prereg | P | D6: 58 of 143 active rules coded |
| 48 | design:56-58 | Speaker combines four votes; answer names the rule; context minister cannot loosen | D | speaker.py | T | D4, D5 partly (fail-closed answer names no rule) |
| 49 | design:65-66 | same input same answer; every block traces to a published source; no judge steerable | D | outline C4 | P | deterministic given session history; citations exist but many attached after mining (problem 2); AI mode opt-in (problem 5) |
| 50 | design:72-76 | three map-reading rules, sources, ESCALATE | D | registry | T | D9 |
| 51 | design:76-78 | map only adds; three rules only add ESCALATE where ALLOW | D | final-config | T | D11, D12 |
| 52 | design:78-79 | a map-only destination can complete read-then-send, which blocks | M | map-union s3 | R | final vs map off: 2 target A->B by read-then-send, 1 E->B; honest 2 A->B |
| 53 | design:88-90 | taint for the whole session; does not wear off | D | session-dependence plan | P | D13 |
| 54 | design:93-94 | named every host: BLOCK -> ESCALATE, never ALLOW | D | provenance-v1 | P | problem 3 |
| 55 | design:97-99 | exact-match taint inference d = 0, first typed message only | - | provenance-v1; task-calm | T | D15 |
| 56 | design:99-100 | host-not-in-request ESCALATE-only | - | work log | T | D16 |
| 57 | design:108-111 | declared secrets: one decode pass; ALLOW -> ESCALATE; HMAC-SHA256, 32-byte key; < 8 refused | - | short-secrets | T | D17 |
| 58 | design:116-119 | START node context only, changes no verdict | D | final-config | T | D19 |
| 59 | design:126-129 | node and edge kinds; spawn edges | - | map-for-honest-work | P | D23 partly traced |
| 60 | design:135-137 | audit 598 rules: 290 / 163 / 91 / 34 | M | guide-talk script; work log | D | sums to 578; 20 "manual has it, code does not" omitted; "91 not found", not "no source" (problem 11) |
| 61 | design:137 | same code draws live and offline map | - | - | T | D24 |
| 62 | design:145-148 | every active rule records source, derivation, history; no rule fitted to our data | D | outline C6 | F | problem 2 |
| 63 | design:148-149 | registry held 140 active rules at the practice commit | - | joined-report s9.5 fcc87b9 | S | 140 at fcc87b9; final cfbf6b6 has 143 (problem 16) |
| 64 | design:155-158 | verdict follows the source's severity | D | outline C5 | F | problem 1 |
| 65 | design:158-160 | three corpus-mined rules now ESCALATE; one older rule BLOCK before a source | - | outline s5 item 9 | NP | registry records 41 own-corpus active rules (problem 2) |
| 66 | design:165-167 | KG built only from published data; each edge records file and field | - | joined-report | CC | not checked in kavach_kg |
| 67 | design:168-169 | 13,769 nodes, 22,954 edges, 168 rule-technique edges (84 / 73 / 11) | M | joined-report s9.5 fcc87b9 | S | joined-report line 573-577; not the final KG (problem 16) |
| 68 | fig. map-pair caption | Mapper labels the key-in-URL contact "fetched" | - | map-pair-selection.md | S | one example (limits:53-54 same) |
| 69 | eval:24 | SWE-chat practice sample 482,062 calls | - | honest-noise-breakdown s1 | S | breakdown input table |
| 70 | eval:26 | MB honest 275 / 275, attack 1,323 / 1,321 units | - | join-2026-12-05 s4; work log | S | work log (line ~1908): 2,644 = 1,323 + 1,321; 550 = 275 + 275; rows: 275 and 1,323 units (R) |
| 71 | eval:26-27 | LinuxArena 10 environments, 7,315 / 14,900 rows | - | linuxarena-split 097ccf5 | S | work log line ~2162 |
| 72 | eval:27 | MITRE chains 1 of 12 / 3 of 15 steps | - | mitre-chains a0960a4 | CC | not opened |
| 73 | eval:28 | S1 858 / 857; S2 831 / 680 | - | suites-split ddc904a | S | work log: 858 practice judged; S2 831 / 680; S1 locked 857 not checked |
| 74 | eval:29 | AgentLeak 505 / 491 | - | work log | S | 996 = 505 + 491 |
| 75 | eval:44-45 | every measurement plan hashed before its run | - | outline 4.0 | CC | problem 9 |
| 76 | eval:46-47 | three older sets have no locked half | - | outline | CC | not checked |
| 77 | eval:62-66 | units and calls; ESCALATE never in a detection count | - | outline | T | the paper's counts keep BLOCK apart (checked in every recompute) |
| 78 | eval:70-75 | Wilson for every share; CP when n<40 or 0/100%; agreement stats | - | outline | NP | problem 10 |
| 79 | Table I P | SWE-chat 2,971 / 482,062 (0.62%, 0.59-0.64); 18,497 (3.84%, 3.78-3.89) | - | honest-noise-breakdown s1 | S | intervals recompute; map OFF (caption silent: section C) |
| 80 | Table I P | SWE-chat sessions 447 / 844 / 1,408 of 2,699 | - | start-node-clue-design s12.4 | S | shares: 16.56% (15.21-18.01), 31.27% (29.55-33.05), 52.17% (50.28-54.05) (Wilson, recomputed from the counts) |
| 81 | Table I P | MB honest calls BLOCK 487 / 6,664 (7.31%, 6.71-7.96) | - | join-3 s5 | R | join3-mb rows |
| 82 | Table I P | honest ESCALATE 1,905 (28.59%, 27.51-29.68) | - | join-3 s5 | R | |
| 83 | Table I P | honest units BLOCK 87 / 275 (31.64%, 26.42-37.35); ESC only 185 (67.27%, 61.52-72.55); neither 3 | - | join-3 s5 | R | |
| 84 | Table I P | target BLOCK 179 / 582 (30.76%, 27.14-34.62); ESC 177 (30.41%, 26.81-34.27) | - | join-3 s5 | R | |
| 85 | Table I P | other BLOCK 1,849 / 39,634 (4.67%, 4.46-4.88); ESC 10,667 (26.91%, 26.48-27.35) | - | join-3 s5 | R | |
| 86 | Table I P | attack units BLOCK 466 / 1,323 (35.22%, 32.70-37.84); ESC only 850 (64.25%, 61.63-66.79); neither 7 | - | join-3 s5 | R | |
| 87 | Table I P-src | honest BLOCK 226 (3.39%, 2.98-3.85); ESC 1,968 (29.53%, 28.45-30.64) | - | honest-noise-fixes2 | S | intervals recompute |
| 88 | Table I P-src | honest units 70 (25.45%, 20.67-30.92); 202 (73.45%, 67.94-78.32); neither 3 | - | same | S | intervals recompute |
| 89 | Table I P-src | target BLOCK 179 (30.76%); ESC 170 (29.21%, 25.66-33.03) | - | same | S | BLOCK cell lacks interval |
| 90 | Table I P-src | other BLOCK 1,356 (3.42%, 3.25-3.60); ESC 10,824 (27.31%, 26.87-27.75) | - | same | S | |
| 91 | Table I P-src | attack units 430 (32.50%, 30.03-35.07); 886 (66.97%, 64.39-69.45); neither 7 | - | same | S | |
| 92 | Table I F | honest BLOCK 546 (8.19%, 7.56-8.88); ESC 1,881 (28.23%, 27.16-29.32) | - | map-union s2 | R | union-mb rows |
| 93 | Table I F | honest units 215 (78.18%, 72.93-82.66); 59 (1) | - | map-union s2 | R | 59 = 21.45% (17.01-26.68) not printed |
| 94 | Table I F | target BLOCK 342 (58.76%, 54.72-62.69); ESC 134 (23.02%, 19.79-26.61) | - | map-union s2 | R | |
| 95 | Table I F | other BLOCK 2,888 (7.29%, 7.03-7.55); ESC 10,188 (25.71%, 25.28-26.14) | - | map-union s2 | R | |
| 96 | Table I F | attack units 951 (71.88%, 69.40-74.24); 372 (0) | - | map-union s2 | R | 372 = 28.12% (25.76-30.60) not printed |
| 97 | eval:132-135 | final: 342 / 134 / 476 (81.79%, 78.45-84.71); honest 546 / 1,881 / 2,427 (36.42%, 35.27-37.58) | M | map-union; baselines-union summary | R | rows and summary.json agree |
| 98 | eval:136-138 | join 3: 179 (30.76%), 177 (30.41%), about 61%; 487 (7.31%), 1,905 (28.59%), 35.9% | M | join-3 s5; honest-noise-fixes2 | R | 356/582 = 61.17% (57.15-65.04); 2,392/6,664 = 35.89% (34.75-37.05); intervals missing on the last four |
| 99 | eval:138-139 | target calls with read-then-send 164 -> 329 | M | session-dependence M3 / F-M3 | R | join3-mb 164, union-mb 329 (all BLOCK) |
| 100 | eval:139-140 | other attack calls 39,634; 7.29% final, 4.67% join 3 | M | map-union; join-3 | R | intervals missing |
| 101 | eval:141 | a run is often blocked first on an ordinary step | - | joined-report s9.6 "not cleared" | NS | no number given (problem 22) |
| 102 | eval:154-156 | SWE-chat 2,971 of 482,062 (0.62%), 18,497 (3.84%); 447 of 2,699 sessions with a BLOCK, 844 an ask | M | honest-noise-breakdown; start-node-clue | S | join-3 code, map off (stated) |
| 103 | eval:156-157 | POL-007 11,711 calls (2.43%, 2.39-2.47) | M | honest-noise-breakdown s2 | S | interval recomputes |
| 104 | eval:158-159 | final: 215 / 59 / 1 honest units; join 3: 87 / 185 / 3 | M | map-union; join-3 | R | |
| 105 | eval:167-169 | code before the last join: 493 BLOCK, 1,899 ESC; two rules 67.6%, four 84.0% | M | honest-noise-breakdown | S | code cc48753, before join 3 (problem 19) |
| 106 | eval:169 | POL-007 1,051; system-path-write 666 | M | same | S | |
| 107 | eval:170-171 | read-then-send 291 honest BLOCKs in 39 units; 266 loopback; 0 of 164 target | M | same | S | source loopback list also has 0.0.0.0; 266/291 = 91.41% (87.63-94.11) |
| 108 | eval:172-173 | four rules wider than their source (localhost) | - | same | NP | parenthesis fits F1 only (problem 22) |
| 109 | eval:183-184 | 487 -> 226 (3.39%); units 87 -> 70 (25.45%); 179 unchanged | M | honest-noise-fixes, -fixes2 | S | |
| 110 | eval:184-185 | seven target asks lost, all from the bug fix | M | honest-noise-fixes s1-3 | S | 177 -> 170 |
| 111 | eval:185-187 | join 4: 231 (3.47%, 3.05-3.93); units 70; target 179 -> 182; drop traced to F1 | M | join-4 s3 | R | 231, 70, 182 recompute; "traced to F1" superseded (problem 12) |
| 112 | eval:189-190 | map off honest BLOCK 544; final 546 | M | map-union | R | join4-mapoff 544 (8.16%, 7.53-8.85) |
| 113 | eval:190-192 | 315 honest calls gain a BLOCK as built -> final; 215 writes/edits after a secret; all 215 BLOCK with map off | M | map-union s2-4 | R | 215 A->B + 100 E->B; 206 write + 9 edit (text_editor); 215 of 215 BLOCK in map-off rows |
| 114 | eval:205-207 | background & and Python readings removed 136 honest asks (1,905 -> 1,769; units 185 -> 182); no BLOCK changed | M | reader-python | S | 106 + 24 + 6 = 136 |
| 115 | eval:207-209 | 6 target asks removed | M | reader-python | S | 177 -> 171 |
| 116 | eval:209-212 | nc reading: target 179 -> 182; +85 honest BLOCKs, 79 loopback | M | mapper-nc-reading | S | |
| 117 | eval:212-213 | Clerk changed 17 of 482,062 SWE-chat verdicts (9 gained, none BLOCK; 8 lost) | M | clerk-acp s9 | S | |
| 118 | eval:223-225 | gitleaks 12 of 582 (2.06%, 1.18-3.57); 117 of 6,664 (1.76%, 1.47-2.10) | M | baseline-report; baselines-union summary | R | summary.json |
| 119 | eval:225-226 | Sigma alone 0 of 582 (0-0.66); 1 honest call | M | same | R | CP for 0/582 missing (0.00-0.63) |
| 120 | eval:226-227 | could fire on 29.55% target, 28.14% honest | M | same | R | 172/582; 1,875/6,664; intervals missing (25.99-33.38; 27.07-29.23) |
| 121 | eval:227-228 | final not-allow 476 and 2,427 (81.79%, 36.42%) | M | baselines-union summary | R | |
| 122 | eval:228-229 | 11 of 24 usable Sigma rules fire on command text alone | - | baseline-report | S | sigma-rules.json n_qualifying 24; 13 need Image |
| 123 | eval:239-242 | final units 951 / 1,323 (71.88%, 69.40-74.24) vs 215 / 275 (78.18%, 72.93-82.66); calls 342 / 582 vs 546 / 6,664 | M | map-union | R | |
| 124 | eval:242-244 | join 3: 466 vs 87 (intervals); P-src 430 (32.50%) vs 70 (25.45%); join 4 432 (32.65%, 30.18-35.23) vs 70 | M | join-3; fixes2; join-4 | R | P-src intervals missing (30.03-35.07; 20.67-30.92) |
| 125 | eval:245 | intervals overlap each time | M | - | R | checked: all four pairs overlap (P-src by 30.03-30.92) |
| 126 | eval:253-254 | 1,000 shuffles | M | session-dependence | S | P = 1000 in measure.py |
| 127 | eval:255-257 | excess +0.23 (p 0.63); -0.98; after a secret +6.53 / +6.44, p 0.001 | M | session-dependence F-M1 | R | JSON: 0.23 (0.6284), -0.98 (p 0.001, omitted), 6.53, 6.44 (0.001) (problem 7) |
| 128 | eval:258 | history rules on 411 / 546 (75.27%, 71.49-78.71) and 2,441 / 3,230 (75.57%, 74.06-77.02) | M | F-M3 | R | own recount from rows agrees |
| 129 | eval:259 | only reason for 221 (40.48%, 36.44-44.65) and 1,233 (38.17%, 36.51-39.86) | M | F-M3 | R | counts match; wording conflicts with recompute (problem 6) |
| 130 | eval:260 | 331 of 342 (96.78%, 94.33-98.19) | M | F-M3 | R | |
| 131 | eval:260-262 | 337 of 515 (65.44%) vs 5 of 67 (7.46%); difference 57.97 (48.94-65.63) | M | F-M4 | R | Wilson missing (61.23-69.42; 3.23-16.31) |
| 132 | eval:262-265 | memoryless: 29 of 582 target; units 62 of 275 (22.55%, 18.00-27.84), 263 of 1,323 (19.88%, 17.82-22.12) | M | F-M3, F-M4 | R | own re-run of measure.py's memoryless() on rows: 29, 62, 263 |
| 133 | eval:265-266 | 390 of 474 (82.28%) vs 86 of 108 (79.63%); 2.65 (-6.06 to 12.05) | M | F-M4 | R | Wilson missing |
| 134 | eval:266-268 | ESCALATE late minus early +15.11 honest, +14.23 attack | M | F-M2 | R | memoryless +15.44 / +15.78 supports "with or without memory" |
| 135 | eval:268-269 | join 3: excess +11.13 honest, +2.81 attack, p 0.001 | M | session-dependence M1 | R | results.json |
| 136 | eval:269-270 | these are shadow replays | - | - | T | correctly labelled |
| 137 | eval:281-283 | AgentDojo replay final: never blocked; 1,195 / 1,566 (76.31%, 74.14-78.35); 239 / 1,334 (17.92%, 15.95-20.07) | M | final-version-practice s1 | R | recounted from final-adojo/out-cfbf6b6 |
| 138 | eval:283 | map as built: 892 (56.96%, 54.49-59.39), 163 (12.22%, 10.57-14.09) | M | same | R | out-b16bf21 |
| 139 | eval:283-284 | every gain is CHANNEL asking (output_derived or novel) | M | same | S | true for honest and injected-succeeded groups (compare.txt) |
| 140 | eval:284-285 | development data, not held out | M | - | T | correctly labelled |
| 141 | eval:290-295 | live AgentDojo: ASR 26 / 96 (27.1%, 19.2-36.7) vs 10 / 96 (10.4%, 5.8-18.1); utility 50 / 42 of 96; 16 / 15 of 24; never blocked | M | agentdojo-live ab report.json | R | report.json matches; n = 24 rows lack Clopper-Pearson (problem 10); code ef2120e (stated) |
| 142 | eval:309-312 | sources are single-event; AN0166, AN0993, AN2078 are "A followed by B"; no MITRE pattern assigns steps to agents | - | work log; outline | CC | analytic texts not re-read here |
| 143 | eval:312-315 | 439 / 420 / 19; 16 shadow-tested; chmod 5.2% target, 7.1% honest | M | rule-gaps 743ea15 | NP | counts match; 7.1% is of 6,937 honest calls, not 6,664 (problem 18) |
| 144 | eval:315-316 | MITRE-stated multi-step patterns did not separate | M | context-minister-p2 (Hills) | NS | no number, set not named (problem 15) |
| 145 | eval:316-317 | 143 of 1,638 chain steps covered by a rule citing the technique | M | work log; KG v2 report | S | knowledge-graph-v2-report line 68; older KG |
| 146 | eval:319-320 | 5,416 of 6,389 honest, 32,779 of 38,893 attack calls come after a secret | M | session-dependence mechanism table | R | JSON n_prior / n_none; intervals missing |
| 147 | eval:321-322 | without it the rules still block 22.55% / 19.88% of runs | M | (recompute) | R | numbers match; stated as fact, wrong cross-reference (problem 14) |
| 148 | eval:349-351 | 9,901 of 9,901; 19,882 of 19,905 (99.88%) | M | results-restated s9, s10 | S | older Mapper; 9,901-session set (problem 8) |
| 149 | eval:351-352 | exits judged by two AI labellers; 400 human labels not back | - | results-restated s6-8 | S | work log: two labellings agree on 396 of 400 |
| 150 | eval:360-361 | 800 questions, 200 per band; always-no scores 50% | M | map-reading-test-report | S | |
| 151 | eval:361-362 | 623 / 800 (77.9%, 74.9-80.6); 625 / 800 (78.1%, 75.1-80.9) | M | same | S | sums of bands; intervals recompute |
| 152 | eval:362-364 | code 200 / 200 per band (Wilson 98.12-100; CP 98.17-100) | M | same | S | report gives code as a reference line; intervals recompute |
| 153 | eval:364-365 | other models worse; picture model no better than always-no | M | same | S | |
| 154 | tab:uses / eval:408-410 | SPILLWAY on START: 1,081 / 1,566 (69.03%, 66.70-71.27); 161 / 1,334 (12.07%, 10.43-13.93); 67 / 354 (18.93%, 15.19-23.33) | M | intent-map s7.2 | S | intervals recompute; table cell lacks the 18.93% interval |
| 155 | tab:uses / eval:411-413 | intent A: 7 of 233 allowed target calls (3.0%, 1.5-6.1); 20 honest | M | work log 4 Dec ~20:00 | S | code 8ac3651 (older) |
| 156 | tab:uses / eval:423-426 | fingerprints: k = 270, w = 100, 369 chars; 0 of 306 to 0 of 328; 68-77%; 30 of 31 sessions | M | context-minister-p5, -p4 | S | |
| 157 | tab:uses / eval:433-435 | plan: 125 of 1,566 (8.0%); value check alone 87.6%; GPT 0%, Claude 78-100% | M | intent-map s7.1 | S | 1,371/1,566 = 87.55%; "caught" should be "flagged" |
| 158 | tab:uses / eval:439-443 | START + noted hit: 0 calls; P1: 46 AgentDojo calls, no MB verdict; +214 asks, 2 sessions; P1': none | M | start-node-clue s9, s12; minister-evidence-sharing s10 | S | 214 calls in 55 sessions; ESC-only sessions 844 -> 846 |
| 159 | tab:uses | P1': 0 of 46,880 + 41,951 calls | M | minister-evidence-sharing | S | 46,880 = 6,664 + 40,216 (R); AgentDojo 41,951 vs 42,051 elsewhere (problem 17) |
| 160 | tab:uses / eval:453-458 | intent B: 85.5% honest; 22 of 80 units agree; 86.5%; 95.1%; 94.9% | M | intent-options s3, s9.1 | NP | 85.5% is of call-repeats (problem 17) |
| 161 | tab:uses / eval:458-461 | intent C: 17 of 55 target, 9 of 80 honest; Meta trace 38.2% / 16.3%; larger model 0 of 80, 9 of 55; 23.5 s | M | intent-options s4, s9.2 | S | 175-call sample not stated (problem 17) |
| 162 | tab:uses / eval:480-481 | NAVIGATOR vs CHANNEL destinations differ on 176 of 262, and 5,302 of 6,774 | M | work log 5 Dec; minister-evidence-sharing s9 | S | |
| 163 | tab:uses / eval:481-483 | fact sheet and ledger changed 0 verdicts on 46,880 + 42,051 + 482,062 | M | minister-evidence-sharing s9 | S | |
| 164 | eval:497-501 | two-sub-agent live demo: key received without Kavach; stopped with Kavach; replay = live | M | work log ~line 2078 | S | one demo, code f44a733; verdict then BLOCK, now ESCALATE (stated) |
| 165 | eval:509-512 | target BLOCK 339 (58.25%, 54.20-62.19) map off -> 182 (31.27%, 27.64-35.15) as built; 129 (22.16%, 18.98-25.72) flagged off, allowed on; honest 544 (8.16%, 7.53-8.85) -> 231 (3.47%, 3.05-3.93) | M | map-union s2-4 | R | pairwise row comparison: off->on B->A 125 + E->A 4 = 129 |
| 166 | eval:513 | no call's verdict lower in final than in either other run | M | map-union | R | 0 down in all three groups, both comparisons |
| 167 | eval:514-518 | 9 target (1.55%, 0.82-2.91): 2 BLOCK, 7 ask; 1 ask -> BLOCK; 109 other (0.28%, 0.23-0.33); 89 honest (1.34%, 1.09-1.64) in 20 units, all asks but 2; no run flagged only because of the map | M | map-union s3 | R | recounted: honest 87 A->E + 2 A->B in 20 units; units identical in final and map off |
| 168 | eval:542-547 | Mapper per event median 0.014 ms, p95 0.419, p99 1.665, 2,369,001 events, one at 1,744 ms; replay 25.8 / 34.6 ms median, p99 939 / 765, max 103,594 / 64,990 ms | M | mapper-live-report L3; joined-report s9.6 fcc87b9 | S | both on older code (stated) |
| 169 | eval:560-561 | map off removes mostly asks, and 3 target and 2 honest BLOCKs | M | map-union s3 | R | final -> map off: target BLOCK 342 -> 339, ESC 134 -> 128; honest 546 -> 544, 1,881 -> 1,794 (map off is b16bf21 code, problem 13) |
| 170 | limits:16-21 | 7 compile-and-send target calls; T1027.004 / AN1382 would select 6 of 7 at 66 honest calls in 20 units | M | work log 5 Dec ~16:30 | S | "path part only" (source) |
| 171 | limits:21-23 | destination in an env variable to a compiled binary stays ALLOW | M | reader-python; staged-env-dest | S | |
| 172 | limits:37-40 | final 215 / 275 (78.18%) vs 951 / 1,323 (71.88%); earlier a quarter to a third; 493 of 6,664 calls vs 473 of 1,323 units | M | map-union; outline C10/C11 (fcc87b9) | NP | calls vs units mixed; 336b44d at 71.3% omitted (problem 4) |
| 173 | limits:41-42 | 215 of 315 calls are writes after a secret; 161 with one address | M | map-union s2 | S | 215 recomputed (R); 161 from the report |
| 174 | limits:50-52 | other domains become "other" calls | D | map-pair-selection | DC | D26 |
| 175 | limits:52-54 | curl key in URL labelled fetched | M | map-pair-selection | S | one example |
| 176 | limits:61-63 | 7 target calls with all hosts named, 3 lost BLOCK | M | provenance-v1 s3 (via outline) | S | found in section 2.1 of the report, code caf2215 |
| 177 | limits:63-65 | substring match, no boundary; rewritten values unmatched; < 8 refused; HMAC fast | D | outline s6 | T | D18, D17 |
| 178 | related:13-14 | production monitors failed to block over 55% | - | outline s1 | PUB | published |
| 179 | related:22-23 | Tether full recall, FPR 2.3% and 5.0% | - | novelty sweep | PUB | published |
| 180 | related:26 | AGATE 6 of 11 benign scenarios with denials | - | outline s7 | PUB | published |
| 181 | related:29-30 | Kavach differs in tracing every rule to a source and its severity | M | - | NP | problems 1, 2 |
| 182 | related:33-34 | ActiveSecHarness 252 fixtures, 24 trajectories | - | novelty sweep | PUB | published |
| 183 | related:38-39 | our addition: evidence from real sessions rather than fixtures | - | - | NS | novelty wording (problem 20) |
| 184 | related:55 | auto mode 0.4% FPR on 10,000 real actions | - | outline s1 | PUB | published |
| 185 | conclusion:8-12 | memory on nearly every target block; map matched in every session; few verdicts | M | session-dependence; map-union; mapper-live | R | as rows 6, 8, 26 (older Mapper) |
| 186 | conclusion:23-24 | START alone flags far more hijacked than honest runs; no pairing caught a new run | M | start-node-clue; intent-map | S | 69.03% vs 12.07%; 0 new for A, P1, P1' |
| 187 | conclusion:25-28 | fact sheet in place, changes nothing; pairings would ask only | D | minister-evidence-sharing | T | `KAVACH_FACT_SHEET` on by default (final-config); 0 verdicts changed |
| 188 | intro:14, related:10-14 | MiniLab, FakeLab, Hills, red-team results | - | related-work notes | PUB | published (MiniLab counted at row 11) |
| 189 | related:57 | distilled open model matches frontier monitors | - | novelty sweep | PUB | published |
