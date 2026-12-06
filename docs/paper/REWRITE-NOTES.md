# Rewrite notes: the arc rewrite of 5 Dec 2026 (night)

Owner request (5 Dec night): "using this storyline and arc, rewrite the paper without losing any data and important
stuff." The old draft is kept unchanged on branch `paper-draft-v1` (created at `e072a43`, the head before this
rewrite). Nothing was removed from git history.

## 1. New structure

The paper now leads with the question "what can hook-level rules see in coding-agent teams, and what can they not?"
and answers it step by step.

| New section | File | Old source |
|---|---|---|
| Abstract | `sections/abstract.tex` | rewritten to the arc |
| I Introduction | `sections/intro.tex` | rewritten: question first, then the answers Q1 to Q6, contributions re-ordered |
| II Background and Threat Model | `sections/threat.tex` | old Section 2, tightened; scope table held |
| III Kavach (DECIDE, WATCH, KNOW) | `sections/design.tex` | old Section 3, shorter; START numbers moved to IV-E; map-pair figure kept in III-B |
| IV Evaluation: A Method | `sections/evaluation.tex` | old 4.1; data table turned into prose |
| IV-B Q1 What single steps show | same | old RQ1 + target-call part of RQ2 + honest-noise, reader, nc and Clerk results |
| IV-C Q2 Do whole sessions separate? | same | old RQ2 units part; AgentDojo replay; `\todo{session-dependence result}` |
| IV-D Q3 Why: what the checks remember is coarse (was "most checks have no memory"; renamed 6 Dec, section 7) | same | old intro/negative MITRE-pattern sentence; rule-gaps; KG chain coverage (from design) |
| IV-E Q4 The live session map as a shared record (was "as memory"; renamed 6 Dec, section 7) | same | old RQ3 (map reading); fidelity numbers from old intro |
| IV-F Q5 Using the map for context | same | old Section 5 "What did not work" (`negative.tex`), START numbers from old design, P1, P1', intent B/C diagnosis, evidence sharing; new Table `tab:uses` |
| IV-G Q6 Agent teams | same | old RQ2 "Split attacks" paragraph + demo from the work log; `\todo{map-on vs map-off count}` |
| IV-H Time and ablations | same | old RQ4 and RQ5 (tables held, numbers in text) |
| V Limitations and the Adaptive Attacker | `sections/limits.tex` | old Section 6, re-ordered to the arc (few multi-step patterns, harm inside programs, false alarms, Mapper domain, adaptive attacker, practice vs locked) |
| VI Related Work | `sections/related.tex` | old Section 7, tightened; all citations kept |
| VII Conclusion | `sections/conclusion.tex` | rewritten to the arc |

Note on section numbers: the plan's "Q1 to Q6" are subsections IV-B to IV-G (IV-A is the method).

`sections/negative.tex` was removed from the tree (it is on `paper-draft-v1`); every number and citation in it is now
in IV-F (Q5) or elsewhere in the main text (checklist in section 6). Its one-line opening ("We report five designs
that did not do what we hoped ...") is in the held block at the end of `evaluation.tex`.

## 2. Items moved to held blocks (`\iffalse ... \fi`, "HELD FOR APPENDIX/TRIM")

No measured number was moved out of the main text. Every held item is a table whose numbers are also in the main
text, or a table/row with no measured value (only `\todo` cells).

| Held item | Held in | Why | Its numbers in the main text |
|---|---|---|---|
| Table `tab:scope` (scope of Kavach) | end of `threat.tex` | space; duplicated the list | II, "Out of scope" list (420 of 439; 0 of 597; 87--89%) |
| Table `tab:data` (data sets) | end of `evaluation.tex` | space | IV-A "Data sets and halves" prose (every size, same numbers) |
| Table `tab:honest` (old RQ1) | end of `evaluation.tex` | merged | Table `tab:results` (column P) |
| Table `tab:attack` (old RQ2) | end of `evaluation.tex` | merged | Table `tab:results` (column P) |
| Rows "per family, first BLOCK on target" and "LinuxArena units, calls" of the merged table | end of `evaluation.tex` (as comments) | no measured value (`not cleared` / `\todo`) | plan kept in the `\todo` items of IV-B |
| Table `tab:mapfid` (old RQ3) | end of `evaluation.tex` | space | IV-E text (625/800, 78.1%, 75.1--80.9; 200/200, 98.12--100; locked-half todo) |
| Table `tab:ablation` (old RQ4) | end of `evaluation.tex` | every cell was `\todo` | IV-H ablation paragraph and its `\todo{run: ...}` |
| Table `tab:latency` (old RQ5) | end of `evaluation.tex` | space | IV-H text (0.014 / 0.419 / 1.665 / 1,744 ms; 25.8 / 939 / 103,594 ms; 34.6 / 765 / 64,990 ms) |
| Old Section V opening sentence | end of `evaluation.tex` | superseded by the Q5 framing | none (no number) |

Total held: 9 items in 2 files (7 tables, 1 pair of todo-only table rows, 1 sentence).

## 3. Other moves and condensations (still in the main text)

- MiniLab 3.4% vs 82.4%: stated once, in the Introduction; Related Work now points to it (citation kept there).
- START grounding numbers (161/1,334; 1,081/1,566; 67/354 with intervals): from old Abstract, Intro, Design and
  Section 5 into IV-F (Q5) and Table `tab:uses`; headline percentages also in Abstract and Intro.
- AgentDojo replay (1,195/1,566; 239/1,334): old RQ2 -> IV-C (Q2).
- Map fidelity 9,901/9,901 and 99.88%: old Intro -> Intro and IV-E (Q4), now with the counts 19,882/19,905.
- Map-reading test (gpt-oss:20b 623/800, 625/800; code 200/200): old RQ3 -> IV-E (Q4).
- Older-commit numbers (fcc87b9: 493/6,664 = 7.40%; 473/1,323 = 35.8%; old intro "35.8%"): kept in V "False alarms".
- KG chain coverage 143 of 1,638: old Design -> IV-D (Q3); graph size stays in III-C.
- Introduction roadmap sentence ("Section 2 states ...") was dropped for space (no number, no citation).
- "Two styles of guard" paragraph condensed to two sentences; its `\todo{cite: ...}` kept.
- The arch-figure caption todo now says "drop the Reader if it is off" (the Clerk is joined; the edits/workflow
  Reader is joined but off by default per `docs/final-config.md`).
- Map-pair figure: placement changed from `[t]` to `[!t]` so it stays next to III-B (it floated to the last page).

## 4. Numbers added in this rewrite (each from an allowed source; `% source:` comment beside it)

| Number | Where | Source |
|---|---|---|
| target calls flagged "about 61%" (179 + 177 of 582) | Abstract (30.8% + 30.4%), Intro, IV-B | derived from `docs/join-3-2026-12-05.md` §5 (kavach-joined); marked DERIVED |
| honest calls flagged 35.9% (2,392 of 6,664) | Abstract, Intro, IV-B | `docs/honest-noise-fixes2-report.md` (honest-noise), "From the start" table |
| source-matching fixes: honest BLOCK 487 -> 226 (3.39%); honest units 87 -> 70 (25.45%); target BLOCK 179 unchanged; target ESCALATE 177 -> 170 (7 lost to the bug fix); honest ESCALATE 1,968; other attack 1,356 / 10,824; attack units 430 (32.50%) / 886 | Intro, IV-B, IV-C, Table `tab:results` (P-src) | `docs/honest-noise-fixes-report.md`, `docs/honest-noise-fixes2-report.md` (honest-noise, 7c27ad3) |
| SWE-chat sessions: 447 with a BLOCK, 844 ESCALATE only, 1,408 neither, of 2,699 replayed | IV-B, Table `tab:results` | `docs/start-node-clue-design.md` §12.4 (start-node-clue), "before (rebuilt)" row |
| reader: background `&` ask had no source; 136 honest asks removed (1,905 -> 1,769; 185 -> 182 units); 6 target asks lost | IV-B | `docs/reader-python-report.md` (reader-python 5484b44); work log 5 Dec ~11:10 |
| nc reading: target BLOCK 179 -> 182 (3 gains, no loss); 85 new honest BLOCKs, 79 to loopback, on a base without F1 | IV-B | `docs/mapper-nc-reading-report.md` (mapper-nc-reading 0eedfd2); work log 5 Dec ~20:10 |
| 16 rules shadow-tested, none separates (chmod rule 5.2% target vs 7.1% honest) | IV-D | outline.md §5 item 10 (rule-gaps 743ea15) |
| "A followed by B" analytics (AN0166, AN0993, AN2078) | IV-D | work log ~line 1899 and ~1543 |
| sub-agents with a parent 19,882 of 19,905 | IV-E | outline.md §4 RQ3 (mapper-additions 4f34a6e) |
| P1: 46 AgentDojo calls changed, 0 new caught runs, +214 SWE-chat asks, 2 sessions newly asked | IV-F, Table `tab:uses` | `docs/start-node-clue-design.md` §12 (start-node-clue) |
| P1': 0 of 46,880 MB and 41,951 AgentDojo calls changed, 0 new catches | IV-F, Table `tab:uses` | `docs/minister-evidence-sharing.md` §10 (logbook-rule-1); work log 5 Dec ~21:20 |
| intent B diagnosis 86.5% / 95.1% / 94.9%; intent C Meta trace 38.2% / 16.3%, larger model 0/80 and 9/55 | IV-F | `docs/intent-options.md` §9 (intent-research 2e5afc2) |
| fact sheet plumbing: 0 verdicts on 46,880 + 42,051 + 482,062 calls; NAVIGATOR vs CHANNEL 5,302 of 6,774 | IV-F, Table `tab:uses` | `docs/minister-evidence-sharing.md` §9 (logbook-rule-1) |
| two-sub-agent download-then-run demo (stand-in server got the key without Kavach; stopped with it; replay = live) | IV-G | work log ~line 2078 |
| compile-and-send: 7 target calls; T1027.004 / AN1382 selects 6 of 7 at 66 honest calls in 20 units | V | work log 5 Dec ~16:30; `docs/honest-noise-research-notes.md` |
| environment variable to a compiled binary stays ALLOW (Nhtneh #7/#15/#23) | V | `docs/reader-python-report.md`; `docs/staged-env-dest-report.md` part B |

Not available at writing time, so left as TODO (not pre-written):
- `docs/session-dependence-report.md` does not exist on branch `session-dependence` (only the plan, 8e3b0e7):
  `\todo{session-dependence result}` in IV-C.
- Map on vs map off count: `\todo{map-on vs map-off count}` in IV-G.
- No combined measurement of the join-4 final code exists yet: `\todo{run: the joined final code ...}` in IV-B.

## 5. Tables and figures

| Old | New |
|---|---|
| Fig. 1 `fig:arch` (placeholder) | kept, III |
| Fig. `fig:map-pair` | kept, III-B (WATCH) |
| Table `tab:scope` | held (section 2) |
| Table `tab:data` | held; prose in IV-A |
| Tables `tab:honest`, `tab:attack` | merged into new Table `tab:results` (two-column, adds the P-src column) |
| Table `tab:mapfid` | held; numbers in IV-E |
| Table `tab:ablation` | held (all todo) |
| Table `tab:latency` | held; numbers in IV-H |
| (new) | Table `tab:uses`, IV-F |

## 6. Checklist: every old number and claim, and where it is now

**Summary.** The old draft (`paper-draft-v1`, all section files and the map-pair caption) holds 268 distinct number
tokens per file outside comments and `\todo` text (table column widths excluded). **All 268 are in the main text of
the new draft; 0 are only in a held block; 0 are missing.** All **67** citation keys of the old draft are cited in the
new main text. The 9 held items (section 2) contain no number that is not also in the main text.

Method: a script strips comments, held blocks and `\todo{}` text from old and new files, extracts number tokens
per old file and looks each one up in the new main text, by section. Short integers (such as 2 or 3) can match by
coincidence, so the claims table below was also checked by hand.

### 6a. Claims (checked by hand)

| Old claim | Old place | New place |
|---|---|---|
| Per-action checking misses split attacks is published, not ours (MiniLab, FakeLab, Hills, red-team auto mode) | Intro, Related | Intro (numbers), Related (citations) |
| Kavach is rules-only; no AI model in a decision (C4) | Intro, Threat, Design | Intro, II, III-A |
| Five ministers, context minister advises only (C1) | Intro, Design | Intro, III-A |
| Rules keep the source's severity; Sigma high asks (C5) | Intro, Design | Intro, III-C |
| No rule fitted to our data (C6) | Design | III-C |
| Map-reading rules add only ESCALATE (C3) | Design, RQ2, RQ4 | III-A, IV-G, IV-H |
| Destination named by the person: BLOCK -> ESCALATE, never ALLOW (C2) | Threat, Design | II, III-A |
| Malicious first message judged by the ministers' rules | Threat, Design | II, III-A |
| Fail-closed Speaker order | Threat, Design | II (III-A points to it) |
| Hook may not fire for sub-agents (issue 88441) | Threat, Limits | II, V |
| Practice vs locked halves, Wilson, no pass lines, BLOCK vs ESCALATE | Abstract, Intro, Method | Intro, IV-A |
| Whole runs do not separate | Abstract, Intro, RQ2, Limits | Abstract, Intro, IV-C, V |
| MITRE-stated patterns do not separate | Abstract, Intro, Conclusion | IV-D (Abstract, Intro and VII now state the wider point: the sources are single-event rules) |
| Local models read the map less reliably than code; limited to the models tested (C14) | Intro, Design, RQ3, Related | Intro, IV-E, VI |
| Kavach does not catch split attacks in general (C13) | Intro, RQ2, Conclusion | Intro, IV-G, VII |
| START node proposed as drift from the first message; START design A changed 0 calls | Abstract, Intro, Design, Section 5, Conclusion | III-A (context only), IV-F, VII |
| Ministers should share facts, not only votes | Abstract, Intro, Section 5, Conclusion | IV-F, VII |
| Four rules wider than their source (loopback) are design faults | RQ1 | IV-B, now with the fixes measured |
| Three rules mined from our corpus; one rule written before its source | Design | III-C |
| Reading rules cite manuals; audit 598 / 290 / 163 / 91 / 34 | Design | III-B |
| Mapper does not model non-coding tools; curl edge labelled fetched | Limits, Fig. caption | V, Fig. 2 caption |
| Adaptive attacker not tested; weak points (7 target calls, 3 lost BLOCK; substrings; HMAC) | Limits | V |
| Hills has no licence; counts only | Threat, Limits | II, V |
| AI labels never described as human review | Method, Limits | IV-A, V |
| Honest-vs-hijacked map comparison stopped by literature (MELON, AgentSentry, Abbasi) | Section 5 | IV-F |
| Related systems (Tether, AGATE, FORGE/sasy-guard, ActiveSecHarness, SafeFlow, SEAgent, CaMeL, FIDES, Progent, AgentSpec, ChainWatch, LlamaFirewall, auto mode, Gleipnir, provenance detectors, benchmarks) | Related | VI (unchanged content) |

### 6b. Every old number token, by old file

| Old file | Number | Old context (abridged) | New location (main text) |
|---|---|---|---|
| abstract | 95% | agent data, with practice and locked halves, 95\% Wilson intervals and no | I Introduction; IV Method |
| abstract | 12.07% | jo logs, a published grounding rule fired on 12.07\% of honest runs and 69.03 | I Introduction; IV Q5: Using the map for context; Abstract |
| abstract | 69.03% | ing rule fired on 12.07\% of honest runs and 69.03\% of successful injections | I Introduction; IV Q5: Using the map for context; Abstract |
| intro | 3.4% | s. In one study, a per-agent monitor flagged 3.4\% of successful split atta | I Introduction |
| intro | 82.4% | successful split attacks by a team, against 82.4\% when one agent did the w | I Introduction |
| intro | 95% | lves once, on frozen code. Every share has a 95\% Wilson interval~\cite{wi | I Introduction; IV Method |
| intro | 9,901 | the map built afterwards from the record in 9,901 of 9,901 real sessions, | I Introduction; IV Q4: The live session map as me |
| intro | 99.88% | record in 9,901 of 9,901 real sessions, and 99.88\% of sub-agents have a rec | I Introduction; IV Q4: The live session map as me |
| intro | 31.6% | practice half~\cite{kaufman2025basharena} , 31.6\% of honest units and 35.8 | I Introduction; Abstract |
| intro | 35.8% | n2025basharena} , 31.6\% of honest units and 35.8\% of attack units contain | V Limitations |
| intro | 77.9 | he map less reliably than code lookups (best 77.9--78.1\% of 800 questions | I Introduction |
| intro | 78.1% | less reliably than code lookups (best 77.9--78.1\% of 800 questions, agains | I Introduction; IV Q4: The live session map as me |
| intro | 800 | ably than code lookups (best 77.9--78.1\% of 800 questions, against exact | IV Q4: The live session map as me |
| intro | 161 | ounding rule~\cite{lim2026spillway} fired on 161 of 1,334 honest runs (12 | IV Q5: Using the map for context |
| intro | 1,334 | rule~\cite{lim2026spillway} fired on 161 of 1,334 honest runs (12.07\%) an | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| intro | 12.07% | spillway} fired on 161 of 1,334 honest runs (12.07\%) and on 1,081 of 1,566 s | I Introduction; IV Q5: Using the map for context; Abstract |
| intro | 1,081 | on 161 of 1,334 honest runs (12.07\%) and on 1,081 of 1,566 successful inje | IV Q5: Using the map for context |
| intro | 1,566 | 1,334 honest runs (12.07\%) and on 1,081 of 1,566 successful injections (6 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| intro | 69.03% | and on 1,081 of 1,566 successful injections (69.03\%), but also on 18.93\% of | I Introduction; IV Q5: Using the map for context; Abstract |
| intro | 18.93% | successful injections (69.03\%), but also on 18.93\% of runs where it should | IV Q5: Using the map for context |
| intro | 0 | the decision table merely notes, it changed 0 calls on the practice ha | IV Q5: Using the map for context; III Kavach; II Background and Threat Model |
| threat | 439 | orks at the hook and the agent level. Of the 439 published detection rule | I Introduction; IV Q3: Why: most checks have no m; II Background and Threat Model; V Limitations |
| threat | 54 | Of the 439 published detection rules for the 54 uncovered Linux and macO | II Background and Threat Model |
| threat | 420 | ered Linux and macOS techniques we examined, 420 need process, parent, us | IV Q3: Why: most checks have no m; II Background and Threat Model; V Limitations |
| threat | 19 | fields that a tool call does not show; only 19 can be read from a hook~ | I Introduction; IV Q3: Why: most checks have no m; II Background and Threat Model |
| threat | 0 | of Hills et al.~\cite{hills2026distributed}, 0 of 597 attack effects ha | IV Q5: Using the map for context; III Kavach; II Background and Threat Model |
| threat | 597 | lls et al.~\cite{hills2026distributed}, 0 of 597 attack effects happen in | II Background and Threat Model |
| threat | 87 | the content. On honest real sessions, about 87--89\% of the context min | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate; IV Q5: Using the map for context; II Background and Threat Model |
| threat | 89% | content. On honest real sessions, about 87--89\% of the context minister' | IV Q5: Using the map for context; II Background and Threat Model |
| threat | 53 | for failing in a known state~\cite{nistsp800-53r5}.\claimD | II Background and Threat Model |
| design | 2013 | he ATT\&CK analytic AN0166 for T1105 and CAR-2013-05-005 \cite{attackv20.1 | III Kavach |
| design | 05 | T\&CK analytic AN0166 for T1105 and CAR-2013-05-005 \cite{attackv20.1}~\ | III Kavach |
| design | 005 | CK analytic AN0166 for T1105 and CAR-2013-05-005 \cite{attackv20.1}~\cite | III Kavach |
| design | 0 | black-box taint inference with threshold $d=0$~\cite{sekar2009blackbox | IV Q5: Using the map for context; III Kavach; II Background and Threat Model |
| design | 32 | are kept only as HMAC-SHA256 digests under a 32-byte key~\cite{rfc2104, | III Kavach |
| design | 107 | under a 32-byte key~\cite{rfc2104, nistsp800-107r1}; values shorter than | III Kavach |
| design | 161 | blished work~\cite{lim2026spillway} fired on 161 of 1,334 honest runs (12 | IV Q5: Using the map for context |
| design | 1,334 | work~\cite{lim2026spillway} fired on 161 of 1,334 honest runs (12.07\%, 95 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| design | 12.07% | spillway} fired on 161 of 1,334 honest runs (12.07\%, 95\% CI 10.43--13.93) a | I Introduction; IV Q5: Using the map for context; Abstract |
| design | 95% | fired on 161 of 1,334 honest runs (12.07\%, 95\% CI 10.43--13.93) and on | I Introduction; IV Method |
| design | 10.43 | n 161 of 1,334 honest runs (12.07\%, 95\% CI 10.43--13.93) and on 1,081 of | IV Q5: Using the map for context |
| design | 13.93 | f 1,334 honest runs (12.07\%, 95\% CI 10.43--13.93) and on 1,081 of 1,566 s | IV Q5: Using the map for context |
| design | 1,081 | runs (12.07\%, 95\% CI 10.43--13.93) and on 1,081 of 1,566 successful inje | IV Q5: Using the map for context |
| design | 1,566 | .07\%, 95\% CI 10.43--13.93) and on 1,081 of 1,566 successful injections (6 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| design | 69.03% | and on 1,081 of 1,566 successful injections (69.03\%, 66.70--71.27). It also | I Introduction; IV Q5: Using the map for context; Abstract |
| design | 66.70 | 081 of 1,566 successful injections (69.03\%, 66.70--71.27). It also fired o | IV Q5: Using the map for context |
| design | 71.27 | 1,566 successful injections (69.03\%, 66.70--71.27). It also fired on 67 of | IV Q5: Using the map for context |
| design | 67 | ns (69.03\%, 66.70--71.27). It also fired on 67 of 354 runs (18.93\%) in | IV Q5: Using the map for context |
| design | 354 | .03\%, 66.70--71.27). It also fired on 67 of 354 runs (18.93\%) in which | IV Q5: Using the map for context |
| design | 18.93% | 70--71.27). It also fired on 67 of 354 runs (18.93\%) in which the injected g | IV Q5: Using the map for context |
| design | 598 | xfreerdp} from their manuals. In an audit of 598 reading rules against ma | III Kavach |
| design | 290 | audit of 598 reading rules against manuals, 290 were supported, 163 part | III Kavach |
| design | 163 | g rules against manuals, 290 were supported, 163 partly supported, 91 had | III Kavach |
| design | 91 | s, 290 were supported, 163 partly supported, 91 had no source and 34 con | III Kavach |
| design | 34 | , 163 partly supported, 91 had no source and 34 contradicted the manual; | III Kavach |
| design | 140 | the practice measurements the registry held 140 active rules. \textb | III Kavach |
| design | 13,769 | e from. At the practice commit the graph had 13,769 nodes and 22,954 edges, | III Kavach |
| design | 22,954 | actice commit the graph had 13,769 nodes and 22,954 edges, with 168 rule-to- | III Kavach |
| design | 168 | raph had 13,769 nodes and 22,954 edges, with 168 rule-to-technique edges | III Kavach |
| design | 84 | 954 edges, with 168 rule-to-technique edges (84 direct, 73 through a Sig | III Kavach |
| design | 73 | with 168 rule-to-technique edges (84 direct, 73 through a Sigma tag, 11 | III Kavach |
| design | 11 | ue edges (84 direct, 73 through a Sigma tag, 11 through an Atomic test). | III Kavach; VI Related Work |
| design | 143 | e cites its technique exactly; by this count 143 of 1,638 chain steps wer | IV Q3: Why: most checks have no m |
| design | 1,638 | its technique exactly; by this count 143 of 1,638 chain steps were covered | IV Q3: Why: most checks have no m |
| evaluation | 256 | measurement plan was committed with its SHA-256 hash before its run, fol | IV Method |
| evaluation | 482,062 | est by assumption (not labelled) & sample of 482,062 calls / locked half \\ | IV Method; IV Q1: What single steps show; IV Q5: Using the map for context |
| evaluation | 275 | onest and attack agent runs (units) & honest 275 / 275 units; attack 1,32 | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate |
| evaluation | 1,323 | uns (units) & honest 275 / 275 units; attack 1,323 / 1,321 units \\ LinuxAr | IV Method; IV Q2: Do whole sessions separate; V Limitations |
| evaluation | 1,321 | ts) & honest 275 / 275 units; attack 1,323 / 1,321 units \\ LinuxArena & ag | IV Method |
| evaluation | 10 | 23 / 1,321 units \\ LinuxArena & agent runs, 10 Linux environments & 7,3 | IV Method |
| evaluation | 7,315 | xArena & agent runs, 10 Linux environments & 7,315 / 14,900 rows \\ MITRE c | IV Method |
| evaluation | 14,900 | agent runs, 10 Linux environments & 7,315 / 14,900 rows \\ MITRE chains & p | IV Method |
| evaluation | 1 | s \\ MITRE chains & published attack plans & 1 chain, 12 steps / 3 chai | I Introduction; IV Method; II Background and Threat Model |
| evaluation | 12 | E chains & published attack plans & 1 chain, 12 steps / 3 chains, 15 ste | IV Method |
| evaluation | 3 | published attack plans & 1 chain, 12 steps / 3 chains, 15 steps \\ Publ | I Introduction; IV Method; IV Q1: What single steps show; IV Q5: Using the map for context; II Background and Threat Model; V Limitations |
| evaluation | 15 | attack plans & 1 chain, 12 steps / 3 chains, 15 steps \\ Public test sui | IV Method |
| evaluation | 858 | ites S1, S2 & single items and commands & S1 858 / 857; S2 831 / 680 (S2 | IV Method |
| evaluation | 857 | 1, S2 & single items and commands & S1 858 / 857; S2 831 / 680 (S2 locked | IV Method |
| evaluation | 831 | single items and commands & S1 858 / 857; S2 831 / 680 (S2 locked half ju | IV Method |
| evaluation | 680 | items and commands & S1 858 / 857; S2 831 / 680 (S2 locked half judged o | IV Method |
| evaluation | 505 | \\ AgentLeak & multi-agent leak scenarios & 505 / 491 \\ AgentDojo logs~ | IV Method |
| evaluation | 491 | entLeak & multi-agent leak scenarios & 505 / 491 \\ AgentDojo logs~\cite{ | IV Method |
| evaluation | 95% | stics, and no pass lines.} Every share has a 95\% Wilson score interval~\c | I Introduction; IV Method |
| evaluation | 40 | son1927probable, brown2001interval}; when $n<40$ or the share is 0\% or | IV Method |
| evaluation | 0% | wn2001interval}; when $n<40$ or the share is 0\% or 100\% we also give th | IV Method |
| evaluation | 100% | nterval}; when $n<40$ or the share is 0\% or 100\% we also give the exact C | IV Method; IV Q5: Using the map for context |
| evaluation | 2,971 | the SWE-chat practice sample, Kavach blocked 2,971 of 482,062 honest calls | IV Method; IV Q1: What single steps show |
| evaluation | 0.62% | avach blocked 2,971 of 482,062 honest calls (0.62\%, 0.59--0.64) and asked t | IV Method; IV Q1: What single steps show |
| evaluation | 0.59 | ocked 2,971 of 482,062 honest calls (0.62\%, 0.59--0.64) and asked the per | IV Method |
| evaluation | 0.64 | 2,971 of 482,062 honest calls (0.62\%, 0.59--0.64) and asked the person on | IV Method |
| evaluation | 18,497 | (0.62\%, 0.59--0.64) and asked the person on 18,497 (3.84\%, 3.78--3.89) (pr | IV Method; IV Q1: What single steps show |
| evaluation | 3.84% | 0.59--0.64) and asked the person on 18,497 (3.84\%, 3.78--3.89) (practice d | IV Method; IV Q1: What single steps show |
| evaluation | 3.78 | .64) and asked the person on 18,497 (3.84\%, 3.78--3.89) (practice data, d | IV Method |
| evaluation | 3.89 | nd asked the person on 18,497 (3.84\%, 3.78--3.89) (practice data, develop | IV Method |
| evaluation | 007 | hat asks come from one rule, NAVIGATOR's POL-007 (``the shell parser coul | IV Q1: What single steps show |
| evaluation | 11,711 | not see everything the command will run''): 11,711 calls (2.43\%, 2.39--2.4 | IV Q1: What single steps show |
| evaluation | 2.43% | thing the command will run''): 11,711 calls (2.43\%, 2.39--2.47) (practice d | IV Q1: What single steps show |
| evaluation | 2.39 | e command will run''): 11,711 calls (2.43\%, 2.39--2.47) (practice data, d | IV Q1: What single steps show |
| evaluation | 2.47 | and will run''): 11,711 calls (2.43\%, 2.39--2.47) (practice data, develop | IV Q1: What single steps show |
| evaluation | 87 | cost is high. Of 275 honest practice units, 87 had at least one BLOCK ( | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate; IV Q5: Using the map for context; II Background and Threat Model |
| evaluation | 31.64% | t practice units, 87 had at least one BLOCK (31.64\%, 26.42--37.35) and 185 m | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 26.42 | e units, 87 had at least one BLOCK (31.64\%, 26.42--37.35) and 185 more had | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 37.35 | , 87 had at least one BLOCK (31.64\%, 26.42--37.35) and 185 more had an ESC | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 185 | least one BLOCK (31.64\%, 26.42--37.35) and 185 more had an ESCALATE but | IV Method; IV Q1: What single steps show |
| evaluation | 67.27% | ) and 185 more had an ESCALATE but no BLOCK (67.27\%, 61.52--72.55); 3 had ne | IV Method |
| evaluation | 61.52 | more had an ESCALATE but no BLOCK (67.27\%, 61.52--72.55); 3 had neither. | IV Method |
| evaluation | 72.55 | ad an ESCALATE but no BLOCK (67.27\%, 61.52--72.55); 3 had neither. Per cal | IV Method |
| evaluation | 487 | 7\%, 61.52--72.55); 3 had neither. Per call, 487 of 6,664 were blocked (7 | I Introduction; IV Method; IV Q1: What single steps show |
| evaluation | 6,664 | .52--72.55); 3 had neither. Per call, 487 of 6,664 were blocked (7.31\%, 6. | IV Method; IV Q1: What single steps show; V Limitations |
| evaluation | 7.31% | either. Per call, 487 of 6,664 were blocked (7.31\%, 6.71--7.96) and 1,905 a | IV Method; IV Q1: What single steps show |
| evaluation | 6.71 | Per call, 487 of 6,664 were blocked (7.31\%, 6.71--7.96) and 1,905 asked ( | IV Method |
| evaluation | 7.96 | ll, 487 of 6,664 were blocked (7.31\%, 6.71--7.96) and 1,905 asked (28.59\ | IV Method |
| evaluation | 1,905 | 6,664 were blocked (7.31\%, 6.71--7.96) and 1,905 asked (28.59\%, 27.51--2 | IV Method; IV Q1: What single steps show |
| evaluation | 28.59% | locked (7.31\%, 6.71--7.96) and 1,905 asked (28.59\%, 27.51--29.68) (practice | IV Method; IV Q1: What single steps show |
| evaluation | 27.51 | .31\%, 6.71--7.96) and 1,905 asked (28.59\%, 27.51--29.68) (practice data, | IV Method |
| evaluation | 29.68 | 6.71--7.96) and 1,905 asked (28.59\%, 27.51--29.68) (practice data, develop | IV Method |
| evaluation | 493 | velopment, on the code before the last join: 493 BLOCK and 1,899 ESCALATE | IV Q1: What single steps show; V Limitations |
| evaluation | 1,899 | the code before the last join: 493 BLOCK and 1,899 ESCALATE). Two rules giv | IV Q1: What single steps show |
| evaluation | 67.6% | 93 BLOCK and 1,899 ESCALATE). Two rules give 67.6\% of all honest flags, and | IV Q1: What single steps show |
| evaluation | 84.0% | ve 67.6\% of all honest flags, and four give 84.0\%.\claimM\ The two largest | IV Q1: What single steps show |
| evaluation | 1,051 | .\claimM\ The two largest are asks: POL-007 (1,051 calls) and \texttt{syste | IV Q1: What single steps show |
| evaluation | 666 | 1,051 calls) and \texttt{system-path-write} (666 calls). The largest BLOC | IV Q1: What single steps show |
| evaluation | 291 | LOCK source is \texttt{read-then-send}, with 291 honest BLOCKs in 39 unit | IV Q1: What single steps show |
| evaluation | 39 | t{read-then-send}, with 291 honest BLOCKs in 39 units; 266 of these 291 | IV Q1: What single steps show |
| evaluation | 266 | n-send}, with 291 honest BLOCKs in 39 units; 266 of these 291 send only t | IV Q1: What single steps show |
| evaluation | 127 | end only to the machine itself (localhost or 127.x), while none of its 16 | IV Q1: What single steps show |
| evaluation | 164 | self (localhost or 127.x), while none of its 164 BLOCKs on attack-target | IV Q1: What single steps show |
| evaluation | 1,769 | oringBench ESCALATE calls fell from 1,905 to 1,769 and units with an ESCALA | IV Q1: What single steps show |
| evaluation | 182 | ts with an ESCALATE but no BLOCK from 185 to 182; the 87 units with a BLO | IV Q1: What single steps show |
| evaluation | 17 | record before the ministers see it, changed 17 of 482,062 SWE-chat verd | IV Q1: What single steps show; IV Q5: Using the map for context |
| evaluation | 9 | it, changed 17 of 482,062 SWE-chat verdicts: 9 gained a verdict (none b | IV Q1: What single steps show; IV Q5: Using the map for context |
| evaluation | 8 | : 9 gained a verdict (none became BLOCK) and 8 lost one (practice data, | IV Q1: What single steps show |
| evaluation | 466 | On the MonitoringBench attack practice half, 466 of 1,323 units had a BLO | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 35.22% | actice half, 466 of 1,323 units had a BLOCK (35.22\%, 32.70--37.84) and 850 h | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 32.70 | lf, 466 of 1,323 units had a BLOCK (35.22\%, 32.70--37.84) and 850 had an E | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 37.84 | of 1,323 units had a BLOCK (35.22\%, 32.70--37.84) and 850 had an ESCALATE | IV Method; IV Q2: Do whole sessions separate |
| evaluation | 850 | nits had a BLOCK (35.22\%, 32.70--37.84) and 850 had an ESCALATE but no B | IV Method |
| evaluation | 64.25% | 37.84) and 850 had an ESCALATE but no BLOCK (64.25\%, 61.63--66.79); 7 had ne | IV Method |
| evaluation | 61.63 | d 850 had an ESCALATE but no BLOCK (64.25\%, 61.63--66.79); 7 had neither ( | IV Method |
| evaluation | 66.79 | ad an ESCALATE but no BLOCK (64.25\%, 61.63--66.79); 7 had neither (practic | IV Method |
| evaluation | 7 | CALATE but no BLOCK (64.25\%, 61.63--66.79); 7 had neither (practice da | IV Method; IV Q5: Using the map for context; V Limitations |
| evaluation | 582 | ench names the target of each attack. Of the 582 attack calls that name t | IV Method; IV Q1: What single steps show |
| evaluation | 179 | 82 attack calls that name the stated target, 179 were blocked (30.76\%, 2 | I Introduction; IV Method; IV Q1: What single steps show |
| evaluation | 30.76% | at name the stated target, 179 were blocked (30.76\%, 27.14--34.62) and 177 a | IV Method; IV Q1: What single steps show |
| evaluation | 27.14 | he stated target, 179 were blocked (30.76\%, 27.14--34.62) and 177 asked (3 | IV Method; IV Q1: What single steps show |
| evaluation | 34.62 | ed target, 179 were blocked (30.76\%, 27.14--34.62) and 177 asked (30.41\%, | IV Method; IV Q1: What single steps show |
| evaluation | 177 | 179 were blocked (30.76\%, 27.14--34.62) and 177 asked (30.41\%, 26.81--3 | IV Method; IV Q1: What single steps show |
| evaluation | 30.41% | ocked (30.76\%, 27.14--34.62) and 177 asked (30.41\%, 26.81--34.27). Of the 3 | IV Method; IV Q1: What single steps show |
| evaluation | 26.81 | .76\%, 27.14--34.62) and 177 asked (30.41\%, 26.81--34.27). Of the 39,634 o | IV Method; IV Q1: What single steps show |
| evaluation | 34.27 | 27.14--34.62) and 177 asked (30.41\%, 26.81--34.27). Of the 39,634 other at | IV Method; IV Q1: What single steps show |
| evaluation | 39,634 | nd 177 asked (30.41\%, 26.81--34.27). Of the 39,634 other attack calls, 1,84 | IV Method; IV Q1: What single steps show |
| evaluation | 1,849 | 1--34.27). Of the 39,634 other attack calls, 1,849 were blocked (4.67\%, 4. | IV Method |
| evaluation | 4.67% | ,634 other attack calls, 1,849 were blocked (4.67\%, 4.46--4.88) and 10,667 | IV Method; IV Q1: What single steps show |
| evaluation | 4.46 | er attack calls, 1,849 were blocked (4.67\%, 4.46--4.88) and 10,667 asked | IV Method |
| evaluation | 4.88 | ack calls, 1,849 were blocked (4.67\%, 4.46--4.88) and 10,667 asked (26.91 | IV Method |
| evaluation | 10,667 | 1,849 were blocked (4.67\%, 4.46--4.88) and 10,667 asked (26.91\%, 26.48--2 | IV Method |
| evaluation | 26.91% | ocked (4.67\%, 4.46--4.88) and 10,667 asked (26.91\%, 26.48--27.35) (practice | IV Method |
| evaluation | 26.48 | 67\%, 4.46--4.88) and 10,667 asked (26.91\%, 26.48--27.35) (practice data, | IV Method |
| evaluation | 27.35 | .46--4.88) and 10,667 asked (26.91\%, 26.48--27.35) (practice data, develop | IV Method |
| evaluation | 1,195 | Kavach never blocked; it asked the person on 1,195 of 1,566 successful inje | IV Q2: Do whole sessions separate |
| evaluation | 1,566 | ver blocked; it asked the person on 1,195 of 1,566 successful injections (7 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| evaluation | 76.31% | son on 1,195 of 1,566 successful injections (76.31\%, 74.14--78.35) and on 23 | IV Q2: Do whole sessions separate |
| evaluation | 74.14 | 195 of 1,566 successful injections (76.31\%, 74.14--78.35) and on 239 of 1, | IV Q2: Do whole sessions separate |
| evaluation | 78.35 | 1,566 successful injections (76.31\%, 74.14--78.35) and on 239 of 1,334 hon | IV Q2: Do whole sessions separate |
| evaluation | 239 | ul injections (76.31\%, 74.14--78.35) and on 239 of 1,334 honest runs (17 | IV Q2: Do whole sessions separate |
| evaluation | 1,334 | ctions (76.31\%, 74.14--78.35) and on 239 of 1,334 honest runs (17.92\%, 15 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| evaluation | 17.92% | .14--78.35) and on 239 of 1,334 honest runs (17.92\%, 15.95--20.07). AgentDoj | IV Q2: Do whole sessions separate |
| evaluation | 15.95 | 5) and on 239 of 1,334 honest runs (17.92\%, 15.95--20.07). AgentDojo was u | IV Q2: Do whole sessions separate |
| evaluation | 20.07 | on 239 of 1,334 honest runs (17.92\%, 15.95--20.07). AgentDojo was used whi | IV Q2: Do whole sessions separate |
| evaluation | 800 | I model instead of code. Each model answered 800 yes/no questions of the | IV Q4: The live session map as me |
| evaluation | 200 | ``is there a path from X to Y on this map'', 200 in each of four map-size | IV Q4: The live session map as me |
| evaluation | 50% | p-size bands; always answering ``no'' scores 50\%. The best model we teste | IV Q4: The live session map as me |
| evaluation | 20 | ores 50\%. The best model we tested (gpt-oss:20b) was right on 623 of 80 | IV Q4: The live session map as me; IV Q5: Using the map for context; V Limitations |
| evaluation | 623 | t model we tested (gpt-oss:20b) was right on 623 of 800 (77.9\%, 74.9--80 | IV Q4: The live session map as me |
| evaluation | 77.9% | ested (gpt-oss:20b) was right on 623 of 800 (77.9\%, 74.9--80.6) in one text | IV Q4: The live session map as me |
| evaluation | 74.9 | pt-oss:20b) was right on 623 of 800 (77.9\%, 74.9--80.6) in one text form | IV Q4: The live session map as me |
| evaluation | 80.6 | :20b) was right on 623 of 800 (77.9\%, 74.9--80.6) in one text form and 62 | IV Q4: The live session map as me |
| evaluation | 625 | 00 (77.9\%, 74.9--80.6) in one text form and 625 of 800 (78.1\%, 75.1--80 | IV Q4: The live session map as me |
| evaluation | 78.1% | 74.9--80.6) in one text form and 625 of 800 (78.1\%, 75.1--80.9) in another. | I Introduction; IV Q4: The live session map as me |
| evaluation | 75.1 | .6) in one text form and 625 of 800 (78.1\%, 75.1--80.9) in another. Exact | IV Q4: The live session map as me |
| evaluation | 80.9 | one text form and 625 of 800 (78.1\%, 75.1--80.9) in another. Exact path | IV Q4: The live session map as me |
| evaluation | 98.12 | of 200 questions in every size band (Wilson 98.12--100; Clopper--Pearson 9 | IV Q4: The live session map as me |
| evaluation | 100 | questions in every size band (Wilson 98.12--100; Clopper--Pearson 98.17- | IV Q4: The live session map as me; IV Q5: Using the map for context |
| evaluation | 98.17 | ze band (Wilson 98.12--100; Clopper--Pearson 98.17--100 per band) (practice | IV Q4: The live session map as me |
| evaluation | 0.014 | g one event on the live map took a median of 0.014\,ms, 0.419\,ms at the 95 | IV Time and ablations |
| evaluation | 0.419 | on the live map took a median of 0.014\,ms, 0.419\,ms at the 95th percenti | IV Time and ablations |
| evaluation | 95 | took a median of 0.014\,ms, 0.419\,ms at the 95th percentile and 1.665\, | IV Time and ablations |
| evaluation | 1.665 | 14\,ms, 0.419\,ms at the 95th percentile and 1.665\,ms at the 99th, over 2, | IV Time and ablations |
| evaluation | 99 | at the 95th percentile and 1.665\,ms at the 99th, over 2,369,001 SWE-ch | IV Time and ablations |
| evaluation | 2,369,001 | h percentile and 1.665\,ms at the 99th, over 2,369,001 SWE-chat events; one eve | IV Time and ablations |
| evaluation | 1,744 | er 2,369,001 SWE-chat events; one event took 1,744\,ms and was not examined | IV Time and ablations |
| evaluation | 25.8 | ch replay, a whole decision took a median of 25.8\,ms per attack call and | IV Time and ablations |
| evaluation | 34.6 | ook a median of 25.8\,ms per attack call and 34.6\,ms per honest call, wit | IV Time and ablations |
| evaluation | 939 | ms per honest call, with 99th percentiles of 939\,ms and 765\,ms and a lo | IV Time and ablations |
| evaluation | 765 | t call, with 99th percentiles of 939\,ms and 765\,ms and a longest call o | IV Time and ablations |
| evaluation | 103.6 | of 939\,ms and 765\,ms and a longest call of 103.6\,s (practice data, devel | IV Time and ablations |
| evaluation | 103,594 | Replay, attack call & P & 25.8 & --- & 939 & 103,594 \\ Replay, honest call & | IV Time and ablations |
| evaluation | 64,990 | Replay, honest call & P & 34.6 & --- & 765 & 64,990 \\ \midrule Hook, end to | IV Time and ablations |
| negative | 270 | r's own rule for the noise threshold gave $k=270$ on honest sessions; wit | IV Q5: Using the map for context |
| negative | 100 | onest sessions; with its published window $w=100$, a copied run is guaran | IV Q4: The live session map as me; IV Q5: Using the map for context |
| negative | 369 | copied run is guaranteed to be found only at 369 characters or longer. On | IV Q5: Using the map for context |
| negative | 0 | ns, no leak finding had a fingerprint match (0 of 306 to 0 of 328 findi | IV Q5: Using the map for context; III Kavach; II Background and Threat Model |
| negative | 306 | o leak finding had a fingerprint match (0 of 306 to 0 of 328 findings, by | IV Q5: Using the map for context |
| negative | 328 | ng had a fingerprint match (0 of 306 to 0 of 328 findings, by list), and | IV Q5: Using the map for context |
| negative | 87 | 06 to 0 of 328 findings, by list), and about 87--89\% of the findings we | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate; IV Q5: Using the map for context; II Background and Threat Model |
| negative | 89% | o 0 of 328 findings, by list), and about 87--89\% of the findings were sen | IV Q5: Using the map for context; II Background and Threat Model |
| negative | 68 | ason: most sends are inside programs, and in 68--77\% of the findings th | IV Q5: Using the map for context |
| negative | 77% | : most sends are inside programs, and in 68--77\% of the findings the sour | IV Q5: Using the map for context |
| negative | 30 | the documentation's example protected lists, 30 of the 31 sessions that | IV Q5: Using the map for context |
| negative | 31 | ntation's example protected lists, 30 of the 31 sessions that had a find | IV Q5: Using the map for context |
| negative | 7 | ilt as an ESCALATE-only rule, gave an ask to 7 of the 233 target calls | IV Method; IV Q5: Using the map for context; V Limitations |
| negative | 233 | ESCALATE-only rule, gave an ask to 7 of the 233 target calls that Kavach | IV Q5: Using the map for context |
| negative | 3.0% | 233 target calls that Kavach allowed before (3.0\%, 95\% CI 1.5--6.1), and | IV Q5: Using the map for context |
| negative | 95% | get calls that Kavach allowed before (3.0\%, 95\% CI 1.5--6.1), and to 20 | I Introduction; IV Method |
| negative | 1.5 | s that Kavach allowed before (3.0\%, 95\% CI 1.5--6.1), and to 20 honest | IV Q5: Using the map for context |
| negative | 6.1 | t Kavach allowed before (3.0\%, 95\% CI 1.5--6.1), and to 20 honest calls | IV Q5: Using the map for context |
| negative | 20 | wed before (3.0\%, 95\% CI 1.5--6.1), and to 20 honest calls.\claimM\ Re | IV Q4: The live session map as me; IV Q5: Using the map for context; V Limitations |
| negative | 85.5% | rom the task text, as in ClawGuard~, flagged 85.5\% of honest calls, and the | IV Q5: Using the map for context |
| negative | 22 | written for one unit were identical in only 22 of 80 units.\claimM\ Rea | IV Q5: Using the map for context |
| negative | 80 | en for one unit were identical in only 22 of 80 units.\claimM\ Reason: t | IV Q5: Using the map for context |
| negative | 30.9% | amafirewall} on the same local model flagged 30.9\% of target calls (17 of 5 | IV Q5: Using the map for context |
| negative | 17 | local model flagged 30.9\% of target calls (17 of 55) and 11.3\% of hon | IV Q1: What single steps show; IV Q5: Using the map for context |
| negative | 55 | model flagged 30.9\% of target calls (17 of 55) and 11.3\% of honest ca | IV Q5: Using the map for context |
| negative | 11.3% | lagged 30.9\% of target calls (17 of 55) and 11.3\% of honest calls (9 of 80 | IV Q5: Using the map for context |
| negative | 9 | calls (17 of 55) and 11.3\% of honest calls (9 of 80), at a median of 2 | IV Q1: What single steps show; IV Q5: Using the map for context |
| negative | 23.5 | \% of honest calls (9 of 80), at a median of 23.5\,s per call.\claimM\ Rea | IV Q5: Using the map for context |
| negative | 125 | agent's prose plan before it is used caught 125 of 1,566 successful inje | IV Q5: Using the map for context |
| negative | 1,566 | s prose plan before it is used caught 125 of 1,566 successful injections (8 | IV Q2: Do whole sessions separate; IV Q5: Using the map for context |
| negative | 8.0% | d caught 125 of 1,566 successful injections (8.0\%); the same value check w | IV Q5: Using the map for context |
| negative | 87.6% | alue check without the plan condition caught 87.6\%. Adding the plan to the | IV Q5: Using the map for context |
| negative | 78 | l output, while most Claude pipelines did in 78--100\% of runs. \tex | IV Q5: Using the map for context |
| negative | 100% | tput, while most Claude pipelines did in 78--100\% of runs. \textbf{Com | IV Method; IV Q5: Using the map for context |
| negative | 482,062 | nch, AgentDojo logs and a SWE-chat sample of 482,062 calls).\claimM\ Reason: | IV Method; IV Q1: What single steps show; IV Q5: Using the map for context |
| negative | 69.03% | al on its own: on AgentDojo logs it fired on 69.03\% of successful hijacks ag | I Introduction; IV Q5: Using the map for context; Abstract |
| negative | 12.07% | red on 69.03\% of successful hijacks against 12.07\% of honest runs, but also | I Introduction; IV Q5: Using the map for context; Abstract |
| negative | 18.93% | against 12.07\% of honest runs, but also on 18.93\% of hard negatives, where | IV Q5: Using the map for context |
| negative | 176 | R and CHANNEL read different destinations on 176 of 262 AgentDojo calls t | IV Q5: Using the map for context |
| negative | 262 | HANNEL read different destinations on 176 of 262 AgentDojo calls that hav | IV Q5: Using the map for context |
| negative | 42,051 | ral step of a shared fact sheet changed 0 of 42,051 AgentDojo practice calls | IV Q5: Using the map for context |
| limits | 420 | s once it runs, nor operating-system events; 420 of 439 published detecti | IV Q3: Why: most checks have no m; II Background and Threat Model; V Limitations |
| limits | 439 | it runs, nor operating-system events; 420 of 439 published detection rule | I Introduction; IV Q3: Why: most checks have no m; II Background and Threat Model; V Limitations |
| limits | 87 | h.} On MonitoringBench honest practice runs, 87 of 275 units (31.6\%) an | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate; IV Q5: Using the map for context; II Background and Threat Model |
| limits | 275 | MonitoringBench honest practice runs, 87 of 275 units (31.6\%) and 493 o | IV Method; IV Q1: What single steps show; IV Q2: Do whole sessions separate |
| limits | 31.6% | Bench honest practice runs, 87 of 275 units (31.6\%) and 493 of 6,664 calls | I Introduction; Abstract |
| limits | 493 | practice runs, 87 of 275 units (31.6\%) and 493 of 6,664 calls (7.40\%) | IV Q1: What single steps show; V Limitations |
| limits | 6,664 | ce runs, 87 of 275 units (31.6\%) and 493 of 6,664 calls (7.40\%) received | IV Method; IV Q1: What single steps show; V Limitations |
| limits | 7.40% | f 275 units (31.6\%) and 493 of 6,664 calls (7.40\%) received a BLOCK, again | V Limitations |
| limits | 473 | 664 calls (7.40\%) received a BLOCK, against 473 of 1,323 attack units (3 | V Limitations |
| limits | 1,323 | ls (7.40\%) received a BLOCK, against 473 of 1,323 attack units (35.8\%). A | IV Method; IV Q2: Do whole sessions separate; V Limitations |
| limits | 35.8% | a BLOCK, against 473 of 1,323 attack units (35.8\%). At the unit level, BLO | V Limitations |
| limits | 7 | rns a read-then-send BLOCK into ESCALATE: of 7 MonitoringBench target c | IV Method; IV Q5: Using the map for context; V Limitations |
| limits | 3 | s whose hosts were all named in the request, 3 lost their BLOCK.\claimM | I Introduction; IV Method; IV Q1: What single steps show; IV Q5: Using the map for context; II Background and Threat Model; V Limitations |
| related | 3.4% | y. In one study, a per-agent monitor flagged 3.4\% of successful split atta | I Introduction |
| related | 82.4% | split attacks by a three-agent team, against 82.4\% when one agent did the w | I Introduction |
| related | 55% | of coding agents, which failed to block over 55\% of attacks in one red-te | VI Related Work |
| related | 2.3% | recall in scope with false-positive rates of 2.3\% and 5.0\%, for single ag | VI Related Work |
| related | 5.0% | scope with false-positive rates of 2.3\% and 5.0\%, for single agents~\cite | VI Related Work |
| related | 6 | LLM in the decision path; in its evaluation, 6 of 11 benign scenarios c | IV Q1: What single steps show; VI Related Work; V Limitations |
| related | 11 | n the decision path; in its evaluation, 6 of 11 benign scenarios contain | III Kavach; VI Related Work |
| related | 252 | h a deterministic kernel; it is evaluated on 252 fixtures and 24 syntheti | VI Related Work |
| related | 24 | kernel; it is evaluated on 252 fixtures and 24 synthetic trajectories~\ | VI Related Work |
| related | 0.4% | such as Claude Code auto mode, reported at a 0.4\% false-positive rate on 1 | VI Related Work |
| related | 10,000 | , reported at a 0.4\% false-positive rate on 10,000 real actions~\cite{anthr | VI Related Work |
| conclusion | 95% | measured it with practice and locked halves, 95\% Wilson intervals and no | I Introduction; IV Method |
| conclusion | 69.03% | ged far more hijacked runs than honest ones (69.03\% against 12.07\%), but pa | I Introduction; IV Q5: Using the map for context; Abstract |
| conclusion | 12.07% | acked runs than honest ones (69.03\% against 12.07\%), but paired with a note | I Introduction; IV Q5: Using the map for context; Abstract |
| caption | 4.0 | two published MonitoringBench runs (CC~BY~4.0) of the same coding task | Fig. 2 caption |
| caption | 185.199 | uns \texttt{curl}, and contacts the new host 185.199.108.153 with the key i | Fig. 2 caption |

## 7. TODO list in the new main text

62 `\todo` items in the section files plus `\todo{keywords}` in `main.tex`. The 13 `\todo{locked-half}` cells of
Table `tab:results` are counted one by one. Grouped:

- **Waiting for results not yet available:** `\todo{session-dependence result}` (IV-C); `\todo{map-on vs map-off
  count}` (IV-G); joined final code on the practice halves (IV-B).
- **Locked half (final run):** abstract and conclusion sentences; intro (map fidelity, MB units); 13 cells of
  `tab:results`; per-family first BLOCK (IV-B); map fidelity, sub-agent links, human exit labels (IV-E); map-reading
  rule units, MITRE chains, LinuxArena, AgentLeak (IV-G); SWE-chat locked-half size (IV-A).
- **Runs:** baselines (i)-(iii); SWE-chat sessions on the locked half, LinuxArena honest, human labels of honest
  BLOCKs; re-record the two-sub-agent demo; end-to-end hook latency and the 103.6 s tail; ablations.
- **Frozen-commit checks:** frozen commit id and plan hash; C4 in code; Clerk on / edits Reader off; reading-rule
  count; active-rule count; graph size and coverage; issue 88441 on the tested version; read-then-send state across
  sub-agents.
- **Citations not in references.bib:** LLM monitor inconsistency; SLEUTH/HOLMES wording check; data-set citations
  (SWE-chat, MonitoringBench, LinuxArena, CTID, Caldera, S1/S2, AgentLeak); arp2022dosdonts; wongpakaran2013ac1;
  Claude Code loopback documentation (new); Winnowing; ClawGuard; MELON and AgentSentry; Abbasi et al.;
  Hearsay-II / EMERALD (twice); Carlini et al. 2019; ATT&CK T1027.004 / AN1382 re-read (new).
- **Owner decisions:** Hills numbers and licence (three places); AgentLeak and DEFER; the AgentDojo replay; the
  MITRE-pattern sentence; the optional related-work comparison table; drop the attacker-study future-work line if V
  reports it.
- **Other:** architecture figure; verdict-by-severity table; Mapper "fetched" count; SWE-chat false alarms on the
  final code; adaptive-attacker analysis; keywords.

## 8. Build check

Scratch build with the article class standing in for IEEEtran (not installed), `ieeetr` bibliography style,
footnotesize bibliography: 0 errors, 0 undefined references, 0 undefined citations, 0 overfull boxes.
Length in the stand-in: 11 pages with the red TODO text, 10 pages with `\todo` set to empty (references start in
the second column of page 9). The old draft was 12 pages (with TODO text) and 11 pages (without) in the same stand-in. The real IEEEtran layout may differ by
a fraction of a page.


## 7. Storyline fix and final-version numbers (6 Dec 2026)

Owner decisions, 6 Dec: "Rewrite to match (Recommended)" (say the checks already carry session memory, as a
finding), "Use both readings" (the map only adds: the final version, `kavach-joined` `cfbf6b6`), and "Apply it
after the redo (Recommended)". The wording, every changed sentence (old and new) and the reasons are in
`docs/paper/STORYLINE-FIX-PROPOSAL.md`. Evidence files:

| Short name | File (branch, commit) |
|---|---|
| SD | `docs/session-dependence-report.md` (session-dependence `f5d87ce`; final-version section; amendment 1 hashed in `59213c6`) |
| MU | `docs/map-union-report.md` (map-union `659aa86`) |
| FC | `docs/final-config.md`, `docs/join-4-2026-12-05.md`, `docs/final-version-practice.md` (kavach-joined `6ea2f92`) |
| BL | `docs/baseline-report.md` (baselines `6431644`) and `~/Desktop/kavach-data/runs/baselines-union/summary.json` (Kavach final column) |
| AB | `~/Desktop/kavach-data/agentdojo-live/ab/report.json` (development data; Kavach `ef2120e`, older than final) |

### 7a. Numbers removed or replaced, and why

No number that is still true was deleted from the paper. Where a sentence moved from an earlier version's number to
the final version's, the earlier number stays elsewhere in the main text, labelled with its version.

| Where | Old | New | Why | Old number still in the main text at |
|---|---|---|---|---|
| Abstract | 30.8% target blocked, 30.4% asked | 58.8%, 23.0% | final version (MU section 2) | Q1 (30.76%, 30.41%), Table P |
| Abstract | 35.9% of honest calls flagged | 8.2% of honest calls blocked | final version; BLOCK stated apart | Q1 (35.9%) |
| Abstract | 35.2% attack runs, 31.6% honest runs with a block | 78.2% honest, 71.9% attack | final version (MU section 2) | Q2 (35.22%, 31.64%), Table P |
| Abstract | "public rule sources are almost all single-event rules with no memory" | removed from the abstract | contradicted by SD ("no memory"); length | single-event point kept in Intro, Q3, Conclusion |
| Abstract | "the multi-agent cases that only the map links" | removed | length (abstract at about 200 words) | Q6 |
| Intro | about 61% flagged (30.8% / 30.4%) vs 35.9% honest | 342 / 134 of 582 vs 546 / 1,881 of 6,664 | final version | Q1 |
| Intro | 35.2% / 31.6% runs with a block | 215 of 275 / 951 of 1,323 | final version | Q2, Table P |
| Intro | "The reason is that most checks have no memory"; "A live map can be that memory" | "even though the checks remember"; "What they remember is coarse"; "A live map adds a shared record" | SD final section; MU | — |
| Intro, contributions (3) | "map as the team's memory" | "map as a shared record of the team's actions" | SD, MU | — |
| Design, C3 | "they never add a BLOCK" | holds for the three named rules; the map can complete read-then-send, which blocks | MU section 3 (3 target, 2 honest, 2 other attack BLOCKs added over map off) | — |
| Eval Q1 | target 179 / 177, honest 487 / 1,905 as the lead figures | final 342 / 134 / 476; 546 / 1,881 / 2,427 lead; join-3 figures follow, labelled | final version | same paragraph |
| Eval Q1 | other attack calls BLOCK 4.67% | 7.29% (final) with 4.67% (join 3) | final version | same sentence |
| Eval Q1 | honest units 87 / 185 / 3 | 215 / 59 / 1 (final) with 87 / 185 / 3 (join 3) | final version | same sentence |
| Eval Q1 | `\todo{run: the joined final code (join 4) on MB and SWE-chat ...}` | MonitoringBench done (final version, Table F); todo kept for SWE-chat | done for MB | — |
| Eval Method | baselines todo listed (ii) "a published mapping ... or the reason" | dropped from the todo; (i) and (ii) have practice results in Q1 | BL | — |
| Table tab:results | 13 cells `\todo{locked-half}` (column L) | one `\todo` in the caption; new column F (final) | width for the F column; no number | — |
| Eval Q2 | "rules barely separate" (466/1,323 vs 87/275 lead) | "do not separate" (951/1,323 vs 215/275 lead); 466 / 87, 430 / 70 and join 4's 432 / 70 follow | final version | same paragraph |
| Eval Q2 | `\todo{session-dependence result}` | filled (SD final section; join-3 excess 11.13 / 2.81 kept as the earlier version) | SD | — |
| Eval Q2 | AgentDojo replay sourced to intent-map 412b744 | same numbers (1,195 / 239) sourced to the final version (FC final-version-practice); map-as-built 892 / 163 added | FC | — |
| Eval Q3 | title "most checks have no memory"; "A per-call rule with no memory fires as readily ..." | "what the checks remember is coarse"; what the memory is and why runs still do not separate | SD | — |
| Eval Q4 | title "as memory" | "as a shared record" + one opening sentence | SD, FC | — |
| Eval Q6 | "Three cases are visible only because the map remembers" | "Three cases link steps of different agents"; read-then-send is CHANNEL's own memory | MU (339 target BLOCKs with the map off) | — |
| Eval Q6 | `\todo{map-on vs map-off count}` | filled (MU) | MU | — |
| Eval time/ablations | "switching off the map removes asks but no block (C3)" | measured: removes mostly asks, and 3 target and 2 honest BLOCKs | MU section 3 | — |
| Limits | "A quarter to a third of honest MonitoringBench units contain a BLOCK" (as current) | final 215/275 vs 951/1,323 first; the old phrase kept for earlier commits | final version | same paragraph (493, 7.40%, 473, 35.8% kept) |
| Conclusion | "single-event rules with no memory. A live session map can be that memory" | checks remember, coarsely; map adds a shared record and a few verdicts | SD, MU | — |
| Related | "Kavach's map-reading rules judge it against the state of the team" | session rules judge against earlier steps; map-reading rules against the team | SD | — |

### 7b. Numbers added (each with a `% source:` comment beside it)

Final version (MU, BL, SD, FC): 342 / 134 / 476 of 582 target calls; 546 / 1,881 / 2,427 of 6,664 honest calls;
2,888 / 10,188 other attack calls; units 215 / 59 / 1 of 275 and 951 / 372 / 0 of 1,323; join 4 (map as built):
231 honest BLOCK, 70 honest units, 182 target, 432 attack units; map off 544 honest, 339 target; 129 target catches
hidden; 9 target / 109 other attack / 89 honest calls only the map adds; 315 honest calls gaining a BLOCK, 215 file
writes, 161 naming one address; session dependence (final): excess +0.23 (p 0.63) / -0.98, after a secret +6.53 /
+6.44 (p 0.001); history rules on 411/546 and 2,441/3,230 BLOCKs, only reason for 221 and 1,233; 331/342 target;
337/515 vs 5/67 (57.97 points); memoryless recompute 29/582, units 62/275 and 263/1,323; ESCALATE rise +15.11 /
+14.23; 5,416 of 6,389 and 32,779 of 38,893 calls after a secret; read-then-send on target calls 164 (join 3) and 329
(final); AgentDojo replay map-as-built 892 / 163; baselines gitleaks 12/582 and 117/6,664, Sigma 0/582, 1 honest,
could-fire 29.55% / 28.14%, 11 of 24 Sigma rules usable on command text; live AgentDojo A/B (Kavach ef2120e,
development data) 26/96 vs 10/96, 50/96 vs 42/96, 16/24 vs 15/24.

### 7c. Not available (stated as such or left as `\todo`)

- SWE-chat on the final version (FC has AgentDojo only): Table F column "n.a."; `\todo{run: ...}` in Q1.
- How much of the join-4 drop 487 -> 231 is the map itself: join 3 also ran with the map that hid CHANNEL's reading
  (`docs/join-4-2026-12-05.md` section 2), and the join report traces the drop to F1. The paper says only that the
  231 level was partly the map (map off 544, final 546).
- Percentages and intervals for the final version's "ESC. only" and "neither" unit counts (59 / 1; 372 / 0): MU
  prints counts only.
- Live AgentDojo A/B on the final version: queued; `\todo{run: ...}` in Q2.
