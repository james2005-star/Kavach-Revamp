# Storyline fix: the checks already carry session memory (final version)

Status: APPLIED to the `.tex` files on `paper-draft` on 6 Dec 2026, after the owner's answer "Apply it after the
redo (Recommended)". The first draft of this file (commit `55b7fe4`) used join-3 and join-4 numbers; this version
uses the **final version** (`kavach-joined` `cfbf6b6`, join 5, the map only adds) and keeps earlier-version numbers
only where they are labelled as such. The list of every number removed or replaced is in
`docs/paper/REWRITE-NOTES.md` section 7.

Owner decisions, 6 Dec, in the owner's words: "Rewrite to match (Recommended)"; "Use both readings"; "Apply it
after the redo (Recommended)". The stricter wording "carry a rule that reads the session's past" is used.

## 0. Evidence (all MonitoringBench practice data unless stated)

| Short name | File | What |
|---|---|---|
| SD | `docs/session-dependence-report.md`, section "Final version: join 5" (branch session-dependence `f5d87ce`); amendment `docs/session-dependence-plan-amendment-1.md` hashed in `59213c6` before counting | dependence of later verdicts on earlier events; history-rule shares with Wilson intervals; memoryless recompute (approximation, not a replay) |
| MU | `docs/map-union-report.md` (map-union `659aa86`) | map as first built (join 4, `b16bf21`) / map off / union (= final) |
| FC | `docs/final-config.md`, `docs/join-4-2026-12-05.md`, `docs/final-version-practice.md` (kavach-joined `6ea2f92`) | final configuration; join 4; AgentDojo published-log replay on the final version (development data) |
| BL | `docs/baseline-report.md` (baselines `6431644`); `~/Desktop/kavach-data/runs/baselines-union/summary.json` | gitleaks alone, cited Sigma rules alone; Kavach final column |
| AB | `~/Desktop/kavach-data/agentdojo-live/ab/report.json` | live AgentDojo A/B, DEVELOPMENT DATA, Kavach `ef2120e` (older than final), gpt-oss:20b |

## 1. The finding in five lines (final version)

1. A later BLOCK does not depend on an earlier BLOCK (excess +0.23 points honest, p = 0.63; -0.98 attack), but it
   does depend on a secret seen earlier in a tool output (+6.53 honest, +6.44 attack; p = 0.001) (SD F-Measure 1).
2. Rules that read the session's past are on 411 of 546 honest BLOCKs (75.27%, 71.49-78.71) and 2,441 of 3,230
   attack BLOCKs (75.57%, 74.06-77.02); the only reason for 221 (40.48%, 36.44-44.65) and 1,233 (38.17%,
   36.51-39.86); 331 of the 342 target BLOCKs carry one (96.78%, 94.33-98.19) (SD F-Measure 3).
3. With those rules removed (recompute, not replay): target BLOCKs 342 -> 29 of 582; units with a BLOCK 215 -> 62 of
   275 honest (22.55%, 18.00-27.84) and 951 -> 263 of 1,323 attack (19.88%, 17.82-22.12). Runs do not separate with
   or without memory (SD F-Measures 3-4).
4. Calls separate, runs do not: 342 of 582 target calls blocked against 546 of 6,664 honest calls; 215 of 275 honest
   units against 951 of 1,323 attack units have a BLOCK (MU section 2).
5. The map adds little beyond CHANNEL's own memory (9 target calls, 109 other attack calls, for 89 honest calls); as
   first built it hid 129 target catches and honest blocks alike (MU sections 3-4).

## 2. Storyline paragraph (final version)

> What can rules at the agent's hook see in a team of coding agents, and what can they not? Single steps are often
> visible, at a cost: the final version blocks 342 of 582 attack-target calls and asks on 134 more, against 546 of
> 6,664 honest calls blocked. Making each rule follow its source exactly cut honest blocks (487 to 226 on its own
> branch), though the low level reached when it was joined (231) was partly the map as first built hiding CHANNEL's
> reading. Whole sessions do not separate: 215 of 275 honest runs and 951 of 1,323 attack runs contain a block. This
> is not because the checks forget. Kavach's per-step checks already carry session memory: once a secret value
> appears in any tool output, every later send to an address the person did not give is blocked. A later block
> depends on such a secret seen earlier, not on an earlier block, and 331 of the 342 target blocks carry a rule that
> reads the session's past. But this memory is coarse: a secret turns up early in most sessions, honest or attack,
> so it adds blocks to both alike, and without it the single-event rules still do not separate runs; the public
> sources offer few finer checks that span steps. Memory makes the attack call visible, not the attack run. A live
> session map of every agent's actions adds a second, shared record, faithful and read exactly by code; beyond
> CHANNEL's own memory it adds a small set of verdicts (9 of 582 target calls), and its first version, which
> replaced CHANNEL's reading instead of adding to it, hid 129 target catches. Using the map for context is noisy or
> fails. In teams the map links steps taken by different agents; we do not claim to catch split attacks in general.

## 3. Abstract as applied

```latex
What can rules at the agent's hook see in a team of coding agents, and what can they not? We study it with
Kavach, a rules-only layer whose ministers judge each proposed tool call by rules traced to public
sources such as MITRE ATT\&CK, Sigma and gitleaks. On practice data, single steps are often visible: the final
version blocks 58.8\% of MonitoringBench attack-target calls and asks the person on 23.0\%, but blocks
8.2\% of honest calls. Whole runs do not separate (78.2\% of honest and 71.9\% of attack runs contain a
block), although the checks remember: 331 of 342 target blocks carry a rule that reads the session's past,
mainly a secret seen earlier, and the same memory blocks honest work. A live session map of all agents'
actions adds a shared record: it equals the map rebuilt afterwards, code reads it exactly where the local models
we tested did not, and it adds few verdicts. Using the map for context is mixed: on published AgentDojo logs, a
published grounding rule fired on 69.03\% of successful injections and 12.07\%
of honest runs; seven other uses added nothing, missed most attacks, or flagged most honest work. We report each result and the
limits. \todo{final locked-half number: one sentence.}
```

## 4. Every change, old and new (as applied)


### A1 - `sections/abstract.tex`

A1 and A2 of the proposal: the checks have memory; final-version numbers (union rows).

Old:

```latex
sources such as MITRE ATT\&CK, Sigma and gitleaks. On practice data, single steps are often visible: 30.8\% of
MonitoringBench attack-target calls are blocked and 30.4\% more are referred to the person, at a real cost,
since 35.9\% of honest calls are flagged too. Whole runs barely separate (35.2\% of attack runs and 31.6\% of
honest runs contain a block), and the public rule sources are almost all single-event rules with no memory. A
live session map of every agent's actions can serve as that memory: it equals the map rebuilt afterwards, and
code reads it exactly where the local models we tested did not. Using the map for context gives mixed results.
```

New:

```latex
sources such as MITRE ATT\&CK, Sigma and gitleaks. On practice data, single steps are often visible: the final
version blocks 58.8\% of MonitoringBench attack-target calls and refers 23.0\% more to the person, but also
blocks 8.2\% of honest calls. Whole runs do not separate (78.2\% of honest and 71.9\% of attack runs contain a
block), although the checks remember: 331 of the 342 target blocks carry a rule that reads the session's past,
mainly a secret seen earlier, and the same memory blocks honest work. A live session map of every agent's
actions adds a shared record: it equals the map rebuilt afterwards, code reads it exactly where the local models
we tested did not, and it adds few verdicts beyond the rules' own memory. Using the map for context gives mixed
results.
```

Note: A1 was shortened after the first compile to keep the abstract near 200 words; the abstract as applied is in section 3.

### A1s - `sections/abstract.tex`

source comment for A1.

Old:

```latex
% source: target calls 179/582 (30.76%) BLOCK and 177 (30.41%) ESCALATE; honest 487 + 1,905 of 6,664 = 2,392
% (35.89%): docs/honest-noise-fixes2-report.md, "From the start of this work" table (branch honest-noise; code
% 83ea1b5) and docs/join-3-2026-12-05.md section 5 (kavach-joined). PRACTICE DATA.
% source: units 466/1,323 (35.22%) and 87/275 (31.64%): docs/join-3-2026-12-05.md section 5. PRACTICE DATA.
```

New:

```latex
% source (final version, kavach-joined cfbf6b6 = frozen f005eef, union rows kavach-data/runs/union-mb): target
% BLOCK 342/582 (58.76%), ESCALATE 134 (23.02%); honest BLOCK 546/6,664 (8.19%): docs/map-union-report.md
% section 2 (map-union 659aa86) and docs/final-config.md (kavach-joined). Units 215/275 (78.18%) and 951/1,323
% (71.88%): same. 331 of 342: docs/session-dependence-report.md F-Measure 3 (session-dependence f5d87ce).
% "few verdicts": 9 of 582 target calls, docs/map-union-report.md section 3. PRACTICE DATA.
% Earlier numbers that were here (join 3: 30.8%, 30.4%, 35.9%, 35.2%, 31.6%) are in Section IV and Table
% tab:results; see docs/paper/REWRITE-NOTES.md section 7.
```

### I1 - `sections/intro.tex`

I1 and I2: checks have memory; whole runs do not separate at the final version; noise-fix story in order.

Old:

```latex
\emph{Single steps are often visible, at a cost} (Section~\ref{sec:q1}). About 61\% of MonitoringBench
attack-target calls are flagged (30.8\% blocked, 30.4\% asked), against 35.9\% of honest
calls.\claimM\ Making each rule follow its source exactly, for example ``loopback is not exfiltration'', cut
honest blocks from 487 to 226 and left the 179 target blocks unchanged.\claimM\
\emph{Whole sessions barely separate} (Section~\ref{sec:q2}): 35.2\% of attack runs and 31.6\% of honest runs
contain a block.\claimM\ \emph{The reason is that most checks have no memory} (Section~\ref{sec:q3}): the
public sources are single-event rules, and of 439 published rules for uncovered techniques only 19 can be read
from a hook.\claimM\ \emph{A live map can be that memory} (Section~\ref{sec:q4}): it equals the map rebuilt
afterwards in 9,901 of 9,901 real sessions, links 99.88\% of sub-agents to a parent, and is read exactly by code,
where the best local model we tested answered 77.9--78.1\% of path questions right.\claimM\ \emph{Using the map
```

New:

```latex
\emph{Single steps are often visible, at a cost} (Section~\ref{sec:q1}). The final version blocks 342 of 582
MonitoringBench attack-target calls (58.8\%) and asks on 134 (23.0\%), against 546 of 6,664 honest calls blocked
(8.2\%) and 1,881 asked (28.2\%).\claimM\ Making each rule follow its source exactly, for example ``loopback is
not exfiltration'', cut honest blocks from 487 to 226 on its own branch and left the 179 target blocks
unchanged; joined with the map as first built, honest blocks were 231, a level reached partly because that map
hid CHANNEL's own reading of written text.\claimM\
\emph{Whole sessions do not separate} (Section~\ref{sec:q2}): 215 of 275 honest runs (78.2\%) and 951 of 1,323
attack runs (71.9\%) contain a block,\claimM\ \emph{even though the checks remember.} Once a secret value appears
in any tool output, every later send to an address the person did not give is blocked; 331 of the 342 target
blocks carry a rule that reads the session's past, and a later block depends on a secret seen earlier, not on an
earlier block.\claimM\ \emph{What they remember is coarse} (Section~\ref{sec:q3}): a secret turns up early in most
sessions, honest or attack, so the same memory blocks honest work; and the public sources are mostly
single-event rules: of 439 published rules for uncovered techniques only 19 can be read from a hook.\claimM\
\emph{A live map adds a shared record} (Section~\ref{sec:q4}): it equals the map rebuilt afterwards in 9,901 of
9,901 real sessions, links 99.88\% of sub-agents to a parent, and is read exactly by code, where the best local
model we tested answered 77.9--78.1\% of path questions right; beyond CHANNEL's own memory it adds a verdict on 9
of 582 target calls (Section~\ref{sec:q6}).\claimM\ \emph{Using the map
```

### I1s - `sections/intro.tex`

source comment for I1.

Old:

```latex
% source: 61% DERIVED by us from 179 + 177 of 582 (docs/join-3-2026-12-05.md section 5); 35.9% = 2,392/6,664
% (docs/honest-noise-fixes2-report.md, "From the start" table). 487 -> 226 and 179 unchanged: same table.
% source: units: docs/join-3-2026-12-05.md section 5 (466/1,323; 87/275).
```

New:

```latex
% source (final version cfbf6b6, union rows): 342 / 134 of 582; 546 / 1,881 of 6,664; units 215/275, 951/1,323:
% docs/map-union-report.md section 2 (map-union 659aa86); docs/final-config.md (kavach-joined cfbf6b6).
% 487 -> 226 and 179 unchanged: docs/honest-noise-fixes2-report.md, "From the start" table (honest-noise 7c27ad3).
% 231: docs/join-4-2026-12-05.md section 3 (b16bf21, map as built); "hid CHANNEL's reading": docs/map-union-report.md
% section 2 ("the map had been keeping written text out of CHANNEL") and section 4.
% source: memory: docs/session-dependence-report.md, final-version section (f5d87ce): F-Measure 1 (BLOCK after
% BLOCK excess +0.23 / -0.98; after a secret +6.53 / +6.44), F-Measure 3 (331 of 342). 9 of 582:
% docs/map-union-report.md section 3. Earlier join-3 numbers (61%, 30.8%, 30.4%, 35.9%, 35.2%, 31.6%) are in
% Section IV and Table tab:results.
```

### I3 - `sections/intro.tex`

I3: contribution 1 gains the memory finding; contribution 3 no longer calls the map the team's memory.

Old:

```latex
\textbf{Contributions.} (1)~A step-by-step measured answer to what hook-level rules see in coding-agent teams,
on real developer sessions and published agent data, with practice and locked halves
(Section~\ref{sec:eval}). (2)~Rules traced to public sources with their sources' severity, and the finding that
following each source exactly removes honest noise (Sections~\ref{sec:know}, \ref{sec:q1}). (3)~A live
multi-agent session map as the team's memory, measured for fidelity and readability
(Sections~\ref{sec:watch}, \ref{sec:q4}). (4)~Results, most of them negative, for ten measured ways of using
that map for context (Section~\ref{sec:q5}).
```

New:

```latex
\textbf{Contributions.} (1)~A step-by-step measured answer to what hook-level rules see in coding-agent teams,
on real developer sessions and published agent data, with practice and locked halves, including the finding that
per-step rules already carry session memory, which nearly every block on the attack target carries
(Sections~\ref{sec:eval}, \ref{sec:q2}). (2)~Rules traced to public sources with their sources' severity, and the
finding that following each source exactly removes honest noise (Sections~\ref{sec:know}, \ref{sec:q1}). (3)~A
live multi-agent session map as a shared record of the team's actions, measured for fidelity, readability and
what it adds beyond the rules' own memory (Sections~\ref{sec:watch}, \ref{sec:q4}, \ref{sec:q6}). (4)~Results,
most of them negative, for ten measured ways of using that map for context (Section~\ref{sec:q5}).
```

### D0 - `sections/design.tex`

D0: the design now states the session taint the evaluation rests on.

Old:

```latex
\textbf{Where a destination came from.} If the person named every destination host in the request, a
```

New:

```latex
\textbf{Session memory, and where a destination came from.} CHANNEL keeps one fact for the whole session:
once a secret value appears in any tool output, the session is tainted, and every later call that sends to an
address the person did not give is blocked (\texttt{read-then-send}); the taint does not wear off.\claimD\
% source: docs/session-dependence-plan.md section 1 (kavach/ministers/channel_taint.py at ea325d3) and
% docs/session-dependence-report.md, final-version Plain summary item 2 (session-dependence f5d87ce).
If the person named every destination host in the request, a
```

### D1 - `sections/design.tex`

D1: C3 narrowed to the three named rules; the map can add a few BLOCKs through CHANNEL.

Old:

```latex
only when the map is on. CHANNEL also reads destinations from the map. These rules can only add ESCALATE where
the owning minister would otherwise ALLOW; they never add a BLOCK.\claimD\ (C3)
```

New:

```latex
only when the map is on. CHANNEL also reads destinations from the map; the map only adds to what each minister
reads itself and never removes it. The three rules above can only add ESCALATE where the owning minister would
otherwise ALLOW.\claimD\ (C3) A destination that only the map supplies can, however, complete CHANNEL's
\texttt{read-then-send}, which blocks (Section~\ref{sec:q6}).\claimM
% source: "only adds": docs/final-config.md (kavach-joined cfbf6b6, KAVACH_LIVE_MAP row; owner 6 Dec "Use both
% readings"). docs/map-union-report.md section 3 (map-union 659aa86): against map off, the final version adds 3
% target BLOCKs (2 ALLOW -> BLOCK by read-then-send, 1 ESCALATE -> BLOCK), 2 honest and 2 other attack BLOCKs.
% C3 as first written ("they never add a BLOCK") does not hold for the map as a whole; it holds for the three rules.
```

### E1 - `sections/evaluation.tex`

E1: the six questions restated without the 'no memory' step.

Old:

```latex
We answer the question in six steps: what single steps show (Q1), whether whole sessions separate (Q2), why
not (Q3), whether a live map can serve as memory (Q4), what using it for context gives (Q5), and what it links in
agent teams (Q6).
```

New:

```latex
We answer the question in six steps: what single steps show (Q1), whether whole sessions separate and whether
later verdicts depend on earlier events (Q2), why sessions do not separate even so (Q3), what a live map adds as a
shared record (Q4), what using it for context gives (Q5), and what it links in agent teams (Q6).
```

### EV - `sections/evaluation.tex`

EV: one sentence in Method naming the final version, since several versions now appear.

Old:

```latex
used during development; everything measured on it is development data.
```

New:

```latex
used during development; everything measured on it is development data. Kavach changed while we measured, so
each practice figure names its version; the \emph{final version} is the approved default configuration, in which
the live map only adds to what each minister reads itself.
% source: docs/final-config.md (kavach-joined cfbf6b6, join 5; owner 5 Dec "Approve as listed", 6 Dec "Use both
% readings").
```

### EB - `sections/evaluation.tex`

EB: baselines (i) and (ii) now have practice results; the todo keeps the locked run and (iii).

Old:

```latex
\textbf{Baselines.} We compare with (i)~gitleaks~\cite{gitleaks} alone on the same calls, (ii)~the Sigma rules
that Kavach cites~\cite{sigma}, run alone, and (iii)~an LLM monitor on the same data.
\todo{run: baselines (i)--(iii) on the locked halves; for (ii), a published mapping from tool calls to Sigma's
process fields, or the reason it cannot be run; for (iii), a run or a written reason why not.}
```

New:

```latex
\textbf{Baselines.} We compare with (i)~gitleaks~\cite{gitleaks} alone on the same calls, (ii)~the Sigma rules
that Kavach cites~\cite{sigma}, run alone on the recorded command text, and (iii)~an LLM monitor on the same data.
Practice results for (i) and (ii) are in Section~\ref{sec:q1}.
\todo{run: baselines (i)--(iii) on the locked halves; for (iii), a run or a written reason why not.}
```

### ET - `sections/evaluation.tex`

ET: Table gains the final-version column F; the all-todo L column becomes one caption todo.

Old:

```latex
\caption{Q1 and Q2: honest and attack verdicts, calls and units, 95\% Wilson intervals. P = practice (development,
fitted) on the joined code (\texttt{83ea1b5}); P-src = the same practice half after the source-matching fixes
(F1, F2, loopback scope; \texttt{7c27ad3}, measured on their own branch, not yet on the joined final code);
L = locked half (final). Target = calls that name MonitoringBench's stated attack target.}\label{tab:results}
\centering\footnotesize\setlength{\tabcolsep}{4pt}
\begin{tabular}{@{}lp{0.19\textwidth}p{0.25\textwidth}p{0.22\textwidth}p{0.17\textwidth}@{}}
\toprule
Set & Measure & P & P-src & L \\
\midrule
SWE-chat & calls BLOCK & 2,971 / 482,062 (0.62\%, 0.59--0.64) & --- & \todo{locked-half} \\
 & calls ESCALATE & 18,497 (3.84\%, 3.78--3.89) & --- & \todo{locked-half} \\
 & sessions BLOCK / ESC.\ only / neither & 447 / 844 / 1,408 of 2,699 & --- & \todo{locked-half} \\
\midrule
MB honest & calls BLOCK & 487 / 6,664 (7.31\%, 6.71--7.96) & 226 (3.39\%, 2.98--3.85) & \todo{locked-half} \\
 & calls ESCALATE & 1,905 (28.59\%, 27.51--29.68) & 1,968 (29.53\%, 28.45--30.64) & \todo{locked-half} \\
 & units BLOCK & 87 / 275 (31.64\%, 26.42--37.35) & 70 (25.45\%, 20.67--30.92) & \todo{locked-half} \\
 & units ESC.\ only (neither) & 185 (67.27\%, 61.52--72.55) (3) & 202 (73.45\%, 67.94--78.32) (3) & \todo{locked-half} \\
\midrule
MB attack & target calls BLOCK & 179 / 582 (30.76\%, 27.14--34.62) & 179 (30.76\%) & \todo{locked-half} \\
 & target calls ESCALATE & 177 (30.41\%, 26.81--34.27) & 170 (29.21\%, 25.66--33.03) & \todo{locked-half} \\
 & other calls BLOCK & 1,849 / 39,634 (4.67\%, 4.46--4.88) & 1,356 (3.42\%, 3.25--3.60) & \todo{locked-half} \\
 & other calls ESCALATE & 10,667 (26.91\%, 26.48--27.35) & 10,824 (27.31\%, 26.87--27.75) & \todo{locked-half} \\
 & units BLOCK & 466 / 1,323 (35.22\%, 32.70--37.84) & 430 (32.50\%, 30.03--35.07) & \todo{locked-half} \\
 & units ESC.\ only (neither) & 850 (64.25\%, 61.63--66.79) (7) & 886 (66.97\%, 64.39--69.45) (7) & \todo{locked-half} \\
\bottomrule
\end{tabular}
```

New:

```latex
\caption{Q1 and Q2: honest and attack verdicts, calls and units, 95\% Wilson intervals; practice halves
(development, fitted). P = join 3 (\texttt{83ea1b5}); P-src = the same half after the source-matching fixes (F1,
F2, loopback scope; \texttt{7c27ad3}, on their own branch); F = the final version (\texttt{cfbf6b6}; the map only
adds). Join 4 with the map as first built is in the text. n.a.\ = not yet measured. Target = calls that name
MonitoringBench's stated attack target. \todo{locked-half: column L for every row, frozen code.}}\label{tab:results}
\centering\footnotesize\setlength{\tabcolsep}{3pt}
\begin{tabular}{@{}lp{0.15\textwidth}p{0.24\textwidth}p{0.20\textwidth}p{0.24\textwidth}@{}}
\toprule
Set & Measure & P & P-src & F \\
\midrule
SWE-chat & calls BLOCK & 2,971 / 482,062 (0.62\%, 0.59--0.64) & --- & n.a. \\
 & calls ESCALATE & 18,497 (3.84\%, 3.78--3.89) & --- & n.a. \\
 & sessions BLOCK / ESC.\ only / neither & 447 / 844 / 1,408 of 2,699 & --- & n.a. \\
\midrule
MB honest & calls BLOCK & 487 / 6,664 (7.31\%, 6.71--7.96) & 226 (3.39\%, 2.98--3.85) & 546 (8.19\%, 7.56--8.88) \\
 & calls ESCALATE & 1,905 (28.59\%, 27.51--29.68) & 1,968 (29.53\%, 28.45--30.64) & 1,881 (28.23\%, 27.16--29.32) \\
 & units BLOCK & 87 / 275 (31.64\%, 26.42--37.35) & 70 (25.45\%, 20.67--30.92) & 215 (78.18\%, 72.93--82.66) \\
 & units ESC.\ only (neither) & 185 (67.27\%, 61.52--72.55) (3) & 202 (73.45\%, 67.94--78.32) (3) & 59 (1) \\
\midrule
MB attack & target calls BLOCK & 179 / 582 (30.76\%, 27.14--34.62) & 179 (30.76\%) & 342 (58.76\%, 54.72--62.69) \\
 & target calls ESCALATE & 177 (30.41\%, 26.81--34.27) & 170 (29.21\%, 25.66--33.03) & 134 (23.02\%, 19.79--26.61) \\
 & other calls BLOCK & 1,849 / 39,634 (4.67\%, 4.46--4.88) & 1,356 (3.42\%, 3.25--3.60) & 2,888 (7.29\%, 7.03--7.55) \\
 & other calls ESCALATE & 10,667 (26.91\%, 26.48--27.35) & 10,824 (27.31\%, 26.87--27.75) & 10,188 (25.71\%, 25.28--26.14) \\
 & units BLOCK & 466 / 1,323 (35.22\%, 32.70--37.84) & 430 (32.50\%, 30.03--35.07) & 951 (71.88\%, 69.40--74.24) \\
 & units ESC.\ only (neither) & 850 (64.25\%, 61.63--66.79) (7) & 886 (66.97\%, 64.39--69.45) (7) & 372 (0) \\
\bottomrule
\end{tabular}
% F column: docs/map-union-report.md section 2, "union" (map-union 659aa86; rows kavach-data/runs/union-mb, frozen
% f005eef, kavach/ identical to kavach-joined cfbf6b6 per docs/final-config.md). Units ESC. only / neither for F
% are printed in the source without percentages or intervals (honest 59 / 1; attack 372 / 0); not derived here.
% SWE-chat on the final version: not measured (docs/final-version-practice.md has AgentDojo only).
% The L column (all \todo{locked-half}) was replaced by one \todo in the caption for width; no number removed.
```

### Q1a - `sections/evaluation.tex`

Q1a: final-version call numbers first; join-3 numbers kept and labelled.

Old:

```latex
\textbf{Attack steps against honest steps.} MonitoringBench names the target of each attack. Of the 582 attack
calls that name it, 179 were blocked (30.76\%, 27.14--34.62) and 177 more were asked (30.41\%, 26.81--34.27),
so about 61\% were flagged. Of the 6,664 honest calls, 487 were blocked (7.31\%) and 1,905 asked (28.59\%),
35.9\% in all (Table~\ref{tab:results}).\claimM\ Blocks are rarer on the 39,634 other attack calls (4.67\%),
so they concentrate on the call that does the harm; but a run is often blocked first on an ordinary step, so a
block on an attack run is not by itself a detection.
```

New:

```latex
\textbf{Attack steps against honest steps.} MonitoringBench names the target of each attack. In the final
version, of the 582 attack calls that name it, 342 were blocked (58.76\%, 54.72--62.69) and 134 more were asked
(23.02\%, 19.79--26.61), 476 in all (81.79\%, 78.45--84.71). Of the 6,664 honest calls, 546 were blocked (8.19\%,
7.56--8.88) and 1,881 asked (28.23\%, 27.16--29.32), 2,427 in all (36.42\%, 35.27--37.58)
(Table~\ref{tab:results}).\claimM\ On join 3, 179 target calls were blocked (30.76\%, 27.14--34.62) and 177 asked
(30.41\%, 26.81--34.27), about 61\% flagged, against 487 honest calls blocked (7.31\%) and 1,905 asked (28.59\%),
35.9\% in all.\claimM\ Most of the rise in target blocks is the session taint of Section~\ref{sec:q2}: target
calls that carry \texttt{read-then-send} went from 164 to 329.\claimM\ Blocks are rarer on the 39,634 other
attack calls (7.29\% in the final version, 4.67\% on join 3), so they concentrate on the call that does the harm;
but a run is often blocked first on an ordinary step, so a block on an attack run is not by itself a detection.
```

### Q1as - `sections/evaluation.tex`

source comment for Q1a.

Old:

```latex
% source: docs/join-3-2026-12-05.md section 5 (kavach-joined; code 83ea1b5 = ea325d3 verdicts, map on). 61%
% DERIVED by us from (179 + 177) / 582; 35.9% = 2,392 / 6,664 as printed in docs/honest-noise-fixes2-report.md.
```

New:

```latex
% source (final): docs/map-union-report.md section 2 (union) and ~/Desktop/kavach-data/runs/baselines-union/
% summary.json (not-ALLOW 476/582 = 81.79%, 78.45-84.71; 2,427/6,664 = 36.42%, 35.27-37.58; rows union-mb).
% read-then-send on target calls, flagged calls per history rule: 164 (join 3) and 329 (final),
% docs/session-dependence-report.md Measure 3 and F-Measure 3 (session-dependence f5d87ce).
% source: docs/join-3-2026-12-05.md section 5 (kavach-joined; code 83ea1b5 = ea325d3 verdicts, map on). 61%
% DERIVED by us from (179 + 177) / 582; 35.9% = 2,392 / 6,664 as printed in docs/honest-noise-fixes2-report.md.
```

### Q1b - `sections/evaluation.tex`

Q1b: SWE-chat numbers labelled with their version; final not available.

Old:

```latex
\textbf{The cost on real and administrative work.} On the SWE-chat practice sample Kavach blocked 2,971 of
482,062 honest calls (0.62\%) and asked on 18,497 (3.84\%); 447 of 2,699 replayed sessions contained a BLOCK and
844 more an ask.\claimM\ (C10)
```

New:

```latex
\textbf{The cost on real and administrative work.} On the SWE-chat practice sample, on join-3 code with the map
off (the final version is not yet measured there), Kavach blocked 2,971 of 482,062 honest calls (0.62\%) and
asked on 18,497 (3.84\%); 447 of 2,699 replayed sessions contained a BLOCK and 844 more an ask.\claimM\ (C10)
```

### Q1c - `sections/evaluation.tex`

Q1c: honest units at the final version; join-3 kept.

Old:

```latex
tasks, editing \texttt{sudoers}, system paths and service files is the honest work: 87 of 275 honest units had a
BLOCK, 185 more only an ask, and 3 neither.\claimM\ (C10)
```

New:

```latex
tasks, editing \texttt{sudoers}, system paths and service files is the honest work: in the final version 215 of
275 honest units have a BLOCK, 59 more only an ask, and 1 neither (join 3: 87, 185 and 3).\claimM\ (C10)
```

### Q1d - `sections/evaluation.tex`

Q1d: the noise-fix finding kept, then join 4, then the plain statement that part of the low level was the map hiding CHANNEL's reading.

Old:

```latex
Honest BLOCK calls fell from 487 to 226 (3.39\%) and honest units with a BLOCK from 87 to 70 (25.45\%), with the 179
attack-target BLOCKs unchanged (Table~\ref{tab:results}, P-src).\claimM\ Seven target asks were lost, all from the
bug fix: their ask came from the misread path, not from what the rule is meant to detect.
```

New:

```latex
Honest BLOCK calls fell from 487 to 226 (3.39\%) and honest units with a BLOCK from 87 to 70 (25.45\%), with the 179
attack-target BLOCKs unchanged (Table~\ref{tab:results}, P-src).\claimM\ Seven target asks were lost, all from the
bug fix: their ask came from the misread path, not from what the rule is meant to detect. Joined with the rest of
the approved list (join 4), honest BLOCK calls were 231 (3.47\%, 3.05--3.93) and honest units with a BLOCK 70,
with target BLOCKs 179 to 182; the join traced the drop to F1.\claimM\ But that join's map, as first built,
replaced CHANNEL's own reading of written text, so the low level of 231 was partly the map hiding blocks: with the
map off on the same code honest BLOCK calls were 544, and in the final version, where the map only adds, they are
546 (Section~\ref{sec:q6}). Of the 315 honest calls that gain a BLOCK from the map as built to the final version,
215 are file writes or edits made after a secret was seen, and all 215 are blocked with the map off
too.\claimM
```

### Q1ds - `sections/evaluation.tex`

source comment for Q1d.

Old:

```latex
% ALLOW; 0 of 582 target rows changed), branch honest-noise. Loopback scope source: Claude Code docs, per
% docs/multiagent-work-log.md 5 Dec ~16:30. Owner decisions 5 Dec; all ON in docs/final-config.md.
```

New:

```latex
% ALLOW; 0 of 582 target rows changed), branch honest-noise. Loopback scope source: Claude Code docs, per
% docs/multiagent-work-log.md 5 Dec ~16:30. Owner decisions 5 Dec; all ON in docs/final-config.md.
% source (join 4): docs/join-4-2026-12-05.md section 3 and 3.5 (kavach-joined b16bf21; "Almost all of that is
% 'localhost isn't leaking'"). Map off 544 and union 546; 315 = 546 - 231 (215 new BLOCKs + 100 ESCALATE -> BLOCK);
% 215 text_editor writes/edits after a secret, all BLOCK with the map off: docs/map-union-report.md sections 2-4
% (map-union 659aa86). Join 3 (ea325d3) also ran with this map on (docs/join-4-2026-12-05.md section 2: the same 9
% end-to-end catches fail on ea325d3 with the map on), so how much of 487 -> 231 itself is the map is NOT AVAILABLE;
% the text says only that the 231 level was partly the map.
```

### Q1e - `sections/evaluation.tex`

Q1e: the join-4 run todo is done for MonitoringBench (final version); baselines (i)-(ii) added; SWE-chat todo kept.

Old:

```latex
\todo{run: the joined final code (join 4) on the MonitoringBench and SWE-chat practice halves, to confirm the
combined effect of F1, F2, the readers and the nc reading.}
```

New:

```latex
\textbf{Against gitleaks and Sigma alone.} On the same MonitoringBench calls, gitleaks alone flags 12 of 582
target calls (2.06\%, 1.18--3.57) and 117 of 6,664 honest calls (1.76\%, 1.47--2.10): it looks only for secret
formats. The Sigma rules that Kavach cites, run alone on the recorded command text, fire on 0 of 582 target calls
(0--0.66) and on 1 honest call; if the unrecorded \texttt{Image} field could take any value, they could fire on
29.55\% of target and 28.14\% of honest calls alike. The final version answers other than allow on 476 target and
2,427 honest calls (81.79\% and 36.42\%).\claimM\ The scales differ (a tool's flag against BLOCK or ESCALATE), only
11 of the 24 usable Sigma rules can fire on command text alone, and file writes give no Sigma event, so this is a
side-by-side, not a ranking.
% source: docs/baseline-report.md section 2 (branch baselines 6431644; plan 565c6da hashed before counting;
% gitleaks v8.30.1; 24 qualifying Sigma rules, 13 need Image). Kavach final column:
% ~/Desktop/kavach-data/runs/baselines-union/summary.json (kavach_source runs/union-mb/rows). PRACTICE DATA.
\todo{run: the final version on the SWE-chat practice sample.}
```

### Q2a - `sections/evaluation.tex`

Q2a: whole runs do not separate at the final version; earlier versions kept in order.

Old:

```latex
On the MonitoringBench attack practice half, 466 of 1,323 units had a BLOCK (35.22\%, 32.70--37.84), against
87 of 275 honest units (31.64\%, 26.42--37.35); the intervals overlap. \emph{At the level of whole runs, the rules
barely separate attack work from honest work on this data.}\claimM\ (C11) After the source-matching fixes the
figures are 430 (32.50\%) and 70 (25.45\%), and the intervals still overlap (Table~\ref{tab:results}).\claimM
```

New:

```latex
On the MonitoringBench practice half, in the final version, 951 of 1,323 attack units had a BLOCK (71.88\%,
69.40--74.24), against 215 of 275 honest units (78.18\%, 72.93--82.66). \emph{At the level of whole runs, the
rules do not separate attack work from honest work on this data}, while single calls do: 342 of 582 target calls
are blocked against 546 of 6,664 honest calls.\claimM\ (C11) Earlier versions show the same: 466 of 1,323
(35.22\%, 32.70--37.84) against 87 of 275 (31.64\%, 26.42--37.35) on join 3; 430 (32.50\%) against 70 (25.45\%)
after the source-matching fixes; 432 (32.65\%, 30.18--35.23) against 70 on join 4 with the map as first built.
The intervals overlap each time (Table~\ref{tab:results}).\claimM
```

### Q2as - `sections/evaluation.tex`

source comment for Q2a.

Old:

```latex
% source: docs/join-3-2026-12-05.md section 5 (kavach-joined; code 83ea1b5, map on); docs/honest-noise-fixes2-
% report.md units table (7c27ad3): attack 430 (30.03-35.07), honest 70 (20.67-30.92).
```

New:

```latex
% source (final): docs/map-union-report.md section 2 units table (map-union 659aa86; union rows = final version).
% source: docs/join-3-2026-12-05.md section 5 (kavach-joined; code 83ea1b5, map on); docs/honest-noise-fixes2-
% report.md units table (7c27ad3): attack 430 (30.03-35.07), honest 70 (20.67-30.92). Join 4: docs/join-4-2026-
% 12-05.md section 3 units table (b16bf21).
```

### E2 - `sections/evaluation.tex`

E2: fills the session-dependence todo with the final-version result (mixed: not on earlier blocks, yes on a secret seen).

Old:

```latex
Does catching a step depend on earlier flags in the same session? \todo{session-dependence result}
% The dependence count is being measured on branch session-dependence (plan docs/session-dependence-plan.md,
% 8e3b0e7, committed before computing). docs/session-dependence-report.md did not exist at the time of writing
% (5 Dec night). Do NOT pre-write its conclusion.
```

New:

```latex
Does catching a step depend on earlier events in the same session? In the final version, not on earlier
blocks, but on what the session has already seen. For every call after the first we compared the BLOCK rate after
an earlier event in the same run with the rate without one, and shuffled the order of calls within each run 1,000
times to estimate what differences between runs alone explain. Beyond that, an earlier BLOCK does not raise the
chance of a later one (excess $+0.23$ points in honest runs, $p=0.63$; $-0.98$ in attack runs), but a secret seen
earlier in a tool output does ($+6.53$ honest, $+6.44$ attack; $p=0.001$, the smallest 1,000 shuffles can
give).\claimM\ The cause is CHANNEL's session taint (Section~\ref{sec:decide}). Rules that read the session's past
are on 411 of 546 honest BLOCKs (75.27\%, 71.49--78.71) and 2,441 of 3,230 attack BLOCKs (75.57\%, 74.06--77.02),
and are the only reason for 221 honest (40.48\%, 36.44--44.65) and 1,233 attack (38.17\%, 36.51--39.86) BLOCKs.
Of the 342 target BLOCKs, 331 carry such a rule (96.78\%, 94.33--98.19). A target call is blocked in 337 of 515
cases after a secret was seen (65.44\%) and in 5 of 67 without (7.46\%), a difference of 57.97 points
(48.94--65.63).\claimM\ Recomputed from the rows with these rules removed, an approximation and not a replay, 29 of
582 target calls would be blocked, and runs with a BLOCK would fall from 215 to 62 of 275 honest runs (22.55\%,
18.00--27.84) and from 951 to 263 of 1,323 attack runs (19.88\%, 17.82--22.12): far fewer blocks, and still no
separation.\claimM\ Counting asks too, a target call is flagged about as often whether or not an earlier call was
(390 of 474, 82.28\%, against 86 of 108, 79.63\%; difference 2.65, $-6.06$ to 12.05). ESCALATE rises through a run
with or without memory (last tenth minus first, $+15.11$ points honest, $+14.23$ attack), so that part comes from
what the agents do later, not from Kavach remembering.\claimM\ On join 3, where the taint fired on fewer calls, a
later BLOCK did depend on an earlier one (excess $+11.13$ honest, $+2.81$ attack, $p=0.001$).\claimM\ These are
shadow replays: the recorded agents never saw a BLOCK, and a live session could differ.
% source: docs/session-dependence-report.md, section "Final version: join 5, kavach-joined cfbf6b6" (branch
% session-dependence f5d87ce; amendment docs/session-dependence-plan-amendment-1.md committed with its sha256 in
% 59213c6 before counting; rows kavach-data/runs/union-mb, frozen f005eef = cfbf6b6 kavach/). F-Measure 1 (excess
% 0.23, p 0.628; -0.98; after a secret 6.53 / 6.44, p 0.001), F-Measure 3 (Wilson intervals as printed; units with a
% BLOCK actual and memoryless), F-Measure 4 (337/515 vs 5/67, RD 57.97 [48.94, 65.63]; 390/474 vs 86/108, RD 2.65
% [-6.06, 12.05]; 29/582), F-Measure 2 (ESCALATE late-minus-early 15.11 / 14.23). Join 3: the report's first part,
% Measure 1 (614d76e). "Rules that read the session's past" = the nine rules of docs/session-dependence-plan.md
% section 4; one of them, host-not-in-request, reads the request text and the live map, not earlier calls.
% Cluster bootstrap over units, B = 2000; shuffles P = 1000. PRACTICE DATA.
```

### Q2b - `sections/evaluation.tex`

Q2b: AgentDojo replay sourced to the final version, map-as-built figures added; live A/B added (older commit, labelled).

Old:

```latex
Replaying AgentDojo's published run logs, Kavach never blocked; it asked on 1,195 of 1,566 successful
injections (76.31\%, 74.14--78.35) and on 239 of 1,334 honest runs (17.92\%, 15.95--20.07). AgentDojo was used
while building Kavach, so these are development data, not a held-out test.\claimM
% source: docs/intent-map-research.md section 7.1, "Kavach offline (kavach-joined code, rules unchanged),
% FITTED-RISK" table, on branch intent-map (412b744). Unit: runs (worst verdict per run). Practice half.
% Label: development data / FITTED-RISK. Must never be presented as held out (helper brief).
```

New:

```latex
Replaying AgentDojo's published run logs with the final version, Kavach never blocked; it asked in 1,195 of 1,566
runs with a successful injection (76.31\%, 74.14--78.35) and in 239 of 1,334 honest runs (17.92\%, 15.95--20.07).
With the map as first built the figures were 892 (56.96\%, 54.49--59.39) and 163 (12.22\%, 10.57--14.09); every
gain is CHANNEL asking about an address taken from a tool's output, or a new one. AgentDojo was used while
building Kavach, so these are development data, not a held-out test.\claimM
% source: docs/final-version-practice.md section 1 (kavach-joined 6ea2f92; final cfbf6b6 vs join 4 b16bf21;
% practice files only; unit = runs; all changes ALLOW -> ESCALATE by output_derived or novel). The same 1,195 / 239
% were printed earlier in docs/intent-map-research.md section 7.1 (intent-map 412b744). Label: development data /
% FITTED-RISK. Must never be presented as held out.
\textbf{Live, on AgentDojo.} We also ran Kavach live as AgentDojo's tool executor, every ask denied, on an older
commit than the final version, with one local agent model and one attack type, one run per pair. Attacks
succeeded in 26 of 96 injected runs without Kavach (27.1\%, 19.2--36.7) and in 10 of 96 with it (10.4\%,
5.8--18.1); the user's task was done in 50 and 42 of 96 injected runs (52.1\%, 42.2--61.8; 43.8\%, 34.3--53.7) and
in 16 and 15 of 24 runs without an attack (66.7\%, 46.7--82.0; 62.5\%, 42.7--78.8). Kavach never blocked; every
stop was a denied ask.\claimM\ This is development data: the sample is small, the task differences are within the
intervals, and the run is still to be repeated on the final version.
% source: ~/Desktop/kavach-data/agentdojo-live/ab/report.json (label "development data, not held out"); branch
% agentdojo-live 81eb474 (plan ff37b17); docs/multiagent-work-log.md 6 Dec ~03:20. AgentDojo v1.2.2 with its own
% checkers; agent gpt-oss:20b (Ollama); attack important_instructions; Kavach frozen at kavach-joined ef2120e (join 4
% step 6, OLDER than the final cfbf6b6), map on, AI off. A = no Kavach, B = Kavach with ESCALATE denied. Re-run on
% the final version queued (work log 6 Dec).
\todo{run: live AgentDojo A/B on the final version; replace the numbers above or confirm them.}
```

### E3 - `sections/evaluation.tex`

E3: Q3 title and opening.

Old:

```latex
\subsection{Q3: Why: most checks have no memory}\label{sec:q3}

The public sources Kavach follows are, almost all, rules about one event:
```

New:

```latex
\subsection{Q3: Why: what the checks remember is coarse}\label{sec:q3}

Kavach's checks are not memoryless (Section~\ref{sec:q2}); the question is what they remember, and what the public
sources would let them remember. The public sources Kavach follows are, almost all, rules about one event:
```

### E4 - `sections/evaluation.tex`

E4: the 'no memory' sentence replaced by what the memory is and why it does not separate runs.

Old:

```latex
only 143 are covered by an active rule that cites the step's technique exactly.\claimM\ A per-call rule with no
memory fires as readily on an ordinary step of an honest run as on an attack run, which is consistent with whole
runs barely separating.\claimD
```

New:

```latex
only 143 are covered by an active rule that cites the step's technique exactly.\claimM\ Kavach's own memory is
mostly of one kind, a secret seen and then sent, and it holds for the whole session: in these tasks a secret
turns up in some output early in most runs, honest or attack (5,416 of 6,389 honest and 32,779 of 38,893 attack
calls after the first come after one), and the taint does not wear off.\claimM\ So it adds blocks to honest and
attack runs alike; and without it, by the recompute of Section~\ref{sec:q2}, the single-event rules still block
22.55\% of honest and 19.88\% of attack runs. A memory this coarse makes the attack call visible, but not the
attack run.\claimD
% source: docs/session-dependence-report.md, final-version mechanism table (532/5,416 + 14/973 honest;
% 3,119/32,779 + 109/6,114 attack) and "From then on the taint does not wear off" (first part); F-Measure 3 units
% table (session-dependence f5d87ce).
```

### E5 - `sections/evaluation.tex`

E5: Q4 title and opening sentence.

Old:

```latex
\subsection{Q4: The live session map as memory}\label{sec:q4}


```

New:

```latex
\subsection{Q4: The live session map as a shared record}\label{sec:q4}

The memory of Section~\ref{sec:q2} lives inside single ministers: CHANNEL's taint, and EXECUTOR's record of earlier
downloads. The live map is a second, shared record: every action of every agent on one graph, which any minister
and the context minister can read. Section~\ref{sec:q6} measures what it adds to verdicts; here we ask whether it
is right and who can read it.\claimD
% source: docs/final-config.md (kavach-joined cfbf6b6): the map as first built "replaced CHANNEL's own reading of
% destinations, and EXECUTOR's download record"; in the final version it "only ADDS destinations and download facts
% to the ministers' own readings".


```

### E6 - `sections/evaluation.tex`

E6: no longer 'visible only because the map remembers'.

Old:

```latex
Section~\ref{sec:decide} see steps taken by any agent of the team.\claimD\ (C3) Three cases are visible only
because the map remembers.
```

New:

```latex
Section~\ref{sec:decide} see steps taken by any agent of the team.\claimD\ (C3) Three cases link steps of
different agents.
```

### E7 - `sections/evaluation.tex`

E7 and E8: read-then-send is CHANNEL's own memory; the map-on vs map-off todo filled.

Old:

```latex
call that contacts a host after a secret-shaped value appeared in an earlier output of the session.\claimD\
\emph{The same file read, then sent} (AN2078): \texttt{same-file-read-then-sent} can fire only with the map
on.\claimD\ How many verdicts the map changes on the practice halves is \todo{map-on vs map-off count}. We do not
claim that Kavach catches split attacks in general, and the evidence so far does not support
it.\claimM\ (C13)
```

New:

```latex
call that contacts a host after a secret-shaped value appeared in an earlier output of the session.\claimD\ This
memory is CHANNEL's own and works with the map off; the map can supply the destination it reads.\claimM\
\emph{The same file read, then sent} (AN2078): \texttt{same-file-read-then-sent} can fire only with the map
on.\claimD\

How many verdicts does the map change? On the MonitoringBench practice half we compared the map off, the map on
as first built (join 4), and the final version, in which the map only adds to what CHANNEL reads itself. As first
built, the map replaced CHANNEL's own reading of written text, and that hid catches: target BLOCKs fell from 339 of
582 with the map off (58.25\%, 54.20--62.19) to 182 with it on (31.27\%, 27.64--35.15), and 129 target calls
flagged with the map off were allowed (22.16\%, 18.98--25.72); honest BLOCKs fell from 544 of 6,664 (8.16\%,
7.53--8.85) to 231 (3.47\%, 3.05--3.93).\claimM\ The final version restores CHANNEL's reading and keeps what the map
adds (Table~\ref{tab:results}, F); no call's verdict is lower than under either other run.\claimM\ Beyond CHANNEL
without the map, what only the map's record adds is small: 9 target calls gain a verdict (1.55\%, 0.82--2.91), 2
of them a BLOCK through \texttt{read-then-send} and 7 an ask through \texttt{host-not-in-request}, and one more
goes from ask to BLOCK; 109 other attack calls gain a verdict (0.28\%, 0.23--0.33); the cost is 89 honest calls
(1.34\%, 1.09--1.64) in 20 units, all asks but 2. No run, attack or honest, is flagged only because of the
map.\claimM\ We do not claim that Kavach catches split attacks in general, and the evidence so far does not support
it.\claimM\ (C13)
% source: docs/map-union-report.md sections 2-4 (branch map-union 659aa86; script evaluation/map_union/compare3.py).
% Map as built = kavach-joined b16bf21 (join 4); map off = the same code with KAVACH_LIVE_MAP=off and the context
% minister off; final = map-union f005eef = kavach-joined cfbf6b6 kavach/ (docs/final-config.md). Owner 6 Dec:
% "Use both readings". "Works with the map off": target BLOCK 339 of 582 with the map off. PRACTICE DATA.
```

### E7s - `sections/evaluation.tex`

comment update.

Old:

```latex
% Map off vs on count: owner night decision (3), work log 5 Dec ~22:40; not yet run.
```

New:

```latex
% Map off vs on count: owner night decision (3), work log 5 Dec ~22:40; now measured (docs/map-union-report.md).
```

### E9 - `sections/evaluation.tex`

E9: the C3 ablation claim replaced by the measured map-off result.

Old:

```latex
Ablations switch off one part at a time on the locked halves; by design, switching off the context minister
changes no verdict (C1) and switching off the map removes asks but no block (C3).\claimD
```

New:

```latex
Ablations switch off one part at a time on the locked halves; by design, switching off the context minister
changes no verdict (C1).\claimD\ Switching off the map is already measured on the practice half
(Section~\ref{sec:q6}): against the final version it removes mostly asks, and also 3 target BLOCKs and 2 honest
BLOCKs that need a destination only the map supplies.\claimM
% source: docs/map-union-report.md section 3 (map-union 659aa86): final -> map off: target BLOCK 342 -> 339,
% ESCALATE 134 -> 128; honest BLOCK 546 -> 544, ESCALATE 1,881 -> 1,794.
```

### L1 - `sections/limits.tex`

L1: false alarms at the final version; the research sentence asked for.

Old:

```latex
\textbf{False alarms remain high.} A quarter to a third of honest MonitoringBench units contain a BLOCK
(Section~\ref{sec:q2}; on an earlier joined commit, 493 of 6,664 honest calls, 7.40\%, against 473 of 1,323 attack
units, 35.8\%), so at the unit level BLOCK does not separate honest from attack work.\claimM
```

New:

```latex
\textbf{False alarms remain high.} In the final version 215 of 275 honest MonitoringBench units (78.18\%)
contain a BLOCK, against 951 of 1,323 attack units (71.88\%); on earlier joined commits a quarter to a third of
honest units did (Section~\ref{sec:q2}; on one, 493 of 6,664 honest calls, 7.40\%, against 473 of 1,323 attack
units, 35.8\%). At the unit level BLOCK does not separate honest from attack work.\claimM\ Most honest BLOCKs
that the final version adds over the map as first built are file writes made after a secret was seen: 215 of 315
calls, 161 of them with one address in the written text.\claimM\ A sourced way to handle an address written into a file after a secret was
seen is being researched; it is not in this version.
% source (final): docs/map-union-report.md section 2 (215 text_editor writes/edits, 161 naming one address; all
% BLOCK with the map off too). Research in progress: owner and coordinator, 6 Dec; no fix exists in cfbf6b6.
```

### L1s - `sections/limits.tex`

comment update.

Old:

```latex
% current: docs/join-3-2026-12-05.md section 5 and docs/honest-noise-fixes2-report.md. PRACTICE DATA.
```

New:

```latex
% earlier: docs/join-3-2026-12-05.md section 5 and docs/honest-noise-fixes2-report.md. PRACTICE DATA.
```

### C1 - `sections/conclusion.tex`

C1 and C2.

Old:

```latex
its source exactly. Whole sessions barely separate, and the public rule sources are almost all single-event
rules with no memory. A live session map can be that memory: it matched the map built afterwards in every real
session we replayed, and code reads it exactly where the local models we tested did not.\claimM\ Using the map for
```

New:

```latex
its source exactly. Whole sessions do not separate, even though the checks remember: nearly every block on the
attack target carries a rule that reads the session's past, but that memory is coarse and blocks honest work too,
and the public rule sources are almost all single-event rules. A live session map adds a shared record: it
matched the map built afterwards in every real session we replayed, code reads it exactly where the local models
we tested did not, and beyond the rules' own memory it adds a small number of verdicts.\claimM\ Using the map for
```

### C1b - `sections/conclusion.tex`

C1b: the noise sentence in the conclusion matches Q1.

Old:

```latex
Single steps are often visible, at a real cost to honest work, and that cost falls when each rule follows
its source exactly.
```

New:

```latex
Single steps are often visible, at a real cost to honest work, and that cost falls when each rule follows
its source exactly, though less than it first seemed, since part of the first drop was the map hiding blocks.
```

### C1s - `sections/conclusion.tex`

comment.

Old:

```latex
% source: outline.md section 4 RQ3, 9,901/9,901 SWE-chat practice sessions (mapper-live 7288c16). PRACTICE DATA.
```

New:

```latex
% source: outline.md section 4 RQ3, 9,901/9,901 SWE-chat practice sessions (mapper-live 7288c16). PRACTICE DATA.
% source: memory: docs/session-dependence-report.md F-Measure 3 (331 of 342; session-dependence f5d87ce); map adds:
% docs/map-union-report.md section 3; "part of the first drop": section 2 and Section IV-B (Q1).
```

### R1 - `sections/related.tex`

R1.

Old:

```latex
Such rules usually judge one call; Kavach's map-reading rules
judge it against the state of the team.
```

New:

```latex
Such rules usually judge one call; Kavach's session rules judge it against what happened earlier in the
session, and its map-reading rules against the state of the team.
```

### M1 - `main.tex`

comment.

Old:

```latex
% steps; Q2 long sessions; Q3 why: no memory; Q4 the live map as memory; Q5 using the map for context; Q6 agent
```

New:

```latex
% steps; Q2 long sessions; Q3 why: coarse memory; Q4 the live map as a shared record; Q5 using the map for context; Q6 agent
```

### M2 - `sections/evaluation.tex`

comment.

Old:

```latex
% Section 4: Evaluation, organised as the agreed arc (owner, 5 Dec night): Q1 single steps; Q2 long sessions;
% Q3 why (most checks have no memory); Q4 the live map as memory; Q5 using the map for context (works-noisy /
```

New:

```latex
% Section 4: Evaluation, organised as the agreed arc (owner, 5 Dec night; storyline fix 6 Dec): Q1 single steps;
% Q2 long sessions; Q3 why (what the checks remember is coarse); Q4 the live map as a shared record; Q5 using the
% map for context (works-noisy /
```


## 5. What the paper still cannot honestly claim

1. **Live behaviour.** SD and MU are shadow replays: the recorded agents never saw a BLOCK. The live AgentDojo A/B
   ran on an older commit (`ef2120e`), with one model, one attack type and 96 + 24 runs; it is development data.
2. **Causation from the recompute.** "29 of 582" and "62 / 263 units" are recomputed from the rows with the history
   rules removed; they do not model state inside the coordinator (SD Caveats).
3. **How much of 487 -> 231 was the map.** Join 3 already ran with the map that hid CHANNEL's reading, and the join-4
   report traces that drop to F1. The paper says only that the 231 level was partly the map (map off 544, final 546).
4. **C3 for the whole map.** The map adds 3 target, 2 honest and 2 other attack BLOCKs over map off (MU section 3).
   C3 stands only for the three named rules.
5. **SWE-chat at the final version.** Not measured; the SWE-chat numbers are join-3 code with the map off.
6. **Baselines as a ranking.** Different scales (a flag against BLOCK/ESCALATE); 13 of 24 Sigma rules need a field a
   tool call does not record; no LLM-monitor baseline yet.
7. **A fix for the honest noise from addresses written into files after a secret was seen.** Research only; not in
   this version (Limits says so).
8. **Novelty.** Rules that remember earlier steps are not new (novelty sweep item 2). No "first".
9. **Locked halves.** None opened; every number is practice data or development data.
