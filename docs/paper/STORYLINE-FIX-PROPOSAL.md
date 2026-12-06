# Storyline fix proposal: the checks already carry session memory

Status: PROPOSAL for the owner to approve. No `.tex` file has been changed. Written 6 Dec 2026 on `paper-draft`
(head before this file: `24cdfb8`).

Owner decision (6 Dec morning), in the owner's words: "Rewrite to match (Recommended)". The option read: say the
checks already carry session memory (secret seen, then sent), and present that as a finding; draft the new wording
for the owner to approve. A second decision the same morning, "Use both readings", made the map *union* (the map
only adds to what CHANNEL reads itself) the final behaviour.

## 0. The two evidence files, and what each one is

| Short name | File | Data and code |
|---|---|---|
| **SD** | `docs/session-dependence-report.md` on branch `session-dependence` (`614d76e`); plan `docs/session-dependence-plan.md` (committed with its hash in `8e3b0e7` before counting) | MonitoringBench practice half, join-3 rows (`kavach-joined` `ea325d3`, live map on): 275 honest units (6,664 calls), 1,323 attack units (40,216 calls), 582 attack-target calls. These are the same verdicts as the P column of Table `tab:results` (179 / 177 target, 487 / 1,905 honest). |
| **MU** | `docs/map-union-report.md` on branch `map-union` (`659aa86`) | MonitoringBench practice half, three runs: map on (`kavach-joined` `b16bf21`, join 4), map off (same code, `KAVACH_LIVE_MAP=off`, context minister off), union (`map-union` `f005eef`). |

The two files use **different code**. SD is join 3; MU is join 4. Their map-on target BLOCK counts differ (179 in
SD, 182 in MU). The numbers of the two files must not be mixed in one sentence. In the proposed text below, every SD
number is tied to the join-3 rows (Table `tab:results`, P column) and every MU number to the join-4 runs.

All numbers below are practice data. Intervals are copied as each file prints them: SD gives cluster-bootstrap
intervals for differences and Wilson intervals for decile rates; MU gives Wilson intervals. Where a file gives no
interval, the text says "interval not available".

## 1. What the evidence says, in five lines

1. Kavach's per-step checks are not memoryless. Rules that read the session's past fired on 351 of 487 honest
   BLOCKs (72.07%) and 1,219 of 2,028 attack BLOCKs (60.11%); for 206 honest (42.30%) and 489 attack (24.11%) BLOCKs
   they are the only reason (SD, Measure 3; interval not available). Nine such rules fired in these rows (SD,
   "Against the pre-stated criteria"). Word of care: SD's list includes `host-not-in-request`, which reads the
   request text and the live map rather than earlier calls (SD plan, section 4); "history rules" below means SD's
   list of nine.
2. The main one is CHANNEL's session taint (`read-then-send`): once a secret value is seen in any tool output, every
   later send to an address the person did not give is BLOCKed (SD, Plain summary item 2).
3. On the attack target, 166 of the 179 BLOCKs carry a history rule (164 carry `read-then-send`). With the history
   rules removed, about 29 of 582 would be BLOCKed; this is recomputed from the rows, an approximation, not a replay
   (SD, Measures 3 and 4; Caveats).
4. Later BLOCKs depend on earlier ones within a session beyond what differences between sessions explain: excess
   +11.13 points honest and +2.81 attack, shuffle p = 0.001, the smallest p 1,000 shuffles can give (SD, Measure 1).
   ESCALATE is separate: its excess is +9.67 honest and +11.50 attack, and it does not shrink when memory is removed
   (+9.99 and +12.31), so it comes from the agents' own sessions, not Kavach's memory (SD, Measure 1 and Measure 2).
5. What the live map adds beyond CHANNEL's own memory is small and specific: 9 target calls gain a verdict, 109
   other attack calls, at a cost of 89 honest calls; the map as first built hid 129 target catches (MU, sections 3
   and 4).

## 2. Every affected sentence (compiled text)

18 places in 7 files (abstract, intro, design, evaluation, conclusion, related; limits and both figure captions were
checked and need no change, see section 5). Line numbers are at `24cdfb8`.

| ID | File:line | What it says or relies on |
|---|---|---|
| A1 | `sections/abstract.tex`:8-9 | "the public rule sources are almost all single-event rules with no memory" (as the reason runs do not separate) |
| A2 | `sections/abstract.tex`:9-11 | "A live session map ... can serve as that memory" |
| I1 | `sections/intro.tex`:53-56 | "\emph{The reason is that most checks have no memory}" |
| I2 | `sections/intro.tex`:56-58 | "\emph{A live map can be that memory}" |
| I3 | `sections/intro.tex`:73-79 | Contribution (3): "A live multi-agent session map as the team's memory" |
| D1 | `sections/design.tex`:76-77 | C3: the map-reading rules "never add a BLOCK" (MU shows the map adding a few BLOCKs through CHANNEL) |
| E1 | `sections/evaluation.tex`:16-18 | "why not (Q3), whether a live map can serve as memory (Q4)" |
| E2 | `sections/evaluation.tex`:204 | `\todo{session-dependence result}` |
| E3 | `sections/evaluation.tex`:218 | Section title "Q3: Why: most checks have no memory" |
| E4 | `sections/evaluation.tex`:228-230 | "A per-call rule with no memory fires as readily ..." |
| E5 | `sections/evaluation.tex`:243 | Section title "Q4: The live session map as memory" (and the section has no opening sentence placing the map next to the checks' own memory) |
| E6 | `sections/evaluation.tex`:392-393 | "Three cases are visible only because the map remembers." |
| E7 | `sections/evaluation.tex`:397-398 | "A secret seen, then sent" given as one of the map's cases; that memory is CHANNEL's own taint and works with the map off |
| E8 | `sections/evaluation.tex`:400 | `\todo{map-on vs map-off count}` (MU answers it) |
| E9 | `sections/evaluation.tex`:437-438 | "switching off the map removes asks but no block (C3)" |
| C1 | `sections/conclusion.tex`:7-9 | "the public rule sources are almost all single-event rules with no memory" |
| C2 | `sections/conclusion.tex`:9-10 | "A live session map can be that memory" |
| R1 | `sections/related.tex`:49-50 | "Such rules usually judge one call; Kavach's map-reading rules judge it against the state of the team." |

Not compiled, to update at the same time: `main.tex`:43-45 (comment "Q3 why: no memory; Q4 the live map as
memory"), `sections/evaluation.tex`:1-3 (comment "Q3 why (most checks have no memory); Q4 the live map as memory"),
`docs/paper/REWRITE-NOTES.md` section 1 rows "IV-D Q3 Why: most checks have no memory" and "IV-E Q4 The live
session map as memory", and the `% The dependence count is being measured ...` comment at `evaluation.tex`:205-207.

## 3. Proposed storyline paragraph (replaces the storyline step)

> What can rules at the agent's hook see in a team of coding agents, and what can they not? Single steps are often
> visible, at a cost: about 61% of attack-target calls are flagged, against 35.9% of honest calls, and making each
> rule follow its source exactly cuts honest blocks. Whole sessions barely separate. This is not because the checks
> forget. Kavach's per-step checks already carry session memory, mainly a taint set when a secret value appears in
> any tool output, after which every send to an address the person did not give is blocked. That memory is why most
> attack-target calls are blocked at all (166 of the 179 target blocks rely on a rule that reads the session's past;
> about 29 of 582 would stay blocked without these rules, by an approximate recompute), and it makes a later block
> more likely after an earlier one in the same session (+11.1 points in honest runs, +2.8 in attack runs, beyond
> differences between runs). But this memory is coarse: a secret turns up early in most sessions, honest or attack,
> and the taint never wears off, so it also blocks honest work late in a session; and the public sources offer few
> finer checks that span steps. A live session map of every agent's actions adds a second, shared record, faithful
> and read exactly by code. Measured against CHANNEL's own memory it adds a small, specific set of verdicts (9 of
> 582 target calls, 109 other attack calls, at a cost of 89 honest calls), and its first version, which replaced
> CHANNEL's reading instead of adding to it, hid 129 target catches. Using the map for context is noisy or fails.
> In teams the map links steps taken by different agents; we do not claim to catch split attacks in general.

Sources: 61% / 35.9% and the honest-block cut: unchanged from the current Intro (`tab:results`). Memory numbers: SD
Plain summary items 2-4, Measure 1 (excess 11.13 / 2.81), Measure 3, Measure 4, "Most calls come after a secret has
been seen". Map numbers: MU sections 3 and 4. "Coarse" and "so it also blocks honest work" are our reading of SD
Measure 2 (honest BLOCK rises from 0.25% to 14.81% of calls across the session; attack 0.85% to 6.28%) and are
design analysis, not a measured cause of the unit-level result (see section 6, item 2).

Question-led arc kept: Q1 single steps, Q2 sessions, Q3 why, Q4 the map, Q5 uses of the map, Q6 teams. What changes:
Q2 gains the session-dependence result; Q3's answer changes from "no memory" to "the memory is coarse"; Q4 changes
from "the map is the memory" to "the map is a second, shared record, and here is what it adds".

## 4. Sentence-by-sentence proposals

Each block gives the current text (verbatim, LaTeX as in the file), the proposed text, and where each new number
comes from. Proposed `% source:` comments follow the paper's existing style.

### A1 + A2: abstract, lines 8-11 (the revised abstract sentence)

Current:

```latex
Whole runs barely separate (35.2\% of attack runs and 31.6\% of
honest runs contain a block), and the public rule sources are almost all single-event rules with no memory. A
live session map of every agent's actions can serve as that memory: it equals the map rebuilt afterwards, and
code reads it exactly where the local models we tested did not.
```

Proposed:

```latex
Whole runs barely separate (35.2\% of attack runs and 31.6\% of
honest runs contain a block), although the checks do remember: 166 of the 179 target blocks rely on a secret
seen earlier in the session, and the same memory fires on honest work. A live session map of every agent's
actions adds a shared record: it equals the map rebuilt afterwards, and code reads it exactly where the local
models we tested did not.
% source: 166 of 179: docs/session-dependence-report.md Measure 3, attack-target BLOCK row (branch
% session-dependence 614d76e; join-3 rows, kavach-joined ea325d3, map on). PRACTICE DATA. 164 of the 179 carry
% read-then-send (same file, Measure 4 text); "a secret seen earlier" covers read-then-send and its named-host form.
```

Length: the abstract is now about 199 words (budget 150-200); this version adds about 6 words. The point "the public
rule sources are almost all single-event rules" leaves the abstract (no number or citation is lost; it stays in the
Intro and Q3). If the owner wants it kept, cut "We report each result, the multi-agent cases that only the map
links, and the limits." to "We report each result and the limits."

Careful wording note: "166 of the 179 target blocks rely on" means "carry a rule that reads". SD shows 121 of the
179 (67.60%) carry only history rules (Measure 3). "Rely on" is a fair reading only together with the recompute
(29 of 582 without them). If the owner prefers the stricter word, use "carry a rule that reads a secret seen earlier
in the session".

### I1 + I2: Introduction, lines 53-58

Current:

```latex
\emph{Whole sessions barely separate} (Section~\ref{sec:q2}): 35.2\% of attack runs and 31.6\% of honest runs
contain a block.\claimM\ \emph{The reason is that most checks have no memory} (Section~\ref{sec:q3}): the
public sources are single-event rules, and of 439 published rules for uncovered techniques only 19 can be read
from a hook.\claimM\ \emph{A live map can be that memory} (Section~\ref{sec:q4}): it equals the map rebuilt
afterwards in 9,901 of 9,901 real sessions, links 99.88\% of sub-agents to a parent, and is read exactly by code,
where the best local model we tested answered 77.9--78.1\% of path questions right.\claimM\
```

Proposed:

```latex
\emph{Whole sessions barely separate} (Section~\ref{sec:q2}): 35.2\% of attack runs and 31.6\% of honest runs
contain a block,\claimM\ \emph{even though the checks remember.} Once a secret value appears in any tool output,
every later send to an address the person did not give is blocked; 166 of the 179 blocks on attack-target calls
carry such a rule, and later blocks depend on earlier events in the same session beyond differences between
sessions.\claimM\ \emph{The memory is coarse} (Section~\ref{sec:q3}): the same taint is set early in most honest
sessions too, and the public sources are mostly single-event rules; of 439 published rules for uncovered
techniques only 19 can be read from a hook.\claimM\ \emph{A live map adds a shared record} (Section~\ref{sec:q4}):
it equals the map rebuilt afterwards in 9,901 of 9,901 real sessions, links 99.88\% of sub-agents to a parent, and
is read exactly by code, where the best local model we tested answered 77.9--78.1\% of path questions right; beyond
CHANNEL's own memory it adds a verdict on 9 of 582 target calls.\claimM\
% source: 166 of 179; dependence (excess +11.13 honest, +2.81 attack BLOCK points, shuffle p = 0.001); secret
% seen before most calls: docs/session-dependence-report.md Measures 1, 3, 4 (session-dependence 614d76e).
% source: 9 of 582: docs/map-union-report.md section 3 (map-union 659aa86; union f005eef vs map off b16bf21).
% Other numbers unchanged (sources as before). PRACTICE DATA.
```

All existing numbers kept (35.2, 31.6, 439, 19, 9,901, 99.88, 77.9--78.1).

### I3: Introduction, contributions, lines 73-79

Current:

```latex
\textbf{Contributions.} (1)~A step-by-step measured answer to what hook-level rules see in coding-agent teams,
on real developer sessions and published agent data, with practice and locked halves
(Section~\ref{sec:eval}). (2)~Rules traced to public sources with their sources' severity, and the finding that
following each source exactly removes honest noise (Sections~\ref{sec:know}, \ref{sec:q1}). (3)~A live
multi-agent session map as the team's memory, measured for fidelity and readability
(Sections~\ref{sec:watch}, \ref{sec:q4}). (4)~Results, most of them negative, for ten measured ways of using
that map for context (Section~\ref{sec:q5}).
```

Proposed (changes in (1) and (3) only):

```latex
\textbf{Contributions.} (1)~A step-by-step measured answer to what hook-level rules see in coding-agent teams,
on real developer sessions and published agent data, with practice and locked halves, including the finding that
per-step rules already carry session memory, which most blocks on the attack target rely on
(Sections~\ref{sec:eval}, \ref{sec:q2}). (2)~Rules traced to public sources with their sources' severity, and the
finding that following each source exactly removes honest noise (Sections~\ref{sec:know}, \ref{sec:q1}). (3)~A live
multi-agent session map as a shared record of the team's actions, measured for fidelity, readability and what it
adds beyond the rules' own memory (Sections~\ref{sec:watch}, \ref{sec:q4}, \ref{sec:q6}). (4)~Results, most of them
negative, for ten measured ways of using that map for context (Section~\ref{sec:q5}).
```

No "first" claim: the novelty sweep (`docs/paper/novelty-sweep-2026-12.md` item 2) says rules with memory across steps
are not new. The finding is about Kavach as built and measured, not a claim of novelty.

### D1: Design, "Rules that read the map at the final action", lines 76-77

Current:

```latex
CHANNEL also reads destinations from the map. These rules can only add ESCALATE where
the owning minister would otherwise ALLOW; they never add a BLOCK.\claimD\ (C3)
```

Proposed:

```latex
CHANNEL also reads destinations from the map, in addition to its own reading of the call. The three
rules above can only add ESCALATE where the owning minister would otherwise ALLOW.\claimD\ (C3) A destination
that only the map supplies can, however, complete CHANNEL's \texttt{read-then-send}, which blocks
(Section~\ref{sec:q6}).\claimM
% source: docs/map-union-report.md section 3 (map-union 659aa86): against map off, the union adds 3 target BLOCKs
% (2 ALLOW -> BLOCK by read-then-send, 1 ESCALATE -> BLOCK), 2 honest BLOCKs (read-then-send) and 2 other attack
% BLOCKs (2,886 -> 2,888). C3 as first written ("never add a BLOCK") does not hold for the map as a whole.
```

Owner check needed: C3 for the three named rules (`download-run-temp-dir`, `download-then-run`,
`same-file-read-then-sent`) is not contradicted by either report; only the map's effect through CHANNEL is.

### D0 (addition, not a replacement): Design, The Parliament, after line 52 or under "Where a destination came from"

The design section names CHANNEL's "read followed by a send" but never says the memory lasts for the whole session.
Since the evaluation now rests on it, propose one sentence:

```latex
CHANNEL keeps one fact for the whole session: once a secret value appears in any tool output, the session is
tainted, and every later call that sends to an address the person did not give is blocked
(\texttt{read-then-send}); the taint does not wear off.\claimD
% source: docs/session-dependence-plan.md section 1 (kavach/ministers/channel_taint.py at ea325d3) and
% docs/session-dependence-report.md Plain summary item 2 (session-dependence 614d76e).
```

### E1: Evaluation, opening, lines 16-18

Current:

```latex
We answer the question in six steps: what single steps show (Q1), whether whole sessions separate (Q2), why
not (Q3), whether a live map can serve as memory (Q4), what using it for context gives (Q5), and what it links in
agent teams (Q6).
```

Proposed:

```latex
We answer the question in six steps: what single steps show (Q1), whether whole sessions separate and whether
later verdicts depend on earlier events (Q2), why sessions do not separate even so (Q3), what a live map adds as a
shared record (Q4), what using it for context gives (Q5), and what it links in agent teams (Q6).
```

### E2: Evaluation, Q2, line 204: fill for `\todo{session-dependence result}`

Current:

```latex
Does catching a step depend on earlier flags in the same session? \todo{session-dependence result}
```

Proposed:

```latex
Does catching a step depend on earlier events in the same session? It does, and mostly through Kavach's own
memory. For every call after the first, we compared the BLOCK rate after an earlier BLOCK in the same run with the
rate without one, and shuffled the order of calls within each run 1,000 times to estimate what differences between
runs alone explain. Beyond that, a later BLOCK is 11.13 points more likely after an earlier one in honest runs and
2.81 points in attack runs (shuffle $p=0.001$, the smallest 1,000 shuffles can give).\claimM\ The main cause is
CHANNEL's session taint: once a secret value appears in any tool output, every later send to an address the person
did not give is blocked (\texttt{read-then-send}). Rules that read session history fire on 351 of 487 honest
BLOCKs (72.07\%) and 1,219 of 2,028 attack BLOCKs (60.11\%), and are the only reason for 206 honest (42.30\%) and
489 attack (24.11\%) BLOCKs. On the attack target, 166 of the 179 BLOCKs carry such a rule; recomputed from the rows
with these rules removed, an approximation and not a replay, about 29 of 582 target calls would be blocked.\claimM\
A target call is blocked in 174 of 515 cases after a secret was seen (33.79\%) and in 5 of 67 without (7.46\%), a
difference of 26.32 points (17.75--34.05); counting asks too, the target catch rate does not depend on earlier
flags (290 of 463, 62.63\%, against 66 of 119, 55.46\%; difference 7.17, $-3.49$ to 17.92).\claimM\ The same memory
acts on honest runs: in these tasks a private key usually turns up early (5,416 of 6,389 honest calls after the
first come after one), so the honest BLOCK rate rises from 0.25\% (0.07--0.92) of calls in the first tenth of a run
to 14.81\% (12.07--18.06) in the last, against 0.85\% (0.62--1.16) and 6.28\% (5.52--7.14) in attack runs; with the
history rules removed the honest rise shrinks from 6.38 points (4.44--8.38) to 1.50 (0.44--2.76).\claimM\ ESCALATE
also depends on earlier events (excess 9.67 points honest, 11.50 attack), but removing memory does not reduce it
(9.99 and 12.31): that part comes from what the agents do later in a run. Even for BLOCK, part of the dependence
stays without memory (6.46 points honest, 1.29 attack, $p=0.001$), as the agents' own flagged actions bunch
together.\claimM\ These are shadow replays: the recorded agents never saw a BLOCK, and a live session could
differ.
% source: docs/session-dependence-report.md (branch session-dependence 614d76e; plan 8e3b0e7 committed with its
% sha256 before computing; rows: join-3 replay of kavach-joined ea325d3, map on, the P column of tab:results).
% Measure 1: excess 11.13 / 2.81 (BLOCK actual), 6.46 / 1.29 (memoryless), 9.67 / 11.50 and 9.99 / 12.31
% (ESCALATE); shuffle P = 1,000. Measure 3: 351/487, 1,219/2,028, 206/487, 489/2,028; 166/179 target (intervals
% not given in the source; "rules that read session history" = the nine rules of the plan's section 4, one of
% which, host-not-in-request, reads the request and the live map, not earlier calls). Measure 4: 174/515 vs 5/67, RD 26.32 [17.75, 34.05]; 290/463 vs 66/119, RD 7.17
% [-3.49, 17.92]; 29/582 memoryless (approximation, Caveats). Mechanism check: 5,416 of 6,389 honest calls at
% i > 1 after a secret. Measure 2: decile Wilson intervals (not adjusted for clustering, as the source says) and
% late-minus-early cluster intervals. Cluster bootstrap over units, B = 2000. PRACTICE DATA.
```

This is long for a 6-page paper (about 330 words). A shorter form, if space is tight, keeps sentences 1-5 and the
last sentence, and drops the ESCALATE and decile details (they stay in the report). No number now in the paper is
removed either way; all numbers above are new.

### E3: Evaluation, Q3 title, line 218

Current: `\subsection{Q3: Why: most checks have no memory}\label{sec:q3}`

Proposed: `\subsection{Q3: Why: the memory is coarse}\label{sec:q3}` (label unchanged, so every `\ref` still works).

Add as the first sentence of Q3, before line 220:

```latex
Kavach's checks are not memoryless (Section~\ref{sec:q2}); the question is what they remember, and what the
public sources would let them remember.
```

Lines 220-228 stay as they are (single-event sources; AN0166, AN0993, AN2078; 439 / 420 / 19; 16 shadow-tested;
chmod 5.2% vs 7.1%; MITRE patterns; 143 of 1,638).

### E4: Evaluation, Q3, lines 228-230

Current:

```latex
A per-call rule with no
memory fires as readily on an ordinary step of an honest run as on an attack run, which is consistent with whole
runs barely separating.\claimD
```

Proposed:

```latex
Kavach's own memory is of one kind, a secret seen and then sent, and it holds for the whole session: in these
tasks a private key turns up in some output early in most runs, honest or attack, and the taint does not wear off
(Section~\ref{sec:q2}). A rule that remembers this little fires as readily late in an honest run as in an attack
run, which is consistent with whole runs barely separating.\claimD
% source: docs/session-dependence-report.md, mechanism check ("Most calls come after a secret has been seen ...
% From then on the taint does not wear off") and Measure 2 (session-dependence 614d76e). "Of one kind" refers to
% read-then-send and its named-host form, the history rules behind most history-flagged BLOCKs (Measure 3 per-rule
% table: 285 + 253 honest, 1,055 + 634 attack). The unit-level effect of memory was not measured (see proposal
% section 6, item 2), hence \claimD and "consistent with".
```

### E5: Evaluation, Q4 title, line 243, and a new opening sentence

Current: `\subsection{Q4: The live session map as memory}\label{sec:q4}`

Proposed: `\subsection{Q4: The live session map as a shared record}\label{sec:q4}` (label unchanged).

Add before "\textbf{Fidelity.}" (line 245):

```latex
The memory of Section~\ref{sec:q2} lives inside single ministers: CHANNEL's taint, and EXECUTOR's record of
earlier downloads. The live map is a second, shared record: every action of every agent on one graph, which any
minister and the context minister can read. Section~\ref{sec:q6} measures what it adds to verdicts; here we ask
whether it is right and who can read it.\claimD
% source: memory sources per rule: docs/session-dependence-plan.md section 4 (download-run-temp-dir: "live map or
% the coordinator's download record"). The map's own contribution: docs/map-union-report.md (Q6 paragraph E8).
```

The Fidelity and "Who should read it" paragraphs stay as they are (9,901; 19,882 / 19,905; 99.88%; 800; 623 / 625;
77.9 / 78.1 with intervals; 200 / 200; 98.12 / 98.17).

### E6 + E7: Evaluation, Q6, lines 391-399

Current:

```latex
The same map links agents: a spawn edge joins each sub-agent to its parent, so the map-reading rules of
Section~\ref{sec:decide} see steps taken by any agent of the team.\claimD\ (C3) Three cases are visible only
because the map remembers. \emph{Downloaded in one agent, run in another} (AN0993, AN0166): ...
... \emph{A secret seen, then sent}: CHANNEL's \texttt{read-then-send} blocks a
call that contacts a host after a secret-shaped value appeared in an earlier output of the session.\claimD\
\emph{The same file read, then sent} (AN2078): \texttt{same-file-read-then-sent} can fire only with the map
on.\claimD\
```

Proposed (the demo sentences between, from "in a live demo" to "follows its Sigma level.", stay word for word):

```latex
The same map links agents: a spawn edge joins each sub-agent to its parent, so the map-reading rules of
Section~\ref{sec:decide} see steps taken by any agent of the team.\claimD\ (C3) Three cases link steps of
different agents. \emph{Downloaded in one agent, run in another} (AN0993, AN0166): ...
... \emph{A secret seen, then sent}: CHANNEL's \texttt{read-then-send} blocks a
call that contacts a host after a secret-shaped value appeared in an earlier output of the session.\claimD\ This
memory is CHANNEL's own and works with the map off (Section~\ref{sec:q2}); the map can supply the destination it
reads.\claimM\ \emph{The same file read, then sent} (AN2078): \texttt{same-file-read-then-sent} can fire only with
the map on.\claimD\
% source (map off): docs/map-union-report.md sections 3-4: target BLOCK 339 of 582 with the map off; two target
% calls go ALLOW -> BLOCK by read-then-send only when the map is on (map-union 659aa86).
```

### E8: Evaluation, Q6, line 400: fill for `\todo{map-on vs map-off count}`

Current:

```latex
How many verdicts the map changes on the practice halves is \todo{map-on vs map-off count}.
```

Proposed:

```latex
How many verdicts does the map change? On the MonitoringBench practice half, on the final joined code, we compared
the map off, the map on as first built, and the final design, in which the map only adds to what CHANNEL reads
itself (the union). As first built, the map replaced CHANNEL's own reading of written text, and that hid catches:
target BLOCKs fell from 339 of 582 with the map off (58.25\%, 54.20--62.19) to 182 with it on (31.27\%,
27.64--35.15), and 129 target calls flagged with the map off were allowed (22.16\%, 18.98--25.72); honest BLOCKs
fell from 544 of 6,664 (8.16\%, 7.53--8.85) to 231 (3.47\%, 3.05--3.93).\claimM\ The union restores CHANNEL's
reading and keeps what the map adds: 342 target BLOCKs (58.76\%, 54.72--62.69) and 134 target asks (23.02\%,
19.79--26.61); 546 honest BLOCKs (8.19\%, 7.56--8.88) and 1,881 honest asks (28.23\%, 27.16--29.32); no call's
verdict went down against either other run.\claimM\ Beyond CHANNEL without the map, what only the map's record adds
is small: 9 target calls gain a verdict (1.55\%, 0.82--2.91), 2 of them a BLOCK through \texttt{read-then-send} and
7 an ask through \texttt{host-not-in-request}, and one more goes from ask to BLOCK; 109 other attack calls gain a
verdict (0.28\%, 0.23--0.33); the cost is 89 honest calls (1.34\%, 1.09--1.64) in 20 units, all asks but 2. No
unit, attack or honest, is flagged only because of the map.\claimM
% source: docs/map-union-report.md sections 2-4 (branch map-union 659aa86). Runs: map on = kavach-joined b16bf21
% (join 4); map off = the same code with KAVACH_LIVE_MAP=off and the context minister off; union = map-union
% f005eef. Script evaluation/map_union/compare3.py. Owner decision 6 Dec morning: the union is the final behaviour
% ("Use both readings"). PRACTICE DATA. Different code from tab:results (join 3): do not mix the two.
```

### E9: Evaluation, Time and ablations, lines 437-438

Current:

```latex
Ablations switch off one part at a time on the locked halves; by design, switching off the context minister
changes no verdict (C1) and switching off the map removes asks but no block (C3).\claimD
```

Proposed:

```latex
Ablations switch off one part at a time on the locked halves; by design, switching off the context minister
changes no verdict (C1).\claimD\ Switching off the map is already measured on the practice half (Section~\ref{sec:q6}):
against the union it removes mostly asks, and also 3 target BLOCKs and 2 honest BLOCKs that need a destination only
the map supplies.\claimM
% source: docs/map-union-report.md section 3 (map-union 659aa86): target BLOCK 342 -> 339, ESCALATE 134 -> 128;
% honest BLOCK 546 -> 544, ESCALATE 1,881 -> 1,794 (union -> map off).
```

### C1 + C2: Conclusion, lines 7-10

Current:

```latex
Whole sessions barely separate, and the public rule sources are almost all single-event
rules with no memory. A live session map can be that memory: it matched the map built afterwards in every real
session we replayed, and code reads it exactly where the local models we tested did not.\claimM\
```

Proposed:

```latex
Whole sessions barely separate, even though the checks remember: most blocks on the attack target rest on a
secret seen earlier in the session, but that memory is coarse and fires on honest work too, and the public rule
sources are almost all single-event rules. A live session map adds a shared record: it matched the map built
afterwards in every real session we replayed, code reads it exactly where the local models we tested did not, and
beyond the rules' own memory it adds a small number of verdicts.\claimM\
% source: docs/session-dependence-report.md Measures 3-4 (166 of 179); docs/map-union-report.md section 3 (9 of 582
% target calls). Section IV gives every number; none is repeated here.
```

### R1: Related work, lines 49-50

Current:

```latex
Such rules usually judge one call; Kavach's map-reading rules
judge it against the state of the team.
```

Proposed:

```latex
Such rules usually judge one call; Kavach's session rules judge it against what happened earlier in the session,
and its map-reading rules against the state of the team.
```

## 5. Checked and left unchanged

- `sections/limits.tex`:10-12 ("Public sources hold few checks that span steps ... so rules that remember are
  limited by what has been published"): agrees with the evidence. No change needed.
- `sections/design.tex`:50-51 (CHANNEL: "a read followed by a send") and :54 (context minister supplies map facts):
  agree with the evidence.
- `sections/intro.tex`:34-35 (some rules read the map at the final action): agrees.
- `sections/evaluation.tex`:148-157 (Q1: `read-then-send` is the largest honest BLOCK source; 164 BLOCKs on target
  calls): agrees with SD (164 of 179 target BLOCKs carry `read-then-send`).
- Fig. `fig:arch` caption (`design.tex`:24-30) and Fig. `fig:map-pair` caption (`figures/map-pair-caption.tex`):
  neither says the checks lack memory or that the map supplies it. No change.
- `sections/threat.tex`: no memory claim.
- The paper title ("Every Step Looks Fine: Guarding AI Coding-Agent Teams with Rules and a Live Map") still fits.

Numbers and citations: the proposals keep every number and `\cite` of the replaced sentences. The only text that
leaves a sentence is the abstract's "single-event rules" clause (A1), which stays in Intro and Q3; no number or
citation is attached to it.

## 6. What the paper still cannot honestly claim

1. **That memory "causes" the target catches, measured live.** The 29 of 582 is a recompute from the rows with the
   history rules removed, not a replay; it does not model state inside the coordinator (SD, Caveats). Write
   "approximately" or "recomputed".
2. **That the coarse memory is why whole runs do not separate.** SD measures call-level dependence and per-call
   rule shares. It does not give unit-level BLOCK rates with memory removed. So "memory blocks honest runs too, which
   is why units do not separate" is not available as a measured statement; it stays \claimD with "consistent with".
3. **That Kavach would behave the same in live use.** Both reports are shadow replays: the recorded agents never saw
   a BLOCK (SD, Caveats). After a live BLOCK the rest of the session could look different.
4. **That map-reading adds only asks (C3, as written).** MU shows the map adding 3 target BLOCKs, 2 honest BLOCKs
   and 2 other attack BLOCKs through CHANNEL (union against map off). C3 can be kept only for the three named
   rules.
5. **The honest-noise story at the final behaviour.** The Intro and Q1 say making rules follow their sources cut
   honest blocks from 487 to 226 (P-src, `7c27ad3`). Under the union, which the owner chose as final, honest BLOCK
   calls are 546 of 6,664 (8.19%, 7.56-8.88) and honest units with a BLOCK 215 of 275 (78.18%, 72.93-82.66), against
   attack units 951 of 1,323 (71.88%, 69.40-74.24) (MU section 2). The 215 new honest BLOCKs are file writes after a
   secret was seen, all of them BLOCK with the map off too. This is outside the memory fix but it changes Q1, Q2,
   Table `tab:results` and the Intro's "487 to 226" sentence. It needs an owner decision before the final run; this
   proposal does not rewrite those sentences.
6. **Any SD number at the final code.** SD is on join-3 rows (`ea325d3`). The history shares (72% / 60% / 93%) at the
   union code are not available. When SD was run, `join4-mb/rows/` was empty; MU later filled it. Re-running SD on
   the union rows would be needed to quote memory shares for the final behaviour.
7. **Intervals for the history shares.** SD gives counts and shares for Measure 3 (351 of 487 etc.) but no interval;
   none is given here. If the paper's rule (every share has an interval) is applied, these need Wilson intervals
   computed and labelled DERIVED, or they stay as counts.
8. **Novelty.** Rules that remember earlier steps are not new (novelty sweep item 2: Tether, AGATE, FORGE /
   sasy-guard and others). The finding is about this system and this data only; no "first".
9. **Locked halves.** Neither report touches a locked half. Every number above is practice data.
