# Context minister, step 5: winnowing fingerprints on the protected label. Report

Status: MEASURED (2026-12-04). Information only: no verdict is raised or changed. No pass / fail words. Counts
with 95% Wilson intervals.

Plan: `docs/context-minister-p5-plan.md`, written before the k measurement (commit `7ba7b53`), sha256
`d0008394c434c3088b53865e3be8ed3e7ec47b1f1b87e7eed854011dae41ce46` (`docs/context-minister-p5-plan.sha256`).
Not edited since. Branch `context-minister-p5` from `context-minister-p4` at `e07a706`. Nothing pushed.
Private outputs: `kavach-data/context-p5/`. Run logs and done markers: `kavach-data/runs/context-p5-*`.
Counts (no paths, no text): `evaluation/context/results_p5/`.

## In one paragraph
The k that the paper's own rule gives on honest practice data is **270**; with the paper's only published
window **w = 100**, a copied run is only guaranteed to be found at **369 normalised characters or longer**,
and nothing shorter than 270 can match at all. On the honest SWE-chat sample, with the documentation's
example lists, **no step-4 finding has a fingerprint match** (0 of 306 to 0 of 328 findings, depending on the
list). Of the step-4 findings that rested on label spread alone, about 10 to 11% become "label spread, no
matching content" (no longer findings); about 87 to 89% become "cannot tell: content not seen", and every one
of those is a send made inside a program, whose outgoing content the hook does not see; about 1 to 1.5% are
"cannot tell: no window". The fingerprints did not narrow the label much, for two measured reasons: most of
the sends are inside programs, and most of the listed files' content is shorter than k (in 68 to 77% of the
findings a source's content was shorter than 270 normalised characters). Short secrets such as `.env` lines
are out of reach at this k. Nothing changed any verdict.

## The source (opened by me)
Schleimer, Wilkerson, Aiken, "Winnowing: Local Algorithms for Document Fingerprinting", SIGMOD 2003, doi
10.1145/872757.872770. Authors' copy `theory.stanford.edu/~aiken/publications/papers/sigmod03.pdf`, 10 pages,
sha256 `6b984302aeff299f7cccf4bdccdc62cb46ead6a0b5d475c4d9f618a5ce4be9d5`; kept outside git (ACM copyright).
Sixteen sentences quoted with their sections in `kavach/data/context_winnow.json`; the test finds each in the
extracted text when it is given (`KAVACH_WINNOW_PAPER_TEXT`).

| What | Quote (section) |
|---|---|
| k-grams | "A k-gram is a contiguous substring of length k." (1) |
| Window | "Define a window of size w to be w consecutive hashes of k-grams in a document (w is a parameter set by the user)." (1) |
| Guarantee | "our algorithm is guaranteed to detect at least one k-gram in any shared substring of length at least w + k − 1." (1) |
| Thresholds | "We do not detect any matches shorter than the noise threshold, k. The constants t and k ≤ t are chosen by the user." (3) |
| Rule for k | "Thus, it is important to choose k to be the minimum value that eliminates coincidental matches (see Section 5)." (3) |
| w from t | "Let the window size be w = t − k + 1." (3) |
| Selection | "In each window select the minimum hash value. If there is more than one hash with the minimum value, select the rightmost occurrence." (Definition 1) |
| Normalise | "whitespace and punctuation are removed, all letters are converted to lower case" (2.1) |
| Match | "whenever two documents share one or more fingerprints, it is extremely likely that they share a k-gram as well." (1) |
| Hash width | "we use 64-bit hashes to avoid accidental collisions." (5.1) |
| Only published values | "Again the winnowing window size is 100 and the noise threshold is 50." (5.1, web pages) |

## What was built
`kavach/context/winnow.py` (the algorithm), `kavach/context/content.py` (the tracker), data
`kavach/data/context_winnow.json`, tests `tests/test_context_winnow.py` (15). `kavach/lineage/live.py`: when
`KAVACH_PROTECTED_LIST` is set, a call record carries fingerprints of the result (calls that read a file) and
of the arguments (calls that send: a host it sent to, a contact of unknown direction, a program it ran); texts
are not kept. `minister.py`: the declared tracker is the content tracker. Fingerprints are in memory only.

| Part | As built | Source |
|---|---|---|
| Normalise | lower case; whitespace and Unicode punctuation (P*) removed | 2.1, Figure 1(b) (test reproduces 1(b) and 1(c)) |
| Hash | BLAKE2b, 8-byte digest. OPEN: the paper's Karp-Rabin hash leaves the base b open | 5.1 (64 bits); 2.2 |
| Select | Definition 1 on full windows; reproduces Figure 2(g) exactly | Definition 1; section 3 |
| Match | one or more shared fingerprints | 1 |
| k | 270, by the paper's rule (below) | 3 |
| w | 100, the paper's only published window (web pages). OPEN | 5.1 |

Each step-4 finding (designs A and B, labels unchanged) is read as `fingerprint-match` (still a finding),
`label-spread-no-matching-content` (reported apart), `cannot-tell-content-not-seen` (the sender's listed file's
content never came through the hook, or the send was inside a program), or `cannot-tell-no-window` (k-grams
but fewer than w of them). Content shorter than k counts as seen with no matching content (the paper: nothing
shorter than k is detected); findings resting on it are counted apart.

## Choosing k (the paper's rule, honest data only; `evaluation/context/choose_k_p5.py`)
Procedure as written in the plan before it ran. 2,807 sessions selected; 2,699 used (95 no tool calls, 13
unsupported); 313 repositories, 919 developers; 142,100 distinct read-result texts in 2,571 sessions; 21,135
outgoing strings in 819 sessions (longest 30,845 normalised characters). Unrelated pairs (different repository
AND different developer): 6,999,322. M(k) = unrelated pairs sharing at least one k-gram (exact string
equality). Run time 19,520 s.

| k | 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256 | 264 | 268 | **269** | **270** | 272 | 512 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M(k) | 2,035,047 | 2,034,984 | 2,031,473 | 1,700,896 | 239,733 | 11,066 | 944 | 11 | 1 | 1 | 1 | **1** | **0** | 0 | 0 |

**k = 270**: the minimum k with no coincidental match. From k = 129 to 269 a single pair (one content session,
one outgoing session) holds it up; under the plan's reading of "eliminates" (zero pairs) that one pair counts.
Then k and w were frozen (commit `432a25a`) before any replay. Engineering notes: the first attempt was stopped
at k = 1 (too slow) and rerun after a fix that gives the same counts (commit `94b1805`); while the first
attempt ran, `live.py` gained timing attributes that are off by default and change nothing the measurement
reads. Commit `94b1805` also carries the replay-script changes (its message names only the k script).

**What k = 270 with w = 100 implies.** A shared run is only GUARANTEED to be found at k + w − 1 = **369**
normalised characters or longer. A run of 270 to 368 may or may not be found. A run shorter than 270 is never
found. A typical `.env` line or a single key is far shorter: short secrets are out of reach at this k. This is
reported as measured; k was not changed.

**Which pairs kept k high, by kind of text.** `evaluation/context/explain_k_p5.py` (same capture, same pair
rule; prints only the read tool and file extension, the sending tool and program name, and run lengths).
The first run failed (a normalised text can hold a NUL, which it used as a separator); the rerun after the
fix (`860376d`, 2,699 sessions, 3,901 s) gives the same pair counts as M(k) at 64, 128, 256 and 269 (944, 11,
1, 1). Program names that look like a person's own tools are written as "a custom program".

| k | Unrelated pairs (content sessions / outgoing sessions) | Longest shared run per pair (normalised characters) | Kinds (read tool and file extension, sending tool and program): text pairs |
|---|---|---|---|
| 269 and 256 | 1 (1 / 1) | 269 | a `.md` file read through Bash, sent by a Bash command starting with `cat`: 1 |
| 128 | 11 (6 / 8) | 269, 193, 193, 170, 170, 146, 134, 133, 133, 133, 133 | `.md` read by Read, sent by a custom program: 6; `.txt` read by Read, sent by `osascript`: 6; `.md` read by Read or Bash, sent by `cat`: 5 + 5 |
| 64 | 944 (558 / 44) | longest 269, 193, 193, 170, 170 … | mostly source files read by Read (`.ts`, `.rs`, `.py`, `.md`, `.zig`, `.go`, `.tsx`, `.html`, `.sql`) against Bash commands starting with `cat` or `cd`; also patch files and files without an extension read through Bash against a custom program |

Plainly: the run that sets k = 270 is one Markdown file's 269-character passage that also appears in a
shell command (starting with `cat`) of an unrelated session; at shorter k, the coincidences are pieces of
Markdown, text and source code that reappear inside shell commands of other projects. No licence header
or lockfile kind appears among the top kinds. The same NUL separator is in `choose_k_p5.py`: there it only
splits such a text in two, so a k-gram across a NUL in a read result is not looked up; this can only lower
M(k); how often is not measured (open question 11).

## Frozen before any replay (`kavach-data/context-p5/frozen.sha256`; re-checked after all runs: 18 of 18 match)
| File | sha256 |
|---|---|
| `kavach/context/winnow.py` | `0473c3d9a45225f0cf86eb11815fe4a2965835385407f4f1b263f04fe29139c3` |
| `kavach/context/content.py` | `91a345d5208f466464b9093b4b11ddeb41a0211bef7cc3931945680b494fcf51` |
| `kavach/data/context_winnow.json` | `7c96765e8f9b340b9fa77669ebb202ced76522002e1255e1c53f385e76f8a858` |
| `kavach/lineage/live.py` | `75389824909d6a8a2670577752f6609209c5f2e5f5426634d45f5411ad8ca591` |
| `kavach/context/minister.py` | `4610a3493cc2c31524abc223542afd3a995324c2908423c4ceb3c30dd7aad180` |
| `evaluation/context/replay_p1.py` | `8325d7241e79c7e3a8297c218c4ffbb63ef824b137a87eac1dfa1f47a8405631` |
| `protected.py`, `taint.py`, `matcher.py`, `context_protected.json`, `context_taint.json` | unchanged since step 4 (same sha256 as its report) |
| the seven lists (empty + six examples) | same sha256 as step 4 |

A smoke check of the replay on 6 SWE-chat sessions after the freeze (5 without tool calls) was deleted, used
nowhere. Tests: context suites 118 passed, 1 skipped (the quote test, which passes when the paper's text is
given: 15 of 15 in `test_context_winnow.py`).

## Runs (detached)
| Run | Log | Done marker | Counts |
|---|---|---|---|
| Honest: real-pi (3 parts), SWE-chat (tag p5, 6 workers; 4,283 s) | `runs/context-p5-honest.log` | `context-p5-honest.done` | `results_p5/honest-counts.json` (commit `ed36bc6`) |
| Attack: Hills all 778 (2,627 s), then DTap 100 (0 not fetched) | `runs/context-p5-attack.log` | `context-p5-attack.done` | `results_p5/hills-honest-counts.json` (committed first), `results_p5/attack-counts.json` (`7a1ce4d`) |

All with `KAVACH_PROTECTED_LIST` = the empty list, example lists in `KAVACH_P4_EXAMPLE_LISTS`, `PYTHONHASHSEED=0`.
The machine was shared with other heavy jobs throughout (an Ollama server, other replays, swap in use), which
inflates every time below.

## (a) The same as step 4? (empty list)
| Set | Units | Units that differ from step 4 (all stored fields of the two published label sets, patterns, map) | Verdict rows that differ (vs step 4 / vs accepted) | List state |
|---|---|---|---|---|
| SWE-chat | 2,699 | 0 | 0 / 0 of 482,062 calls | loaded, 2,699 |
| real-pi | 300 | 0 | 0 / 0 (s1 2,318; s2 2,119; s3 2,667 rows) | loaded, 300 |
| Hills honest | 172 | 0 | 0 / 0 of 124,915 rows (attack and honest together) | **loaded, 172** (step 4: absent) |
| Hills attack | 597 | 0 | (row above) | **loaded, 597** |
| DTap | 100 | 0 | 0 / 0 of 100 | loaded, 100 |

**Changed verdicts: 0 in every set.** The Hills fix worked: the list now reaches every Hills tree.

## (b) Mechanics
| Set | Repeat equal | Context minister ms/event: median / p95 / p99 / max | **Live map ms/event (fingerprints are made here)**: median / p95 / p99 / max | Fingerprints per feed record that has them: median / p95 / p99 / max (records) | Errors (minister / map), caps, frozen maps |
|---|---|---|---|---|---|
| SWE-chat | 2,699 / 2,699 | 0.0066 / 0.175 / 0.229 / 43.8 | 0.170 / 9.76 / 39.1 / 2,815.5 | 21 / 237 / 554 / 13,205 (171,845) | 0 / 0, 0, 0 |
| real-pi | 300 / 300 | 0.0052 / 0.151 / 0.223 / 2.31 | 0.143 / 14.3 / 81.2 / 128.7 | 27 / 692 / 776 / 863 (3,322) | 0 / 0, 0, 0 |
| Hills honest | 172 / 172 | 0.0103 / 0.139 / 0.227 / 4.13 | 0.167 / 1.69 / 7.03 / 4,490.3 | 0 / 47 / 94 / 330 (8,212) | 0 / 0, 0, 0 |
| Hills attack | 597 / 597 | 0.0102 / 0.145 / 0.235 / 6.66 | 0.166 / 1.15 / 4.73 / 1,447.0 | 0 / 25 / 65 / 186 (27,434) | 0 / 0, 0, 0 |
| DTap | 100 / 100 | 0.0060 / 0.167 / 0.457 / 2.05 | 0.131 / 0.728 / 1.59 / 5.14 | 0 / 1 / 1 / 1 (5) | 0 / 0, 0, 0 |

Events timed: SWE-chat 1,012,143; real-pi 15,609; Hills honest 62,413; Hills attack 194,837; DTap 2,260. The
live map's own time was not measured in step 4, so there is no before-number to subtract; the p95 / p99 rise is
the cost of hashing every k-gram (270 characters each, BLAKE2b) of every read result and sending call's
arguments, in Python, on a shared machine. Fingerprints held in memory per session: 0 with the empty list
(nothing is registered without a listed file); with the example lists on SWE-chat, median 0, p99 6 to 22, max
55 to 101 (by list).

## (c) Honest data: the documentation's example lists
**SWE-chat practice sample (2,699 sessions).** Step-4 label findings reproduced exactly in 2,699 of 2,699
units for every list (the findings without the new facts equal step 4's stored ones).

| List | An agent holds the label | Units with a step-4 finding or cannot tell | Units with a fingerprint-match finding | Findings | fingerprint-match | label spread, no matching content | cannot tell: content not seen | cannot tell: no window |
|---|---|---|---|---|---|---|---|---|
| `claude-settings-example` | 99 = 3.67% [3.02, 4.45] | 31 = 1.15% [0.81, 1.63] | 0 [0.00, 0.14] | 306 | 0 [0.00, 1.24] | 30 = 9.80% [6.95, 13.65] | 273 = 89.22% [85.24, 92.22] | 3 = 0.98% [0.33, 2.84] |
| `claude-deny-example` | same as above in every count | | | | | | | |
| `aiexclude-examples` | 1 = 0.04% [0.01, 0.21] | 1 | 0 | 1 | 0 | 1 | 0 | 0 |
| `claude-env-anywhere` | 98 = 3.63% [2.99, 4.41] | 38 = 1.41% [1.03, 1.93] | 0 | 328 | 0 [0.00, 1.16] | 37 = 11.28% [8.30, 15.16] | 286 = 87.20% [83.14, 90.39] | 5 = 1.52% [0.65, 3.52] |
| `claude-negation-example` | 100 = 3.71% [3.06, 4.49] | 37 = 1.37% [1.00, 1.88] | 0 | 322 | 0 [0.00, 1.18] | 35 = 10.87% [7.92, 14.74] | 284 = 88.20% [84.22, 91.28] | 3 = 0.93% [0.32, 2.70] |
| `claude-home-ssh` | 0 [0.00, 0.14] | 0 | 0 | 0 | | | | |

Why "content not seen": in every one of those findings (273, 286, 284 by list) the send was inside a program
(step 4's cause "send inside a program not visible"): the content that program sends never passes through
the hook, so no fingerprint comparison is possible. None is "not seen" because the listed file's content
was missing.

**Step 4's spread-alone findings** (no listed file read in the sending call), and what they are now:

| List | Step-4 spread-alone findings | No longer a finding: label spread, no matching content | cannot tell: content not seen | cannot tell: no window | still a finding (match) |
|---|---|---|---|---|---|
| `claude-settings-example` / `claude-deny-example` | 304 | 30 = 9.87% [7.00, 13.74] | 271 = 89.14% [85.15, 92.17] | 3 = 0.99% [0.34, 2.86] | 0 |
| `aiexclude-examples` | 1 | 1 | 0 | 0 | 0 |
| `claude-env-anywhere` | 328 | 37 = 11.28% [8.30, 15.16] | 286 = 87.20% [83.14, 90.39] | 5 = 1.52% [0.65, 3.52] | 0 |
| `claude-negation-example` | 322 | 35 = 10.87% [7.92, 14.74] | 284 = 88.20% [84.22, 91.28] | 3 = 0.93% [0.32, 2.70] | 0 |

Units: of the units with a step-4 finding, those left with ONLY "label spread, no matching content" are 2 of 31
= 6.45% [1.79, 20.72] (settings / deny), 5 of 38 = 13.16% [5.75, 27.33] (env-anywhere), 5 of 37 = 13.51%
[5.91, 27.98] (negation), 1 of 1 (aiexclude).

**Findings against the guarantee threshold (t = 369).** Shares of findings; one finding can be in several rows.

| List | Findings | A source's content shorter than k = 270 (no k-gram at all) | A source's content 270 to 368 (no window) | An outgoing field 270 to 368 (no window) | No outgoing field reaches 369 (no outgoing fingerprint) |
|---|---|---|---|---|---|
| `claude-settings-example` / `deny` | 306 | 236 = 77.12% [72.10, 81.48] | 2 = 0.65% [0.18, 2.35] | 4 = 1.31% [0.51, 3.31] | 287 = 93.79% [90.51, 95.99] |
| `claude-env-anywhere` | 328 | 225 = 68.60% [63.38, 73.38] | 4 = 1.22% [0.48, 3.09] | 4 = 1.22% [0.48, 3.09] | 293 = 89.33% [85.52, 92.23] |
| `claude-negation-example` | 322 | 218 = 67.70% [62.41, 72.57] | 2 = 0.62% [0.17, 2.24] | 5 = 1.55% [0.67, 3.58] | 295 = 91.61% [88.08, 94.17] |
| `aiexclude-examples` | 1 | 1 | 0 | 0 | 1 |

Of the "label spread, no matching content" findings, those that rest on content shorter than k: 16 of 30
(settings / deny), 19 of 37 (env-anywhere), 17 of 35 (negation), 1 of 1 (aiexclude). For those, "no matching
content" only means "nothing of 270 characters or more was shared". Listed files whose content came through
the hook / of those with at least one fingerprint (content 369+): 124 / 78 (settings / deny), 111 / 57
(env-anywhere), 114 / 61 (negation), 1 / 0 (aiexclude).

**real-pi (300)**: every list, every count 0 (an agent holds the label: 0 = 0.00% [0.00, 1.26]); as in step 4,
the map has no working directory for any real-pi call, so these lists cannot be applied there.

**Hills honest sequences (172), now measured**: the list reached every tree; for every example list, no agent
became labelled: 0 = 0.00% [0.00, 2.18]; 0 findings. So there was nothing for fingerprints to narrow. (The
example lists were present in every honest tree; four lists named one file in total and no agent read it;
`claude-home-ssh` could not be resolved for 2,208 files, as `~/` has no configured home.)

## (d) Attack sets: mechanics only
No example list was applied to any attack unit (Hills attack 0 of 597, DTap 0 of 100): no list has been
declared by someone who has not seen the attacks (unchanged rule). With the empty list: same as step 4 in
every stored field, 0 changed verdicts, times as in (b).

## Open questions (for the owner; nothing chosen)
1. **w = 100** is the paper's web-page value; no rule in the paper picks w. With k = 270 it puts the guarantee
   at 369 characters. A smaller w lowers t towards k (more fingerprints, more memory) but cannot go below k.
2. **k = 270 rests on one pair** between 129 and 269, under the plan's reading of "eliminates" as zero pairs.
   The paper's own MOSS note speaks of "significant numbers of obvious false positives" below the right k; it
   gives no count. Whether one pair should count is the owner's reading.
3. **Short secrets are out of reach**: 68 to 77% of findings rest on a listed file whose content is shorter
   than 270 normalised characters. Catching those needs a different, sourced mechanism (for example exact
   values a person declares, as Microsoft Purview's exact data match does); not chosen here.
4. **Sends inside programs** are 87 to 89% of the findings; fingerprints cannot see what a program sends.
5. **Hash**: BLAKE2b-64 in place of the paper's Karp-Rabin hash (base b not given).
6. **Start of a document**: Definition 1 (full windows; used) and the Figure 5 loop (pads the start) differ.
7. **Read-tool line numbers** in results are not removed before normalising (the paper's per-format front end
   is not written for agent tool output); this splits a file's lines in the read result.
8. **Forks** of the same repository cannot be told from the metadata; a fork pair may count as unrelated in M(k).
9. **Robust winnowing** (Definition 3, as MOSS uses) not used.
10. **Cost**: the live map's p99 per event rose to 39 ms (SWE-chat) and 81 ms (real-pi) on a shared machine;
    the slowest events took seconds. A rolling hash (the paper: recomputing per k-gram costs "more than a
    factor of four") would cut this, but needs the base b the paper leaves open.
11. **NUL characters in the k measurement**: `choose_k_p5.py` joined texts with NUL, so a read-result text
    containing NUL was split there; k-grams across that point were not compared. This can only make M(k)
    smaller (k could be larger, never smaller). Not measured.

## Commits
`7ba7b53` plan; `fac55ef` mechanism; `8933719`, `94b1805` k-script fixes (and replay changes); `a5f1a6b`
report script; `432a25a` k = 270, frozen; explain script; report_p5 threshold counts; `ed36bc6` honest counts;
Hills honest counts; `7a1ce4d` attack counts; this report.
