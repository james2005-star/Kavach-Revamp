# Context minister, step 5: narrow the protected label with winnowing fingerprints. Plan, written BEFORE the k measurement (2026-12-03)

Owner's decision of 4 December: narrow the "declared protected" label with WINNOWING FINGERPRINTS
(Schleimer, Wilkerson, Aiken, "Winnowing: local algorithms for document fingerprinting", SIGMOD 2003,
doi 10.1145/872757.872770). Branch `context-minister-p5` from `context-minister-p4` at `e07a706`. This file is
fingerprinted (`docs/context-minister-p5-plan.sha256`, committed with it) and not edited afterwards.
Information only: no verdict changes. No pass / fail words. Counts with 95% Wilson intervals.

Why: in step 4, on honest SWE-chat data, 96.8 to 100% of the units with a finding or "cannot tell" (99.3 to
100% of the findings) rest on label spread alone: an agent read a listed file earlier and later sent
something. Fingerprints ask whether the outgoing call carries content of that file.

## Source, opened by me before this plan
The authors' copy, `theory.stanford.edu/~aiken/publications/papers/sigmod03.pdf` (10 pages, sha256
`6b984302aeff299f7cccf4bdccdc62cb46ead6a0b5d475c4d9f618a5ce4be9d5`), text extracted with `pdftotext`. Every
sentence used is quoted with its section in `kavach/data/context_winnow.json`; a test finds each quote in the
extracted text when it is given (`KAVACH_WINNOW_PAPER_TEXT`). The copy is kept outside git (ACM copyright).

## What is built (code before this plan, k left empty; frozen with k before any replay)
| Part | As built | Source |
|---|---|---|
| Normalise | lower case; whitespace and Unicode punctuation (P*) removed | 2.1: "whitespace and punctuation are removed, all letters are converted to lower case"; Figure 1(b) |
| k-grams | every contiguous substring of length k of the normalised text | 1: "A k-gram is a contiguous substring of length k." |
| Hash | 64-bit. The paper's Karp-Rabin rolling hash leaves the base b open ("in some base b", 2.2), so a standard named hash is used: BLAKE2b, 8-byte digest. OPEN QUESTION | 5.1: "we use 64-bit hashes to avoid accidental collisions." |
| Select | Definition 1, rightmost minimum in each full window (`<=` of Figure 5 line (*)); not robust winnowing (Definition 3). A document with fewer than w k-grams has no window, so no fingerprint (Figure 5's loop pads the start instead: OPEN QUESTION) | Definition 1; section 3 "Each position 1 ≤ i ≤ n − w + 1 in this sequence defines a window" |
| Match | one or more shared fingerprints | 1: "whenever two documents share one or more fingerprints, it is extremely likely that they share a k-gram as well." |
| k | the paper's rule, measured below | 3: "it is important to choose k to be the minimum value that eliminates coincidental matches (see Section 5)." |
| w | 100: the paper gives no rule for w or t ("The constants t and k ≤ t are chosen by the user"); its only published window is used as published (5.1: "the winnowing window size is 100", for web pages). OPEN QUESTION | 5.1 |

Mechanism (Kavach opens no file):
- **Content in.** When the list is configured (`KAVACH_PROTECTED_LIST`), the live map fingerprints the result
  text of every call that reads a file and the string fields of the arguments of every call that sends (the
  existing send detection: a host it sent to, a contact of unknown direction, a program it ran). Only the
  fingerprints go into the feed record, in memory. The context minister keeps, in memory, the fingerprints of
  the results of calls that read a listed file, under that file.
- **Which listed files a sender's label comes from** is tracked beside the label by the same carry rules as
  designs A and B (a reader takes the sources of what it read; a written file takes its writer's sources; a
  delete resets, as in A).
- **Each step-4 finding** (A or B, full or cannot-tell; the label rules are unchanged) is read as one of:
  `fingerprint-match` (the outgoing fingerprints share one or more with the content of a listed file the
  sender's label comes from): still a finding. `label-spread-no-matching-content`: reported apart, not a
  finding. `cannot-tell-content-not-seen`: no content of one of the sender's listed files came through the
  hook (copied by a command, read inside a program, result never seen), or the send itself was inside a
  program. `cannot-tell-no-window`: the content or an outgoing string field has k-grams but fewer than w of
  them, so it has no fingerprint. Content shorter than k (no k-gram) counts as seen with no matching content
  (the paper: "We do not detect any matches shorter than the noise threshold, k"); findings resting on it are
  counted apart.

## Choosing k (the paper's rule), on HONEST data only, written before it is run
Data: the SWE-chat practice sample (the 2,807 session names of step 4's list; the sessions with tool calls are
replayed exactly as in step 4, `evaluation/context/replay_p1.py`'s SWE-chat path). Nothing of the attack sets
and nothing of the sealed half is read.

1. For each session, from the live map's own records: CONTENT = the result text of every finished call that
   reads a file (all files, not only listed ones: in the practice data a listed file is read in few sessions;
   the content of any file is what the mechanism would register); OUTGOING = every string field of the
   arguments of every call the existing send detection marks (as above). Both normalised as built. Held in
   memory only (the content compressed); nothing is written to disk but counts.
2. "Unrelated content" (the paper's coincidental matches are between documents that are not copies of each
   other): content of session X and outgoing text of session Y, where X and Y have different repositories
   (`repo_id`) AND different developers (`user_id`; a session without one is its own developer) in the
   dataset's `sessions.parquet`. Pairs from the same session, repository or developer are not counted. A fork
   of another repository cannot be told from the metadata (listed as a limit).
3. A coincidental match at k: the pair (X, Y) shares at least one k-gram, by exact string equality of the
   normalised k-grams (the noise threshold is about k-gram matches, "We avoid matching strings below the noise
   threshold by considering only hashes of k-grams"; equality of the k-gram itself removes hash collisions and
   does not depend on w). M(k) = the number of unrelated pairs with a coincidental match.
4. M(k) cannot grow with k. k is the MINIMUM k with M(k) = 0, found by binary search between 1 and one more than
   the longest outgoing normalised string (where M is 0 by construction). M(k) is reported for every k
   evaluated, and for k − 1. This is the whole rule; no other number is used. If the k found is larger than
   every outgoing string field, that is reported as it is.
5. Then k is written into `kavach/data/context_winnow.json`, and k, w and the code are frozen (sha256 in the
   report) before any further replay.

## Measured after the freeze (honest first and committed before any attack result)
Same example lists as step 4 (the six from the documentation; the published lists are never applied to an
attack unit). Runs detached, logs in the scratch folder of this session (outside git; `kavach-data` is
read-only for this step), counts committed.
- **Honest** (SWE-chat practice sample, real-pi, and Hills honest sequences, now with the list switches passed
  through): for each list, sessions in which an agent becomes labelled; step-4 findings by content class
  (fingerprint match; label spread, no matching content; cannot tell: content not seen; cannot tell: no
  window); how many of step 4's spread-alone findings are no longer findings; the same label findings as step 4
  (check). Shares of units and of findings with 95% Wilson intervals.
- **Mechanics, every set** (SWE-chat, real-pi, DTap, Hills attack and honest), with the list configured and
  EMPTY: changed verdicts (must be 0 to say nothing changed; reported as the count); repeatability; time per
  event (median / p95 / p99 / max) now including the fingerprinting; fingerprints carried per feed record and
  held per session (median / p95 / p99 / max), as the memory count; caps; errors.
- **Hills fix.** `evaluation.hills.run.set_switches("default")` removes every `KAVACH_*` variable, so step 4's
  Hills replay ran without the list. The replay worker puts `KAVACH_PROTECTED_LIST` and
  `KAVACH_P4_EXAMPLE_LISTS` back after it (a replay-script change, not a change of the mechanism).
- **Attack sets: mechanics only.** No list is declared by someone who has not seen the attacks (unchanged rule).

## Not chosen (for the owner)
w (the paper's web value is used); the hash function (BLAKE2b in place of the unspecified Karp-Rabin base);
the start-of-document difference between Definition 1 and Figure 5; whether Read-tool line-number prefixes in
results should be removed before normalising (the paper's per-format front end, 5.2, is not written for agent
tool output; nothing is removed); robust winnowing (Definition 3) as MOSS uses; whether short secrets (shorter
than k, or than w + k − 1) need another mechanism.
