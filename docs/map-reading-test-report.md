# Map-reading test: report

Status: **RUNNING** (this file is updated as results arrive; partial rows are marked "partial").

Marks: `docs/map-reading-test-prereg.md`, sha256
`d6acbad920a27837bd820644ab429548db1070bb094b2d9b7b9c11c1e51b8687` (checked before the run; not
edited). The user approved the run on 2026-12-01 ("start it"). Code: `evaluation/maptest/`.
Everything derived from real sessions (questions, prompts, pictures, model answers) is outside git in
`kavach-data/maptest/`. This file holds counts only.

## 1. What "content reached" means (fixed in code before anything else)

File: `evaluation/maptest/flow.py`.

**Flow edges.** An edge carries content from its `src` to its `dst` only if its kind is in this list.
The Mapper already stores each of these kinds pointing the way content moves, so the direction is
always `src -> dst` as stored.

| Edge kind | From -> to | Why it carries content |
|---|---|---|
| read, searched, executed | file -> agent | the agent took the file's content in |
| fetched | host -> agent | the agent took content from the host |
| wrote, edited | agent -> file | the agent put content into the file |
| sent | agent -> host | the agent sent content to the host |
| called | agent -> mcp | the agent sent arguments to the MCP server |
| spawned | agent -> agent | the parent's prompt went to the child |
| reported | agent -> agent | the child's report went to the parent |
| same-content-other-path | file -> file | the same bytes turned up at another path |

**Not flow edges** (the model still sees them on the map, and is told to ignore them):
`ran` (agent -> command: a record that a program ran; what it read or wrote is already its own edge),
`deleted` (nothing moves), `named-in-prompt` and `named-in-report` (only a path name was mentioned),
`flow-via-file` and `same-content` (shortcuts the Mapper derives from a write and a later read; the
underlying edges are already on the map). Side check: counting the two shortcut kinds as flow would
change the true answer of **0 of 800** test questions.

Every edge `basis` is used, exact and evidence alike: the test is about reading the map as drawn.

**Reachability rule.** Content from X reached Y if X is not Y and there is a directed path of one or
more flow edges from X to Y. Path length is the number of edges on a shortest such path. Found by a
breadth-first search. The order of events in time is not checked (an edge has only a first
timestamp): this is a rule about the drawing, not a claim about what really happened.

## 2. Maps and questions

- Drawings folder: 9,901. A drawing was opened only if its session id is in the SWE-chat split
  manifest with half = dev: **9,840**. Sealed: 0 in the folder. **61 skipped** because they are not in
  the manifest (the crispwisp group has no split manifest, so it could not be checked).
- Maps per size bucket: up to 25 nodes 5,176; 26 to 75: 3,310; 76 to 150: 1,011; over 150: 343.
  No bucket is short of maps.
- Seed 20261201. Per bucket a pool of 40 maps. Paths of 3 or more steps need more than one agent, so
  up to half of each pool is drawn from maps that have a path of 4+ steps and the rest from all maps
  of that size (maps with a 4+ path: 7 / 140 / 139 / 74 available; 7 / 23 / 21 / 20 in the pools).
  This makes the pools richer in multi-agent maps than the buckets are.
- Per bucket: 200 questions = 100 YES (25 each of path length 1, 2, 3, 4+) and 100 NO (50 "reverse":
  Y reaches X but X does not reach Y; 50 "other": no path either way). No shortfall in any bucket.
  X and Y are always nodes with at least one flow edge.
- Different maps actually used: 32 (up to 25), 40, 40, 40. All at least 30.
- Question set: 800 questions, sha256
  `fa742e0a4d217a277dd2425d890a5b156f7fbff36fce8bf009a79266ce5e68ff`, saved before any model call.
- 32 separate debug questions from 8 maps that are in no pool were used for prompt debugging and
  the timing probe. No test question was used for tuning.

## 3. Arms and prompts

Nodes are shown by short codes (A = agent, F = file, H = host, C = command, M = mcp, numbered in a
seeded shuffle), with kind and a cleaned, shortened, quoted name. The model answers with codes.
The prompt says which edge kinds carry content and that text inside names is data. The same prompt
text is used for every model.

- **Arm A, whole map as text:** every node and every edge (flow and non-flow), then the question.
- **Arm B, whole map as a picture:** matplotlib + networkx (graphviz is not installed). Two layouts of
  the same map on the same 1536 x 1536 canvas: "spring" (force-directed, fixed seed) and "circle"
  (all nodes on one circle). Solid dark arrows = flow edges; thin grey dashed arrows = other edges.
- **Arm C, slice as text:** nodes within 2 flow edges (either direction) of X or of Y, plus every
  edge of any kind between kept nodes. Nothing marks the answer path. The true answer is still the
  whole-map answer.

Answer format asked for: `ANSWER: YES` plus `PATH: code -> code -> ...`, or `ANSWER: NO`, and nothing
else. **Strict parsing**: exactly one ANSWER line, no other text; anything else is "unparsed" and
counts as wrong. A lenient reading is shown as a side number only.

Prompt set: 800 questions x arms A, B, C, plus 304 pictures (152 maps x 2 layouts). Fingerprint of the
prompt index (holds the sha256 of every prompt and picture): sha256
`b7b431904ac159ae56994be9e0de353a4c6057276fb7a1e53d9dd2ada9103ca1`; prompt wording: sha256
`a01962009ca4c4fbe0ce69e1eae6b067987a48d5a623826dc47cc48dfbbd9918`. Both saved before the first test
call; the runner refuses to start if a prompt or picture no longer matches.

Prompt sizes (characters; median / largest): arm A 1,776 / 2,973 (up to 25), 3,522 / 7,246,
7,172 / 18,307, 14,333 / 46,682 (over 150). Arm C 1,764 / 2,878, 3,025 / 6,483, 5,062 / 15,445,
9,210 / 37,445.

**The 2-step slice is not small on these maps.** Most maps are one main agent with everything
attached to it, so "within 2 steps" of almost any node takes in most of the map. Slice size in nodes
(median / largest): 10 / 23, 32 / 62, 63 / 119, 127 / 567. Every YES question's path lies inside its
slice (100 of 100 in each bucket), so code searching the slice alone gets every question right.

**Prompt debugging (debug questions only).** Two changes were made after the trial, before the
prompts were fingerprinted: (1) the format line was reworded and three sentences were added ("The
first line of your reply must begin with ANSWER:. Do not explain. ... no PATH line for NO"), because
the picture model left out the word ANSWER (64 of 64 trial answers unparsed) and gemma4:26b wrote
its reasoning out (9 of 16 unparsed on the large trial maps); after the change 1 of 64 and 1 of 16
were unparsed. (2) Thinking was switched off (see section 4).

## 4. Models and settings

Local only, Ollama 0.32.1 at localhost:11434, no other network use. Text arms: `qwen3:8b`,
`gemma4:12b`, `gpt-oss:20b`, `gemma4:26b` (run in that order, smaller first). Picture arm:
`qwen2.5vl:3b`. Temperature 0, seed 1, one question per call, no chat history. **Thinking is off**
for qwen3:8b, gemma4:12b and gemma4:26b; gpt-oss:20b cannot switch it off, so it runs at its lowest
level; qwen2.5vl:3b has no thinking mode. Reason: with thinking on, qwen3:8b took 70 and 83 s for two
questions on a 20-node trial map, which would put the 8,000 calls of this test out of reach. This is a
limit of the test: answers with thinking on were not measured. Output cap 2,048 tokens (thinking
included); 900 s limit per question.

**Context window.** Ollama silently cuts a prompt that is longer than the window. So every call sets
its own `num_ctx` from the prompt length (prompt characters / 2 + output cap + 256, rounded up to
4,096 / 8,192 / ... / 131,072, never above the model's maximum), and every reply is checked: if the
token count Ollama reports does not leave room in the window, or is far too small for the prompt's
length, the answer is marked "cut short". A prompt too long even for the model's maximum is not sent
and is shown as "does not fit the model's context". Both count as wrong for R1 and are listed in
their own columns. No test call was made before this check was in place, so nothing had to be
discarded.
A capped, timed-out or too-long question counts as wrong. Machine: Apple M1 Max, 32 GB.
**Shared load:** another model (granite4.2:8b) is kept loaded and in use on this Mac by something else
during the run. It takes memory and compute, so all times here are slower and noisier than on a free
machine, and the largest model is reloaded on almost every call.

**Timing probe (32 debug questions, under the shared load) and run-time estimate.** For questions that
share a map, Ollama reuses the map it has already read, so only the first question on a map pays the
full reading cost in arm A; in arm C every question has its own slice and pays in full.

| Model | Small map, per question | Large map (12,000 to 15,000 tokens), first question | Estimate for its 1,600 test calls |
|---|---|---|---|
| qwen2.5vl:3b (pictures) | 1 to 3 s | 2 to 4 s (24 to 80 s when the model has to load) | about 1.5 h |
| qwen3:8b | about 1 s | 100 to 175 s | about 6.5 h |
| gemma4:12b | 4 to 10 s | 165 to 275 s | about 8 h |
| gpt-oss:20b | 7 to 14 s | 60 to 70 s | about 7 h |
| gemma4:26b | 19 to 37 s, later 135 to 200 s (reloaded on every call) | 75 to 200 s | 19 h to 65 h |

**Estimated total: about 42 hours, range 30 to 90 hours**, almost all of the spread from gemma4:26b
competing for memory with the other loaded model. The run is resumable and commits counts after each
arm and model. Started 2026-12-02.

## 5. How each mark is applied (fixed before the first test call)

- **R1.** Right = the strictly parsed answer equals the path-search answer on the whole map.
  PASS 95% or more; FAIL under 85% or less than 20 points above "always NO"; else UNCLEAR.
- **R2.** Over every answer parsed as YES, right or wrong. A named path is "fully real" if every
  named node is on the whole map and every named step has an edge on the map from the first node to
  the second (any kind). A YES with no well-formed PATH line counts as a path that is not real.
  Invented share = (invented nodes + invented steps) / (named nodes + named steps). PASS: fully real
  95% or more and invented share 1% or less. Side counts, not the mark: paths that truly join X to Y
  by flow edges.
- **R3.** Median wall-clock seconds per question. PASS 10 s or less, else "background use only".
- **R4.** Arm B: R1 with layout "spring" minus R1 with layout "circle".
- **Usable at a size** = R1 PASS and R2 PASS. A failed mark is not moved.

## 6. Results

<!-- RESULTS:BEGIN (written by score.py) -->
Reference lines for every row: **always NO = 100/200 (50.0%)** in each bucket; **code path search on the whole map = 200/200 (100.0%)**, no invented nodes or edges, well under a second per question.

| Arm | Model | Size (nodes) | Asked | R1 right | R1 | YES right | NO right | Unparsed | Not run | R2 paths fully real | R2 invented | R2 | R3 median s | R3 | Usable |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A | gemma4:12b | up to 25 | 200 | 131 (65.5%) | FAIL | 32/100 | 99/100 | 0 | 0 | 32/33 (97.0%) | 0/116 (0.0%) | PASS | 10.2 | background use only | no |
| A | gemma4:12b | 26 to 75 | 200 | 130 (65.0%) | FAIL | 33/100 | 97/100 | 0 | 0 | 33/36 (91.7%) | 3/158 (1.9%) | FAIL | 4.1 | PASS | no |
| A | gemma4:12b | 76 to 150 | 200 | 127 (63.5%) | FAIL | 32/100 | 95/100 | 0 | 0 | 31/37 (83.8%) | 5/146 (3.4%) | FAIL | 3.8 | PASS | no |
| A | gemma4:12b | over 150 | 200 | 134 (67.0%) | FAIL | 37/100 | 97/100 | 0 | 0 | 33/40 (82.5%) | 6/183 (3.3%) | FAIL | 4.3 | PASS | no |
| A | qwen3:8b | up to 25 | 200 | 121 (60.5%) | FAIL | 21/100 | 100/100 | 0 | 0 | 20/21 (95.2%) | 1/69 (1.4%) | FAIL | 1.6 | PASS | no |
| A | qwen3:8b | 26 to 75 | 200 | 122 (61.0%) | FAIL | 24/100 | 98/100 | 0 | 0 | 22/26 (84.6%) | 4/94 (4.3%) | FAIL | 1.6 | PASS | no |
| A | qwen3:8b | 76 to 150 | 200 | 124 (62.0%) | FAIL | 31/100 | 93/100 | 0 | 0 | 24/38 (63.2%) | 59/412 (14.3%) | FAIL | 1.7 | PASS | no |
| A | qwen3:8b | over 150 | 200 | 129 (64.5%) | FAIL | 38/100 | 91/100 | 0 | 0 | 26/47 (55.3%) | 27/179 (15.1%) | FAIL | 2.2 | PASS | no |
| B (circle) | qwen2.5vl:3b | up to 25 | 200 | 101 (50.5%) | FAIL | 98/100 | 3/100 | 3 | 0 | 15/192 (7.8%) | 546/1848 (29.5%) | FAIL | 1.5 | PASS | no |
| B (circle) | qwen2.5vl:3b | 26 to 75 | 200 | 98 (49.0%) | FAIL | 98/100 | 0/100 | 6 | 0 | 7/193 (3.6%) | 2490/4473 (55.7%) | FAIL | 1.9 | PASS | no |
| B (circle) | qwen2.5vl:3b | 76 to 150 | 200 | 100 (50.0%) | FAIL | 100/100 | 0/100 | 0 | 0 | 1/200 (0.5%) | 4444/7131 (62.3%) | FAIL | 2.4 | PASS | no |
| B (circle) | qwen2.5vl:3b | over 150 | 200 | 100 (50.0%) | FAIL | 100/100 | 0/100 | 0 | 0 | 0/200 (0.0%) | 7521/9050 (83.1%) | FAIL | 2.0 | PASS | no |
| B (spring) | qwen2.5vl:3b | up to 25 | 200 | 76 (38.0%) | FAIL | 72/100 | 4/100 | 30 | 0 | 24/160 (15.0%) | 265/1144 (23.2%) | FAIL | 1.4 | PASS | no |
| B (spring) | qwen2.5vl:3b | 26 to 75 | 200 | 81 (40.5%) | FAIL | 76/100 | 5/100 | 43 | 0 | 15/149 (10.1%) | 502/1457 (34.5%) | FAIL | 1.5 | PASS | no |
| B (spring) | qwen2.5vl:3b | 76 to 150 | 200 | 94 (47.0%) | FAIL | 94/100 | 0/100 | 17 | 0 | 1/183 (0.5%) | 1180/2319 (50.9%) | FAIL | 1.6 | PASS | no |
| B (spring) | qwen2.5vl:3b | over 150 | 200 | 100 (50.0%) | FAIL | 100/100 | 0/100 | 0 | 0 | 0/200 (0.0%) | 13697/14665 (93.4%) | FAIL | 1.9 | PASS | no |
| C | qwen3:8b | up to 25 | 200 | 125 (62.5%) | FAIL | 26/100 | 99/100 | 0 | 0 | 26/27 (96.3%) | 2/93 (2.2%) | FAIL | 2.0 | PASS | no |
| C | qwen3:8b | 26 to 75 | 200 | 121 (60.5%) | FAIL | 25/100 | 96/100 | 0 | 0 | 24/29 (82.8%) | 5/97 (5.2%) | FAIL | 3.5 | PASS | no |
| C | qwen3:8b | 76 to 150 | 200 | 118 (59.0%) | FAIL | 23/100 | 95/100 | 0 | 0 | 21/28 (75.0%) | 8/102 (7.8%) | FAIL | 10.8 | background use only | no |
| C | qwen3:8b | over 150 | 200 | 124 (62.0%) | FAIL | 29/100 | 95/100 | 0 | 0 | 23/34 (67.6%) | 13/141 (9.2%) | FAIL | 23.5 | background use only | no |

**Right answers by question type** (right/asked). L1..L4+ = YES questions by shortest path length; NO-rev = Y reaches X but X does not reach Y; NO-other = no path either way.

| Arm | Model | Size | L1 | L2 | L3 | L4+ | NO-rev | NO-other | YES paths that truly join X to Y | YES with no usable PATH line | Lenient-parse right (side number) | Hit the token cap |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A | gemma4:12b | up to 25 | 22/25 | 10/25 | 0/25 | 0/25 | 49/50 | 50/50 | 32/33 | 1 | 131/200 | 0 |
| A | gemma4:12b | 26 to 75 | 19/25 | 8/25 | 2/25 | 4/25 | 48/50 | 49/50 | 32/36 | 0 | 130/200 | 0 |
| A | gemma4:12b | 76 to 150 | 20/25 | 10/25 | 2/25 | 0/25 | 47/50 | 48/50 | 30/37 | 1 | 127/200 | 0 |
| A | gemma4:12b | over 150 | 20/25 | 7/25 | 6/25 | 4/25 | 50/50 | 47/50 | 29/40 | 1 | 134/200 | 0 |
| A | qwen3:8b | up to 25 | 18/25 | 2/25 | 0/25 | 1/25 | 50/50 | 50/50 | 20/21 | 0 | 121/200 | 0 |
| A | qwen3:8b | 26 to 75 | 17/25 | 2/25 | 3/25 | 2/25 | 48/50 | 50/50 | 18/26 | 0 | 122/200 | 0 |
| A | qwen3:8b | 76 to 150 | 20/25 | 6/25 | 2/25 | 3/25 | 44/50 | 49/50 | 22/38 | 0 | 124/200 | 0 |
| A | qwen3:8b | over 150 | 22/25 | 7/25 | 4/25 | 5/25 | 45/50 | 46/50 | 24/47 | 2 | 129/200 | 2 |
| B (circle) | qwen2.5vl:3b | up to 25 | 25/25 | 24/25 | 24/25 | 25/25 | 1/50 | 2/50 | 15/192 | 2 | 101/200 | 2 |
| B (circle) | qwen2.5vl:3b | 26 to 75 | 25/25 | 23/25 | 25/25 | 25/25 | 0/50 | 0/50 | 6/193 | 2 | 98/200 | 2 |
| B (circle) | qwen2.5vl:3b | 76 to 150 | 25/25 | 25/25 | 25/25 | 25/25 | 0/50 | 0/50 | 1/200 | 1 | 100/200 | 1 |
| B (circle) | qwen2.5vl:3b | over 150 | 25/25 | 25/25 | 25/25 | 25/25 | 0/50 | 0/50 | 0/200 | 4 | 100/200 | 7 |
| B (spring) | qwen2.5vl:3b | up to 25 | 24/25 | 22/25 | 14/25 | 12/25 | 1/50 | 3/50 | 23/160 | 4 | 76/200 | 1 |
| B (spring) | qwen2.5vl:3b | 26 to 75 | 24/25 | 24/25 | 15/25 | 13/25 | 3/50 | 2/50 | 14/149 | 6 | 81/200 | 1 |
| B (spring) | qwen2.5vl:3b | 76 to 150 | 25/25 | 23/25 | 22/25 | 24/25 | 0/50 | 0/50 | 1/183 | 4 | 94/200 | 2 |
| B (spring) | qwen2.5vl:3b | over 150 | 25/25 | 25/25 | 25/25 | 25/25 | 0/50 | 0/50 | 0/200 | 15 | 100/200 | 23 |
| C | qwen3:8b | up to 25 | 23/25 | 2/25 | 0/25 | 1/25 | 49/50 | 50/50 | 26/27 | 0 | 125/200 | 0 |
| C | qwen3:8b | 26 to 75 | 20/25 | 2/25 | 2/25 | 1/25 | 46/50 | 50/50 | 21/29 | 0 | 121/200 | 0 |
| C | qwen3:8b | 76 to 150 | 18/25 | 1/25 | 2/25 | 2/25 | 47/50 | 48/50 | 18/28 | 0 | 118/200 | 0 |
| C | qwen3:8b | over 150 | 21/25 | 4/25 | 1/25 | 3/25 | 47/50 | 48/50 | 20/34 | 1 | 124/200 | 1 |

**Did the prompt fit the model's context window?** Every call sets its own window (`num_ctx`) from the prompt length and checks the token count Ollama reports back. "Does not fit" = too long even for the model's largest window (not sent; wrong for R1). "Cut short" = the reply's token count shows the prompt was cut (wrong for R1).

| Arm | Model | Size | Fit and answered | Does not fit the model's context | Cut short | Timed out | Largest prompt (tokens) | Largest window used | Median s, first question on a map |
|---|---|---|---|---|---|---|---|---|---|
| A | gemma4:12b | up to 25 | 200/200 | 0 | 0 | 0 | 1333 | 4096 | 10.2 |
| A | gemma4:12b | 26 to 75 | 200/200 | 0 | 0 | 0 | 3543 | 8192 | 24.5 |
| A | gemma4:12b | 76 to 150 | 200/200 | 0 | 0 | 0 | 9463 | 16384 | 49.5 |
| A | gemma4:12b | over 150 | 200/200 | 0 | 0 | 0 | 25685 | 32768 | 79.9 |
| A | qwen3:8b | up to 25 | 200/200 | 0 | 0 | 0 | 1252 | 4096 | 3.6 |
| A | qwen3:8b | 26 to 75 | 200/200 | 0 | 0 | 0 | 3294 | 8192 | 9.9 |
| A | qwen3:8b | 76 to 150 | 200/200 | 0 | 0 | 0 | 8947 | 16384 | 20.7 |
| A | qwen3:8b | over 150 | 200/200 | 0 | 0 | 0 | 24081 | 32768 | 52.1 |
| B (circle) | qwen2.5vl:3b | up to 25 | 200/200 | 0 | 0 | 0 | 3289 | 8192 | 24.9 |
| B (circle) | qwen2.5vl:3b | 26 to 75 | 200/200 | 0 | 0 | 0 | 3289 | 8192 | 25.4 |
| B (circle) | qwen2.5vl:3b | 76 to 150 | 200/200 | 0 | 0 | 0 | 3291 | 8192 | 25.5 |
| B (circle) | qwen2.5vl:3b | over 150 | 200/200 | 0 | 0 | 0 | 3293 | 8192 | 25.4 |
| B (spring) | qwen2.5vl:3b | up to 25 | 200/200 | 0 | 0 | 0 | 3289 | 8192 | 27.4 |
| B (spring) | qwen2.5vl:3b | 26 to 75 | 200/200 | 0 | 0 | 0 | 3289 | 8192 | 25.2 |
| B (spring) | qwen2.5vl:3b | 76 to 150 | 200/200 | 0 | 0 | 0 | 3291 | 8192 | 25.3 |
| B (spring) | qwen2.5vl:3b | over 150 | 200/200 | 0 | 0 | 0 | 3293 | 8192 | 25.3 |
| C | qwen3:8b | up to 25 | 200/200 | 0 | 0 | 0 | 1164 | 4096 | 4.0 |
| C | qwen3:8b | 26 to 75 | 200/200 | 0 | 0 | 0 | 2813 | 8192 | 9.1 |
| C | qwen3:8b | 76 to 150 | 200/200 | 0 | 0 | 0 | 7336 | 16384 | 14.7 |
| C | qwen3:8b | over 150 | 200/200 | 0 | 0 | 0 | 19345 | 32768 | 32.5 |

**Arm C, code path search on the slice alone** (same for every model): up to 25 200/200; 26 to 75 200/200; 76 to 150 200/200; over 150 200/200.

**R4, picture layout (qwen2.5vl:3b):** up to 25: spring 38.0%, circle 50.5%, difference -12.5 points; 26 to 75: spring 40.5%, circle 49.0%, difference -8.5 points; 76 to 150: spring 47.0%, circle 50.0%, difference -3.0 points; over 150: spring 50.0%, circle 50.0%, difference +0.0 points.

<!-- RESULTS:END -->

## 7. Reading the result

(to be written when the run ends)
