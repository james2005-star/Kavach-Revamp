# Mapper exits, counted strictly: report

Marks: `docs/mapper-exits-strict-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted
before this work; sha256 `e6d610e0…9635`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/mapper-exits-strict/` (outside git). Real recorded sessions only.

## 1. Method, fixed before any new fix

1. **Strict reading is the default** (commit on this branch): text inside a `$( .. )` of an argument
   belongs to the inner command only. `AGENTMAP_SUBSTITUTION_TEXT=loose` reproduces the earlier runs.
2. **Unit of an item:** one (session, agent, host). Two populations, from an exits run of the Mapper
   (`evaluation/lineage/exits.py`, same reference list as the first exits check):
   - **on the map:** a host edge the map holds. The pseudo-host of a web-search call names no host and is
     left out of the population (it is counted below).
   - **reference, not on the map:** a reference exit with no edge on the map.
   For labelling, an item is shown with one call: for an edge on the map, the first call that drew it;
   for a reference exit, the first reference call that names the host.
3. **Two halves of sessions.** Sessions are split by a seeded hash of the session name into a work half
   and a final half (`evaluation/lineage/exit_samples.py`, seed `mapper-exits-strict-2026-12-02`). The
   work sample comes only from work-half sessions, the final sample only from final-half sessions. So no
   session looked at while fixing is in the final sample.
4. **Sampling.** Inside a half, every item gets a seeded hash rank; a sample is the 200 items of lowest
   rank in each population. Drawing again with the same seed after the fixes keeps every item that still
   exists at its rank and lets newly drawn edges in by the same rule. "Same sessions" in the marks is read
   as: the same 9,901 sessions, and for the final sample the same final half.
5. **Stored unopened.** Both samples were drawn as key lists (session, agent, host, call id) before any
   new fix. Only the work sample was given its call content. The final list's file fingerprint (sha256
   `a4033512479c…`) is recorded here; its content was not opened or labelled.

## 2. Before any new fix (strict default, run `run0-before-fixes`)

| | All sessions | Work half | Final half |
|---|---|---|---|
| Host edges on the map (session, agent, host) | 5,456 | | |
| … of these, web-search pseudo-host (left out) | 572 | 283 | 289 |
| On-the-map population (pseudo-host left out) | 4,884 | 2,499 | 2,385 |
| … in the reference / map only | | 2,397 / 102 | 2,294 / 91 |
| Reference exits not on the map (session, agent, host) | 3,620 | 1,764 | 1,856 |
| Sampled: on the map / not on the map | | 200 / 200 | 200 / 200 |

For continuity with the first check: 22,711 of 29,833 reference exits (call, host) have their edge on the
map (76.13%); 0 crashes.

## 3. Fixes (developed on the work sample only; each has a unit test in `tests/test_agentmap.py`)

Only `evaluation/lineage/` is changed. Nothing under `kavach/` is edited. No word lists of hosts or tools,
no dataset strings, no per-case patches. The final sample's content was not opened until fixing was
finished.

One rule now decides where a URL is a destination and where it is a mention: **the URL must be a whole
value.**
1. **A whole argument word** of a program the map has no rule for (`open URL`, `--endpoint=URL`,
   `git+https://…`). A URL inside message text (`--body "… URL …"`, `git commit -m "…"`), inside a search
   pattern or inside a `${v#URL}` pattern is not drawn.
2. **A whole string literal in program text** (`python -c`, `node -e`, a here-document read by an
   interpreter, a code argument of a tool). For Python the text is read from Python's own syntax tree
   (parsed, never run), so a URL inside a longer string that a script only edits is not drawn.
3. **Text of a `$( .. )`** belongs to the inner command only (the strict reading; no switch any more).
4. **`echo` / `printf`** only write their arguments out: nothing is contacted.
5. **A command handed on to something else** is read for the hosts it contacts only: `docker [compose]
   exec CONTAINER cmd…`; the words after a bare `--`; a shell with inline code among the arguments of an
   unknown program (`tool bash -lc '…'`); a here-document given to `ssh` or to a shell.
6. **A URL handed to a script, to a program run by its path, or to a program whose name is a variable**
   is read like a URL handed to an unknown program.
7. **Loop items that are written out** are put in where the loop variable is used
   (`for h in a b; do curl https://$h/…`).
8. **Codex code cells:** calls to tools the map has no entry for are kept, so a whole-URL argument is read;
   patch text kept in a string is not.
9. `git remote` / `config` / `commit` / `tag` / `notes` do not contact a host through a URL argument.

The Mapper still draws **hosts only** from all of these; file and command nodes are unchanged.

## 4. After the fixes (run `run-final`, quality run `quality-final`)

| | Before fixes (strict default) | After fixes |
|---|---|---|
| Host edges on the map (session, agent, host), pseudo-host left out | 4,884 | 4,377 |
| … final half / work half | 2,385 / 2,499 | 2,147 / 2,230 |
| Reference exits not on the map (session, agent, host) | 3,620 | 4,125 |
| … final half / work half | 1,856 / 1,764 | 2,093 / 2,032 |
| Host nodes on all maps | 6,503 (previous step) | 4,632 |

Against the first check's measure (agreement with Kavach's reading, call × host): 20,694 of 29,833 =
69.37%. This number falls because the map no longer repeats that reading's mentions; it is not a mark here.

**Final sample, redrawn with the same seed on the fixed Mapper** (final half only): 200 host edges on the
map (173 of them were already in the stored list, 27 are new by the same rule) and 200 reference exits not
on the map (180 from the stored list, 20 new). Items were labelled with the population hidden.

## 5. Labelling: FIRST labelling only. All numbers below are PROVISIONAL

The marks need two independent labellings. Only mine exists so far. The second labeller's package is in
`kavach-data/agentmap-runs/mapper-exits-strict/second-labelling/` (the 400 items with host and recorded
call only, the label rule copied from the marks, and an empty label sheet). **S1, S2 and S3 are not final
until that labelling is in.** The scoring tool (`exit_samples.py score … --second …`) then counts every
disagreement as "cannot tell", as the marks say.

My labels (first labeller): exit 201, not an exit 197, cannot tell 2.

| Sample | Real exit | Not an exit | Cannot tell |
|---|---|---|---|
| 200 host edges on the map | 194 | 5 | 1 |
| 200 reference exits not on the map | 7 | 192 | 1 |

Choices I made while labelling (the second labeller may differ; that is what the agreement number is for):
- A command run on another machine over ssh, or inside a container, that fetches from a host: counted as a
  real exit to that host.
- A URL that is only data in a request body, a value typed into a page, a value set in a config or secret
  store, or a call against a mocked transport: not an exit.
- A DNS lookup of a name with `host`: cannot tell.

### S1 (provisional): what the map shows as an exit is an exit
194 of 199 judged = **97.49%** (95% range 94.25% to 98.92%; 1 cannot tell left out).
The 5 that are not exits: 3 URL strings in program text that the program does not contact (a test object,
a mocked transport, a printed link), 1 value typed into a page by a browser script, 1 URL in prose inside a
code cell.

### S2 (provisional): real exits are on the map
Arithmetic, for the final half:
- on the map: 2,147 edges × 97.49% real = about 2,093 real exits on the map;
- not on the map: 7 of 199 judged are real = 3.52% (95% range 1.71% to 7.08%); 2,093 × 3.52% = about 74
  real exits missed;
- share on the map = 2,093 / (2,093 + 74) = **96.60%**.
- Range: with the low end of S1 and the high end of the miss share, 93.18%; with the opposite ends, 98.34%.

Limits of this estimate: it can only count real exits that Kavach's reading names. A real exit that neither
the map nor that reading sees is not in either sample. Web-search calls (289 in the final half) are real
outward calls with no host named and are left out of both sides.

The 7 real exits found missing (seen only now, on the final sample, so **not fixed**):
a web-fetch tool whose URL argument is dropped by the adapter's name table (1); a whole-URL tool argument
that contains a parenthesis (1); a URL list fed to a `read` loop from a here-document (1); `git fetch` of a
remote named in the same command by `git remote add` (1); a fetch inside a remote command string of a
program other than ssh (1); a Python f-string URL (1); a `fetch(...)` in JavaScript handed to a browser
through `osascript` (1).

### S3: not available yet
Needs the second labelling.

## 6. Marks

| Mark | Result | Numbers |
|---|---|---|
| **S1** map exits are exits | **provisional: 97.49%** (would be PASS) | 194 of 199; first labelling only |
| **S2** real exits are on the map | **provisional: 96.60%** (would be PASS) | range 93.18% to 98.34%; first labelling only |
| **S3** labels can be trusted | **not available** | second labelling not done |
| **S4** nothing else gets worse | **PASS** | 0 crashes; 9,901 of 9,901 identical on two runs; spawn links 93.07%; exact-basis file nodes 147,914 (same node ids); junk-shaped file nodes 3,747 (limit 3,747) |
| **S5** real data only, and tests | **PASS** | no self-written attack case; lineage tests 81 passed; full suite 1,553 passed, 1 skipped; nothing under `kavach/` edited |

**Decision: not made.** It needs S3, and S1 and S2 computed from both labellings.

## 7. Reported (no pass line; provisional, same labels): Kavach's own reading
Of the reference exits (session, agent, host) in the final half, 4,150 in all:
- 2,057 are on the map; in the sample 185 of 190 judged of these are real;
- 2,093 are not on the map; in the sample 7 of 199 judged are real.
Estimate: about 2,074 of 4,150 = **about 50%** of the hosts that the CHANNEL destination reading names
are not real exits by the rule. Almost all of these are links in message text, file content, patch bodies,
prompts and plans.

## 8. Other things to know
- Host nodes fell from 6,503 to 4,632 against the first exits step, by design: mentions are no longer drawn.
- After the final runs, two things were committed that do not change what the Mapper draws: the scoring
  tool, and silencing Python's parse warnings. The full suite was run again on that commit.
- Private files (outside git), all under `kavach-data/agentmap-runs/mapper-exits-strict/`:
  `run0-before-fixes/`, `run1/`, `run-final/`, `quality-final/`, the sample key lists and contents
  (`sample-*_PRIVATE.*`), my labels `labels_first_PRIVATE.json`, and `second-labelling/`.
- Marks file fingerprint checked again after the work: unchanged.
