# Mapper clean-up: report

Marks: `docs/mapper-cleanup-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before
this work; sha256 `d3f0786b…7b06`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/` (outside git).

## 1. Baselines, measured BEFORE any Mapper code change

Source: the saved old-Mapper drawings, `kavach-data/agentmap-runs/round4-full/drawings/*/graph.json`.
Tool: `evaluation/lineage/drawing_counts.py` (new, reads drawings only; it does not change the Mapper).

**Coverage:** the saved drawings cover all 9,901 sessions of the baseline run. The session names in
`specs/full-dev.json` and in `round4-full/report.json` are the same list in the same order, and every one
has a `graph.json`. All 9,901 source files are still on disk. The same list is used after the change.

| Baseline | Value |
|---|---|
| Drawings read | 9,901 of 9,901 |
| Command nodes | 107,828 |
| **J0: junk command nodes** (name is a POSIX reserved word, or only digits) | **0** |
| **Host nodes** (P5) | **5,102** |
| **File nodes with an exact basis** (`log-field`, `path-match`, `content-hash`) (P5) | **147,914** |
| File nodes (same as the saved report) | 249,163 |

The exact-basis count was taken two ways (from each node's `bases`, and from the edges) and both give 147,914.

### J0 is zero. What this means for mark P4
The old Mapper already drops reserved words and digit-only names before it draws a command node (its
`RESERVED` set and number test in `shellparse.py`). So by the fixed definition there is nothing to remove,
and "percent removed" is 0 of 0. P4 cannot be scored as a percentage. The mark is not moved or redefined
here. After the change the same count is reported again (it must still be 0).

Names that differ from a reserved word only by letter case (not junk by the fixed definition, shown for
completeness): 8 nodes.

### Exploratory count (NOT a mark), fixed here before the change
The saved drawings do hold odd command names that the fixed definition does not cover. To see whether the
new reader helps, this count is fixed now: a command node whose name is **not** all lower-case
program-name characters (`[a-z][a-z0-9_.+-]*`). It is an upper bound on odd names, not a junk count: real
programs with capitals fall in it too.

| Shape bucket (first match) | Old Mapper |
|---|---|
| has `=` | 211 |
| ends with `:` | 522 |
| starts with `.` | 301 |
| all upper case | 907 |
| starts with an upper-case letter | 2,384 |
| other | 2,606 |
| **Total odd-shaped** | **6,931** (6.43% of 107,828) |

### Other baseline numbers (from the saved `round4-full/report.json`, as quoted in the marks)
Crashes 0; identical on a second run 9,901; median 0.0113 s per session; junk-shaped file nodes 3,874
(strict 9,424); shell commands 514,675 (reader failed on 62; fallback used on 4,519); spawn links 93.07%.

## 2. What was changed

- `evaluation/lineage/shellread.py` (new): reads shell text through `kavach.ministers.shell_ast`
  (tree-sitter-bash). The tree says what each word is. Only the words of simple commands and redirect
  targets go on to the role rules. Reserved words, loop variables and loop items, `case` patterns, function
  names and here-document bodies never do.
- `shell_ast` is not edited. It leaves some valid constructs unread on purpose (`case`, `select`,
  `[[ ]]`, `$(( ))`, C-style `for`, arrays, `time`). The Mapper reads the same tree-sitter tree further
  for these, by structure, in a subclass of the reader's builder. **Note:** this subclass uses the reader's
  internal builder class, so a later change inside `shell_ast.py` can break it; the unit tests would show it.
- `evaluation/lineage/shellparse.py`: the old reading is removed. If the reader has no tree for a text,
  the text is cut at safe line ends and the reader is tried on each piece; the small tokenizer is used only
  for lines the reader still rejects (as before).
- General rules added, each with a unit test in `tests/test_agentmap.py` (16 new tests):
  1. loop words, loop variables and loop items are not commands or files;
  2. `case` subject and patterns are not commands or files; the bodies are;
  3. `select` and C-style `for` loops are read;
  4. `[[ ]]`, `(( ))` and `$(( ))` run no program (a `$( )` inside still does);
  5. an array assignment is not a command;
  6. `time` is a reserved word in front of a command or a `( )` group;
  7. a here-document body is text, also inside `$( )`;
  8. a call of a shell function defined in the same text is not a program (URLs handed to it are still drawn);
  9. a redirect on a whole construct (`done < list`, `{ ..; } > out`) is drawn;
  10. `bash -c` code with a variable spliced in is still read; only the words holding the variable are unknown;
  11. in a text that is not valid shell, a line whose first word is quoted is not a program.
- Word lists: the POSIX reserved-word list is the only list used to keep a word off the map (it now only
  matters on the tokenizer path). The tokenizer's small grammar also knows bash's extra reserved words
  (`select`, `function`, `[[`, `]]`, `time`, `coproc`) to find where a command starts; it had these before.
  The per-program argument tables (which option takes a value, which argument is a pattern) are unchanged.

## 3. After the change (run `kavach-data/agentmap-runs/mapper-clean-full/`, same 9,901 sessions)

Same session list (`specs/full-dev.json`), SWE-chat practice half only, no sealed row opened. Each session
built twice by `quality.py`. `round4-full` was not touched.

| Check | Old Mapper | New Mapper |
|---|---|---|
| Sessions / crashes | 9,901 / 0 | 9,901 / 0 |
| Identical on a second run | 9,901 | 9,901 |
| Median seconds per session (p95, max) | 0.0113 (0.1406, 7.99) | 0.0084 (0.0871, 2.61) |
| File nodes | 249,163 | 248,614 |
| Junk-shaped file nodes | 3,874 (1.55%) | 3,747 (1.51%) |
| Junk-shaped, strict | 9,424 (3.78%) | 9,297 (3.74%) |
| Command nodes | 107,828 | 91,650 |
| Junk command nodes (fixed definition) | 0 | 0 |
| Odd-shaped command names (exploratory) | 6,931 (6.43%) | 394 (0.43%) |
| Host nodes | 5,102 | 5,662 |
| File nodes with an exact basis | 147,914 | 147,914 |
| Spawn calls linked to a child | 93.07% | 93.07% |
| Shell commands | 514,675 | 514,675 |
| Reader gave a full tree | 510,094 | 514,032 |
| Read in pieces (some lines by the tokenizer) | 2,508 | 134 |
| Tokenizer only | 2,011 | 449 |
| Nothing could be read | 62 | 60 |

Odd-shaped command names by bucket, old → new: has `=` 211 → 2; ends with `:` 522 → 3; starts with `.`
301 → 8; all upper case 907 → 63; starts upper case 2,384 → 204; other 2,606 → 114.

## 4. Marks

| Mark | Result | Numbers |
|---|---|---|
| **P1** New reader only | **PASS** | 0 imports of the old reader under `evaluation/lineage/`; the word does not occur in any `.py` file there (a unit test checks this) |
| **P2** Still solid | **PASS** | 0 crashes; 9,901 of 9,901 identical on two runs |
| **P3** Junk file nodes do not get worse | **PASS** | 3,747 ≤ 3,874 (fall of 127); strict 9,297 ≤ 9,424 (fall of 127) |
| **P4** Junk command nodes go away | **CANNOT BE SCORED** | J0 = 0 before, 0 after. "Percent removed" is 0 of 0. The mark is not moved. The count did not rise |
| **P5** Nothing real is lost | **PASS** | spawn links 93.07% (same); host nodes 5,662 ≥ 5,102; exact-basis file nodes 147,914 = 147,914 (same node ids: 0 lost, 0 gained) |
| **P6** Speed | **PASS** | median 0.0084 s ≤ 0.025 s |
| **P7** Tests and method | **PASS** | lineage tests 59 passed; full suite 1,531 passed, 1 skipped; each rule is general and has a unit test; no dataset strings; no token-shaped strings in the tests |

**Decision by the marks: not settled.** GO needs P4 to be PASS or UNCLEAR; STOP needs a FAIL. P1, P2, P3,
P5, P6 and P7 pass and nothing fails, but P4 has no percentage because its baseline is zero. This is for
the user to decide. The exploratory count (not a mark) fell from 6,931 to 394 (94.3% fewer).

## 5. What was lost, and why

Host nodes: 566 gained, **6 lost** (node ids compared per session). Seen per command, 15 host mentions in
the old drawings are no longer drawn:
- 5 were words inside a here-document body (text, never run by this command);
- 10 were inside a single-quoted remote command string handed to an ssh-style program
  (`--command='... curl ...'`). The old reader opened `$( )` and backticks inside single quotes, which a
  shell does not do. These programs do run, but on the remote machine, and the Mapper has no rule for
  remote command strings. **This is a real loss of evidence, by accident of the old reader.** A proper
  rule (per-program "this argument is a remote script") would bring it back; it is not in this step.

Command nodes fell by 16,178. Per unique command (434,600 of them), 23,237 program names are no longer
drawn and 5,107 new ones are:
- 18,791 were in commands with a quoted here-document (words of commit messages, PR bodies, scripts);
- 886 were calls of a shell function defined in the same text;
- 188 were in text that is not valid shell (read in pieces);
- 17 were in commands with an **unquoted** here-document that holds `$( )` or a backtick. A shell does
  run those. The reader treats every here-document body as text, so **these are real and lost** (83 commands
  in the data have this shape);
- 3,355 other: in a private sample these were mostly backticked words inside single-quoted strings (review
  replies, PR text), words of single-quoted remote command strings (the case above: real, remote), and
  words from `case` / `[[ ]]` / array lines that the old tokenizer misread. I did not read all of them.

File effects per unique command, lost / gained: read 183 / 351; wrote 129 / 278; searched 86 / 207;
executed 655 / 173; deleted 3 / 3. 817 of the 1,056 lost ones were in commands with a here-document; the
rest follow the same causes as above.

Also not read (reader limits, unchanged by this step): a `$( )` nested inside `${ .. }`.

## 6. Junk that remains, and why

- **Junk-shaped file nodes: 3,747.** 3,617 are a bare name with no slash and no extension, and 3,067 are
  only ever searched or listed. These are mostly real folder names given to a search or list program
  (`rg x src`); the shape test counts them as junk. Removing them would need a list of folder names, which
  the marks forbid. 211 have an exact basis (they come from the log itself, not from shell reading).
- **Odd-shaped command names: 394.** In a private look these are mostly real: programs with capitals,
  PowerShell cmdlets, and `name@version` packages run through `npx`. One data artefact remains: where the
  dataset's own redaction replaced a `NAME=secret` prefix by a single placeholder word, that word is read
  as the program. Fixing it would need a dataset string, so it is left.
- **PowerShell and other non-shell text** (583 commands not fully read by the reader, 60 not read at all)
  still goes through the piece-by-piece path. Its bare first words are drawn as programs.

## 7. Where things are

- Branch `mapper-clean` (from tag `step1-L-accepted`), worktree `Kavach-Revamp-mapper`. Not pushed.
- Private, outside git: `kavach-data/agentmap-runs/mapper-clean-full/` (report, drawings, counts, node ids),
  `mapper-clean-baseline/` (baseline counts, per-command old/new effects), `mapper-clean-sample-a/`
  (an early 607-session trial run).
- Marks file fingerprint checked again after the work: unchanged.
