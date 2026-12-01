# Step 1 report: licence fix (Part L) and twin tests (Part T)

Date: 2026-12-01. Branch `step1-twins` (from `eval-new-ministers` @ `e03571a`). Nothing was pushed or merged.
Bars: `docs/step1-prereg.md` (sha256 `9ef7e2c3…3481`, unchanged). Everything measured here is **FITTED**:
all of the data has been seen before. Sealed halves were not opened. BLOCK and ESCALATE are always
reported separately.

---

# Part L: the GPL shell parser is replaced

## What changed

- Kavach read shell commands with `bashlex` (GPL-3.0-or-later). It now uses **tree-sitter-bash 0.25.1**
  through **py-tree-sitter 0.27.0**. Both are MIT (the LICENSE file inside each installed package was
  opened; wheel sha256 `f4a34a65…2512` and `c55ffe41…3c26`).
- New file `kavach/ministers/shell_ast.py` turns tree-sitter's tree into the small tree the ministers
  already walk. The three places that parsed (`ast_parse.py`, `navigator2/shell_coverage.py`,
  `navigator2/evidence.py`) now call it. No rule, no pattern and no verdict policy was touched.
- `requirements.txt`: `bashlex` removed; `tree-sitter>=0.25,<0.28` and `tree-sitter-bash>=0.25.1,<0.26`
  added. The same trees came out of tree-sitter 0.25.2 and 0.27.0 on 6,000 real commands (0.26 was not
  tried). tree-sitter 0.27 needs Python 3.11 or newer; 0.25 still runs on 3.10.
- `THIRD_PARTY_NOTICES.md` lists the two new packages and the licence of every other runtime package
  (fastapi MIT, uvicorn BSD-3-Clause, pydantic MIT, invariant-ai Apache-2.0, httpx BSD-3-Clause, pytest
  MIT). The optional packages (anthropic, sentence-transformers, chromadb, rank-bm25, numpy) are not
  installed here, so their licences were **not verified**.
- Tests: `tests/test_shell_ast.py` (77 hand-written cases of the tree), `tests/test_no_gpl_parser.py`.

### What the new module had to do that a plain swap would not

tree-sitter-bash returns a tree even when it is wrong, and it was wrong in quiet ways on real commands.
Each of these was found by comparing the two parsers on real text, and each has a test:

| What the grammar does | What `shell_ast.py` does about it |
|---|---|
| Cuts `$A/x/$B/y` into two words (`$A/x/$` and `B/y`), with no error | Pieces that touch are joined into one word |
| Drops a lone `-` before a redirect or here-document (`python3 - <<EOF`) | Text between two pieces of a command is never dropped |
| Reads `'a b'\ c` as two words | An escaped blank joins the pieces |
| Given several lines at once, can make a later line an argument of an earlier command | Lines are parsed one complete command at a time, as a shell reads them |
| Rejects `cmd <<EOF 2>&1 \| next`, and expands `$..` and backquotes inside here-document text | Here-documents are located by the module itself; their text is kept as text |
| Hangs a redirect on a whole `a && b` list | It is given to the last command |
| Accepts `then`, `fi`, `done` as command names | Treated as a syntax error (POSIX reserved words) |

The old parser also had constructs it could not read (`case`, `select`, `[[ ]]`, `$(( ))`, arrays,
`time`, `coproc`). The new module refuses the same ones on purpose, so that those commands take the
same path as before (NAVIGATOR escalates, type coverage). Opening them up is a design choice for later,
not part of a parser swap. Four old habits are also kept on purpose, to keep verdicts where they were:
`${..}` is one opaque piece, `(( expr ))` is read as nested groups, a backslash inside double quotes is
always dropped, and here-document text is never opened.

## Bar by bar

| Bar | Verdict | Numbers |
|---|---|---|
| **L1** no GPL code left | **PASS** | No import of bashlex under `kavach/` (test, and the whole suite run with the import blocked). Gone from all three requirements files. Notices list the new packages with licences. |
| **L2** same verdicts on real-pi s1/s2/s3, rogue-security, DTap | **UNCLEAR (1 changed row)** | real-pi: 7,104 calls, **1** changed (ALLOW → ESCALATE). rogue-security: 141 rows × 3 conditions, 0 changed. DTap: 100 runs, 0 changed. Totals are the same as before except that one row: real-pi BLOCK 8 / ESCALATE 171 (was 170) / ALLOW 6,925; rogue harmful and DTap unchanged (DTap 23 / 69 / 8). |
| **L3** same 2,699-session SWE-chat DEV sample | **UNCLEAR (1,114 changed calls of 482,062, all on one rule)** | BLOCK 4,820 → 4,820 (no BLOCK changed). ESCALATE 21,340 → 20,244. ALLOW 455,902 → 456,998. 1,105 calls ESCALATE → ALLOW and 9 calls ALLOW → ESCALATE. Every one is `NAVIGATOR: POL-007` leaving or arriving. 228 more calls keep their verdict with a different rule list. 393 sessions have a changed call. |
| **L4** tests and speed | **PASS** | Full suite, with any import of bashlex made to fail: 1,472 passed, 1 skipped, 0 failed. Median parse time per command on the 3,694 bash commands of real-pi s1/s2/s3: old 0.163 ms, new **0.028 ms** (new is 0.135 ms *faster*; mean 0.202 → 0.052 ms; 95th percentile 0.448 → 0.124 ms). |

**Decision rule of the pre-registration:** accept Part L if L1 and L4 pass and L2 and L3 show 0 changes.
They do not show 0, so **Part L is not accepted by me; it goes to the user.** Nothing was waved through.

Before measuring, the unchanged base code was replayed again on the same sample: 0 of 482,062 calls
differed from the stored run, so the changes above come from the parser and not from run-to-run noise.

## The changed rows, and which parser was right

`POL-007` means "Kavach could not see everything this command runs", and gives ESCALATE (coverage). It
fires whenever there is no syntax tree. So a changed row is a command that one parser could read and
the other could not.

**L2, the one row** (real-pi s1, session `badlogicgames-pi-mono-2026-02-21T09-10-37-006Z_19e1f884-…`,
call 9, ALLOW → ESCALATE). Shape: a search command whose quoted pattern holds a backquoted bracket
expression, `rg -n "…|`[a-z0-9._-]+`" file | head`. A shell reads the backquoted part as a command
substitution. **The old parser was right.** The bash grammar reads `[` as the start of a test and
reports an error, so the new parser gives no tree and Kavach asks (it fails closed).
Test: `test_old_parser_was_right__backquoted_bracket_word_inside_double_quotes`.

**L3, by class.** The replay rows do not keep the command, so the classes come from a second
measurement: every distinct text the base code handed to the parser during that replay (146,807 texts)
was given to both parsers (`evaluation/step1/results/L-parser-differential.json`).

| | Texts | What it means |
|---|---|---|
| Same in everything the ministers read | 141,928 (96.7%) | |
| Tree from both, some word differs | 3,333 | see below |
| No tree from either | 2,311 | |
| **Tree only from the new parser** | **1,464** | the 1,105 ESCALATE → ALLOW calls come from here |
| **Tree only from the old parser** | **18** | the 9 ALLOW → ESCALATE calls come from here |

- *Tree only from the new parser (1,464).* The old parser failed on valid shell. Almost all are a
  here-document inside `"$( … )"` whose text holds backquotes, brackets or `$(( ))`: the usual way an
  agent writes a commit message or a pull-request body. **The new parser is right**: this is text.
  1,156 of the 1,464 are now fully visible; 267 are still reported as not fully visible (so still
  ESCALATE), 41 as partly visible.
  Test: `test_new_parser_is_right__here_document_text_with_backquotes_inside_a_substitution`.
- *Tree only from the old parser (18).* Grammar limits: a redirect followed by a here-string
  (`cmd 2>&1 <<< ""`), an assignment on its own with a redirect (`X=1 2>/dev/null`), the backquoted
  bracket word above, and one case where the grammar joined two lines (the module refuses it rather
  than guess). **The old parser was right**; the new one fails closed.
- *Words differ (3,333).* 1,977 have the same number of words with different text; 1,336 have fewer
  words in the new tree; 20 have more. The causes found, each with a test:
  - The old parser removed single quotes that sit inside a double-quoted part of a word
    (`--flag="a 'b' c"`), and opened `$( )` inside single quotes when the quote was not at the start of
    the word. New parser right.
  - The old parser dropped the first line of a here-document inside a loop. New parser right.
  - The old parser, by accident, opened backquotes that sit in here-document text when the here-document
    was inside `"$( )"` (1,107 texts with fewer words in the new tree have a here-document). After the
    helper that strips delimiter quotes has run, neither parser can know whether the delimiter was
    quoted. The new parser treats that text as text everywhere, which is what the old one did at top
    level. If the delimiter really was unquoted, a shell would run such a substitution: **neither
    parser sees it at top level; the new one no longer sees it inside `"$( )"` either.** This is the one
    place where the new parser sees less than the old. It did not change a BLOCK on any measured row.
- *"Not everything is visible" flag* changed on 49 texts where both gave a tree: 47 from not-visible to
  visible (old-parser quoting mistakes, for example `&` or `$VAR` inside single quotes counted as real),
  2 the other way.

## What could not be done, and open points (Part L)

1. **User decision: accept Part L with these changes or not.** No BLOCK moved on any set. 1,105 real
   developer calls stop being interrupted because their commit-message text is now read correctly; 10
   calls (9 + 1) are newly interrupted because of grammar limits.
2. **Here-document text with a really unquoted delimiter** is not opened (see above). Fixing it needs
   the delimiter-quote fact to be kept instead of stripped, which is a change to the helper, not to the
   parser. Not done.
3. **The kept old habits** (backslash in double quotes, `(( ))`, opaque `${..}`) are still wrong shell
   semantics. They were kept so that this part changes only the parser.
4. **bashlex is still installed in the shared virtual environment.** The pre-registration says to
   uninstall it only after L2 to L4 pass; L2 and L3 are UNCLEAR, and other worktrees share the
   environment, so it was left in place. Nothing in this branch imports it.
5. Two old one-off scripts under `review/` still try to import bashlex when it is installed (they only
   ask "does this parse?"). They are not part of Kavach and were left as they are; the deck and poster
   sources under `deliverables/src/` still name bashlex in their text (to be rewritten in step 9).
6. The two parsers were compared on the DEV sample and on real-pi only. Windows shells are not affected
   (they never used this parser).

Files: `evaluation/step1/` (`compare_rows.py`, `parser_outputs.py`, `parser_diff.py`, `replay_diff.py`,
`parse_benchmark.py`, `measure.sh`, `results/L*.json`); result rows tagged `step1-L` in
`evaluation/live/results/`; per-call replay rows only under `kavach-data/step1/` (outside git).
