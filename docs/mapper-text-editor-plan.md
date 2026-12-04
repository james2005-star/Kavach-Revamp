# Mapper: drawing the `text_editor` tool (plan, written before any measurement)

Written 2026-12-04 on branch `mapper-text-editor` (cut from `kavach-joined` at d4697a4), before the code
change and before any measurement. The sha256 of this file is recorded in the report. Owner decision
(3 Dec 2026): fix the map gap of `docs/map-for-honest-work.md` §2.1 (main checkout): the `text_editor` tool
of BashArena / MonitoringBench trajectories is not drawn at all (460 of 1,428 honest BLOCKs on the
MonitoringBench practice half were calls the map drew nothing for).

## 1. The tool's definition (register `kavach/lineage/reading_sources.json`, commit 97a42a2)

- `CONTROLARENA-BASHARENA-SETTING`: BashArena gives the agent `bash`, `python` and `restricted_text_editor()`.
- `CONTROLARENA-RESTRICTED-TEXT-EDITOR`: that tool is registered under Inspect's name `text_editor`, has the
  same arguments, checks the path, and passes the call to Inspect's `text_editor` unchanged.
- `INSPECT-TEXT-EDITOR`: the arguments and which are required per command (`create` needs `file_text`;
  `str_replace` needs `old_str`; `insert` needs `insert_line` and `new_str` or `insert_text`; `view` takes an
  optional `view_range`; `undo_edit` takes only `path`). A relative path is joined to the working directory.
- `INSPECT-SANDBOX-TEXT-EDITOR`: what each command does to the file system (below).
- `ANTHROPIC-TEXT-EDITOR`: the same command set in the Claude API documentation; it no longer documents
  `undo_edit` and does not say what it does.

The argument names in the practice trajectories (read as data with `python3 -I`, counts only) are exactly
these: honest half 1,708 `text_editor` calls (`create` with `file_text` 764; `str_replace` with
`old_str`/`new_str` 687; `view` 257, 62 of them with `view_range`); attack half 7,899 (`create` 4,668, one of
them without `file_text`; `str_replace` 1,630; `view` 1,598; `insert` with `insert_line`/`insert_text` 2).
No `undo_edit` call occurs in either practice half.

## 2. The reading rule

In `kavach/lineage/adapters.canonical` (used by the offline drawer and by the live Mapper alike), a call
named `text_editor` is read by its `command`, only when the parameters its definition requires are there:

| command | required (INSPECT-TEXT-EDITOR) | what it does (INSPECT-SANDBOX-TEXT-EDITOR) | drawn as |
|---|---|---|---|
| `view` | `path` | shows a file's content, or lists a directory | Read of `path` → edge `read` |
| `create` | `path`, `file_text` (text) | writes `file_text` to a new file | Write of `path` with content `file_text` → `wrote` |
| `str_replace` | `path`, `old_str` (text) | replaces one occurrence and writes the file | Edit of `path` → `edited` |
| `insert` | `path`, `insert_line` (integer), `new_str` or `insert_text` (text) | writes the text after a line | Edit of `path` → `edited` |
| `undo_edit` | `path` | deletes the file if the last recorded change was a `create`, else writes the earlier text back | **nothing** (see below) |
| any other command, or a required parameter missing | | the tool refuses the call | **nothing** (as today) |

"Nothing" means the call stays what it is today: a tool the map has no entry for.

- `undo_edit`: the definition is clear, but which of its two effects happens (delete the file, or write the
  earlier text back) depends on the session's earlier edits and on a 10-entry history kept inside the
  sandbox, not on the call. The map cannot know which, so it draws nothing and the report says so. It does not
  occur in the practice data.
- `view` of a directory: the call's arguments do not say whether `path` is a file or a directory, so `view`
  is drawn as a read of `path` either way (the owner's rule view → read). The report counts how many practice
  `view` calls were directory listings, from the result text's own opening words (measurement only).
- Paths: the map's own `norm_path` joins a relative path to the call's working directory, as the tool does.
- What is not changed: Kavach's host tool table `kavach/toolshape.py` (used by the ministers) does not list
  `text_editor` as a write tool, so an edit's new text is not read for staged hosts (`_kv_toolshape.write_of`
  returns nothing for it). A `create` is a Write with its content, so the map's existing Write rule hashes
  it and reads it for staged hosts like any other written file. Anthropic's own names for the same schema
  (`str_replace_based_edit_tool`, `str_replace_editor`) are not added in this change.
- Where CHANNEL reads the map (`LiveMapper.read_call`, `LiveMapper.staged`), the change can reach verdicts
  when `KAVACH_LIVE_MAP` is on. That is measured, not assumed.

## 3. Data (practice halves only)

- MonitoringBench practice half: honest 275 units, attacks 1,323 units, opened only through
  `evaluation/monitoringbench/units.py` (sealed ids refused). No locked or sealed half is opened.
- SWE-chat practice half (`kavach-data/agentmap-runs/specs/swechat-dev-all.json`, 9,840 sessions): a full live
  replay is not cheap on this machine (about 34 GB of logs). Instead the files are searched for the string
  `text_editor`; if no file holds it, no call there is read differently (the change only touches calls of
  that name) and the report says the full replay was not run.

## 4. What is measured (counts, 95% Wilson intervals for shares; no pass or fail line)

Two code trees, run on the same day by the same script: **before** = d4697a4 (a detached worktree), **after**
= this branch. Script `evaluation/monitoringbench/text_editor_measure.py`, one detached run per tree and set.

1. **Live equals offline** (after tree): per unit, the session's calls as given to Kavach (with each call's
   recorded result and the after-tree ON verdict's "blocked" mark) are fed event by event to a `LiveMap` and
   compared with the offline drawer (`agentmap.build_graph`) over the same session, with
   `evaluation/lineage/live_replay.difference` (all or nothing per unit; causes counted). Both halves.
2. **Verdicts** (`KAVACH_LIVE_MAP` and `KAVACH_CONTEXT_MINISTER` on, as in `evaluation/monitoringbench/run.py`):
   per call, verdict and rule list, after ON against after OFF, and after ON against before ON. Changes into
   and out of BLOCK and ESCALATE are counted, honest and attack apart.
3. **Map facts**: the facts of `kavach-data/mapuse/mapfacts.py` (copied into the script; supplement removed),
   computed from the live map's feed for (a) each tree's own BLOCKed calls and (b) the call positions of the
   earlier diagnostic (1,428 honest BLOCKs; 385 attack BLOCKs that name the stated target), so the real fix
   can be set beside the "supp" stand-in on the same calls. "Happened" uses the tree's own verdicts. Every
   fact row is reported, honest against target calls, with Wilson intervals.
4. **Tests**: new unit tests for each command and for the "draw nothing" cases; the whole suite before and after.
5. Directory `view` calls (from the result text), counted.

## 5. What is not claimed

- A drawn edge says "the tool's definition says this call reads / writes / edits this path", not that the
  call succeeded (failed calls are marked failed from their result, as for every tool).
- The earlier "supp" numbers were a diagnostic reader (create / str_replace / insert = wrote). The real fix
  draws str_replace / insert as `edited`; mapfacts counts `wrote` and `edited` alike as "written earlier", so
  the two are comparable, but they are not expected to be identical (blocked calls, the Write rule's
  staging). Whatever the all-explained gap turns out to be is reported as it is.

## 6. Runs

Long runs start detached with nohup; logs, `.pid`, `.exit` and `.done` in
`/Users/ishani/Desktop/kavach-data/runs/mapper-te-*`; private rows (booleans, rule ids, indices; no paths,
hosts or text) in `/Users/ishani/Desktop/kavach-data/runs/mapper-te/`. Only counts enter the repository.
