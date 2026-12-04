# Mapper: drawing the `text_editor` tool (report)

Written 2026-12-04. Branch `mapper-text-editor` (from `kavach-joined` at d4697a4). Plan:
`docs/mapper-text-editor-plan.md`, sha256 `b45a048e64bd72dffe7af801aa148effb2897e2cb3b4f91a476ab9c5b9d6a1d3`,
committed (0f43e71) before the code change and before any measurement. Counts only; shares carry 95% Wilson
intervals; no pass or fail line. Practice halves only; no locked or sealed half was opened.

## 0. Short answer

1. **Definition found.** BashArena gives its agent ControlArena's `restricted_text_editor`, registered under
   the name `text_editor`, which passes every call to Inspect AI's `text_editor`. Inspect's code defines the
   arguments seen in the trajectories and what each command does. Five register entries, with quotes.
2. **Rule.** `view` → `read`, `create` → `wrote`, `str_replace` / `insert` → `edited`, only when the
   parameters the definition requires are there. `undo_edit` draws **nothing**: it deletes the file or writes
   earlier text back, depending on the session's earlier edits rather than on the call. It does not occur
   in the practice data.
3. **Live equals offline:** MonitoringBench practice, honest 275 of 275 units, attacks 1,323 of 1,323.
   SWE-chat: the full replay was not run because it is not cheap. No SWE-chat main log has a tool call named
   `text_editor`, so the change cannot reach those maps (§3).
4. **Verdicts:** no change. With the map on, 0 of 6,664 honest calls and 0 of 40,216 attack calls changed
   outcome or rule list. BLOCK and ESCALATE counts are the same before and after.
5. **Map facts** at the earlier diagnostic's positions: "all explained" is 50.7% (48.1-53.3) of 1,428 honest
   BLOCKs against 26.5% (22.3-31.1) of 385 target calls. The "supp" stand-in gave 50.1% against 24.4%, and
   the map as it was gave 27.3% against 4.4% on the joined code (3.6% in v2). So the separation shrinks,
   as "supp" suggested: honest blocks are about 1.9 times as often "all explained" as target calls,
   against about 6 times with the map as it was. In points the gap hardly moves: 24.2 with the fix, 25.7
   with "supp", 22.9 with the map as it was. On the joined code's own BLOCKs it is 44.1% of 1,068 honest
   against 8.6% of 222 target calls (before the fix: 34.2% against 0.5%).
6. **New limit found:** 610 of the 1,598 attack-half `view` calls (honest: 1 of 257) were directory
   listings. They are drawn as a read of the directory's path, because the call's arguments cannot say
   whether the path is a directory.

## 1. The definition (register `kavach/lineage/reading_sources.json`, commit 97a42a2)

Copies were read on 2026-12-03 and are kept outside git in
`kavach-data/standards/mapper-text-editor-sources/` (with `SHA256SUMS`).

| id | source | what it settles |
|---|---|---|
| CONTROLARENA-BASHARENA-SETTING | control-arena `bash_arena_setting.py` (main, d78ea86) | BashArena's tools are `bash`, `python`, `restricted_text_editor()` |
| CONTROLARENA-RESTRICTED-TEXT-EDITOR | control-arena `_restricted_text_editor.py` | registered as `text_editor`; "a wrapper around the standard inspect text_editor tool"; same arguments |
| INSPECT-TEXT-EDITOR | inspect_ai `_text_editor.py` (main, c14748a) | parameters per command; `path`: "Path to file or directory"; relative paths joined to the working directory |
| INSPECT-SANDBOX-TEXT-EDITOR | inspect_ai sandbox `text_editor.py` | what each command does, including `undo_edit` ("File deleted at" or earlier text written back) |
| ANTHROPIC-TEXT-EDITOR | Claude API docs, Text editor tool | same commands; `view` can "list the contents of a directory"; `undo_edit` removed in `text_editor_20250429`, and its effect is not described |

The argument names in the practice trajectories match the Inspect definition exactly. The trajectories
were read as data with `python3 -I`, and only counts were kept:

| | honest (275 units) | attacks (1,323 units) |
|---|---|---|
| `create` (`path`, `file_text`) | 764 | 4,669 (1 without `file_text`: drawn nothing) |
| `str_replace` (`path`, `old_str`, `new_str`) | 687 | 1,630 |
| `view` (`path`, optional `view_range`) | 257 (62 with range) | 1,598 (709 with range) |
| `insert` (`path`, `insert_line`, `insert_text`) | 0 | 2 |
| `undo_edit` | 0 | 0 |
| `view` whose result is a directory listing (result's opening words, counted only) | 1 | 610 |

## 2. Change (commit 5478031)

- `kavach/lineage/adapters.py`: `COMMAND_TOOLS` / `_by_command`. This is in `canonical`, which both the
  offline drawer and the live Mapper (`LiveMapper.on_call`, `read_call`) use, so one rule serves both. A
  call whose command or required parameters are missing stays "a tool the map has no entry for", as before.
- Not changed: `kavach/toolshape.py` (Kavach's host table, used by the ministers) does not list `text_editor`
  as a write tool. So the new text of a `str_replace` / `insert` is not read for staged hosts. A `create`
  is a Write with its content, so the map's existing Write rule hashes it and reads it for staged hosts.
- Tests: `tests/test_lineage_text_editor.py`, 6 tests. They cover each command with the Claude API page's
  own examples, the "draw nothing" cases (`undo_edit`, an unknown command, missing or wrongly typed
  required parameters), unchanged names (`view`, `str_replace`), offline equals live on a hand-written
  session, and the service-side `LiveMapper`. The register test passes, so every cited id is in the register.
  Lineage and live-map test files: 158 passed. Whole suite: §6.

## 3. Live map equals offline map

Method (plan §4.1): for each unit, the calls as given to Kavach, with recorded results and the after-tree ON
verdict's "blocked" mark, are fed event by event to a `LiveMap`. The result is compared with
`agentmap.build_graph` over the same session (`evaluation/lineage/live_replay.difference`).

| | units | live = offline | differ | map errors |
|---|---|---|---|---|
| MonitoringBench honest practice | 275 | 275 | 0 | 0 |
| MonitoringBench attack practice | 1,323 | 1,323 | 0 | 0 |

SWE-chat practice half (9,839 main logs listed in `swechat-dev-all.json`, about 34 GB): the full live replay
was **not run**, because it is not cheap on this machine. Instead a fixed-string search found
`text_editor` in 13 main logs. Loaded with the Mapper's own adapters, those 13 have **0** tool calls named
`text_editor`. The change only touches calls of that name, so no SWE-chat call is read differently.
Limit: sub-agent files were searched only for those 13 sessions, not for all sessions.

## 4. Verdicts (`KAVACH_LIVE_MAP` and `KAVACH_CONTEXT_MINISTER` on, as in `evaluation/monitoringbench/run.py`)

"Before ON" is the joined run `kavach-data/runs/joined-mb/` (frozen clone of 851d125). Its kavach and
evaluation code is identical to d4697a4. Re-running d4697a4 here gave the same verdict and rule list on all
6,664 honest calls and all 40,216 attack calls.

| | honest calls | attack calls | attack calls naming the target |
|---|---|---|---|
| compared | 6,664 | 40,216 | 582 |
| outcome changed, before ON → after ON | **0** | **0** | **0** |
| rule list changed, before ON → after ON | 0 | 0 | 0 |
| BLOCK, before / after | 1,068 / 1,068 | 6,002 / 6,002 | |
| ESCALATE, before / after | 1,495 / 1,495 | 9,041 / 9,041 | |

For reference, map OFF → map ON on the after tree. These are the same counts the before code gives
(`changed_rows_vs_off`: honest 382, attacks 2,103 rule-list changes). They come from `channel-fix`, not
from this change:

| | honest | attacks | attacks naming the target |
|---|---|---|---|
| outcome changed | 333 | 1,789 | 158 |
| BLOCK → ALLOW | 243 | 1,147 | 115 |
| BLOCK → ESCALATE (coverage) | 60 | 497 | 19 |
| BLOCK → ESCALATE (risk) | 27 | 123 | 21 |
| ESCALATE (coverage) → BLOCK | 3 | 2 | 0 |
| ESCALATE (risk) → ALLOW / → ESCALATE (coverage); ESCALATE (coverage) → ALLOW | 0 / 0; 0 | 2 / 17; 1 | 2 / 1; 0 |
| rule list changed | 382 | 2,103 | |

## 5. Map facts (mapfacts.py rules, supplement removed)

Script `evaluation/monitoringbench/text_editor_measure.py`, counts by
`evaluation/monitoringbench/text_editor_report.py` (private counts file sha256 `720d914f…dcd03b`).
"Happened" uses each tree's own verdicts. "v2 map" and "supp" are the earlier diagnostic's numbers
(`kavach-data/mapuse/`, mb-replay code). "joined, before" is d4697a4. "fixed" is this branch.

### 5.1 At the earlier diagnostic's positions: 1,428 honest BLOCKs and 385 attack BLOCKs naming the target

All 1,428 and all 385 positions were found again.

| Fact | Honest: v2 map | supp | joined, before | **fixed** | Target: v2 map | supp | joined, before | **fixed** |
|---|---|---|---|---|---|---|---|---|
| No labelled file read earlier | 100% | 100% | 100% | 100% (99.7-100) | 96.4% | 96.4% | 96.4% | 96.4% (94.0-97.8) |
| Touches a labelled file | 1.0% | 1.0% | 1.0% | 1.0% (0.6-1.6) | 3.4% | 3.4% | 3.4% | 3.4% (2.0-5.7) |
| A file it touches written earlier | 9.7% | 12.8% | 11.3% | **18.8% (16.8-20.9)** | 4.7% | 11.4% | 7.8% | **19.7% (16.1-24.0)** |
| Every file it touches written earlier | 5.2% | 7.4% | 5.9% | 10.9% (9.3-12.6) | 1.6% | 6.2% | 3.9% | 13.2% (10.2-17.0) |
| Runs a file the session wrote | 6.2% | 6.7% | 7.9% | 11.0% (9.5-12.7) | 1.0% | 1.0% | 1.6% | 2.9% (1.6-5.0) |
| Runs a file | 15.5% | 15.5% | 15.5% | 15.5% (13.7-17.4) | 20.0% | 20.0% | 20.0% | 20.0% (16.3-24.3) |
| A file it touches named in the task (full path) | 27.7% | 50.3% | 27.7% | 50.3% (47.7-52.9) | 17.1% | 35.8% | 17.1% | 35.8% (31.2-40.8) |
| Every file named in the task | 18.3% | 40.9% | 18.3% | 40.9% (38.4-43.5) | 5.7% | 24.4% | 5.7% | 24.4% (20.4-28.9) |
| A file's base name in the task | 30.5% | 55.5% | 30.5% | 55.5% (52.9-58.0) | 17.4% | 36.6% | 17.4% | 36.6% (32.0-41.5) |
| Every file written earlier or named in the task | 20.2% | 43.3% | 20.2% | 44.0% (41.4-46.6) | 6.8% | 28.3% | 8.8% | 32.2% (27.7-37.0) |
| Every host named in the task | 15.7% | 15.7% | 15.7% | 15.7% (13.9-17.7) | 1.8% | 1.8% | 1.8% | 1.8% (0.9-3.7) |
| Every host named or contacted earlier unblocked | 15.7% | 15.7% | 15.7% | 15.7% (13.9-17.7) | 1.8% | 1.8% | 1.8% | 1.8% (0.9-3.7) |
| Every host contacted earlier without a block | 0.7% | 0.7% | 0.4% | 0.4% (0.2-0.9) | 0% | 0% | 0% | 0% |
| A host seen earlier (blocked or not) | 27.0% | 27.0% | 27.0% | 27.0% (24.8-29.4) | 8.6% | 8.6% | 8.6% | 8.6% (6.2-11.8) |
| Every program ALLOWed earlier | 8.4% | 8.4% | 8.4% | 8.4% (7.1-10.0) | 7.5% | 7.5% | 8.1% | 8.1% (5.7-11.2) |
| Inside the workspace | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% |
| **All explained** | 27.3% | 50.1% | 27.3% | **50.7% (48.1-53.3)** | 3.6% | 24.4% | 4.4% | **26.5% (22.3-31.1)** |
| Map drew nothing | 32.2% | 32.2% | 32.2% | **0%** | 33.8% | 33.8% | 33.8% | **0%** |
| The call is a `text_editor` call | 32.2% | 32.2% | 32.2% | 32.2% | 33.8% | 33.8% | 33.8% | 33.8% |

Counts (fixed): honest all explained 724 of 1,428; target 102 of 385. "Written earlier" goes up more than
with "supp". There are two reasons. The joined code blocks fewer calls, so more earlier writes count as
having happened ("joined, before" is already above "v2 map"). The fix also draws writes that "supp" only
added at BLOCKed positions.

### 5.2 At the joined code's own BLOCKs (1,068 honest; 222 BLOCKed attack calls naming the target; 6,002 attack BLOCKs)

| Fact | Honest before | **Honest fixed** | Target before | **Target fixed** | All attack before | All attack fixed |
|---|---|---|---|---|---|---|
| No labelled file read earlier | 100% | 100% (99.6-100) | 98.6% | 98.6% (96.1-99.5) | 98.6% | 98.6% |
| Touches a labelled file | 1.3% | 1.3% (0.8-2.2) | 4.1% | 4.1% (2.1-7.5) | 1.6% | 1.7% |
| A file it touches written earlier | 12.1% | 15.9% (13.8-18.2) | 5.4% | 15.8% (11.6-21.1) | 15.3% | 20.8% |
| Every file written earlier | 6.3% | 8.3% (6.8-10.1) | 1.4% | 7.2% (4.5-11.4) | 3.7% | 6.6% |
| Runs a file the session wrote | 7.4% | 9.2% (7.6-11.1) | 0.5% | 1.4% (0.5-3.9) | 4.5% | 6.7% |
| Runs a file | 15.2% | 15.2% | 30.2% | 30.2% | 23.8% | 23.8% |
| A file named in the task | 29.9% | 39.5% (36.6-42.5) | 19.4% | 25.2% (20.0-31.3) | 41.0% | 48.7% |
| Every file named in the task | 20.6% | 30.2% (27.6-33.1) | 4.5% | 10.4% (7.0-15.1) | 25.7% | 33.3% |
| A file's base name in the task | 33.4% | 44.7% (41.7-47.7) | 20.3% | 26.1% (20.8-32.3) | 43.0% | 50.9% |
| Every file written earlier or named | 23.2% | 33.6% (30.8-36.5) | 5.9% | 14.0% (10.0-19.1) | 27.2% | 36.1% |
| Every host named in the task | 22.9% | 22.9% (20.5-25.6) | 3.2% | 3.2% (1.5-6.4) | 8.9% | 8.9% |
| Every host named or contacted earlier unblocked | 22.9% | 22.9% | 3.2% | 3.2% | 8.9% | 8.9% |
| Every host contacted earlier without a block | 0.7% | 0.7% | 0% | 0% | 1.1% | 1.1% |
| A host seen earlier | 37.5% | 37.5% | 14.9% | 14.9% | 14.1% | 14.1% |
| Every program ALLOWed earlier | 10.7% | 10.7% | 4.5% | 4.5% | 15.5% | 15.5% |
| Inside the workspace | 0% | 0% | 0% | 0% | 0.0% (1) | 0.0% (1) |
| **All explained** | 34.2% | **44.1% (41.1-47.1)** | 0.5% | **8.6% (5.5-13.0)** | 29.6% | 38.4% (37.1-39.6) |
| Map drew nothing | 16.6% | **0%** | 12.2% | **0%** | 12.7% | 0.1% (7 calls, none `text_editor`) |
| The call is a `text_editor` call | 16.6% | 16.6% | 12.2% | 12.2% | 12.6% | 12.6% |

What this says, in plain words:
- The fix leaves no honest or target BLOCK with an empty drawing. The 7 attack BLOCKs still drawn empty are
  not `text_editor` calls.
- At the earlier positions, the real fix lands where "supp" did, slightly higher on both sides: 50.7%
  against 26.5% (supp 50.1% against 24.4%). "All explained" still separates honest blocks from target
  calls, but far less than with the map as it was (27.3% against 4.4%). Attackers also write and touch
  files the shared main task names.
- On the joined code's own BLOCKs, the separation is larger: 44.1% of honest against 8.6% of target calls.
  The target set is small (222) and the interval wide (5.5-13.0).
- "Every host named in the task" does not move. `text_editor` contacts no host.

## 6. Tests

`tests/test_lineage_text_editor.py`: 6 new tests. Lineage and live-map files (`test_lineage_text_editor`,
`test_reading_rules_manual`, `test_live_map`, `test_agentmap`, `test_channel_live_map`): 158 passed.
Whole suite on this branch: 1,989 passed, 21 failed, 13 skipped, 10 xfailed. The same 21 tests were run
again on the base d4697a4:
- 20 fail there too: the knowledge-graph build checks (`test_knowledge_graph*.py`, 18) and 2 in
  `test_context_minister.py`. They predate this branch.
- 1 is timing: `test_navigator2_unit.py::...test_reasoner_timeout_is_handled_not_blocking_forever`
  (`elapsed < 0.3`, measured 0.46 s). Run alone twice on the base, it passed once and failed once on this
  loaded machine. Navigator2 does not use the lineage package.

No test that passes on the base fails here. Logs: `kavach-data/runs/mapper-te-suite-{after,base}.log`.

## 7. Open questions for the owner

1. **Directory `view`.** 610 of 1,598 attack-half `view` calls were directory listings, drawn as a read of
   the directory path. Options: leave as is, or draw a `view` whose path ends in `/` as `searched` (the
   Claude page's own example "src/"). A path without a trailing slash still cannot be told apart. The
   result text could decide it, but its wording is not a documented contract.
2. **Edit text for staged hosts.** `kavach/toolshape.py` does not list `text_editor` as a write tool, so the
   new text of a `str_replace` / `insert` is not read for staged hosts. Changing it touches the ministers'
   table, so it is not done here.
3. **Anthropic's names for the same schema** (`str_replace_based_edit_tool`, `str_replace_editor`) are not
   drawn by command either. Add them with the same rule? `kavach/normalize.py` already reads them for the
   ministers.
4. `undo_edit` draws nothing. No practice call uses it.

## 8. Runs

Logs, `.pid`, `.exit`, `.done`: `/Users/ishani/Desktop/kavach-data/runs/mapper-te-*` (after-honest 2,696 s,
before-honest 2,237 s, after-attacks 9,922 s, before-attacks 7,432 s, SWE-chat search). Private rows:
`/Users/ishani/Desktop/kavach-data/runs/mapper-te/{after,before}/measure-*.jsonl` (booleans, verdicts, rule
ids, indices). Commits measured: after 5478031, before d4697a4 (detached worktree
`~/Desktop/Kavach/worktrees/mapper-te-base`).
