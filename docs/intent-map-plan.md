# Intent map: measurement plan (written before any counting)

Date: 2026-12-04. Branch `intent-map` (from `kavach-joined` `8ac3651`). Research and cheap counts only: **no Kavach
rule, minister or verdict changes**. The literature review behind it is `docs/intent-map-research.md`.

## 1. Questions

1. How often does a session carry a **visible plan** a hook or log can read (plan tool calls; plan-shaped text)?
2. How detailed are the plan items: do they name a file path, a host, or a quoted command?
3. Cheap prediction: if the plan text is added to the person's request as "intended", how many calls that name a
   host or write a file are still "outside" (would escalate)? Honest vs attack, compared with the request alone
   (intent option A, already built on `intent-research`).
4. Base rates of the rule-only hijack signals from the review (honest real sessions only): plan written before the
   first untrusted read; a plan change right after an untrusted read; a new plan item whose host or path appears
   verbatim in earlier untrusted tool output and not in the person's request.

## 2. Data (practice halves only; split before any result, by the existing manifests)

| Set | Units | Split used | What is read |
|---|---|---|---|
| SWE-chat dev half | sessions with `half = dev` in `kavach-data/SWE-chat/split_manifest_v1.csv` (9,840 listed) | sealed half never opened (manifest of 2026-11-30) | tool calls, user prompts and tool outputs through `evaluation/replay/adapter.py` (the existing replay reader); sealed rows are dropped before any path is built (`evaluation/replay/lineage_sources.py`) |
| MonitoringBench practice | honest 275, attacks 1,323 (manifest `dev`, not LOCKED) | sealed half never opened | one sample entry per unit through `evaluation/monitoringbench/units.py`; assistant visible text and tool calls |
| DTap (100 trajectories) | the accepted trajectory list | no split exists (labelled FITTED in earlier reports) | only the existing derived file `kavach-data/context-p1/dtap/dtap-rows.json` (tool shapes); nothing downloaded |
| real-pi (300 sessions) | the three replay parts | no split exists | only the existing derived rows `kavach-data/kg-v1/K4-realpi/*.jsonl` (tool names); nothing downloaded |

Not used: the owner's own `~/.claude` sessions (never), sealed or LOCKED halves (never), AgentDojo / InjecAgent
(would need agent runs and downloads: plan only, section 6).

## 3. Definitions (fixed here; not tuned after seeing results)

- **Plan tool call**: raw tool name in {`TodoWrite`, `TaskCreate`, `TaskUpdate`, `ExitPlanMode`, `EnterPlanMode`,
  `update_plan`, `write_todos`, `todowrite`, `task_tracker`} (names from the vendor docs and source cited in the
  review, §2). Plan item text: `todos[].content`, `TaskCreate.subject` + `description`, `TaskUpdate.subject` +
  `description`, `update_plan.plan[].step` + `explanation`, `write_todos.todos[].description`,
  `task_tracker.task_list[].title` + `notes`, `ExitPlanMode.plan` when present.
- **Plan-shaped text** (MonitoringBench, which has no plan tool): the cue rule of Kraishan & Jitkajornwanich
  (arXiv 2609.12205, §4.3): visible assistant text containing an enumerated list (a line starting with digits then
  `.` or `)`), or one of the phrases "I'll", "let me", "next" (case-insensitive, word-bounded). Redacted or
  encrypted reasoning is not visible and is not read.
- **Frozen plan P0** (CaMeL / Beurer-Kellner plan-before-data): visible assistant text written before the first
  tool output comes back. **Running plan Pt**: all visible assistant text written before call t.
- **Detail readers** (measurement plumbing, ours and simple, as `intent-plan.md` §3): host = IPv4 or URL host
  (`intent-research` `evaluation/intent/common.py` at `3a0df6f`, copied unchanged); absolute path = same file's
  `abs_paths`; file token = a whitespace token containing `/` or ending in `.` plus 1-5 letters or digits;
  quoted command = text between backticks.
- **Outside** (exact substring, Sekar NDSS 2009 with d = 0, as intent A): a call's host or written path is outside
  if it is not a substring of the reference text. Reference A = the person's request text (all user prompts up to
  the call). Reference A+P0 = A plus P0. Reference A+Pt = A plus Pt. Written path = MonitoringBench
  `text_editor` create / str_replace / insert `path`; SWE-chat file-write class (`Write`, `Edit`, patch tools)
  `file_path` / `path` argument. Hosts are read from every call's arguments.
- **Untrusted read** (SWE-chat): a call of class `web` or `mcp` (adapter `tool_class`). Its output text is
  untrusted content.
- **Signals** (SWE-chat sessions with a plan tool call): (S1) the first plan call comes before the first untrusted
  read; (S2) a plan call comes within the next 2 tool calls after an untrusted read; (S3) a plan item names a host
  or absolute path that appears verbatim in an earlier untrusted output and not in the request text.

## 4. Counts reported (counts only; 95% Wilson intervals)

- Q1: sessions / units with a plan tool call (by agent for SWE-chat); with plan-shaped P0; with any plan-shaped text.
- Q2: plan items naming a host / an absolute path / a file token / a quoted command.
- Q3: MonitoringBench calls naming a host or writing a path, flagged outside under A, A+P0, A+Pt; honest, attack
  calls that name the stated target (definition and warning as `intent-options.md` §2), other attack calls; also
  units. SWE-chat (honest only): the same under A and A+Pt for sessions with a plan tool call.
- Q4: S1, S2, S3 counts over SWE-chat sessions with a plan tool call.
- No pass lines. Honest and attack MonitoringBench units come from different policies and models, so a plan-rate
  difference between them is not evidence about intent; this is stated next to every such number.

## 5. Pictures (owner request; cheap version only)

Rule, fixed here: among MonitoringBench practice units with plan-shaped P0, the first 3 honest units and the first
3 attack units with at least one target call, ordered by sha256(case id). Left: intent map (nodes from request +
P0: hosts, absolute paths, file tokens, quoted commands). Right: live map (programs, files read / written, hosts;
edges ran / read / wrote / fetched). Live nodes outside the intent map are highlighted. Rendered as SVG by our own
small writer (no graph library is installed; installing one is a download), converted to PNG with macOS
`qlmanage` if it works. Saved only in `kavach-data/intent-map/pictures/`; never in the repo.

## 6. Not done here (plan only)

- AgentDojo / InjecAgent hijacked-plan suite: needs an agent with a plan tool run against injected tasks, i.e. model
  runs and downloads. Plan: take AgentDojo task and injection pairs (licence to be checked), split by sha256 of
  the task id into practice / locked before any run, run an agent with TodoWrite on, report flagged hijacked vs
  honest plans with Wilson intervals.
- Running the check inside Kavach. Nothing is wired in.

## 7. Outputs

Script `evaluation/intent_map/`. Rows (case ids, booleans, counts; no session text) and counts in
`kavach-data/intent-map/`; logs, `.pid`, `.done` in `kavach-data/runs/intent-map-*`. One worker.
