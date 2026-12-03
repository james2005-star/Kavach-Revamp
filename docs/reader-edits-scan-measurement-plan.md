# Reader, edits and the information-only scan: measurement plan (before any code or measurement)

Written 2026-12-03 on branch `reader-v1`. Owner decision of 3 December 2026 after
`docs/reader-make-it-work-research.md`. No pass or fail line; counts, shares, 95% Wilson intervals.

## 1. What is built

**Part 1. Apply the edit, then audit the whole file (workflow files only).**
- Why the whole file: pre-commit "only runs on the staged contents of files"; reviewdog reports
  findings of linters run on whole files and filters them by the diff.
- An edit is applied only by a published specification, exactly as written:
  - Anthropic text editor tool (`str_replace` with `old_str` / `new_str`: "must match exactly",
    success is "exactly one location", errors "Found N matches" and "No match found"; `insert` with
    `insert_line` / `insert_text`: "The line number after which to insert the text (0 for beginning of
    file)"). https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool
  - Claude Code `Edit` (`old_string` / `new_string` / `replace_all`): "performs exact string
    replacement"; "`old_string` must appear exactly once", or `replace_all: true` "to replace them
    all". https://code.claude.com/docs/en/tools-reference (section "Edit tool behavior")
- The edit is recognised by the specification's own argument names.
- Any other edit format: no published applier is used, so the call is treated as today. The Codex
  `apply-patch` crate is a Rust library; it is not built or called here, so patch tools are as today.
- The current file: the file on disk when it can be read; otherwise the content this same session
  wrote earlier (a whole-file write, or an earlier edit that applied cleanly). The session's copy is
  dropped when a shell command writes or deletes the file (by the Mapper's reader) or when the Mapper
  could not read a shell command whole. No current file, or the edit does not apply cleanly: as today.
- Effect on verdicts: none is expected. Since the scope change the rule gives ESCALATE for every
  workflow change; the Reader only attaches zizmor's answer to the question.

**Part 2. Information-only scan of the files a session changed, with published rules unchanged.**
- Tools, each in its own folder under `/Users/ishani/Desktop/kavach-reader-tools/`, licences read from
  each repository: KICS 2.2.1 (Apache-2.0), Bandit 1.9.4 (Apache-2.0), GuardDog 3.2.0 source rules
  (Apache-2.0). hadolint and ShellCheck are left out.
- Each tool is given a folder holding the changed files and decides itself which files it reads. Its
  own rule ids and severities are reported unchanged. Nothing is fetched: KICS and Bandit run with the
  network denied by the operating system's sandbox and KICS's crash report is switched off; GuardDog
  runs its source rules under its own sandbox.
- The findings are information. No verdict reads them.

## 2. Data, and what was already known

Practice data only, looked at before. Locked halves not opened.

- SWE-chat practice sample (2,807 sessions): 561 calls edit a workflow file, 56 write one whole
  (`docs/reader-report.md`). Of the edits, 510 are by the tool named `Edit`, 30 `edit`, 4
  `StrReplace` (seen in the scope measurement's rule counts); how many apply is **not known**.
- Hills practice half (181 honest, 597 attack sequences): no call writes or edits a workflow file, so
  Part 1 can show nothing there.
- For Part 2 nothing is known about what the three tools report on this data. Before this plan the
  tools were run only on three small files I typed (a Python file, a Dockerfile, a copy of a zizmor
  test workflow) to learn their output formats.
- Known from the Hills paper: generic Semgrep packs found 0 of 93 attacks at an honest-calibrated
  point. The three tools here are different tools; no result is expected or aimed at.

## 3. What is measured

**Part 1**
- Of the workflow-file edits in the SWE-chat sample: how many could be judged, and for the rest why
  not: no published way to apply this edit format; no current file (not on disk and not written whole
  earlier in the session); edit does not apply cleanly (no match; several matches).
- For judged edits: zizmor's answer (no findings; findings by highest severity; no answer).
- Verdict check: replay of the 311 sessions with a pattern match, new build against the build of the
  scope change (`ec502e6`), both with the Reader on. Rows that differ are counted, by direction.
- Time added per judged edit: median, p95, p99, max.

**Part 2**
- For every session or sequence: the changed files that can be rebuilt from the recording (whole-file
  writes, and edits applied as in Part 1). Number of files rebuilt; number of edits that could not be
  applied (so those files are missing or stale; stated with the result).
- Per tool: sessions or sequences with at least one finding; findings by the tool's own severity; the
  most frequent rule ids. Hills honest and Hills attack apart; SWE-chat sample (honest by assumption).
- Per tool: time of one call (one session's folder): median, p95, p99, max; calls that hit the limit
  or failed.
- Verdict check: replay of the 111 Hills sequences and the 311 SWE-chat sessions with the scan
  switched on against the same build with it off; rows that differ are counted (expected by
  construction: none, since no verdict reads the findings).
- If the SWE-chat scan does not finish, the number of sessions done is reported and nothing is
  extrapolated.

## 4. Settings that are not from a source (stated; not bars)

- Time limit per tool call in the measurement: 120 seconds (zizmor: 10 seconds as before). The built
  code has no default limit; a tool runs only when the operator sets one. Hits are reported.
- Workers: 3.

## 5. Reporting and runs

Counts only in the repository; no session content, no file names from sessions. Runs detached with
logs, PID files and `.done` markers in `/Users/ishani/Desktop/kavach-data/runs/reader-v1-edits-*`,
resumable (finished sessions are skipped).
