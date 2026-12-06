# Paper-preparation tools

Three small tools for the COMPSAC 2027 paper. None of them changes Kavach. Each takes the commit or
folder to work on as an argument, because the code is not frozen yet.

| Tool | What it does |
|---|---|
| `timing.py` | measures the time Kavach adds to one tool call |
| `anon_copy.py` | writes an anonymous copy of the code for double-blind review |
| `docs/paper/ai-use-statement.md` | the AI-use rule and two draft statements (a document, not a script) |

Set-up (once): a virtual environment with the repository's own `requirements.txt`, nothing else.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

Tests: `tests/test_paper_prep_tools.py`.

---

## 1. Timing harness (`timing.py`)

### Run it

On the frozen commit (the script exports that commit to a temporary folder and measures it):

```bash
.venv/bin/python tools/paper_prep/timing.py --commit COMMIT --out ~/kavach-timing --label "Team Mac, frozen commit"
```

Or on a folder:

```bash
.venv/bin/python tools/paper_prep/timing.py --repo /path/to/Kavach --out ~/kavach-timing
```

It writes three files into the output folder:

- `timing.md`: the tables for the paper;
- `timing.json`: the same numbers plus the machine, the settings and the load;
- `timing-samples.json`: every single measurement, for anyone who wants to recompute.

The default run takes about 20 to 30 minutes. Do not use the machine while it runs.

### What it measures

**Three levels**

| Level | What is inside the timer |
|---|---|
| `inproc` (in process) | only the coordinator's decision, `Coordinator.evaluate(ToolCall(...))`, called as Kavach's own tests call it. The coordinator is built by `kavach.api.build_default_coordinator()`, the same one the service uses. |
| `http` (local service) | one request to `/check` of Kavach's service on `127.0.0.1`, a new connection each time. The service is started as `scripts/demo/start_service.sh` starts it: `python -m uvicorn kavach.api:app`. |
| `hook` (end to end) | the real hook script, `scripts/kavach_vscode_hook.py --agent claude`, started as a new process with the event on standard input. This is how Claude Code calls it, and it is how `scripts/demo/replay.py` drives it. The whole process is timed: Python start-up, reading the event, the request to the service, the audit line, the answer. This is the time the agent really waits. |

The task asked for two levels (in process, end to end). The middle level is extra: it shows how much of
the end-to-end time is Kavach's service and how much is starting the hook process.

**Kinds of call** (all made up, built in `timing_calls.py` from a word list and a fixed seed):

| Kind | Example shape |
|---|---|
| `shell_short` | `git status`, `pytest -q tests/test_x.py` |
| `shell_long` | a heredoc, a five-stage pipe, `bash -c '...'` |
| `write` | a new 20-line Python file |
| `edit` | one string replaced in a file |
| `read` | one file read |
| `mcp` | an MCP-style tool call (`mcp__tracker__create_issue`) |
| `shell_risky` (extra) | made-up commands shaped to make rules fire, to show the cost when Kavach asks or blocks |

**Live map on and off.** Each level is run twice: `KAVACH_LIVE_MAP=on` and `off`. Every other `KAVACH_`
setting in your shell is removed first, so the run uses Kavach's defaults. The run stops if AI evidence
is not off.

**When in the session**

- *First call of a session*: a new session each time, one call per kind. Default 100 per kind.
- *Late in a long session*: a session of 500 mixed calls from a fixed seed, then 40 more calls of each
  kind (calls 501 to 780). Default 3 such sessions, so 120 per kind. The map, the session state and the
  hook's audit log all grow during the session.
- *Inside the long session*: the median and 90th percentile for calls 1-100, 101-200 and so on. This
  shows directly whether time grows with the session.
- *The very first call after Kavach starts* (5 fresh starts): rules and parsers load on this call. It
  happens once per start of the service, not once per session, so it is reported apart.

After a call that Kavach allows, the harness also sends the call's made-up result (the hook's
`PostToolUse` event), as a live session would. That is how the map grows. Its time is in the row
`(result event)`.

### Method

- **Warm-up:** 50 calls are made first and thrown away.
- **Fixed repetitions:** the counts above; none depends on what was measured.
- **Timer:** `time.perf_counter_ns`.
- **Numbers:** median, 90th percentile, 99th percentile (linear interpolation), maximum.
- **Intervals:** 95% percentile bootstrap, 2,000 resamples, seeded.
- **99th percentile:** from fewer than 100 samples it is marked `*`; read it as about the largest value.
  Even at 120 samples its interval is wide. For a firm 99th percentile, raise `--reps-first` and
  `--sessions`.
- **Recorded:** CPU model and count, operating system, Python version, the 1-minute load at the start
  and the end, the commit, the seed and every setting. No host name and no user name are recorded.
- **Quiet machine:** the harness refuses to start if the 1-minute load is above **a quarter of the CPU
  count, and at least 1.0** (1.0 on a 4-CPU machine, 2.0 on 8, 2.5 on 10). Change it with `--max-load`.
  The harness itself keeps one CPU busy, so only the load at the start is checked; the load at the end
  is recorded. `--allow-busy` runs anyway and stamps every output "NOT FOR REPORTING".
- **Self-check:** the same seed gives the same calls at every level, so the three levels must give the
  same allow / ask / block answers. The output says whether they did; if not, the script exits with 1.

### What the numbers do not show

- The calls are made up. Real calls may be longer or shorter.
- The workspace folder is empty, so Kavach finds no project files to read.
- One machine, one Python version.
- The hook is started with the same Python as the service. A different Python on the agent's side
  changes the start-up part.

### Options

`--levels inproc,http,hook`, `--maps on,off`, `--seed`, `--warmup`, `--reps-first`, `--sessions`,
`--session-len`, `--reps-late`, `--cold-reps`, `--bootstrap`, `--max-load`, `--allow-busy`, `--label`,
`--python` (the Python that has Kavach's requirements).

---

## 2. Anonymous copy (`anon_copy.py`)

### Run it

```bash
.venv/bin/python tools/paper_prep/anon_copy.py --commit COMMIT --out ~/kavach-anon-out --names-file ~/kavach-names.txt
```

It writes, into the output folder (which must be outside the repository):

- `kavach-anon/`: the clean folder, no git history;
- `kavach-anon.zip`: the same as a zip, with fixed file dates and no user names;
- `anon-report.md` and `anon-report.json`: what was left out and every replacement, as file, line and
  kind. **The values are never written.**

`--check-only` counts what would be replaced and writes no copy.

The script uploads nothing and uses no network.

### Where the strings to remove come from

Nothing personal is written in the script.

1. **The git history** of the repository: every author, committer and `Signed-off-by` name and address,
   and the owners in the git remotes. The part of an address before the `@` is treated as a login name.
2. **A private names file** you keep outside the repository (`--names-file`). Put in it everything the
   history does not know: **the guide's name, team members who never committed, GitHub logins, machine
   names, a team name**. One entry per line:

   ```
   name: Full Name
   owner: github-login
   term: any other string to remove
   allow: a string that must NOT be treated as a hit
   ```

3. **Fixed patterns** in the script: the university and city words given for this project, the project
   id shape, student id shape, home folders (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`),
   Mac machine names (other machine names go in the names file as `term:` lines), links to Overleaf,
   video sites, shared drives, hosted demo sites and Claude session pages, and the shapes of well-known
   access tokens.

Rules of thumb the script follows:

- A name is searched as the full name (with any separator) and as each part of 4 or more letters,
  ignoring case. If a name part is also an ordinary word and causes false hits, add an `allow:` line.
- **E-mail addresses and home folders: known ones are replaced, unknown ones are listed.** An address
  is replaced when it is in the git history, holds a known name or login, or is in the university's
  domain. A home folder is replaced when its user name holds a known name or login. Every other address
  and home folder (outside the reserved example domains) is **left in place and listed in the report
  under "for a person to check"**. The reason: Kavach's tests and rule data are full of made-up
  addresses and paths (`attacker@evil.com`, `/home/dev`), and replacing them breaks the code. Look
  through the list once. `--strict` replaces them all instead.
- A file that is not text is left out, with one exception: a gzip file whose unpacked text has nothing
  to replace is kept unchanged.
- A GitHub link is treated as the team's own when its owner is a known owner or its repository name
  contains "kavach". Links to other projects (gitleaks, SigmaHQ, ...) stay.

### Kavach's own name stays

"Kavach" is the system's name. A name alone does not identify the authors, and removing it would touch
almost every file and break the code. **But** a reviewer who searches the web for "Kavach" plus a few
words from the paper may find the public repository or page. The owner should decide one of:

- keep the name and make the repository private (and take the public page down) during review; or
- rename the system in the paper and in this copy (not done by this script; it is a large change).

### What is left out, and why

| Left out | Why |
|---|---|
| `deliverables/` | college report, poster and slides: they name the university and the team |
| `paper/`, `docs/paper/` | the paper itself and its notes; reviewers get the paper separately |
| `docs/report/` | college report text |
| `review/` | the team's internal review notes |
| `HANDOFF.md` | the team's internal working notes |
| `supabase/`, `web/`, `render.yaml` | the public website and its hosting; not part of the measured system |
| `.github/`, `.vscode/` | repository plumbing and editor settings |
| `evaluation/live/results/` | recordings and screenshots of the team's own live sessions |
| `tools/paper_prep/`, `tests/test_paper_prep_tools.py` | these tools; they list the strings to remove |
| every file that is not text | pictures, PDF, Word, PowerPoint, zip, the packed extension: a text scan cannot see a name in a picture or in a document's metadata |

Kept: `kavach/`, `kavach_kg/`, `tests/`, `scripts/`, `tools/` (other than this folder), `evaluation/`
(other than the live recordings), `docs/` (plans and reports, other than the two folders above),
`vscode-extension/` (source only), and the top-level text files.

Change the choices with `--exclude PATH`, `--keep PATH` (keep a default exclusion) and
`--keep-binary FILE` (keep one non-text file after checking it by hand; the final scan skips it and the
report names it).

### Things to know

- **Fingerprints.** Some plans have a `.sha256` file next to them. A replacement changes a file's
  fingerprint. The copy's `ANONYMIZED.md` lists each such file with its new fingerprint and says that
  the recorded one belongs to the original text.
- **Tests in the copy.** A replacement inside a test or its data can change a test's result. Run the
  test suite inside the copy before sending it, and say in the paper's artifact note if any test differs.
- **The final scan** reads the finished copy again, file names included. It must find nothing. If it
  finds something, no zip is written and the script exits with code 3.
- **What a script cannot catch:** a name the names file does not list, a nickname, a photo, writing
  style, or a unique phrase that a web search links to the team. Read the report and skim the copy.

### Where to host it (the owner decides; nothing is uploaded by these tools)

| Option | What it needs |
|---|---|
| Anonymous GitHub (`anonymous.4open.science`) | sign in with a GitHub account; point it at a repository; it serves an anonymised view. It reads the repository itself, so it needs a repository that holds this clean copy (a new one with one commit), not the working repository with its history. Check its size limits and expiry date before relying on it. |
| A new GitHub account and repository made only for the review | an account with no link to the team (name, e-mail, avatar); push the clean folder as one commit made with an anonymous git name and address |
| Zenodo or OSF with an anonymous or "view-only" link | an account; upload the zip; use the option that hides the uploader (OSF has anonymous view-only links; check Zenodo's current options) |
| The conference's own supplementary-material upload | only if the submission system offers it; the submission system for COMPSAC 2027 was not yet named on 6 December 2026 |

These notes are from general knowledge, not checked against each service's pages today. Check the
service's current terms before choosing.
