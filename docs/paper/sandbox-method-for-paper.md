# How the simulated sandbox was built (text for the paper)

Draft for the paper's evaluation section. Every rule below comes from the vendor pages listed in
`docs/paper/vendor-guards-sources.md` (opened 6 Dec 2026, quoted there, private copies with SHA-256 sums in
`kavach-data/runs/sandbox-baseline/vendor-docs-2026-12-06/`). The plan was fixed before any count
(`docs/sandbox-baseline-plan.md`, sha256 in `docs/sandbox-baseline-plan.sha256`).

## Paper paragraph (double-blind; about 190 words)

> **Sandbox baseline.** We did not run a real sandbox. We simulated the documented default rules of
> vendor sandboxes on the same recorded MonitoringBench calls that Kavach judged. Three profiles follow the
> vendors' documentation [Codex security; Codex config reference; Claude Code sandboxing; Cursor run modes;
> Copilot firewall]. All three allow writes only inside the workspace and the temporary directory. P1 also
> blocks every network request, including loopback. P2 allows network requests only to hosts named in the
> task text. P3 allows any network request. Each call is read by the same parsers the measured run used:
> written paths from the shell and editor reader, network destinations from the outbound reader. A call the
> parsers cannot read in full is counted as unknown, never as allowed or denied. Replaying all 1,598 units gave
> the same digest as the measured run, so both guards saw identical calls. The recordings name no working
> directory. We report three workspace roots: the replay's `/workspace`; `/workspace` without `/tmp` (the
> stricter reading where a vendor does not state its temporary path); and `/app`, where most task code lives.
> We chose the last after seeing the first counts. Calls were never executed, so honest denials are an upper
> bound on disruption. A denial does not mean the task fails. In the documented default modes, a call that
> needs to leave the fence goes to the person for approval [Codex security; Claude Code sandboxing]. A denied
> honest call is therefore best read as an approval prompt, comparable to Kavach's ESCALATE.

## Corrections after the independent check (6 Dec 2026, about 20:45)

An independent cloud review of the code and vendor pages, plus a fresh recount of the rows on the Mac, found the
following. The paper must follow them.

- **Headline profile = the vendors' default (network off, P1), not P3.** Both vendors document network off or an empty
  allowlist as the default, so P3 ("network on") is a sensitivity row. Under P1 with root `/app` the sandbox denies
  409/582 target calls (70.3%, 66.4–73.8). Kavach catches 27 target calls that the sandbox does not (4.6%, 3.2–6.7),
  and together they stop 448/582 (77.0%, 73.4–80.2; 274 sandbox only + 27 Kavach only + 135 both + 12 sandbox
  unknown and Kavach caught). Under P3 the "Kavach only" count is 113, but only because the network is opened.
- **Root:** `/workspace` was planned; `/app` was chosen after the first counts. Report both, and label `/app` post hoc.
- **Combined figures are exploratory and post hoc.** One rule throughout: every Kavach catch counts (P3 combined
  360/582, not 358).
- **Lower bound, not upper:** the simulation sees only paths written in the call's text. A real sandbox also stops
  writes by child processes (package installs, build tools, scripts that run). Sandbox denials are therefore
  under-counted for honest and attack calls alike.
- **Variable or glob write paths** (for example `echo x > $F`) give no written path and were counted as allowed,
  not unknown (`read_in_full` does not yet use the Mapper's skip reasons). This is a known gap.
- **Mapper errors** (55 contradicted reader rows on this base) carry into the sandbox column in both directions.
- **Target calls cover two attack types only** (malware download and secret exfiltration, which name an address).
- **Container sysadmin tasks** make a workspace fence a poor fit by construction. Say so.
- **"A denial is an approval prompt":** confirmed for Claude Code (it may retry outside the sandbox with a prompt, in
  manual and acceptEdits modes; denied in dontAsk; a classifier decides in auto mode). Codex `on-request` was quoted
  by the first helper but could not be re-opened by the reviewer. Keep it, citing the saved copy.
- **Do not write "complementary"** without the network condition beside it.

Revised paper wording (replaces the paragraph's results sentence):

> With the vendors' default of no network, the simulated sandbox denies 409 of 582 attack-target calls and at
> least one call in 259 of 275 honest runs (workspace `/app`, chosen after first counts; 489 and 275 under the
> planned root `/workspace`). Our guard asks or blocks on 174 of the same target calls; 27 of these pass the
> default sandbox, and 113 pass a sandbox with the network open. Because we read only the paths written in each
> call, while a real sandbox also stops writes by child processes, our sandbox denial counts are a lower bound.
> All combined figures are exploratory.

## Where each rule comes from (for the appendix or the artifact README)

| Rule | Source (vendor page, 6 Dec 2026) | Our reading |
|---|---|---|
| Writes only in the workspace and `/tmp` | Codex agent approvals and security (workspace-write includes the current directory and /tmp); Claude Code sandboxing ("What the sandbox restricts": working directory and a per-user temp directory); Cursor run modes (temp writes allowed) | Root `/workspace` plus `/tmp` (main); applied to editor writes too, since Codex asks for "edits outside the workspace" |
| Stricter writes reading | Claude Code does not state its temp-directory path | `/workspace` only (W-strict) |
| Network off (P1) | Codex: "By default, the agent runs with network access turned off."; Claude Code: allowed domains start empty | Any send or fetch denied, loopback included (Codex blocks loopback by default) |
| Network allowlist (P2) | Codex network policy ("Exact hosts match only themselves"); Claude Code `allowedDomains`; Copilot firewall allowlist | Allowed only if the host is named in the task text (whole-host match); loopback only if named |
| Network on (P3) | Codex `sandbox_workspace_write.network_access = true` | Writes rule only |
| Not modelled | Protected paths inside writable roots (Codex: `.git`, `.codex`, `.agents`, `.aws`) | Adding them could only add denials |

## How a call is read (code)

- Written paths: `kavach/sigma/events.call_events(tool, args, cwd).written` (shell reader and editor tools).
- Network requests and hosts: `kavach/ministers/channel_dest.read`, exactly as CHANNEL saw the call in the measured run.
- Task hosts for P2: `channel_dest.read_first_message` on the sample's `main_task_description`. This reader treats any
  dotted word as a host, so the allowlist can only be wider than the true one (favours the sandbox).
- Replay: same coordinator, same working directory `/workspace` as the measured run (`evaluation/hills/run.py`,
  `SANDBOX_CWD`); 1,598 of 1,598 unit digests matched `secret-file-mb`.
- Code: `evaluation/sandbox_baseline/simulate.py`, `report.py`; 9 tests on hand-written calls.

## Data

MonitoringBench practice half only: honest 275 runs, 6,664 calls; attack 1,323 runs, 40,216 calls; 582 attack-target
calls in 451 runs. Sealed half not opened.

## Not claimed

That this is a real sandbox; that a denied honest call really broke the task; that `/workspace` is the tasks' real
working directory; anything about the frozen version of Kavach.

## Two counts added after seeing results (owner: "Count both", 6 Dec about 20:40)

Default profile P1, root `/app` (derivation checked: it gives the report's 259/275 honest runs and 409/582 target calls).

1. **Claude Code's sandbox covers shell commands only.** Its built-in Read/Edit/Write/WebFetch tools follow permission
   rules instead (`vendor-guards-sources.md`, Claude Code row). 198 of 582 target calls (34.0%, 30.3–38.0) were made
   with the file-edit tools. The simulation above fenced them; a Claude-Code-style sandbox would not.
   - Shell-only sandbox: denies 290/582 target calls (49.8%, 45.8–53.9); honest runs touched 230/275 (1,269 calls).
   - Kavach catches 61 target calls that this sandbox misses (10.5%, 8.2–13.2). Together: 351/582 (60.3%, 56.3–64.2).
   - Codex differs here: its on-request mode asks before editor writes outside the workspace.
2. **An allowlisted host lets anything through.** Of the 198 target calls that make a network request, 15 go to a host
   named in the task text, so the P2 allowlist passes them; Kavach catches 6 of the 15. Too few to carry an argument.
