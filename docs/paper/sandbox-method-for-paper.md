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
