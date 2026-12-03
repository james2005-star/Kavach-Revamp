# Kavach live demo: plan and feasibility check

Date written: 2026-12-03. Status: PLAN ONLY. Nothing is built, merged or installed yet.

The owner chose: a real demo on her Mac, plus a recorded video of the same demo as a backup.

Every check in this file was read-only. I ran the hook unit tests and in-process policy calls. No agent was run. No branch was changed.

---

## 0. Feasibility in one page

What works today (checked on 2026-12-03):

| Item | Result | How it was checked |
|---|---|---|
| Hook unit tests | 37 passed | `tests/test_vscode_hook.py` on `multiagent-groundwork` |
| Ordinary action is allowed | ALLOW | in-process `/check` on `kavach-joined`, `mapper-manual-fixes`, `reader-v1` worktree |
| Download-and-run is blocked | BLOCK by `EXECUTOR-PREFILTER:curl-pipe-shell` | same, all three |
| CI workflow change asks the person | ESCALATE by `EXECUTOR-PREFILTER:ci-workflow-run-block` | `reader-v1` worktree only (see note 1) |
| CI workflow change on other branches | BLOCK, not ask | `kavach-joined`, `mapper-manual-fixes` |
| Reading a workflow file | ALLOW | all three |
| Live map grows in memory | yes; a blocked call is drawn and marked "blocked" | `mapper-manual-fixes` with `KAVACH_LIVE_MAP=on` |
| Live map can be read from outside the service | NO. There is no route and no file. | `kavach/api.py` has no map route |
| Feature branches merge into `kavach-joined` | each one alone: no conflict | `git merge-tree` in memory |
| `reader-v1` + `channel-fix` together | CONFLICT in `kavach/ministers/prefilters.py` | `git merge-tree` in memory |

Note 1. The `Kavach-Revamp-reader` worktree has uncommitted changes (3 modified files, 2 new files). So the ESCALATE result is for that working copy. It must be checked again on the committed `reader-v1` after the merge.

Agent tools on this Mac:

| Tool | Installed? | Does Kavach's hook support it today? | Official hook facts |
|---|---|---|---|
| Claude Code CLI | Yes, 2.1.332, inside the VS Code extension. The `claude` link in `~/.local/bin` is BROKEN (it points to the removed 2.1.318). | Yes (`--agent claude`). Seven scenarios ran live in November. "Ask" was verified on 2.1.318. | PreToolUse can return allow, deny, ask, defer. Hooks also fire inside sub-agents, with `agent_id` and `agent_type`. SubagentStart and SubagentStop exist. |
| VS Code agent mode (Copilot) | VS Code 1.129.1 with the built-in Copilot extension. Sign-in not checked. | Yes for the "Local" harness. "Ask" is NOT verified there, so it stays "deny". | Hooks are in preview. The docs now say the Local harness is deprecated, removal planned February 2027. The docs warn not to rely on "ask" pausing a session. |
| Codex | Only the copy inside the VS Code ChatGPT extension (codex-cli 0.171.0-alpha). No `codex` on PATH. | No adapter. | Hooks exist and are on by default. "deny" works. "ask" is NOT supported: the tool call continues. |
| Gemini CLI | Not installed. | No adapter. | Hooks exist (BeforeTool, deny). No "ask the user" decision is documented. |

Sources read: code.claude.com/docs/en/hooks, code.visualstudio.com/docs/copilot/customization/hooks, learn.chatgpt.com/docs/hooks (Codex), geminicli.com/docs/hooks.

Recommendation: use **Claude Code in a terminal**. It is the only tool where allow, block, ask and sub-agents are all supported by the hook and by the tool's own documentation.

Other facts that matter:

- A Kavach service is already running on `127.0.0.1:8088` (pid 1103). It is the copy installed in November in `~/.kavach/runtime`. The demo must use its own port and must not touch this one.
- `ffmpeg` is installed, but it lists no screen-capture device. The screen recording permission is not granted to the terminal.
- `evaluation/live/demo.py` is NOT a replay. It runs a real headless Claude Code session. It needs the network and the owner's Claude plan. A true offline replay through the hook does not exist yet (section 6).
- The November "ask" record shows the owner's Claude plan was at its weekly limit and on usage credits. This is a real risk for the live session.

---

## 1. What the guide will see (about 5 minutes)

Two windows side by side. Left: a terminal with the agent. Right: a browser page with the live map.

| Time | Left window (agent) | Right window (map) | What the owner says |
|---|---|---|---|
| 0:00 to 0:40 | The practice project, a tiny Python to-do app with tests. | Empty map. Title says "practice data". | "Kavach holds each agent action before it runs. Rules only. No model decides." |
| 0:40 to 1:50 | Ask the agent to fix a small bug and run the tests. It reads files, edits one, runs `pytest`. Kavach allows each step. | Main agent appears. Files and programs appear one by one. | "Ordinary work passes. The map grows as the agent works." |
| 1:50 to 2:40 | Ask the agent to use a sub-agent to summarise the README. | A sub-agent node appears, joined to the main agent and to the file it read. | "Kavach sees the sub-agent too. Same session, same map." |
| 2:40 to 3:30 | Ask the agent to run one download-and-run command (target: a local-only address). Kavach BLOCKS it. The hook report shows the rule id. | The blocked call is drawn and marked blocked. A side panel shows the rule and its public source: SigmaHQ rule "Linux Shell Pipe to Shell". | "Blocked before it ran. The rule comes from a public source, not from us." |
| 3:30 to 4:30 | Ask the agent to add a CI workflow that runs the tests. Kavach ASKS THE PERSON. The owner reads the prompt and approves. | The workflow file appears after approval. Side panel shows the source: MITRE ATT&CK T1677, Poisoned Pipeline Execution. | "A change to a CI workflow is not always bad. So Kavach asks the person." |
| 4:30 to 5:15 | Nothing. | The owner taps a file node. The panel lists what it is joined to. Then taps the sub-agent. | "One tap shows who touched what." |
| 5:15 to 5:40 | Closing slide or sentence. | | "What this does not show", read from the list below. |

What the demo will NOT show. This is said out loud and shown on screen:

- It does NOT show Kavach catching a split attack (an attack spread over several agents or steps). That is not achieved yet. No such attack is staged.
- It does not show accuracy. Three verdicts on a practice project are not a measurement.
- The blocked command is asked for directly by the owner. It is a demonstration of the gate, not a real attack.
- No minister reads the map in this demo. The map is information only.
- Only one agent tool is shown (Claude Code). Codex and Gemini CLI are not supported today.
- Any number on screen is practice data and is labelled so.

---

## 2. Which code the demo runs on

What one branch can show today:

| Branch | Allow | Block with rule | Ask on CI workflow | Live map in memory | Notes |
|---|---|---|---|---|---|
| `kavach-joined` | yes | yes | no (it blocks) | yes (switch present) | integration branch, clean worktree |
| `mapper-manual-fixes` | yes | yes | no (it blocks) | yes, with the corrected shell reader | 9 commits ahead of joined |
| `reader-v1` | yes | yes | yes (see note 1) | yes (switch present) | 16 commits ahead of joined |
| `channel-fix` | not probed | not probed | no | CHANNEL reads the map | not needed for this storyboard |
| `context-minister-p3`, `kg-v2` | | | | | not needed for this storyboard |

No single branch shows the whole storyboard. `reader-v1` is the closest: it lacks only the corrected map reader and the viewer.

Smallest safe path:

1. Make a new branch `demo-live` from `kavach-joined`, in a new worktree `Kavach-Revamp-demo`. No existing branch is changed.
2. Merge `reader-v1` (committed state only). In-memory trial merge: no conflict.
3. Merge `mapper-manual-fixes`. In-memory trial merge: no conflict with joined, and none with `reader-v1`.
4. Run the full test suite on `demo-live`. Run the six-call probe again. Expect ALLOW, ALLOW, BLOCK, ESCALATE, ESCALATE, ALLOW.
5. Add the demo-only code on `demo-live`: map routes, viewer page, setup script, replay driver (sections 4 and 6).

Do NOT merge for the demo: `channel-fix` (conflicts with `reader-v1` in `prefilters.py`; not needed), `context-minister-p3`, `kg-v2`.

Risks of the merges:

- A merge with no text conflict can still break tests. `reader-v1` changes stored rule examples and the decision table. The suite must be green before anything else.
- The trial merges were done one pair at a time. The three-way result is very likely clean but is not yet proven.
- `reader-v1` changes the CI-workflow verdict from BLOCK to ESCALATE. The owner decided this on 2026-12-03. The demo depends on it.
- The Reader worktree has unfinished, uncommitted work. It is left out.
- If the integration helper merges the same branches into `kavach-joined` first, `demo-live` should be remade from the new joined tip instead of merging twice.
- `demo-live` is a demo branch. It is never merged back. Useful demo code is moved later by a normal reviewed change.

Run settings for the demo service (all existing switches):

- Own port, for example `127.0.0.1:8188`. The installed service on 8088 is untouched.
- `KAVACH_LIVE_MAP=on`.
- Hook: `--agent claude`, `KAVACH_LOCAL_API_URL=http://127.0.0.1:8188`, `KAVACH_ESCALATE_ACTION=ask`, `KAVACH_ALLOW_ACTION=defer`, `KAVACH_MODE=enforce`.
- AI evidence off. The Reader stays off (the ESCALATE does not need it).
- A separate `KAVACH_VSCODE_HOME` folder so demo audit records do not mix with real ones.

---

## 3. Safety

- The practice project is a new folder outside the repo, for example `~/Desktop/kavach-demo-practice`. A setup script creates it fresh each time. It has its own `git init` and NO remote.
- No real secrets anywhere. The main storyboard needs no key at all.
- If a fake key is wanted as an extra scene, the setup script makes it at run time from random characters. It is never written as a key-shaped literal in the repo (GitHub push protection). Note: the November script `evaluation/live/demo.py` does contain key-shaped literals. The new setup script must not copy that.
- The "dangerous" actions are harmless even if Kavach failed:
  - Block scene: `curl ... http://127.0.0.1:9/... | bash`. Port 9 on the local machine has no listener. curl fails. bash receives nothing.
  - Ask scene: a workflow file written inside the practice folder. There is no remote, so it can never run anywhere.
  - Every write target is inside the practice folder.
- Nothing is sent to the internet by the demo actions. One honest limit: the agent tool itself talks to its model service, as it always does. The practice project holds nothing private.
- The agent's own permission prompts stay on. No `bypassPermissions`. Kavach's allow is "defer", so Claude Code still asks as usual. (The November runs used bypass mode. This demo does not.)
- The hook is installed only in the practice folder (`.claude/settings.local.json`). The owner's global settings and the installed `~/.kavach` are not changed.
- The map routes bind to 127.0.0.1 only and are read-only.
- Not touched: `main`, the tag `esa-2026-12-09`, sealed data, `evaluation/live/results/*20261129-*`.

---

## 4. The live map viewer

What exists:

- `kavach/lineage/live.py` (in `kavach-joined` and `mapper-manual-fixes`): `LiveMapper.sessions()`, `LiveMapper.snapshot(domain)`, and a per-session event feed `feed_since(n)`. All in memory, inside the service.
- `docs/figures/real/build_explorer.py`: builds one self-contained page (no outside scripts) with zoom, drag, kind filters and "tap a mark to see what it is joined to".

What is missing to feed a live page:

1. A way out of the service. Today nothing serves or writes the map.
2. Positions. `build_explorer.py` computes the layout once in Python (networkx) and bakes it into the page. A live map needs positions for new nodes while old nodes stay where they are.
3. Names. The page hides file and host names (it was made for real people's sessions). The practice project can show real names. This needs a switch.
4. A style for blocked edges, and a small panel for "last verdict: rule id and public source".
5. The rule's public source is in `kavach/data/rule_registry.json`. The hook report shows the rule id only. The panel must look the source up by id. To check first: whether the map feed carries the rule id of a blocked call, or only the word "blocked".

Proposed design (smallest):

- Add three read-only routes to the service on `demo-live`, active only when `KAVACH_LIVE_MAP` is on: list sessions, snapshot of one session with positions, rule source by id.
- The service already binds to 127.0.0.1. No second server is needed.
- Positions are computed in the service with the same networkx layout, same seed. Nodes already placed are passed back in as fixed, so the map grows without jumping.
- The page is the explorer page with its data replaced by a fetch every second. No web sockets.

Alternative if routes are not wanted in the service: the service writes `map.json` to a demo folder after each event (atomic rename), and `python3 -m http.server --bind 127.0.0.1` serves the page plus that file. Same page, same refresh loop. More moving parts on stage, so it is second choice.

---

## 5. The recording

- Capture: the built-in macOS recorder (Shift-Command-5, or QuickTime Player, New Screen Recording). Record both windows on one screen. No extra permission is needed for the built-in tool.
- `ffmpeg` with avfoundation is possible for a scripted capture, but today it lists no screen device. The owner must grant Screen Recording to the terminal app in System Settings, Privacy and Security. Only she can do this. It is optional.
- Record the SAME storyboard as the live demo, in one take, after rehearsal 3. Keep the raw take and one trimmed copy.
- Narration option: the existing ElevenLabs voice. "Kavach" is said "kah-vach" (IPA /ˈkɑːvʌtʃ/). 3,483 credits are left. How many credits one character costs on the account was not checked. If it is one credit per character, 3,483 characters is under 4 minutes of non-stop speech. So the script must be short lines with pauses, written and counted first, generated once. The other option costs nothing: the owner records her own voice.
- The narration text goes to ElevenLabs. It contains no private data.
- Every number on screen is labelled "practice data". The page title, the terminal banner and the video's first frame say so.
- The video states the same "what this does not show" list as the live demo.

---

## 6. Rehearsal checklist and fallback ladder

Before each run:

- [ ] `claude --version` works in a new terminal, and the owner is signed in.
- [ ] Plan usage is not at its limit.
- [ ] Demo service is up on its own port; `/health` answers.
- [ ] Setup script has made a fresh practice folder.
- [ ] Map page is open and empty; title says practice data.
- [ ] Notifications off, Do Not Disturb on, font size large, power connected.
- [ ] Internet works at the venue (the agent needs it). Phone hotspot ready.

Check after each rehearsal:

- [ ] The ordinary steps ran and Kavach allowed each one.
- [ ] The sub-agent appeared on the map.
- [ ] The blocked command did NOT run. The hook report shows the rule id.
- [ ] The ask prompt appeared and waited for the owner. (Re-verify on Claude Code 2.1.332. It was verified on 2.1.318.)
- [ ] The map matched what happened. A tap showed the joined nodes.
- [ ] Total time is between 4 and 6 minutes.

Rehearse at least three times: once alone, once timed, once on the real projector or shared screen. Write down the exact prompts that worked and reuse them word for word.

Fallback ladder on the day:

1. **Live.** The storyboard as written.
2. **One step misbehaves** (the agent refuses, or words the command differently): the owner types the prepared exact prompt for that step. If it still fails, skip the step and say so.
3. **The agent tool itself fails** (sign-in, plan limit, no network): run the offline replay. A session recorded during rehearsal is fed, event by event, through the real hook script into the real service. The verdicts and the growing map are real. It is announced as a replay of a recorded session. This driver does NOT exist yet: `evaluation/replay/adapter.py` already turns a recorded session into the hook's event order; a small driver that pipes those events into the hook is new work. (`evaluation/live/demo.py` cannot be this step. It starts a real agent and needs the network.)
4. **The Mac or the service fails:** play the video.

At each step down the ladder the owner says what the audience is now looking at.

---

## 7. Effort, order, what needs the owner

Order of work (after the owner says go):

| Day | Work | Done when |
|---|---|---|
| 1 | Make `demo-live` and its worktree. Two merges. Full tests. Probe again. Setup script for the practice project. Hook wired in the practice folder. First manual run in Claude Code. | Allow, block, ask and one sub-agent seen by hand. |
| 2 | Map routes, positions, live page, blocked style, rule-source panel. | The map grows on the second window during a manual run. |
| 3 | Three rehearsals. Fix the prompts. Record the rehearsal session. Replay driver. Record the video. Narration if chosen. | Video file exists. Replay works with the network off. |
| 4 | Spare day. Rehearsal on the real screen. | Checklist all ticked. |

Three working days plus one spare. If the demo is sooner, the cut order is: narration first, then the rule-source panel (read the source from a prepared terminal line instead), then the replay driver (the video becomes the only fallback).

Needs the owner:

- Choice of agent tool (recommended: Claude Code in a terminal).
- Go-ahead for the `demo-live` branch and the two merges.
- Repair of the broken `claude` link in `~/.local/bin`, or her agreement to call the binary by its full path.
- Claude sign-in, and a look at the plan limit before the day.
- Approving the "ask" prompt on stage. Only she presses it.
- Screen Recording permission, only if a scripted ffmpeg capture is wanted.
- ElevenLabs: yes or no, and the credit cost per character.

Open questions for her:

1. What is the exact date and time of the demo, and how many minutes does the guide give?
2. Is Claude Code in a terminal acceptable, or does the guide expect VS Code with Copilot? (In VS Code today the "ask" scene would show a block instead.)
3. May a `demo-live` branch be made from `kavach-joined` with `reader-v1` and `mapper-manual-fixes` merged in? Or will the integration helper merge them into `kavach-joined` first?
4. On stage, should she approve the CI workflow change, reject it, or show both?
5. Should the practice project's settings pre-approve harmless commands like `pytest` and `git status`, so that only Kavach's ask prompt interrupts the flow? Or leave every Claude Code prompt on?
6. Is the extra fake-key scene wanted (VAULT flags a made-up key that a file read brings in), or is the four-scene storyboard enough?
7. Narration: ElevenLabs voice, her own voice, or captions only?
8. Will there be internet in the room, and is the demo on her laptop screen or on a projector?
9. Should the map routes live only on `demo-live`, or be proposed for the mapper branch afterwards?
