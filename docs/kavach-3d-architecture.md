# The new ("3D") Kavach: architecture

Written 2026-12-01. Plain-language description of the design agreed with the user. Status of each part
is marked **exists**, **partly built** or **to build**. Diagrams: `docs/figures/`.

## 1. Why

- Kavach checks one action at a time. Agents now work in teams (a main agent plus sub-agents).
- An attack can be split into steps that each look normal: one helper reads customer data, another
  copies it, a third uploads it.
- On our self-built split-attack DEV set, today's Kavach stopped every attack but **detected** only
  28 of 100. The rest were ESCALATE ("unsure").
- Kavach's real weakness is "unsure", on attacks and on normal work alike.

## 2. The parts

| Part | Job | Status |
|---|---|---|
| **Door guard (hook)** | Holds each action before it runs and asks Kavach | exists |
| **Parliament** | Clerk (normaliser) → four ministers (VAULT, EXECUTOR, CHANNEL, NAVIGATOR) → Speaker. Gives ALLOW / BLOCK / ESCALATE with a rule as the reason | exists, tested |
| **Mapper** | Keeps a live map of the session: agents, who started whom, files, hosts, commands, and where data moved | partly built (`evaluation/lineage/` offline; `kavach/lineage.py` on branch `lineage-v1`) |
| **Overseer** | Always watches the whole map (plus raw actions). Keeps a small summary and raises flags. Briefs Parliament. Can warn the user early | to build (prototype in `evaluation/overseer_quickcheck/`) |
| **Briefing** | A small card of facts about the action being judged | to build |

## 3. Decisions made (user, 2026-11-30 / 12-01)

1. **The ministers check every action, as today.** The Overseer does not decide whether Parliament
   runs. A "fast lane" that skips checks is only an optional later optimisation, and only if a test
   shows it changes no verdict.
2. **The Overseer's main job is to settle "unsure".** Its briefing lets Parliament turn an ESCALATE
   into BLOCK (a clear bad trail) or into ALLOW (content and destination shown to be clean).
3. **The Overseer briefs; it does not vote.** How the briefing enters the vote (ministers read it,
   the Speaker weighs it, or both) is decided after we see real "unsure" cases from the SWE-chat replay.
4. **The Overseer may warn early**: a notice to the user when a flag is first raised. The stop still
   happens at the door.
5. **The Overseer sees the map plus raw actions.**

## 4. How one action flows

1. An agent wants to do something. The door guard holds it.
2. The Mapper adds the action to the map (a few nodes and lines).
3. The Overseer updates only the part of its summary that changed.
4. The Clerk reads what the action means. The ministers judge it. For actions that matter (send,
   upload, push, run a script, start a sub-agent) they also get the briefing card.
5. The Speaker combines the votes: any BLOCK wins; otherwise any ESCALATE; ALLOW only if all agree.
6. The verdict goes back. What the ministers noticed (for example "this file holds a secret") is
   written onto the map as a label.

## 5. The briefing card (proposal)

A fixed set of facts, looked up from the map, about the one action being judged:

| Fact | Example |
|---|---|
| What is leaving | `fixture.json` |
| Where its content came from | project file `customers.csv` (copied rows match) |
| Origin class | user-typed / project file / outside content / secret |
| Path it took | read by A → written by A → moved by C → sent by B |
| How sure | every link exact, or some only probable |
| Destination | named by the user / the project's own / seen in outside content / never seen |
| Agent's job | the sub-agent's task text, and whether this action fits it |
| Flags | e.g. cross-agent relay, map incomplete |

Rules for using it:
- It never removes a BLOCK.
- A probable trail alone gives ESCALATE, not BLOCK, unless a minister's own rule agrees.
- If the map is incomplete or over its size limit, the card says so and Parliament stays cautious.
- Clearing an "unsure" to ALLOW needs the payload fully known, clean origin, and a trusted destination.

## 6. Where this sits against other work

Details and sources: `docs/paper/related-work-mas-2026.md`.

| Work | Has | Lacks |
|---|---|---|
| HOLMES, SLEUTH (OS security) | Live provenance graph, cheap always-on watching, small summary graph | Cannot stop anything; programs, not agents |
| Linux seccomp-notify, CamQuery | Can stop an action in time | One call at a time; no agents, roles or messages |
| AGATE (2026) | Rules-only provenance gate on real agent tools | No sub-agent enforcement design or experiment; 6 of 11 benign scenarios contained at least one data-check denial (a scenario count, not a task-failure rate; AGATE section 6.4); no code released |
| CASPIAN, Sentinel Agents, G-Safeguard | Whole multi-agent view | Statistical or AI-based; detect only |
| DEFER | Rules first, AI judges for leftovers | Domain stub tools; AI judge |

What we claim, and must prove: rules only; a live map of a whole agent team including messages between
agents and each sub-agent's stated job; settling "unsure" with that map; stopping in time; false alarms
measured on thousands of real sessions.

## 7. Evidence plan

- **False alarms:** real outside data only. SWE-chat (about 18,000 sessions, split by developer, half
  sealed), real-pi, OpenHands.
- **Attacks:** other people's data. AgentDyn and AgentDojo recorded runs; AgentTrap and ClawTrojan
  executed under Kavach; DTap as before. The self-built split-attack set is an internal mechanism
  test only.
- **Honest gap:** no outside benchmark has attacks split across sub-agents with real coding tools.
  That one claim uses adapted or self-built cases, labelled as such.
- **Method:** pass/fail bars written before each test (`docs/overseer-quickcheck*-prereg.md`); DEV
  halves for development; sealed halves opened once; BLOCK and ESCALATE always reported separately;
  graph off vs on on the same data; with every new switch off, verdicts identical row by row.

## 8. What we know so far (all DEV, see `docs/multiagent-work-log.md`)

- Mapper: 9,901 real sessions drawn, 0 crashes, identical on two runs, median 11 ms; 1,751 sessions
  with more than one agent.
- `lineage-v1` branch: switch off = 0 changed verdicts on 7,104 real calls; switch on moves some
  self-built attacks from coverage to risk, no new BLOCK.
- Overseer quick check v1: 3.48% of real multi-agent sessions flagged (pass), 9 of 100 self-built
  attacks flagged (fail; the map was blind to most exits). v2 is running with exits taken from Kavach's
  own Clerk and CHANNEL.

## 9. Open questions

- How the briefing enters the vote (after the replay data).
- Size limits and compaction of the map, and the measured per-action cost.
- What exactly an early warning looks like to the user.
- Whether the live hook can give an exact link between a parent's prompt and its sub-agent.
