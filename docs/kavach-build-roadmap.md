# Kavach build roadmap: everything, start to finish (written 2026-12-01)

One list, in build order. Status words: DONE, PARTLY, RUNNING, WAITING (on a user decision), NOT BUILT.
Numbers quoted here are on practice data we have looked at before (FITTED); none is a final result.

## Stage 0. Foundations

| # | Item | Status | What is left |
|---|---|---|---|
| 0.1 | Rules traced to public sources; rule registry (136 active, 9 off by default, 71 retired) | DONE | none |
| 0.2 | Data and locked halves (SWE-chat, Hills, real-pi, attack sets) | DONE | Hills data has no licence: ask the authors |
| 0.3 | Licence fix: GPL command reader replaced (accepted by the user) | DONE | merge into the working branch; uninstall the old reader |

## Stage 1. DECIDE (the Parliament): check every single action

Modules, in the order an action passes through them:

| # | Module | Status | What is left |
|---|---|---|---|
| 1.1 | Door guard (hook that holds each action) | DONE | covers only agent tools that offer hooks |
| 1.2 | Clerk (tells the ministers what kind of action this is) | DONE as our own code | user wants it replaced by established work: research RUNNING |
| 1.3 | **Reader** (tells the ministers what is inside the file, not just its name) | NOT BUILT | the real fix for blocking honest work; start with the CI-workflow rule, on zizmor / actionlint |
| 1.4 | Four ministers (VAULT, EXECUTOR, CHANNEL, NAVIGATOR) | DONE | open work listed below |
| 1.5 | Decision table and Speaker (allow / block / unsure) | DONE | none |
| 1.6 | Optional small AI for "unsure" (can never change a block) | DONE, off on purpose | never tested with a real model (plumbing test only, MOCKED) |

The Clerk and the Reader are helpers that work for the ministers. The ministers still decide.

Open work inside the ministers (not separate modules):

| Minister | Open work |
|---|---|
| VAULT | fake keys give "unsure" (failed its marks twice, parked); bearer-token rule uses unsourced numbers (replace with gitleaks' own rule?); 16 hand-written twins to review |
| EXECUTOR | CI-workflow rule is the largest source of honest blocks (needs the Reader); 12 hand-written twins to review |
| CHANNEL | 3 hand-written twins to review |
| NAVIGATOR | 6 hand-written twins to review |
| several | 22 rules cannot be told from their harmless look-alike by name (need the Reader or a new observable fact) |

Twin tests (a harmless look-alike per rule) are DONE; they are the test method for the ministers, not a module.

## Stage 2. WATCH: see the whole team of agents

| # | Module | Status | What is left |
|---|---|---|---|
| 2.1 | Mapper draws recorded sessions (9,901 drawn, 0 crashes) | DONE | |
| 2.2 | Mapper clean-up: new reader, junk boxes removed | DONE, accepted | |
| 2.3 | Mapper sees where data leaves (exits) | DONE: strict count passed its marks (about 97% both ways, two independent checkers agreeing 99%) | ACCEPTED by the user (tag mapper-exits-accepted); two small known bugs for later |
| 2.4 | Mapper live (grows while agents work), with size limits | DONE: passed all its marks (same map live as offline on 9,901 sessions; verdicts unchanged) | ACCEPTED by the user (tag mapper-live-accepted); next: six map additions (marks in docs/mapper-additions-prereg.md) |
| 2.5 | Test: can a ready-made model read our maps? (three ways) | WAITING | marks drafted; needs the user's OK to run |
| 2.6 | Overseer (code follows links; a model reads a small piece; code checks it) | NOT BUILT | design depends on 2.5 |
| 2.7 | Briefing card (facts handed to the ministers) | STOPPED once by its marks | re-test after 1.3 and 2.6, with new marks |
| 2.8 | Early notice to the person (stops nothing) | NOT BUILT | |

## Stage 3. KNOW: where rules come from

| # | Module | Status | What is left |
|---|---|---|---|
| 3.1 | Official sources on disk | DONE | |
| 3.2 | Rule registry with a test that rejects made-up ids | DONE | |
| 3.3 | Knowledge graph (rules linked on MITRE's own graph; "almost a known attack") | PARTLY: version 1 built (information only, thin coverage) | make it fuller (research RUNNING); matching against live sessions later |

## Stage 4. Prove it

| # | Item | Status |
|---|---|---|
| 4.1 | One final run on the locked halves, never opened before | NOT DONE (only after stages 1 to 3) |
| 4.2 | Speed and cost of the whole system | PARTLY (the decide part: about 11 ms per action) |

## Stage 5. Write it up

| # | Item | Status |
|---|---|---|
| 5.1 | Team deck | DONE (30 slides); later slides not re-checked |
| 5.2 | Paper for COMPSAC 2027 (due 31 January 2027) | NOT STARTED on the new Kavach |
| 5.3 | Report and poster | NOT STARTED on the new Kavach |
| 5.4 | Minister names (possible renaming) | NOT DECIDED |

## Proposed order of work, one step at a time

1. Finish what is running: Mapper clean-up (2.2) and the Clerk research (1.2).
2. Close the open work inside the ministers (1.4) and the twin review.
3. Replace the Clerk with established work (1.2).
4. Build the Reader (1.3). Biggest effect on honest work being blocked.
5. Mapper: exits (2.3), then live and joined to the ministers (2.4).
6. Map-reading test (2.5), then Overseer (2.6), briefing card (2.7), early notice (2.8).
7. Knowledge graph (3.3), built with the Overseer.
8. Final run on the locked halves (4.1).
9. Paper, report, poster, final deck (5.x).

Working rule from here: one step at a time; marks written before each step; the step is finished and
checked before the next one starts; side questions are written down in this file instead of being
started straight away.

## Helpers: one per module (user decision, 2026-12-01)

At most one helper works on a module at a time, and each helper works only on its own module, in its
own folder and branch. Status is reported by module.

| Module | Helper | Folder / branch | Doing now |
|---|---|---|---|
| Mapper | Mapper helper | `Kavach-Revamp-mapper` / `mapper-live` | clean-up and exits DONE and accepted; now: making the map live (information only) |
| Overseer | Overseer helper | `Kavach-Revamp-overseer` / `overseer-maptest` | map-reading test on local models |
| Clerk | none running | — | research done; waiting for the user's choice of option |
| Reader | none running | — | not started |
| Ministers | Ministers helper | `Kavach-Revamp-ministers2` / `channel-destinations` | CHANNEL: measured first (links in messages 16% of its alarms on honest work; emails and number strings 36%); now researching what should count as a destination; no change yet |
| Knowledge graph | none running | `Kavach-Revamp-kg` / `kg-gaps` | version 1 and the gap view DONE |

## Which model each helper uses (user decision, 2026-12-02)

Fable is rationed: only helpers with the harder jobs use it; everything else runs on Opus.

| Kind of job | Model |
|---|---|
| Design decisions; tricky code changes inside `kavach/`; work where a subtle mistake is costly | Fable |
| Research, counting and measurement runs, scoring, labelling, report writing, status checks | Opus |

## Decisions on the context part (2026-12-02)

- The context part is one **context minister**, independent of the four ministers' rule firings. It matches patterns on the live session map. First patterns: four stated by MITRE ATT&CK analytics (AI data theft on the machine, AI data theft through a tool, tricked by planted text, download then run).
- Its power: advise first; raise ('unsure' or 'block') later, once honest sessions show it rarely fires by mistake; it never cancels another minister's block.
- The knowledge graph names and explains what it finds and shows the coverage gaps; an unordered lookup of fired rule ids was tried and did not work (trial result: negative).
- CHANNEL fix: full fix with memory (real connection, real recipient field, and remembered addresses written into files that are used later).
- Design documents first (docs/channel-fix-design.md, docs/context-minister-design.md); nothing is built before the user has seen them.

## Illustrations for the deck, report, poster and paper (user requirement, 2026-12-02)

Each deliverable shows the maps and graphs in two forms: a diagram, and a real picture made from real data by the real code.

| What | Diagram | Real picture | Publishable data to draw it from |
|---|---|---|---|
| Session map | how agents, files, hosts and commands connect | a real session's map from the Mapper | our own demo session; crispwisp (MIT); LinuxArena (CC BY 4.0) |
| A pattern found on the map | the steps of a MITRE pattern | the same pattern highlighted on a real map | as above (needs the context minister first) |
| Knowledge graph | rules, techniques, chains | a real slice of the built graph (for example one ATLAS case study with covered and uncovered steps) | MITRE ATT&CK, ATLAS, Attack Flow |
| Gap view | what is covered and what is not | the real coverage picture from the gap view | MITRE data and the rule registry |
| Rule registry to sources | done: docs/figures/registry-sources-graph.svg | (this one is already drawn from real data) | rule registry |
| Kavach beside OS security | done: docs/figures/kavach-vs-os-security.svg | (diagram only) | |

Not allowed as pictures: the user's own sessions, real people's SWE-chat session content, Hills data (no licence). A real picture is always produced by the code, never drawn by hand to look real. The script that draws each figure is kept next to it.

## Agreed build order for the context part (user, 2026-12-02)

1. Map additions (event order, send or fetch, blocked calls, nested sub-agents, workspace side, staged values). RUNNING.
2. CHANNEL fix (real connection, recipient role, memory). CHANNEL may read the live map, with a fallback to today's behaviour when the map is off or incomplete.
3. Context minister, one pattern at a time (first pattern STARTED early at the user's request, 2 Dec, marks in docs/context-minister-phase1-prereg.md): download then run; AI data theft on the machine; AI data theft through a tool; tricked by planted text last (research first; report-only unless a better way is found).
4. The other ministers read the live map too, one at a time after CHANNEL, each with its own marks and the same fallback (user, 2026-12-02). Before each: decide whether the check belongs in that minister or in the context minister, so nothing is built twice.
Planted-text pattern (user, 2026-12-02): do not try to spot instructions in text; follow where a risky action's address or value came from. Report-only first; at most "ask the person" later; never a block.

## Where the context minister sits (user, 2026-12-03)
Inside the Parliament, as the fifth minister. Four ministers judge the action; the context minister judges the session from the live map. WATCH = the Mapper and the live session map. The briefing card is out of the design (stopped 1 Dec before any build).
