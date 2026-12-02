# Kavach explainer video: script and storyboard (DRAFT for approval)

Status: draft, 2 December 2026. Nothing is recorded until the user approves this text.
Target length: about 4 minutes 30 seconds (about 640 spoken words at a calm research-talk pace).
Voice: one clear, neutral, professional English voice (ElevenLabs). Format: 1920 x 1080, one clean
diagram per scene, same colours and type throughout, no stock footage.

Rules followed in this script: every number comes from a result file and is named with its data;
everything measured so far is on practice data, and the video says so; each part is shown as built,
partly built or planned; nothing is called "first" or "novel" beyond what the related-work check
supports. Scene 10 will be finalised after that check is verified.

---

## Scene 1. Title (about 10 s)
**On screen:** "Kavach: a security system for teams of AI coding agents". PES University, Department
of Computer Science and Engineering. Team: Ishani Chakraborty, Parv Parmar, Janya Mahesh, Pranitha
Goduguluri. Guide: Prof. Rajesh Banginwar.
**Narration:** Kavach is a security system for teams of AI coding agents. This video explains what it
is, how it is built, and what we have measured so far.

## Scene 2. The problem (about 30 s)
**Diagram:** a developer's machine; a main agent handing work to three sub-agents; each sub-agent's
single step shown in green ("reads a file", "copies it", "sends a folder"); then the same three steps
joined by one red line from a private file to an outside host.
**Narration:** AI coding agents run commands, edit files and reach the internet with the developer's
own permissions. They now work in teams: a main agent hands tasks to sub-agents. That makes a new kind
of attack possible. One agent reads private data, another copies it, a third sends it out. Each step
looks normal on its own. Only the chain is harmful. Published work shows the gap: in the MiniLab
study, a monitor that read each agent separately flagged three point four percent of successful
distributed attacks, against eighty-two point four percent when one agent did the same task alone.

## Scene 3. The idea (about 30 s)
**Diagram:** two columns from operating-system security. Left, "Stop it in time": a kernel hook pauses
one call (Linux seccomp user-notify). Right, "See the whole picture": an audit log becomes a provenance
graph (SLEUTH, HOLMES). Under each, its limit: "sees one call at a time" and "reports after the fact".
A third column fades in: "Kavach: both, for a team of agents".
**Narration:** Operating systems have faced this before. Kernel hooks can stop a single call in time,
but they see one call at a time. Provenance-graph systems such as SLEUTH and HOLMES see the whole
machine, but they report after the fact. Kavach brings both ideas to agent teams, in three parts:
decide, watch, and know.

## Scene 4. Architecture at a glance (about 25 s)
**Diagram:** the three-column architecture. DECIDE (door guard, Clerk, four ministers, Speaker), WATCH
(Mapper, live session map, context minister), KNOW (public sources, rule registry, knowledge graph).
Each box carries a small tag: built, partly built, or planned. Arrows: every action goes to DECIDE and
to WATCH; KNOW feeds rules to DECIDE.
**Narration:** Decide checks every single action before it runs. Watch records what every agent does
on one live map of the session. Know holds where the rules come from. We will go through each part,
and say plainly what is built and what is still planned.

## Scene 5. DECIDE: one action's path (about 45 s)
**Diagram:** left to right: agent action, door guard (hook), Clerk, four ministers (VAULT: secrets,
EXECUTOR: commands, CHANNEL: data leaving, NAVIGATOR: fit to the task), decision table, Speaker, and
three outcomes: allow, block, ask the person. A caption: "rules only; no AI model decides".
**Narration:** An agent wants to act. The door guard, a hook the agent tool itself provides, holds the
action before it runs. The Clerk puts it into one standard form, because every agent tool names its
actions differently. Four ministers then judge it, each for one kind of harm: secrets, dangerous
commands, data leaving the machine, and fit to the task. A decision table and a Speaker combine their
votes into one answer: allow, block, or ask the person. No AI model makes this decision. The same
action always gets the same answer, and the answer names the rule that gave it. This part is built.

## Scene 6. KNOW: where the rules come from (about 35 s)
**Diagram:** the rule-registry figure: ministers on the left, public sources on the right (MITRE
ATT&CK, MITRE ATLAS, CWE, Sigma, gitleaks, Atomic Red Team, official tool documentation), lines
between them. Then a small inset: one rule with its "twin", the nearest harmless look-alike.
**Narration:** Every rule in Kavach cites a public security source: MITRE ATT&CK and ATLAS, the CWE
weakness list, Sigma detection rules, and the gitleaks secret formats. The registry holds one hundred
and thirty-six active rules, and a test rejects any rule whose source does not exist. Each rule is also
tested against a twin: the nearest harmless action that looks like the dangerous one and must not be
blocked. A knowledge graph, built only from MITRE's published data, links the rules to attack
techniques and to one hundred and twenty-six real attack chains.

## Scene 7. WATCH: the session map (about 45 s)
**Diagram:** a session map growing step by step: agents and who started whom, files, programs,
outside hosts; edges labelled read, wrote, ran, sent, fetched. Then one MITRE pattern drawn as three
steps joined by a shared link, with the label "context minister: planned".
**Narration:** The Mapper draws every action of every agent onto one map: which agent started which,
what each one read, wrote and ran, and where data left the machine. It builds this map live, as the
session runs. On nine thousand nine hundred and one real recorded sessions, the live map was identical
to the map drawn afterwards, with no change to any of Kavach's verdicts. On top of the map sits the
context minister. It will match attack patterns that MITRE itself describes, such as data read by an
AI agent and then sent out, across several agents. It will advise first, and it can never cancel
another minister's block. The context minister is designed and is being built; it is not measured yet.

## Scene 8. The data (about 30 s)
**Diagram:** four cards. "Real developer sessions: SWE-chat" (practice half used; the other half
locked). "Split attacks written by other researchers: Hills et al." (practice half used; no licence on
the data, research use only). "Attack sets: harmful single actions and multi-step compromised runs".
"Public security data: MITRE ATT&CK 20.1, ATLAS, CWE, Sigma".
**Narration:** We test on data we did not write. Honest behaviour comes from SWE-chat, a public set of
real coding-agent sessions. Split attacks come from Hills and colleagues, where an attack is spread
over several agent sessions on one code repository. Each set is divided in two. We work only on the
practice half. The other half stays locked for one final run, so the final numbers are not fitted to
data we have already seen.

## Scene 9. What we have measured so far (about 40 s)
**Diagram:** three plain panels with large numbers, each captioned "practice data".
Panel 1: 93.1% allowed, 1.34% blocked, 5.58% ask the person; about 11 ms per action.
Panel 2: a bar pair, "runs with at least one block": honest 67.4%, attack 45.6%.
Panel 3: the map: "where data leaves": right 97.5% of the time; finds 96.6% of real exits.
**Narration:** On about one point one million real developer actions, Kavach allowed ninety-three
point one percent, blocked one point three four percent, and asked the person on five point five
eight percent, at about eleven milliseconds per action. On the split attacks, checking one action at a
time is not enough: honest runs were blocked more often than attack runs, sixty-seven point four
percent against forty-five point six. That result is why the map matters. The map reads where data
really leaves the machine correctly about ninety-seven percent of the time, checked on four hundred
real cases by two independent automated labellers. All of these numbers are on practice data.

## Scene 10. Related work, and what Kavach adds (about 30 s)  [TO BE FINALISED after verification]
**Diagram:** a small table: Kavach beside the closest published systems (names to be confirmed), with
columns: stops before the action, sees the whole team, rules traced to public sources, measured on
real sessions.
**Narration (provisional):** Kavach builds on a fast-moving field. Inline, rule-based guards for
agents now exist, and recent systems also track information flow across agents. What Kavach adds is
measurement and traceability: a multi-agent session map validated on thousands of real sessions,
rules that each cite a public source and are tested against a harmless twin, and honest results,
including the negative ones.

## Scene 11. Status and next steps (about 20 s)
**Diagram:** a status strip: DECIDE built; session map built and live; knowledge graph first version
built; context minister in progress; final locked run not done.
**Narration:** Today the deciding part is built and measured, the session map is built and runs live,
and the first version of the knowledge graph exists. Next come the context minister, a fix to how the
data-leaving minister reads destinations, and one final run on the locked halves. Thank you.

---

## Sources for every number in the script
| Number | Where it is recorded |
|---|---|
| 3.4% and 82.4% (MiniLab) | docs/paper/related-work-mas-2026.md; checked in the paper's abstract |
| 136 active rules | rule registry on branch step1-twins; docs/multiagent-work-log.md |
| 126 attack chains | knowledge graph v1 (85 ATLAS case studies + 41 Attack Flow flows), branch kg-v1 |
| 9,901 sessions, live map identical | mapper-live report; checked in the run files |
| 93.1% / 1.34% / 5.58%; about 11 ms | SWE-chat practice-half replay on the reworked ministers (work log) |
| 67.4% and 45.6% | Hills practice half, first look (work log) |
| 97.5% and 96.6%; 400 cases; two automated labellers | Mapper strict exits (scored by us) |

## Open points for the user
1. Scene 10 depends on the related-work check now being verified.
2. Names and roll numbers on the title card: as in the team deck. Confirm.
3. Voice: one calm, clear, professional English voice. A male or female voice, and an Indian,
   British or American accent, is the user's preference.
4. The video states plainly which parts are planned. Confirm this is wanted for the audience.

---

## User requirements added 2 and 3 December 2026 (the video is made only AFTER the final locked run)

1. The video is the last job. It is made after the final run on the locked data is done, so it shows final numbers.
2. Architecture: open with ONE big, solid whole-design diagram (three columns: WATCH, DECIDE, KNOW; every module; built / being built / planned), in the style of the "full design" slide of 1 December. Sample: docs/video/samples/frame-full-design.png. It must show that the map is drawn LIVE and that the ministers read the live map.
3. Then animate from the big diagram into each part: the frame moves in on DECIDE, then WATCH, then KNOW, one frame each, so the viewer always knows where they are in the whole.
4. Not in the design any more: the briefing card and the name "Overseer". The briefing card was stopped by its test. In its place the ministers read the live map themselves (CHANNEL first), and the context minister matches attack patterns on the map.
5. Explanation frames in the style of the "four cards plus two plain lines" slide: one short card per module, then one or two plain sentences.
6. Every kind of test we ran is explained: what was tested, why, on which data, and what it showed. Source for this: docs/results-restated.md (figures with error ranges, no pass or fail verdicts).
7. The three first sample frames (problem, DECIDE path, numbers) are style previews only; the DECIDE-only frame must not be used as "the architecture".
8. (3 Dec) The whole-design frame must be NEAT: each part is one box (Parliament is one box). The detail comes in the next frame, which zooms into that box. Samples: docs/video/samples/frame-neat-whole.png, then frame-neat-parliament.png. The dense frame-full-design.png is kept only as a reference for content.
9. (3 Dec) Neat style approved. The frames must CONNECT: when the video moves from the whole design into one part, the viewer sees the same box grow into the next frame; the same colours and box names are kept; a small "WATCH / DECIDE / KNOW" marker shows where we are; and each zoom frame shows what comes in from the other two parts.
