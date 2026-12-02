# Explaining the new Kavach to Prof. Banginwar: speaking script (3 December 2026)

About 6 to 7 minutes of speaking, then questions. Every number here is copied from a result file
(see the table at the end). All numbers are on practice data. Nothing here is a final result.

Show while speaking: `docs/video/samples/frame-neat-whole.png`, then
`docs/video/samples/frame-neat-parliament.png`.

---

## 1. One line (15 seconds)

"Sir, Kavach used to be a guard that checks one action of one AI agent. It is now a security system
for a whole team of AI coding agents. I want to show you what changed, what is built, what we have
measured, and what did not work."

## 2. Why it had to change (45 seconds)

"Coding agents now work in teams. A main agent hands tasks to sub-agents. This allows a new kind of
attack: one agent reads a private file, another copies it, a third sends it out. Each step looks
normal. Only the chain is harmful.

A published study, MiniLab, measured this gap. A monitor that read each agent separately flagged
3.4 percent of successful split attacks. When one agent did the same task alone, it flagged
82.4 percent.

We saw the same weakness in our own Kavach. On split attacks written by other researchers, Kavach
blocked honest runs more often than attack runs: 67.4 percent against 45.6 percent. So checking one
action at a time is not enough."

## 3. The idea (30 seconds)

"Operating systems solved a similar problem in two ways. Kernel hooks stop one call in time, but see
only that call. Provenance graph systems, like SLEUTH and HOLMES, see the whole machine, but report
afterwards. Kavach brings both to agent teams. We did not invent these ideas. We applied them."

## 4. The design, in three parts (90 seconds). Show the whole-design picture.

"Kavach has three parts.

**Decide.** Every action is held before it runs, by a hook that the agent tool itself provides. A
Clerk says what kind of action it is. A Reader looks inside the file, not just at its name. Then the
Parliament judges it. It has five ministers. Four judge the single action: VAULT for secrets,
EXECUTOR for dangerous commands, CHANNEL for data leaving, NAVIGATOR for fit to the task. The fifth,
the context minister, judges the whole session. A decision table and a Speaker give one answer:
allow, block, or ask the person. No AI model makes this decision. It is rules only, and every answer
names the rule that gave it.

**Watch.** A Mapper draws every action of every agent onto one live map: which agent started which,
what each one read, wrote and ran, and where data left the machine. The ministers read this map.

**Know.** Every rule cites a public security source: MITRE ATT&CK and ATLAS, CWE, Sigma, gitleaks.
There are 136 active rules. A knowledge graph, built only from MITRE's published data, links the
rules to known attack chains."

## 5. What is built and what is not (45 seconds)

"Built and measured: the door guard, the Clerk, the four ministers, the decision table, the Mapper,
and the live map.

Being built now: the Reader, the context minister, the ministers reading the live map, and a fix to
how CHANNEL reads destinations.

Not done: one joined version of everything, and the final run on data we have never opened."

## 6. What we measured (60 seconds)

"On about 1.1 million real developer actions, Kavach allowed 93.1 percent, blocked 1.34 percent, and
asked the person on 5.58 percent.

The live map was identical to the map drawn afterwards on all 9,901 real recorded sessions, and it
did not change any verdict.

The map reads where data really leaves correctly on 193 of 198 checked cases, 97.5 percent, with a
range of 94 to 99 percent. I must be honest about this one: the checking was done by two AI
labellers, not by people. Our team will hand-label a sample to confirm it.

The knowledge graph shows how little of the known attack chains our rules cover: 138 of 1,638 chain
steps. That is a weakness, and we will report it as it is."

## 7. What did not work (45 seconds)

"Three things did not work, and we stopped each one before building on it.

One. A briefing card of facts for the ministers. Its best case barely moved the numbers, because
most honest blocks come from rules that look only at a file's name. So we are building the Reader.

Two. Asking an AI model to read the whole map. The models were not reliable on large maps. So the
ministers, which are code, read the map by small lookups.

Three. Matching fired rules against attack chains without order. Honest runs matched more often
than attack runs. So the context minister matches ordered patterns that MITRE itself states."

## 8. The audit (60 seconds). This is the part I most want your view on.

"Sir, I also audited everything we had written ourselves, because nothing in Kavach should be made
up.

We found that our pass and fail lines, like 95 percent, had no published source. No source gives
such numbers. So we removed them. We now report each result with its error range and say plainly
what it shows.

We found that the Mapper's reading rules were written from how programs behave, not from their
manuals. We checked 598 rules against the official manuals. 290 are supported, 163 partly, 91 have
no source, and 34 go against the manual. Those 34 are being fixed to match the manuals. The 91 are
being sourced or removed.

Each rule that stays will cite its manual, the same way each minister rule cites MITRE or CWE."

## 9. What is next, and the paper (30 seconds)

"Next: finish the context minister on the two data-theft patterns MITRE states, join everything into
one version, and do one final run on the locked data.

The paper is for IEEE COMPSAC 2027, due 31 January. We will not claim to be the first guard. We will
present a measured study on real sessions: a multi-agent session map checked on thousands of real
sessions, rules traced to public sources, and honest results including the negative ones."

## 10. Three things to ask sir

1. "We report results with error ranges and no pass lines. Is that acceptable for the report and
   the paper?"
2. "The split-attack data from Hills and colleagues has no licence. May we write to the authors, and
   would you prefer the email to go from you?"
3. "Our team will hand-label a sample to check the AI labellers. Is that enough human checking for
   the paper?"

---

## Likely questions, with short honest answers

- **"Does it catch the split attacks now?"** Not yet shown. The first pattern we built (download,
  then run) is not what the attack data contains, and it found no attack there. The two data-theft
  patterns are being built now. We will know after they are measured.
- **"Why no AI model?"** So the same action always gets the same answer, and every block can be
  traced to a published source. An AI judge can also be talked into things by the same text an
  attacker plants.
- **"What is new here?"** The session map across agents, checked on real sessions; rules that each
  cite a source and are tested against a harmless look-alike; and the measured results. Guards that
  check one action already exist, and we say so.
- **"How much honest work gets blocked?"** 1.34 percent of actions. But 19.7 percent of real
  sessions have at least one block. That is too high, and the Reader is the fix we are testing.
- **"Are these final numbers?"** No. All are on practice data. Half of each data set is locked and
  has never been opened. The final numbers come from one run on those halves.

---

## Where each number comes from

| Number | Record |
|---|---|
| 3.4% and 82.4% (MiniLab, arXiv 2610.24052) | docs/paper/related-work-mas-2026.md |
| 67.4% and 45.6% (Hills practice half) | docs/multiagent-work-log.md, briefing entry of 1 Dec; docs/results-restated.md |
| 1,135,618 actions; 93.08% allow, 1.34% block, 5.58% ask; 19.7% of sessions with a block | docs/multiagent-work-log.md, "SWE-chat DEV-half replay" |
| 9,901 of 9,901 sessions, live map equal to offline | docs/results-restated.md, Mapper live |
| 193 of 198 = 97.47% (94.23 to 98.92) | docs/results-restated.md, exits strict; range recomputed by us |
| 136 active rules | rule registry; docs/kavach-build-roadmap.md |
| 138 of 1,638 chain steps | knowledge graph v2, branch kg-v2 (checked in the data file) |
| 598 reading rules checked: 290 / 163 / 91 / 34 | docs/multiagent-work-log.md, audit D (helpers' counts, not re-checked row by row) |
| Context minister pattern 1: 0 attack matches | branch context-minister-p1, draft report (helper's, not yet checked by us) |
