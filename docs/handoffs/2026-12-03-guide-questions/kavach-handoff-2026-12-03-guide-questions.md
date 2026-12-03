# Handoff: guide's questions on reading data, and the AGATE comparison (3 December 2026)

For: the Claude already working in Kavach-Revamp.
From: a separate chat session the owner used on her phone, around the meeting with her guide ("sir").
Status: TALK AND RESEARCH ONLY. No code changed, nothing committed, nothing pushed. Every proposal
below is a proposal from that chat, not a decision by the owner.

## In simple words
1. Sir asked: "How do you know a file is confidential if you are not allowed to read it?" and said
   Kavach should not read data. His exact reason is not known. The owner should ask him which kind
   of reading he means (section 2).
2. Kavach does read data today, in three ways (section 2). "Kavach never reads" is not true and the
   meeting script itself says "A Reader looks inside the file".
3. The no-reading answer from the research is labels by origin: SLEUTH and HOLMES work on events and
   tags, not file contents (section 3).
4. AGATE (arXiv 2609.30830), the closest rules-only system, was read more fully than before. It does
   not match attack patterns. It checks each action against stored state. Its graph only records
   (section 4).
5. Two AGATE ideas could feed the context minister: a protected list declared by a person, and
   partial-content fingerprints (section 5). Proposal only.
6. Open questions for the owner are in section 7.

## 1. What this session did
- Cloned `james2005-star/Kavach-Revamp` (shallow, depth 1). `main` is at `8cf32a1` (30 Nov).
  Fetched all 47 branch heads. Checked out `multiagent-groundwork` at `f747f47`
  (3 Dec 10:49 IST, "figures: real session maps and knowledge-graph overview; meeting script
  updated; rebuilt video and PPT").
- Checked the owner's meeting pack zip (`Kavach-meeting-pack-2026-12-03`) against that branch.
  Byte-identical: `4-meeting-script/meeting-script.md` = `docs/guide-talk-script-2026-12-03.md`;
  `1-video/video-script-and-number-table.md` = `docs/video/kavach-explainer-script-FINAL.md`;
  `2-ppt/kavach-explainer-frames.pptx` = `docs/video/build/kavach-explainer-frames.pptx`.
- Read (not changed): `docs/context-minister-design.md`, `docs/context-minister-research.md`
  (first 70 lines), `docs/provenance-graph-design.md` (grep only), `PRIVACY.md`,
  `kavach/ministers/vault.py`, `kavach/ministers/prefilters.py` (grep), `kavach/disk_scripts.py`
  (docstring), `kavach/ministers/channel.py` (`observe`), `kavach/ministers/channel_taint.py`
  (docstring).
- NOT inspected: branches `context-minister-p1`, `context-minister-p2`, `reader-v1`, `clerk-acp`,
  `mapper-manual-fixes`, `channel-fix` (all had commits on 3 Dec). The owner was told the context
  minister is "design only, nothing built" on the strength of the design note's status line
  (2 Dec). If p1/p2 now hold code, that statement is out of date. Please correct her if so.

## 2. Sir's question, and what Kavach reads today
Sir's words as relayed: "how do you know a file is confidential if you aren't allowed to read the
file", "Kavach should never read anything", "how can you label without seeing data".

Three levels of reading, checked in code:

| Level | What | Where in code | Avoidable? |
|---|---|---|---|
| 1. The action | tool name and arguments (command, path, content to write) | every minister's `check(call)` | No. Any guard must read the action |
| 2. What passes through the hook | prompts, tool output, sub-agent reports, final answer | `VaultMinister.observe` (`prefilters.scan_vault_content`), `ChannelMinister.observe` | Yes, at a cost in false alarms |
| 3. Files Kavach opens by itself | scripts a command will run (Makefile, package.json, conftest.py) | `kavach/disk_scripts.py`; the Reader being built | Yes |

Also from `PRIVACY.md`: by default nothing leaves the machine and the log keeps fingerprints, not
content; the latest prompt is kept 8 hours; with `KAVACH_AI=live` redacted task text, commands and
masked token previews go to the model provider, and the notice says redaction "cannot promise to
catch every secret".

Guessed reasons for sir's position (guesses, not his words): the guard becomes a single point of
leak; privacy; the AI-evidence path sends content out; text Kavach reads could attack Kavach;
SLEUTH and HOLMES do not read contents; the script line "A Reader looks inside the file" prompted it.

Advice given to the owner: do not defend, ask sir which level (1, 2 or 3) he objects to.

## 3. "How can you label without seeing data": the answer given
Labels come from facts about the file, not its contents:
- location (existing VAULT path rules in `prefilters.py`: `.env`, `id_rsa`, `.ssh/`, `.aws/credentials`);
- inside or outside the workspace (`actionkind.side_of`, already the binding for
  `AuthorizedAIDataScope` in the design, P1);
- where the data came from (which tool or source), as SLEUTH's tag initialisation does;
- file permissions (suggested in chat; NOT checked whether Kavach can see them through the hook);
- what a person declares (AGATE, section 4).

Stated limits: a secret in an ordinary file is missed; a harmless file in `.ssh` is labelled;
pure label passing over-taints (the repo's `provenance-graph-design.md` §3.2 already handles this
with content overlap, which needs level-2 reading).

GitGuardian was raised by the owner. From its docs (web search, 3 Dec): it scans the text itself
with specific and generic detectors, filters candidates, and where possible checks a found
credential against the provider. So it is the read-everything approach, on content the user chose
to push. VAULT (gitleaks rules) is the same family. It answers "is there a key in this text", not
"did data cross agents".
Sources: docs.gitguardian.com/secrets-detection/secrets-detection-engine/quick_start ,
.../frequently_asked_questions , dev.to/gitguardian/why-detecting-generic-credentials-is-a-game-changer-5ena

## 4. AGATE (arXiv 2609.30830), read more fully
How it was read: the arXiv HTML page through the fetch tool, which returns a small model's extract
(one step removed), covering characters 0 to 100,000 of 104,751. Treat every line below as
"(fetch)", and re-open section 4.4 and Algorithm 1 before quoting. The repo's earlier notes had the
abstract only.

- Protected assets are declared by the operator, outside the conversation, and loaded into a pinned
  registry at session start. Text in a task, document or tool description cannot declare protection
  or grant authority.
- It registers observed content (file reads, tool results, web content, command output) as hashes
  of normalised 12-character windows, plus path records and exact-value summaries. Not whole files.
  Budgets: 4,000 paths, 8,000 values, 20,000 windows, evicted in insertion order.
- At an outgoing call it takes the transmission fields named by the tool's "channel contract" and
  matches them against stored paths and window hashes. A match is judged against source-to-
  destination policy.
- Decision order (the position of the repeat check is the extract's reading): boundary
  classification (workspace, network, protected path, memory; internal work gets only the quota
  check); explicit tool denial; check A authorisation (grant bound to exact request digest and
  session, default 30 minutes and three uses); check B origin and transfer; check C primitive
  shapes (six hard-deny shapes; a separate 23-pattern library only annotates); repeated effect key
  needs approval; quota; allow.
- It does NOT match attack patterns or kill-chain sequences. It carries state from earlier
  operations and judges each request when it reaches a monitored boundary.
- The provenance graph is built asynchronously and used for recording and forensics, not for the
  decision ("the graph store is not the dispatch queue").
- Results: no attack block rate is reported. Benign file tasks: 6 of 11 scenarios contain denials,
  8 events: 5 from legitimate reuse of file content, 1 a correct match of a configured rule, 2
  basename false matches on reads. The 6 of 11 is scenario incidence, not a task-failure rate.
- Limits it states: parameter rewriting after a denial avoided the content match; translation and
  other transformations evade matching; decoding of base64/hex/percent forms is in the design but
  not in the evaluated outcomes; uninstrumented paths; some hosts were flag-only.
- Multi-agent: delegation is in the data model (delegated inputs registered as sources, graph
  records delegations), but no dedicated multi-agent enforcement design or evaluation was found.

Correction for existing notes: `docs/kavach-3d-architecture.md` §6 and
`docs/rule-knowledge-graph-research.md` say AGATE "denied 6 of 11 benign tasks". The paper's
figure is 6 of 11 scenarios containing at least one denial, which is weaker. Please check and fix
the wording, and the meeting script if it repeats it.

## 5. Proposal made in chat (NOT decided, NOT in the repo)
Keep the context minister as designed (decides from the live map, MITRE patterns, shared link).
Add two inputs taken from AGATE:

```
 agent action ──> four ministers ─────────────────────────> Speaker ─> allow / block / ask
        │                                                      ▲
        ▼                                                      │
  live session map <── protected list (a person declares)      │
        │                                                      │
        ▼                                                      │
  context minister <── fingerprints (same-data link) ──────────┘
```

1. Protected list declared by a person, present at session start, from a place the agent cannot
   write. It would bind `ProtectedDataScope` (AN2078) and answer design question 2 without reading.
   Same conditions as the allowed-sites recommendation in question 8.
2. Partial-content fingerprints (AGATE: hashes of 12-character windows) as one sourced option for
   the open item in the design, section 9 ("a partial-content fingerprint is needed; which method
   is open"). This is level-2 reading. If sir rules out reading, drop it: P1 (same lineage) still
   works, P2 works only inside one call or for whole-file copies, as the design already says.

One-line contrast offered for the paper, to be checked: "AGATE checks data at the exit and uses its
graph only for records; Kavach decides from the graph." The two fail differently: fingerprints
break when data is re-typed; the lineage link does not.

Also suggested: measure a labels-only arm against a labels-plus-fingerprints arm on practice data,
so the cost of "no reading" is a number. Needs a prereg first.

## 6. "How do we define leaves": the answer given
- Leaves the project: path outside the host-reported working directory (`actionkind.side_of`).
- Leaves the machine: a host edge on the map. `sent` for curl/wget/httpie with data flags or a
  sending method, ssh logins, scp/rsync targets, `git push`; everything else is `fetched` =
  "contacted", direction unknown (from the design note, P1 needs table).
- Allowed destination: hosts the user named in a prompt; otherwise unbound.
- Number quoted to the owner from the meeting script: 193 of 198 checked cases (97.5%), practice data.
- Gaps named: direction unknown; sends hidden in scripts or in tools with no recipient field; data
  carried in a "download" request (for example in the URL); misuse of an allowed host.

## 7. Open questions for the owner (and sir)
1. Which level of reading does sir object to: 1, 2 or 3 (section 2)?
2. If level 2 is out: is the owner content with labels only, and the false-alarm cost measured?
3. Does the Reader (level 3) continue? The script says most honest blocks come from name-only rules.
4. Accept a person-declared protected list as the binding for `ProtectedDataScope`?
5. Is the AI-evidence path (`KAVACH_AI=live`) part of what sir objects to?

## 8. Things said in chat from general knowledge, not re-checked here
- SLEUTH tags by source and location; HOLMES rules on events; both without file contents (agrees
  with `docs/context-minister-research.md` Q1, which read both PDFs).
- Denning 1976, CaMeL, FIDES as the information-flow line (also cited in `channel_taint.py`).
- That file permissions could serve as a label source.

## 9. Files made in this session (not in the repo)
Two PNG diagrams sent to the owner: `1-agate.png` (AGATE's gate) and `2-kavach.png` (section 5's
picture). Not added to the PPT. The owner was asked whether she wants a slide; no answer yet.

## 10. Added after the first handoff (same chat, 14:08 to 15:01 IST)

### 10.1 Five slide images made (in `slides/` of this zip; NOT in the repo or the PPT)
| File | Says | Basis |
|---|---|---|
| `1-agate-fingerprints.png` | AGATE: read text is cut into 12-character windows, each hashed, hashes kept; outgoing fields get the same treatment and are matched | arXiv 2609.30830 through the fetch tool (re-check) |
| `2-kavach-today.png` | Kavach today: whole-content hash of a full Read and of a Write; links `same-content` and `flow-via-file`; no partial link; call arguments not hashed | `docs/context-minister-design.md`, P2 needs table. Not from code run in this session (`read_hash` is not in `kavach/` on `multiagent-groundwork`; the note says branch `mapper-live`) |
| `3-kavach-planned.png` | Planned: exact copy, partial copy (sha256 of each line of 16+ characters, shares at least k = 2), value copy (2 or more emails, IBANs, phones, URLs); exposure alone never labels | `docs/provenance-graph-design.md` §3.2, status "design only, nothing built" (30 Nov) |
| `4-sleuth-tags.png` | SLEUTH: no fingerprints; tags set by origin, passed on by reads and writes; rules on tags | `docs/context-minister-research.md` Q1 |
| `5-holmes-paths.png` | HOLMES: no fingerprints; steps count only if connected (prerequisites, path factor); score against a threshold | same |

Point made to the owner: SLEUTH and HOLMES do not fingerprint. Only AGATE and Kavach do.
Fingerprinting needs a brief look at content; tags and paths do not.

### 10.2 "What is tracked, if not patterns" (answer given)
SLEUTH tracks labels. HOLMES tracks connections (and does match patterns). AGATE tracks pieces of
content and approvals. Combined list offered for Kavach: (1) who did what; (2) who started whom;
(3) where each file came from; (4) what a person declared protected; (5) where labelled data went;
(6) whether content really overlaps (the only item needing content); (7) where data leaves.
One question at the exit: "is labelled data about to leave, and can it be traced to a protected
source?" Patterns still add other attack types (download then run, planted text) and a name.
Summary line used: "tracking is the map, patterns are what you look for on the map."

### 10.3 "How does each decide what is confidential" (answer given)
| Way | Who | Reads content |
|---|---|---|
| Fixed list of locations | SLEUTH (tag initialisation), HOLMES (lists inside its rules), Kavach VAULT path rules | No |
| Where the data came from | SLEUTH, Kavach CHANNEL source tools | No |
| A person declares | AGATE | No |
| Shape of the text | GitGuardian, Kavach VAULT content scan | Yes |
Kavach also uses inside or outside the workspace. The HOLMES line ("its rules name which files and
commands are sensitive") was from general knowledge, NOT from the repo notes. Please check it.

### 10.4 "After the context minister warns, what happens" (answer given, from design §4)
Phase 1: runs after the Speaker, changes nothing, ministers not told; finding goes to the person
and to the proposed `context_findings` field. Phase 2: fifth result for the Speaker, raise only,
'unsure' first and only for exact full matches, 'block' needs a separate owner decision; needs the
map told before the ministers run. Conditions quoted: X1 zero changed verdicts, X2 5% or fewer
honest sessions, X3 +20 points or more.

### 10.5 What is in the zip
`handoff/` this file. `diagrams/` the two architecture pictures. `slides/` the five slides.
`READ-ME-FIRST.txt` a short index.
