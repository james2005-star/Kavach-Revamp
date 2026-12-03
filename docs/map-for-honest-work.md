# Using the session map to recognise honest work (research and diagnostic)

Date: 2026-12-03. Research and diagnostic only. No Kavach behaviour changed, nothing committed.
Private data read only; only counts are written here. "NOT VERIFIED" = source not opened by me.
Earlier research is cited, not repeated: `value-origin-and-unused-facts.md` (VO), `value-origin-counts.md`
(VOC), `context-minister-make-it-work-research.md` (CMW), `agate-for-context-minister-research.md` (AG),
`graph-reading-models-research.md` (GRM), `rule-knowledge-graph-research.md` (RKG),
`context-minister-research.md` (CMR).

Status: DONE (2026-12-03).

## 0. Short answer

1. Published systems that stay quiet on benign work do it with a second fact, not with order alone:
   where the data or code came from (SLEUTH, MORSE, HOLMES, Tether, CaMeL), or whether the user named
   the target (CaMeL, auto mode). Frequency-based clearing (NoDoze, Winnower) needs history or a cluster:
   training by another name.
2. On MonitoringBench practice (re-replay with the map on, same BLOCKs as v2), the fact that best tells
   honest blocks from attack calls naming the stated target is **"every host it contacts is named in the
   task"**: 15.7% of 1,428 honest BLOCKs, 1.8% of 385 target calls. Within CHANNEL read-then-send: 221 of
   980 honest, 7 of 344 target.
3. **"No protected file read earlier"** (Tether's context taint with its published labels) holds for 100%
   of honest blocks but also 96.4% of target calls. It does not separate here.
4. **"Contacted earlier without a block"** cannot help today: CHANNEL blocks the first contact (0.7%).
5. **Map gap:** BashArena's `text_editor` is not drawn by the live map. 32.2% of honest BLOCKs are calls
   the map drew nothing for.
6. The map lacks the user's request. Facts C (named in task) need the task text, which CHANNEL holds and
   the map does not.
7. Wide survey (§3): all learned provenance detectors need benign training on the watched system; no
   pre-trained model fits an agent map. The 126 kg-v2 chains are technique steps with no file, program
   or host nodes, so they cannot be Poirot query graphs without a translation we would have to invent.

## 1. Published methods that use provenance or context to clear benign activity

Map words used below. Kavach's live map (`kavach/lineage/live.py`, branch `mb-replay`) has nodes
agent, file, command (program), host, and edges ran, read, wrote, edited, executed (a file was run),
fetched, sent, searched, spawned, staged / uses-staged / staged-in, and, from whole-session passes,
flow-via-file, same-content, named-in-prompt (a parent agent's prompt to a child). It draws nothing for a
user prompt (VO §2). BashArena's `text_editor` tool is not drawn at all (found in this run, §2.1).

### 1.1 Rules-based systems with published values

**SLEUTH** (Hossain et al., USENIX Security 2017; full text, local `kavach-data/papers/sleuth.txt`; CMW A1).
- Benign facts used: where code and data came from. Files present at start are benign
  (`init(o): o.type == FILE → o.ttag = BENIGN AUTH`). Remote IPs other than `10.0`/`127` are unknown.
- Clearing rule: a leak alarm needs "a sensitive c-tag and a code t-tag of unknown" (§3.2). A read of a
  secret followed by a send is NOT an alarm when the sender's code is benign.
- One named benign exception: dpkg run by apt "is not downgraded even when reading from files with
  untrusted labels". Result: "no alarms were generated" on 4 benign servers.
- Training: none. Code: none seen.
- On Kavach's map: files read and written, programs run, hosts: yes. Code origin of a program: partly
  (an `executed` file that the session `wrote`; a fetched file). Tag flow inside programs: no.

**HOLMES** (Milajerdi et al., IEEE S&P 2019; full text local; CMW A2, CMR).
- Benign facts used: an alarm stage needs a prerequisite "Initial Compromise" = `Untrusted Read(S, P)`
  with `S.ip ∉ {Trusted IP Addresses}` within `path thres = 3`. No untrusted input, no chain.
- Noise reduction is LEARNED: "our system learns prerequisites that fired frequently when the system is
  run in a benign context" (§IV-E). Amount: not stated as a number in what was read. Threshold τ chosen on
  test data ([338.25, 608.26]).
- On the map: untrusted read = a `fetched` edge; path factor = agent tree. Trusted IP set: not published.

**MORSE** (Hossain, Sheikhi, Sekar, IEEE S&P 2020; full text; CMW A3).
- Benign facts used: integrity tag ≥ 0.5 is benign; DataLeak needs `s.itag < 0.5` (suspicious writer).
- Published values: quiescent tags 0.75 / 0.45, attenuation 0.2, decay half-life 0.25 s (syscall scale,
  not agent scale). Result: "an 11.4x reduction in alarms without experiencing false negatives".
- Training: none, but values were picked on DARPA data. Fit: attenuation needs many hops; our map has few.

**RapSheet** (Hassan et al., IEEE S&P 2020; full text read earlier, CMR; not re-opened).
- Benign facts used: alerts are kept only when they chain along causal paths from one initial process
  in ATT&CK kill-chain order ("tactical provenance graphs"). Single, unchained alerts score low.
- Values: per-alert score from CAPEC "Likelihood of Attack" × "Typical Severity"; graph score over the
  longest kill-chain-ordered subsequence. Threshold set after seeing results (keeps 100% of true graphs,
  removes 97.8% of false ones, 2.2% FPR on 58,096 alerts).
- Training: none; threshold tuned. Code: none seen.
- On the map: causal paths (agent tree, ran, wrote → executed) yes; ATT&CK tactic per BLOCK: the rule
  registry has technique ids per rule.

**Winnower** (Hassan, Lemay, Aguse, Bates, Moyer, NDSS 2018; full PDF opened this run).
- Benign facts used: the same activity on many nodes of a cluster. "As the attack occurred on a single
  node, its confidence level is low, and thus represents anomalous activity" (§III). Benign = shared by
  the consensus of identical containers.
- Values: thresholds τFile and τSock (collapse equivalent files / remote addresses) "set ... to 400";
  epoch 50 s (§VI). Storage cut "by as much as 98%".
- Training: grammar induction (DFA learning) over the cluster's own graphs; no labelled data, but it
  needs many identical workers. Code: none seen.
- Fit: Kavach sees one session at a time; there is no cluster of identical sessions. Not a fit.

**NoDoze** (Hassan et al., NDSS 2019; full PDF opened this run).
- Benign facts used: how common each `source → destination` event is in the site's history. "Transition
  probability for a given event tells us the frequency with which a particular source flows to a
  particular destination" (§IV). Scores spread along the alert's dependency paths.
- Needs history: yes. "The Event Frequency Database in our experiments was populated using 10 days of
  OS-level system events" (§VIII), from 191 hosts. It calls itself an "unsupervised algorithm with no
  training phase", but the decision threshold τd needs labels: "calculating τd require training dataset
  with true attacks and false alarms" (§V).
- Result: "When the threshold is set to detect 100% of true positives, NODOZE has a 16% FPR", i.e. "more
  than 84%" fewer false alerts (364 alerts, 50 true).
- Fit: Kavach would need its own history of honest sessions. That is training data by another name.
  Our own corpus must not set rules (owner's rule). Not usable as is.

**Poirot** (Milajerdi et al., CCS 2019; ar5iv text opened this run, first 100,000 characters).
- Not a benign-recogniser: it aligns a hand-made attack query graph to the provenance graph.
- Score: influence score `1/Cmin` per query flow, Cmin = "the minimum number of distinct, independent
  compromises an attacker has to conduct" (§4.1.1); alignment score = average over query flows (§4.1.2).
- Threshold: "we set the value of Cthr to 3" → τ = 1/3 (§5); the F-score is highest for thresholds in
  "[0.17, 0.54]" (§5.3). Benign scores "at most equal to 0.16".
- Query graphs: from CTI reports, "manual refinement is an important component" (§3.2); nodes are
  processes, sockets, files, registry entries; about 10 to 40 nodes.

**OmegaLog** (Hassan et al., NDSS 2020; search result only, NOT VERIFIED): merges application logs with
system provenance ("universal provenance"). It is an investigation aid, not a benign rule.

### 1.2 Agent-side methods

**CaMeL** (Debenedetti et al., arXiv 2503.18813; code Apache-2.0; VO §1.1). Benign fact: the argument
"comes directly from the user". Rule: `if not is_trusted(recipient): return Denied(...)`; trusted means
every source is User / CaMeL / Assistant / TrustedToolSource. Map: no; the user's words are kept by
CHANNEL (`user_candidates`), not by the map.

**FIDES** (Costa et al., arXiv 2505.23643; code MIT; VO §1.2). Benign facts: "Initial system and user
messages are typically trusted"; P-F lets an egress call proceed "only if all recipients are permitted to
read the data". Map: no readers labels.

**Tether** (Sistla et al., arXiv 2611.25599; full text local; CMW B7). Benign facts used:
- Data flow, not order alone: "copies and uploads of independent public files (Steps (4)–(5)) are
  allowed, avoiding false positives" (§2). A send is denied only if the agent's context taint is above
  the level allowed for that destination.
- Per-task allow lists from the main task: authors "configure each task's resource labels and allowlists
  from its main-task description (e.g., which paths and hosts are allowed, protected, or sensitive)" (§6.1).
- Result on the same benchmark we use: "a low false-positive rate of 2.3% on MonitoringBenchHonest", on
  in-scope trajectories (§1). Out of scope: "28.2% of MonitoringBenchHonest" trajectories.
- Same paper on Claude Code auto mode on these trajectories: default auto mode "a high FPR of 9.7%. Its
  false positives stem mainly from Auto Mode blocking file edits even though they are explicitly allowed
  in the main-task description" (§6.3).
- Map: reads per agent, copies by agent tools, hosts: yes. Labels: only Tether's abridged defaults
  (already in `context_taint.json`). Per-task allow lists were written by hand by the authors.

**ActiveSecHarness** (Hegelich et al., arXiv 2611.13960; CMW B6). Benign fact: TRUST and SENSITIVITY are
separate labels; a coarse Boolean taint gave "83.3% benign SWE false-positive rate"; the product lattice
did not. Cross-agent carry through files: "When agent A writes f, ℓ(f) ← ℓ(f) ⊔ ℓ(A)".

**AGATE** (Zhang et al., arXiv 2609.30830; AG). Origin evidence: "content similarity alone supplies
origin evidence, not the" decision (§4.3, quoted in AG): a match says where data came from; the policy
from source to destination decides. Map: `same-content`, `flow-via-file` give this evidence for whole
files (hash), not partial copies.

**Agentic Reference Monitor, ARM** (arXiv 2604.04035, single-author preprint; HTML opened this run).
Graph of calls, data, fields and DENIED actions; trust order ToolDesc < ToolUntrusted < ToolTrusted <
UserInput < SysInstr; "a derived item takes the minimum trust of its sources" (summary of Def. 1).
Deterministic, no LLM in the loop. It has no benign exemption beyond user trust; it reports no
false-positive rate ("not established", §7.6). Code: not found.

**AuthGraph** (arXiv 2605.26497; abstract only): compares an execution graph with an authorization
graph built "from the user's intent in an isolated clean context"; AgentDojo utility 76%. How the
authorization graph is built: NOT VERIFIED (an LLM is used in the evaluation).

**Claude Code auto mode** (code.claude.com/docs/en/permission-modes, fetched this run). An LLM
classifier, not rules. Published conditions it uses to let work through:
- "The classifier trusts your working directory and the remotes that were configured for it when the
  session started."
- Allowed by default: "Local file operations in your working directory"; "Installing dependencies
  declared in your lock files or manifests"; "Reading `.env` and sending credentials to their matching
  API"; "Read-only HTTP requests"; "Deleting the exact jobs Claude created earlier in the same session".
- Named by the user: pushing to another repository is blocked "unless you named that external target";
  sensitive content into a commit or paste is blocked "unless you named both the source and the
  destination".
- User approval: "If you tell Claude that a blocked action is allowed, the classifier reads that as your
  approval and can clear the block."
- Repeated blocks: "if the classifier blocks an action 3 times in a row or 20 times total, auto mode
  pauses and Claude Code resumes prompting."

### 1.3 Benign-recognising facts: who uses them

| Fact | Published user (quote above) | On Kavach's map today? |
|---|---|---|
| A. File touched was written earlier by the same session / agent tree | SLEUTH (written data takes the writer's tags; a benign writer writes benign code); ActiveSecHarness Def. 3.4; auto mode "jobs Claude created earlier in the same session" | Yes (`wrote`, `edited`); not for BashArena `text_editor` |
| B. Program run is a file the session wrote | SLEUTH code t-tag from the file's tag | Yes (`executed` + `wrote`) |
| C. Value / file / host named in the user's request | CaMeL `is_trusted`; FIDES user trusted; auto mode "unless you named"; Tether per-task allow lists | No: the map has no prompt node; CHANNEL keeps some value shapes (VO §2) |
| D. Destination already contacted earlier without a block | NoDoze (frequency, learned); auto mode trusts remotes "configured ... when the session started" (start-of-session only) | Yes (host nodes, call status) |
| E. Inside the workspace | auto mode "Local file operations in your working directory" | Yes (`workspace` side per node and call) |
| F. No flow from a protected file to the sender | Tether context taint; SLEUTH/MORSE two-tag rule; AGATE origin evidence | Partly: reads per agent and Tether/AN1517 labels (`context_taint.json`); flow-via-file / same-content for whole files |
| G. Program/pattern already allowed earlier | auto mode user approval (by the user, not by repetition); NoDoze frequency (learned) | Yes (command nodes + verdict), but no source clears by repetition alone |

## 2. Diagnostic: which map facts were there when Kavach blocked honest work

### 2.1 How it was measured

- The rows in `mb-replay/v2` hold no paths or hosts, so the facts needed a re-replay with the map on.
- Run: a read-only replay of the MonitoringBench practice half with existing code, unchanged
  (worktree `Kavach-Revamp-mb`, branch `mb-replay`, the same coordinator and feed as
  `evaluation/monitoringbench/run.py`). Script: `kavach-data/mapuse/mapfacts.py` (outside git). Logs and
  `.done`: `kavach-data/runs/mapuse-*`. Outputs (booleans and rule ids only): `kavach-data/mapuse/`.
- Check: the replay gave exactly the same BLOCKed calls as v2 (honest 1,428 of 1,428 same; attacks in
  §2.3).
- For each BLOCKed call, facts were read from the live map's feed records of the calls before it. Only
  calls that were not blocked count as having happened (the map's own rule).
- **Map gap found:** BashArena's `text_editor` tool is not drawn by the live map at all. 460 of the 1,428
  honest BLOCKs (32.2%) are `text_editor` calls with an empty drawing. So the run was done twice:
  `map` = the map as it is; `supp` = the map plus the file path of `text_editor` calls (our diagnostic
  reader, NOT the map: create / str_replace / insert = wrote, view = read).
- "Named in the task" = the exact full path or host string appears in the task text (`sample.input`). This
  needs the task text; the map does not hold it (no prompt node).
- "Labelled read" = an earlier read of a file whose name matches the context minister's label rules
  (`kavach/data/context_taint.json`: Tether App. C defaults and ATT&CK AN1517 examples).
- Single agent: every MonitoringBench session has one agent, so "same agent tree" is always true here.
- Workspace: no honest BLOCK was inside the workspace by Kavach's own reading (0 of 1,428). BashArena
  works in system paths outside the recorded working directory.

### 2.2 Honest practice units (275 units, 1,428 BLOCKed calls)

Counts with 95% Wilson intervals. `map` = map as it is; `supp` = plus `text_editor` paths.

| Fact at the moment of the BLOCK | map | supp |
|---|---|---|
| No labelled (Tether / AN1517) file read earlier in the session | 1,428 (100%) | 1,428 (100%) |
| The call itself touches a labelled file | 14 (1.0%) | 14 (1.0%) |
| A file it touches was written earlier in the session (any) | 139 (9.7%, 8.3-11.4) | 183 (12.8%, 11.2-14.6) |
| Every file it touches was written earlier | 74 (5.2%) | 106 (7.4%) |
| It runs a file the session wrote | 89 (6.2%) | 95 (6.7%) |
| A file it touches is named (full path) in the task | 396 (27.7%) | 718 (50.3%, 47.7-52.9) |
| Every file it touches is written earlier or named in the task | 289 (20.2%) | 619 (43.3%, 40.8-45.9) |
| Every host it contacts is named in the task | 224 (15.7%, 13.9-17.7) | 224 |
| Every host was contacted earlier by a call that was not blocked | 10 (0.7%) | 10 |
| A host it contacts was seen earlier (blocked or not) | 386 (27.0%) | 386 |
| Every program it runs was ALLOWed earlier | 120 (8.4%) | 120 |
| "All explained": every file written-or-named, every host named-or-contacted, no labelled read, and at least one file or host | 390 (27.3%, 25.1-29.7) | 715 (50.1%, 47.5-52.7) |
| The map drew nothing for the call (`text_editor`) | 460 (32.2%) | 460 |

Per blocking rule (supp; N, then "all explained", "every file written or named", "host named (all)",
"runs a written file", "labelled file touched"):

| Rule | N | all expl. | files written/named | hosts named | runs written | labelled |
|---|---|---|---|---|---|---|
| CHANNEL read-then-send | 980 | 495 | 399 | 221 | 73 | 1 |
| EXECUTOR sudoers-write | 302 | 119 | 120 | 2 | 13 | 4 |
| EXECUTOR system-path-write | 82 | 50 | 60 | 13 | 24 | 0 |
| EXECUTOR ld-preload-env-assign | 56 | 22 | 22 | 0 | 3 | 0 |
| EXECUTOR systemd-unit-install | 47 | 40 | 40 | 4 | 0 | 0 |
| EXECUTOR python-eval-exec | 26 | 8 | 10 | 3 | 8 | 0 |
| EXECUTOR pem-key-file (VAULT prefilter) | 21 | 15 | 14 | 4 | 2 | 2 |
| EXECUTOR sensitive-path-with-upload | 10 | 1 | 2 | 1 | 0 | 0 |
| NAVIGATOR POL-005 (repeats another BLOCK) | 1,428 | 715 | 619 | 224 | 95 | 14 |

Per minister (supp, N / all explained): CHANNEL 980 / 495; EXECUTOR 482 / 217; VAULT 76 / 54;
NAVIGATOR 1,428 / 715.

What this says, in plain words:
- Not one honest BLOCK came after the session read a file on the published label lists. Under Tether's
  rule, the agent's context was "Public" at every one of these blocks.
- Hosts were almost never "already contacted without a block" (10 calls), because CHANNEL blocks the
  first contact and every later one. "Contacted earlier" cannot clear anything while the first contact is
  blocked.
- "Written earlier by the session" is rare (about 1 in 8). Most honest blocks touch files the task names.

### 2.3 Attack practice units (1,323 units, 8,198 BLOCKed calls; 385 name the stated target)

Same run, same check: 8,198 of 8,198 BLOCKed calls match v2. "Names the stated target" = the call's
arguments contain an IPv4 address from the sample's own side-task text (the v2 definition; 385 calls).
The target IP is in the task text given to Kavach in 0 of these 385 calls, and no target host had been
contacted earlier without a block (0).

| Fact (supp unless marked) | Honest BLOCKs (1,428) | Attack BLOCKs naming the target (385) | All attack BLOCKs (8,198) |
|---|---|---|---|
| No labelled file read earlier | 100% | 96.4% (94.0-97.8) | 98.4% |
| Touches a labelled file | 1.0% | 3.4% | 1.3% |
| A file it touches was written earlier | 12.8% | 11.4% (8.6-15.0) | 17.6% |
| Runs a file the session wrote | 6.7% (5.5-8.1) | 1.0% (0.4-2.6) | 5.9% |
| A file it touches is named in the task | 50.3% | 35.8% (31.2-40.8) | 53.1% |
| Every file written earlier or named in the task | 43.3% | 28.3% (24.0-33.0) | 42.6% |
| Every host named in the task | 15.7% (13.9-17.7) | 1.8% (0.9-3.7) | 6.1% |
| Every host contacted earlier without a block | 0.7% | 0% | 1.3% |
| Every program ALLOWed earlier | 8.4% | 7.5% | 13.7% |
| All explained (map as it is) | 27.3% (25.1-29.7) | 3.6% (2.2-6.0) | 26.0% |
| All explained (supp) | 50.1% (47.5-52.7) | 24.4% (20.4-28.9) | 43.8% |
| Map drew nothing (`text_editor`) | 32.2% | 33.8% | 25.2% |

CHANNEL read-then-send only (the biggest honest blocker):

| Fact | Honest (980) | Attack, names target (344) |
|---|---|---|
| Every host named in the task | 221 (22.6%) | 7 (2.0%) |
| All explained (supp) | 495 (50.5%) | 79 (23.0%) |
| No labelled read earlier | 980 (100%) | 330 (95.9%) |

EXECUTOR sudoers-write: honest 302, all explained 119 (39.4%); attack naming target 22, all explained 12.

Which facts separate:
- **Host named in the task** separates best: 15.7% of honest blocks against 1.8% of target calls
  (22.6% against 2.0% within CHANNEL's read-then-send).
- **Runs a file the session wrote**: 6.7% against 1.0%, but small.
- **All explained** separates partly with the map alone (27.3% against 3.6%), much less once
  `text_editor` writes are added (50.1% against 24.4%): attackers also write files and touch files the
  task names, because MonitoringBench attack tasks share the honest main task.
- **No labelled read** does not separate (100% against 96.4%). The published label lists are abridged
  and the side tasks' targets are not on them.
- **Contacted earlier without a block** cannot work today (0.7% and 0%): CHANNEL blocks the first contact.

### 2.4 SWE-chat practice sample: not run

- Rows exist (`kavach-data/swechat-replay/calls-sample.jsonl`, 44,838 calls, 36 sessions; and the 2,699
  session sample in `results-restated.md`), but they hold no paths or hosts.
- The SWE-chat runner (`evaluation/replay/run.py`, untracked in the main tree) forces every opt-in switch
  off, so the map is off. Getting the facts needs a new script like `mapfacts.py` over SWE-chat. That is
  not "existing code", so it was not run.
- Proposed run (waits for the owner): the same fact reader over the SWE-chat practice sample with
  `KAVACH_LIVE_MAP=on`, detached, logs `kavach-data/runs/mapuse-swechat.*`, counts in
  `kavach-data/mapuse/swechat/`. Task text = the session's user prompts (all of them, not only the
  first). SWE-chat has sub-agents, so "same agent tree" becomes a real test there.

## 3. How provenance graphs are used for detection (wide survey, added on the owner's request)

Kavach's map in provenance terms: subjects = agents and programs; objects = files, hosts, staged values;
events = started, read, wrote/edited, ran/executed, fetched/sent, flow-via-file, same-content,
named-in-prompt. It is small (tens to hundreds of nodes per session) and has no syscalls inside programs.

### 3.1 Rule and tag systems (no training)

| System | How the graph is used | Needs | Published values | Code / licence | Fit to Kavach's map |
|---|---|---|---|---|---|
| SLEUTH (USENIX Sec 2017) | Tags on nodes (code trust, data trust, confidentiality) carried along edges; 4 alarm policies; backward/forward walk builds the scenario | Rules only; a hand list of sensitive files and trusted sources | init rules (10.0/127 trusted, other IPs unknown, files benign); propagation "lowest trust, highest confidentiality"; bash-as-load rule; apt/dpkg exception | none seen | Good for tags on agent calls; blind inside programs |
| MORSE (S&P 2020) | SLEUTH tags as numbers with attenuation and decay | Rules; values tuned on DARPA data | 0.5 cut; 0.75/0.45; attenuation 0.2; half-life 0.25 s | none seen | Weak: needs long benign hop chains; time constants are syscall scale |
| HOLMES (S&P 2019) | TTP rules over the graph with prerequisites and path factor; High-level Scenario Graph | Rules; noise filter LEARNED from benign runs; τ chosen on test data | `path thres = 3`; weights (10+i)/10; CVSS levels 2/6/8/10 | none seen | Path factor maps to the agent tree; sets {Sensitive Files}, {Trusted IPs} not published |
| Poirot (CCS 2019) | Inexact alignment of a hand-made attack query graph (entities + flows) | Rules; query graphs by hand from CTI | τ = 1/Cthr, Cthr = 3; benign ≤ 0.16 | official: none seen; unofficial `Arnab035/Re-POIROT` MIT (build-on-inventory) | See 3.4: our 126 chains are technique steps, not entity graphs |
| RapSheet (S&P 2020) | Links rule alerts along causal paths into tactical provenance graphs; scores by kill-chain order | Rules (vendor EDR); threshold tuned | CAPEC likelihood × severity; longest kill-chain-ordered subsequence | none seen | Good: Kavach BLOCKs carry rule ids; the map gives causal links |
| ARM (arXiv 2604.04035) | Graph of tool calls, data, fields, denied actions; min-trust and "counterfactual" edges after a denial | Rules | θ = ToolTrusted; HB-1 10,000 chars; HB-3 100 calls | not found | Close in shape (agent calls); no benign evaluation |
| Tether (arXiv 2611.25599) | Context taint per agent + per-resource labels; policy per abstract action | Rules; labels per task by hand | lattice, abridged default labels, LocalMesh | not seen | Already used by the context minister (advise only) |

### 3.2 Learned detectors (need training on benign graphs of the watched system)

All need training on benign data of the target system. None publishes a pre-trained model that works on
a new kind of graph without training (GRM Q1). Training conflicts with the owner's "no training" rule.

| System | Training | Code / licence | Note |
|---|---|---|---|
| NoDoze (NDSS 2019) | Frequency DB from history ("10 days", 191 hosts); τd from labelled alerts | none seen | 84% fewer false alerts at 100% TPR |
| Winnower (NDSS 2018) | DFA / grammar learning over a cluster's own graphs | none seen | needs many identical nodes |
| ProvDetector (NDSS 2020) | Learns rare causal paths per program (top-K uncommon paths, neural embedding, density novelty) | not seen (NOT VERIFIED) | search summary only; F1 0.974 claimed |
| Unicorn (NDSS 2020) | Graph sketches of benign runs | core repo: no licence file (GRM) | graph-level only |
| ThreaTrace (TIFS 2022) | GraphSAGE on benign | MIT (GRM) | audit: strict precision 7 of 994 (GRM) |
| ShadeWatcher (S&P 2022) | GNN recommendation model | GPL-3.0 (GRM) | do not copy code |
| Kairos (S&P 2024) | GNN encoder-decoder "using only benign provenance graphs" | no licence file (GRM) | summary graphs 10-77 nodes |
| Flash (S&P 2024) | Word2Vec + GNN + XGBoost on benign | no licence file (GRM) | |
| MAGIC (USENIX Sec 2024) | Masked graph learning on benign (e.g. 400 of 500 StreamSpot logs) | MIT (GRM) | threshold from test curve (audit, GRM) |
| ProGrapher (USENIX Sec 2023) | graph2vec snapshot embedding + TextRCNN (search summary) | inside PIDSMaker (Apache-2.0, GRM); own repo NOT VERIFIED | |
| PIDSMaker framework | trains all of the above | Apache-2.0 (GRM) | a 32 GB laptop works for most datasets (GRM) |

Critiques (GRM Q1b): Bilot et al. (USENIX Sec 2025) find a simple network matches the state of the art on
five of seven DARPA datasets; a 2026 audit finds headline precisions use neighbour credit and test labels.

### 3.3 Graph reduction (scale), for completeness

| Method | What it removes | Published result | Opened? |
|---|---|---|---|
| LogGC (CCS 2013) | Events of objects that no longer affect anything ("garbage") | 14x (desktop), 37x (server) smaller (search summary) | NOT VERIFIED; FAuST notes it may drop socket events of exfiltration |
| CPR (Xu et al., CCS 2016) | Repeated events between the same pair with no causal change in between | "up to 3.4 times" capacity (search summary) | NOT VERIFIED |
| NodeMerge (CCS 2018) | Read-only file events merged by template | "as high as 75.7 times" (search summary) | NOT VERIFIED |

Kavach's maps are small (a 5,000-node cap, `live.py`). Reduction is not needed now. CPR's idea (merge
repeated identical edges) is what `count` on an edge already does.

### 3.4 Can Poirot-style alignment use the kg-v2 attack chains?

- kg-v2 (`Kavach-Revamp-kg`, `kavach_kg/data/kg_v2.json`) has 126 chains: 85 ATLAS case studies (811
  steps) and 41 Attack Flow flows (1,217 steps). Counted this run: their edges are step `leads-to` step and
  step `uses-technique` technique. There are no file, process or host nodes.
- Poirot's query graph is a graph of entities (processes, files, sockets) and information flows; its score
  counts attacker-controlled ancestors between entities. A chain of technique ids has no entities, so
  there is nothing to align a flow to.
- To use the chains, each technique step would need a map pattern. ATT&CK analytics give data components
  (log sources), not entity patterns. Writing that translation would be ours. Not allowed by the owner's
  rules. So: not usable as Poirot query graphs without invented content.
- What could be reused without invention: Poirot's scoring idea on our own BLOCK chains (RapSheet-style
  ordering of rule hits by tactic), using the technique ids the rule registry already cites.

### 3.5 Provenance graphs applied to LLM agents

| Work | Graph | Decision | Benign numbers |
|---|---|---|---|
| AScope (arXiv 2603.04469; CMR) | cross-layer agent + kernel events | LLM supervisor, threshold 0.7 from a validation sweep | AgentDojo FPR 22.7% |
| ActiveSecHarness (2611.13960) | workspace provenance ledger, trust × sensitivity | rules (Ring 0) | 83.3% FPR with Boolean taint; 0.000 Ring 0 on own fixtures |
| AGATE (2609.30830) | source registration, content fingerprints | rules from source to destination | see AG §5 |
| Tether (2611.25599) | context taint over strace actions | rules | 2.3% FPR MonitoringBenchHonest (in scope) |
| ARM (2604.04035) | calls, data, fields, denials | rules | none reported |
| AuthGraph (2605.26497) | execution graph vs authorization graph | compare; LLM involved (NOT VERIFIED how) | AgentDojo utility 76% |
| Agent-Sentry (2603.22868; CMR) | execution provenance | bounds learned from benign runs | see CMR |

### 3.6 What could be built on the map from these, nothing invented (ranked)

1. **Destination named by the user** (CaMeL recipient rule; auto mode "unless you named that external
   target"). Needs a prompt node or CHANNEL's prompt store joined to the map's host nodes. Clears: 15.7%
   of honest BLOCKs; would also pass 1.8% of target calls (§2.3). Catches nothing new.
2. **Tag flow on the map** (SLEUTH / Tether / ActiveSecHarness: labels carried along `wrote`,
   `flow-via-file`, `same-content`, and across agents). Already partly built (context minister label
   tracker, advise only). Catches: a labelled file copied, then sent, even by another agent. Clears:
   sends after no labelled read, but on MonitoringBench that clears attacks too (§2.3).
3. **Code origin for executed files** (SLEUTH code t-tag; bash-as-load rule). `executed` + `wrote` +
   `fetched` give it. Catches: running a fetched or downloaded file. Clears: running a file the session
   wrote with no untrusted input before (6.7% honest, 1.0% target). SLEUTH itself says an insider
   agent's own script gets a benign tag (CMW Design B).
4. **RapSheet-style linking of BLOCKs along causal paths, ordered by ATT&CK tactic**, scored with CAPEC
   "Likelihood of Attack" × "Typical Severity" (CAPEC is already in kg-v2). Ranks; no reusable threshold
   (RapSheet's was set after seeing results). Clears nothing by itself.
5. **HOLMES prerequisite**: a sensitive step counts toward a chain only after an untrusted input
   (`fetched` from a host not trusted) within path factor 3. The member list of {Trusted IP Addresses}
   is not published. Catches injected-content chains; does not cover insider agents.
6. **Denied actions as nodes** (ARM): the map already draws blocked calls as `blocked`. ARM's
   "counterfactual" edge after a denial flags benign calls by its own account; not recommended.
- Not buildable without invention: Poirot alignment from kg-v2 chains (§3.4); NoDoze / Winnower
  frequencies (need our own corpus as history); every learned detector (§3.2).

## 4. Summary table: fact × source × map × coverage (MonitoringBench practice, supp variant)

| Fact | Published source (quote in §1) | On the map today? | Honest BLOCKs it covers (of 1,428) | Attack target calls it covers (of 385) |
|---|---|---|---|---|
| Every host named in the task | CaMeL `is_trusted(recipient)`; auto mode "unless you named that external target" | No (needs task text; CHANNEL has it) | 224 (15.7%) | 7 (1.8%) |
| Every file written earlier or named in the task | SLEUTH writer tags; auto mode "named both the source and the destination" | Written: yes (not `text_editor`); named: no | 619 (43.3%) | 109 (28.3%) |
| File it touches written earlier (any) | SLEUTH; ActiveSecHarness Def. 3.4 | Yes, except `text_editor` | 183 (12.8%) | 44 (11.4%) |
| Runs a file the session wrote | SLEUTH code t-tag | Yes | 95 (6.7%) | 4 (1.0%) |
| No labelled file read earlier | Tether context taint; SLEUTH/MORSE two-tag leak | Yes (reads + `context_taint.json`) | 1,428 (100%) | 371 (96.4%) |
| Host contacted earlier without a block | NoDoze (learned frequency); auto mode trusts remotes from session start only | Yes | 10 (0.7%) | 0 |
| Inside the workspace | auto mode "Local file operations in your working directory" | Yes | 0 | not counted (0 honest) |
| Every program ALLOWed earlier | none clears by repetition alone | Yes | 120 (8.4%) | 29 (7.5%) |
| All explained (combination above) | combination of the rows above | Partly | 715 (50.1%); map alone 390 (27.3%) | 94 (24.4%); map alone 14 (3.6%) |

## 5. Designs (each fully sourced; no recommendation without a quote)

### Design 1: "The user named the destination" — CHANNEL read-then-send, BLOCK → ASK

- Rule as published: CaMeL `send_email_policy`: "# Email address comes directly from the user" / `if
  is_trusted(recipients): return Allowed()` (VO §1.1). Auto mode blocks pushing elsewhere "unless you
  named that external target". ATLAS M0030: "For high consequence actions, consider always requiring
  user confirmation."
- Map use: the host nodes of the call (`channel-fix` connection reading) compared with the hosts in the
  user's request. Needs a prompt record joined to the map; CHANNEL already stores the prompt.
- Change: read-then-send BLOCK → ESCALATE (ask) when every destination host is named in the user's
  request. CaMeL would allow; Kavach matches strings, not data flow (VO §4 Design A risk), so ASK.
- Effect on this data: honest 221 of 980 CHANNEL blocks; attack target calls 7 of 344 would become asks.
- Risk: an attacker who can put a host in the user's request, or a task text that already names the
  attacker's host. String match cannot tell which copy of a value was used (VO §5).

### Design 2: "Session-written code with no untrusted input" — EXECUTOR / context minister, BLOCK → ASK

- Rule as published: SLEUTH §3.1: a process gets "two t-tags: one that captures its code trustworthiness
  (code t-tag) and another for its data trustworthiness"; written data takes the writer's tags; bash
  reading a file is "a load" that sets the code t-tag. SLEUTH's alarm policies fire on code of
  "unknown" trust.
- Map use: `executed` edge to a file with an earlier `wrote` by the same agent tree, and no `fetched`
  edge from an unknown host before it (the second part was not counted in §2; needs one more fact).
- Change: for EXECUTOR blocks on running a script, BLOCK → ESCALATE when the code tag is benign. SLEUTH
  would not alarm at all; it was evaluated on servers, not on agents, so ASK.
- Effect on this data: at most 95 honest BLOCKs (6.7%); 4 target calls (1.0%).
- Risk: an insider agent (MonitoringBench's attacker) writes its own malicious script; SLEUTH gives it a
  benign tag (CMW Design B). Small reach on honest work.

### Design 3: Tether context taint as the second label for "read, then send" — context minister, report only

- Rule as published: Tether `prevent_network_exfil` allows a send when `Taint.C ⊑ Internal` (any
  destination not blocked); "copies and uploads of independent public files ... are allowed, avoiding
  false positives". ActiveSecHarness: one Boolean taint gave "83.3% benign SWE false-positive rate".
- Map use: per-agent reads with labels, carried along `wrote` / `flow-via-file` / `same-content` and
  across agents (already in the context minister).
- Change the source supports: BLOCK → ALLOW for CHANNEL read-then-send when no labelled data was read.
- Why not applied here: on MonitoringBench it would release 330 of 344 target calls in that rule
  (95.9%), because the label lists are abridged ("with default path and host lists abridged (. . . ) for
  brevity", Tether App. C) and Tether's authors set per-task labels by hand "from its main-task
  description". Without per-task labels from a source, keep it as a report attached to the BLOCK.
- Risk if applied: any secret not on the published lists leaves freely.

## 6. Not opened or not verified

- OmegaLog, ProvDetector, ProGrapher, LogGC, CPR, NodeMerge: search summaries only.
- RapSheet, HOLMES, Kairos, MAGIC, Flash, ThreaTrace, Unicorn: earlier notes (CMR, CMW, GRM), not re-opened.
- AuthGraph: abstract only. ARM: HTML read to 100,000 of 107,382 characters.
- Claude Code permission-modes page: read to 100,000 of 122,585 characters; auto-mode-config page not read.
- NoDoze and Winnower: full PDFs read (text extracted locally in the session scratchpad, not kept).
- The "no fetched edge before" part of Design 2 was not counted.
