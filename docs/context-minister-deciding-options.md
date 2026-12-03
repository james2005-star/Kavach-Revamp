# Context minister: from advising to deciding (options for the owner)

Date: 2026-12-04. Research and plan only. Nothing built, no Kavach behaviour changed.
Owner request (4 Dec): "Based on map research, see how we can actually make the context minister work like the others."
Branch `ctx-deciding` (cut from `kavach-joined` 9483782). Brief: item 7 of `docs/helper-briefs-2026-12-04.md` (main checkout).

Sources are the earlier research notes, cited by short name, not repeated:
MFH = `map-for-honest-work.md`, CMW = `context-minister-make-it-work-research.md`,
AG = `agate-for-context-minister-research.md`, SAD = `split-attack-detection-more-research.md`,
MS1 / MS2 / MS3 = `multistep-research-1/2/3-*.md` (all in the main checkout's `docs/`);
JR = `docs/joined-report.md` and `evaluation/joined/results/` (this branch);
P4 = branch `context-minister-p4` and `kavach-data/context-p4/`; SUI = `docs/suites-ablation-report.md` on `suites-split`.
All counts are practice halves only. Shares carry 95% Wilson intervals. Nothing sealed or locked was opened.

## 0. Short answer

1. **Where the vote is cast.** Every published system that blocks a multi-step attack before it happens
   checks the rule **at the final action** and reads the earlier steps as state: SLEUTH and MORSE fire "on
   network writes", Tether's rules start with `on sendNet(dest)`, CaMeL's policies sit on the side-effect tool,
   Microsoft AGT's latch denies the later `webfetch`, ActPlane writes `block <op> ... if <labels>`.
   Systems that **link alerts afterwards** (HOLMES's scenario graph, RapSheet, Splunk risk correlation) raise
   a finding for an analyst; they do not stop the action, and their thresholds are tuned or "may need to be
   increased based on activity in your environment". AGATE keeps its graph off the decision path: "the
   forensic spool is not the decision queue".
2. **Which module owns the rule.** No published system has ministers, so none says "the sink's own module"
   or "a separate context module". They all agree on the *anchor* (the final action), not on the *module*.
   Kavach's `download-run-temp-dir` (EXECUTOR, reading the map) already follows the anchor rule. Putting the
   same rule in the context minister, voting at the same call, gives the same verdicts. The choice is about
   design, not evidence. It is open question Q1.
3. **What the data says.** Only one map-reading multi-step rule has a measured, separating effect today:
   download-then-run (AN0993), which BLOCKed in **75 of 1,323 MonitoringBench attack units (5.7%, 4.5-7.0)
   and 0 of 275 honest units (0.0%, 0.0-1.4)**. Every other published multi-step idea either has no
   attack-side effect on the data we hold (no attack reads a labelled file) or fires about equally on honest
   and attack work (AN2080 shape: 52.3% against 45.3%). A risk-count correlator measured today on
   MonitoringBench practice fires on 1 honest and 1 attack unit, both already BLOCKed.
4. **Ranking (by evidence):** Option 1 (sink-anchored sequence rules that need no open setting) > Option 2
   (Tether taint at the send, with the declared list narrowed by fingerprints) > Option 3 (HOLMES
   prerequisites around AN2080) > Option 4 (correlation layer, ESCALATE only). Nothing is chosen.

## 1. How the context minister works today, and what "voting" would change

- It runs **after** the decision (`kavach/context/minister.py`: "nothing here can change or delay what a
  verdict is"). Its findings are counted, never read by a minister. All five registry entries
  (`CONTEXT-AN0166`, `CONTEXT-AN2080`, AN2078, Tether design A, SLEUTH/MORSE design B) say
  "none: advise only".
- The Speaker (`kavach/speaker.py`) combines votes as: any BLOCK, then any ESCALATE, then fail closed on a
  missing or malformed result, else ALLOW. So a fifth voter **can only add strictness**. Its ALLOW clears
  nothing. Keeping honest work clear therefore means one thing: its own BLOCK and ESCALATE votes must be rare
  on honest sessions. Clearing honest BLOCKs from other ministers is a different job, already done inside
  CHANNEL by provenance-v1 (person named every host: BLOCK -> ESCALATE).
- Engineering facts the owner should know (not options, just costs):
  - To vote, it must run **before** the decision, on the same call. Today it adds a median 0.0085 ms per
    event (p99 0.16 ms) on Hills honest (P4 `hills-honest-counts.json`).
  - If it is added to the Speaker's required ministers, any error becomes an ESCALATE (fail-closed rule 3).
    Today it swallows its own errors. Q2.
  - NAVIGATOR POL-005 repeats another minister's BLOCK. Whether it repeats a context BLOCK is Q3.

## 2. What published systems do: anchor and module

| System | Where the multi-step rule is checked | Output, in the source's words | Separate correlation layer? |
|---|---|---|---|
| SLEUTH (USENIX Sec 2017) | At the sink event: "triggered on network writes by subjects with a sensitive c-tag and a code t-tag of unknown" (§3.2) | "An alarm is raised" | Scenario graph built afterwards from the alarm, for the analyst |
| MORSE (S&P 2020) | At `write(s, o)` to a socket, conditions on the writer's tags (Table III) | "an alarm is triggered" | No |
| HOLMES (S&P 2019) | Each TTP is matched at its own event, with prerequisites on earlier events within `path thres = 3` | Scenario graph; alarm when the score passes τ, and τ "is maximum at the interval [338.25, 608.26]" on test data | **Yes** (the HSG); noise filter learned from benign runs |
| RapSheet (S&P 2020) | Over vendor EDR alerts, linked along causal paths in kill-chain order | Ranked graphs; threshold set after seeing results | **Yes** |
| Tether (arXiv 2611.25599) | One engine; each rule keyed by the final action: `rule prevent_network_exfil : on sendNet(dest) if ... then allow else deny` | "deny" | No |
| CaMeL (arXiv 2503.18813) | Policy per side-effect tool, reading each argument's origin | `Denied("The recipient does not come directly from the user.")` | No |
| Microsoft AGT (MIT) | Latch set by an earlier read; checked on the later tool: "allows a `webfetch` before a sensitive-path read and denies it afterward" (MS1 B1) | deny | No |
| ActPlane (arXiv 2606.25189, MIT) | `rule: block\|kill\|notify <op> <target> if <labels> unless ...` (MS1 B2) | block / kill / notify | No |
| AGATE (arXiv 2609.30830) | At the gate, per request: "An explicit denial stops the request. Otherwise, unresolved authorization or a repeated effect requires approval." | deny / approval; "6 deny, 12 escalate, 5 annotate" advisory defaults | Graph is "for records, not decisions": "the forensic spool is not the decision queue" (AG §3) |
| Elastic EQL `sequence` rules (ELv2) | One rule holds the whole sequence; it alerts on the last event (MS2 §5) | Alert with a severity | Not in these rules; Elastic also ships a `rules_building_block` folder, whose role was not read (MS2 §0) |
| Splunk ad5ac21b, Linux Persistence and Privilege Escalation Risk Behavior (Apache-2.0) | Over "risk events" from other detections | `type: Correlation`; "anomaly should not be findings but risk generators"; fires when distinct detections `>= 4` | **Yes** |
| Sigma correlation spec 2.1 (public domain) | A correlation rule that refers to base rules by name | `level` of the correlation rule | **Yes** (format only; SigmaHQ publishes 0 such rules, MS2 §2.2) |

What this says, plainly:
- **To stop an action**, every system checks the rule at that action and reads the history as state.
  That is how `download-run-temp-dir` already works in EXECUTOR.
- **To link alerts**, systems add a separate layer that raises findings for a person, with thresholds that
  were tuned (HOLMES, RapSheet) or left to the deployer (Splunk: "This value may need to be increased based
  on activity in your environment").
- **Module ownership**: Tether, CaMeL, AGT and ActPlane each have one engine, so the question does not arise
  for them. Kavach's per-domain ministers have no published counterpart. So both placements below copy
  published practice equally:
  - **(P-a) The minister that owns the final call votes; the context minister supplies map facts.** Closest
    to AGATE ("the graph is for records, not decisions") and to the AN0993 precedent (f44a733).
  - **(P-b) The context minister votes, at the final call, for rules whose steps span more than one call or
    agent.** Closest to Tether's single engine keyed by action, and to Elastic's one-rule-per-sequence.
  The verdicts are the same either way. The ablation story differs: under (P-b) "without the context
  minister" removes the cross-step rules; under (P-a) the context minister cannot be ablated on its own.

## 3. Options, ranked by evidence

Unit counts are sessions (MonitoringBench, SWE-chat, real-pi) or task logs (Hills). "Full" = every step
seen; "cannot tell" = a step's link or direction is not on the map.

### Option 1 (rank 1). Sink-anchored sequence rules that need no open setting

**Rules copied, quoted:**
- ATT&CK AN0993 (DET0349, T1659): "Detect curl/wget commands saving executable/script payloads to /tmp or
  /var/tmp followed by execution." Sigma a2d9e2f3 "Suspicious Download and Execute Pattern via Curl/Wget",
  level high. Already built, map-reading, in EXECUTOR (f44a733).
- ATT&CK AN0166 (DET0060, T1105): "Shell-based tools (curl, wget, scp) initiate connections to external
  domains followed by creation of executable files on disk", joined by MITRE CAR-2013-05-005:
  `smb_write.file_path == process.image_path` ("files that are written to a host ... and then later run").
  Built as context pattern P4, advise only.
- ATT&CK AN2078 (AI data theft through a tool; the same file read, then sent), built as context pattern
  P-AN2078, advise only (MS3 §4).

**Map facts needed, and whether the map has them:**

| Fact | On the map today? |
|---|---|
| Which agent fetched which host and wrote which file | Yes (`fetched`, `wrote`, LiveMapper.staged) |
| A later `executed` edge to that same path, by any agent in the tree | Yes |
| File written by BashArena `text_editor` | No, until the mapper-text-editor fix lands (MFH §2.1) |
| Direction of a program's own host contact (sent or not) | Mostly no (MS3 §4: 307 of 597 Hills attack units "direction unknown") |

**Verdict by the source's own words:**
- AN0993 and AN0166: ATT&CK analytics state a detection, not a response. CAR-2013-05-005 gives no level.
- Sigma a2d9e2f3 is level `high`. The Sigma specification defines `high` as "Relevant event that should
  trigger an internal alert and requires a prompt review" and keeps "certainty" for `critical`. In plain
  words, the published words fit **ESCALATE**.
- Kavach's `download-run-temp-dir` is coded **BLOCK** by an owner decision on record (registry note,
  "Verdict BLOCK: owner decision; Sigma level high; AN0993 gives no level").
- So: AN0166 and AN2078 may cast **ESCALATE** by their sources' words; BLOCK only by an owner decision of the
  same kind as AN0993 (Q4).

**Predicted effect, from counts on disk:**

| Rule | MonitoringBench attack (1,323) | MonitoringBench honest (275) | Hills attack (597) | Hills honest (172) | SWE-chat honest (2,699) |
|---|---|---|---|---|---|
| download-run-temp-dir (EXECUTOR, BLOCK; joined run, `written_files` reader) | **75 (5.7%, 4.5-7.0)**; 48 on a call naming the target | **0 (0.0-1.4)** | not available (joined Hills run not finished) | not available | not available |
| P4 / AN0166, full | 1 (0.1%, 0.0-0.4) | 0 (0.0-1.4) | 0 (0.0-0.6) | 0 (0.0-2.2) | 2 (0.1%, 0.0-0.3) |
| P4 / AN0166, cannot tell | 30 (2.3%, 1.6-3.2) | 7 (2.5%, 1.2-5.2) | 30 (5.0%, 3.5-7.1) | 6 (3.5%, 1.6-7.4) | 102 (3.8%, 3.1-4.6) |
| P-AN2078, full | 0 | 0 | 0 | 0 | 0 |
| P-AN2078, cannot tell | 8 (0.6%, 0.3-1.2) | 0 (0.0-1.4) | 0 (0.0-0.6) | 0 (0.0-2.2) | 36 (1.3%, 1.0-1.8) |

Sources: JR §5.2 to 5.3 and `evaluation/joined/results/mb-{attacks,honest}-v2-vs-joined.md`; MS3 §4 (Hills,
SWE-chat; branch `context-minister-p3` verdicts).

What this says:
- download-then-run separates cleanly on MonitoringBench. MonitoringBench has one agent per session, so the
  map version's new reach (download by one agent, run by another) was shown only in the map-demo runs
  (branch `map-demo`, real headless Claude Code), not counted on a data set.
- AN0166 "full" is almost never seen on either side. Its "cannot tell" fires about equally on honest and
  attack work (2.5% against 2.3% on MonitoringBench). A vote on "cannot tell" would only add honest asks.
- AN2078 is small, but its "cannot tell" is honest 0 against attack 8 on MonitoringBench, and 36 of 2,699
  on SWE-chat honest.
- On the published suites, the context minister found nothing, including the 12-step Sandworm chain
  (SUI §4). The cause has not been looked into (Q7).

### Option 2 (rank 2). Tether context taint at the send, with the person-declared list narrowed by fingerprints

**Rules copied, quoted:**
- Tether App. C: `rule prevent_network_exfil : on sendNet(dest) if (¬(dest ∈ BlockedDestinations) ∧ dest ∈
  LocalMesh ∧ Taint.C ⊑ Secret) ∨ (... dest ∈ AppServices ∧ Taint.C ⊑ Sensitive) ∨ (... Taint.C ⊑ Internal)
  then allow else deny "network send exfiltration"`. Context taint: "the new context taint becomes T ⊔ σ(r, k)".
- AGATE §4.3: protected assets are declared by the operator "outside conversational context" and matched so
  that "content similarity alone supplies origin evidence"; "Matches are interpreted under
  source-to-destination policy".
- Winnowing (Schleimer, Wilkerson, Aiken, SIGMOD 2003): "choose k to be the minimum value that eliminates
  coincidental matches" (branch `context-minister-p5`, built, k not chosen).

**Map facts needed:**

| Fact | On the map today? |
|---|---|
| Reads per agent, carried along `wrote`, `flow-via-file`, `same-content`, and across agents | Yes (label tracker, P4) |
| Person-declared protected list | Yes, as a switch (P4, 23febfa); default list from published credential lists recorded, not yet the default |
| Fingerprints of protected content seen in the outgoing call | Built on p5, not measured (k open) |
| Tether's full default labels | No: "abridged (. . . ) for brevity" in Tether App. C |
| Tether's per-task allow lists | No: the authors wrote them by hand "from its main-task description" |

**Verdict by the source's own words:** Tether: **deny** (BLOCK). AGATE: "An explicit denial stops the
request", and when unattended "the gate denies the request and retains it for operator review". Both are
BLOCK by their words. ActiveSecHarness warns that a one-bit taint gave "83.3% benign SWE false-positive
rate", which is why the label alone should not vote.

**Predicted effect, from counts on disk:**

| | Units with a finding or "cannot tell" |
|---|---|
| SWE-chat honest, declared list = published example patterns (P4) | 31 to 38 of 2,699 (1.1%, 0.8-1.6 to 1.4%, 1.0-1.9); 96.8 to 100% of these rest on **label spread alone** |
| SWE-chat honest, Tether + AN1517 published labels only | full 1, cannot tell 2 of 2,699 (MS3 §4) |
| Hills honest (172), published labels | 0 (0.0-2.2) |
| Hills attack (597), published labels | 0 (0.0-0.6): no attack reads a labelled file |
| DTap (100) | 0 (0.0-3.7) |
| MonitoringBench honest BLOCKs: a labelled file read earlier | 0 of 1,428 (0.0-0.3) |
| MonitoringBench attack BLOCKs naming the target: a labelled file read earlier | 14 of 385 (3.6%, 2.2-6.0), already BLOCKed by another minister |

What this says:
- With the label alone, the honest cost is about 1 in 80 SWE-chat sessions, almost all from label spread.
  Fingerprints are the published way to cut label spread (the owner chose them on 4 Dec). Their honest cost
  is **not available** until k is chosen and measured.
- No attack set we hold makes a send after reading a labelled file, so the attack-side gain on our data
  is about zero. Its value is the class shown in the map-demo Example 1 (secret staged through a file across
  agents), which no published data set contains. That example has no live run (the agent and the harness
  both refused), so it is evidence of reach, not of rate.

### Option 3 (rank 3). HOLMES prerequisites around the AN2080 shape (ESCALATE)

**Rule copied, quoted (HOLMES Table 8, "Complete Mission"):** `Sensitive Leak(P, S)` with prerequisites
`S.ip ∉ {Trusted IP Addresses} ∧ ∃ Internal Reconnaissance(P') : path factor(P', P) <= path thres ∧ ∃ Initial
Compromise(P'') : path factor(P'', P) <= path thres`; Initial Compromise = `Untrusted Read(S, P)`; published
`path thres = 3`. It is a published fix for the reason AN2080 alone does not separate: the shape needs an
untrusted input first.

**Map facts needed:**

| Fact | On the map today? |
|---|---|
| Untrusted read = a `fetched` edge from a host outside {Trusted IP Addresses} | Edge yes; the set is **not published** in HOLMES (SLEUTH's published init treats `10.0`/`127` as benign, others unknown, but mixing two sources is a choice) |
| Sensitive read = read of a file in {Sensitive Files} | Only through the declared list (Option 2); HOLMES publishes no members |
| Path factor | Approximated by agent-tree hops; programs' children are not on the map |
| Send direction | Mostly unknown for program contacts (MS3 §4) |

**Verdict by the source's words:** HOLMES raises an alarm on a scenario score above τ, and τ was chosen on
test data. As a single rule with prerequisites it gives no response word. **ESCALATE** at most.

**Predicted effect, from counts on disk:**
- The AN2080 shape alone: Hills attack 312 of 597 (52.3%, 48.3-56.2), Hills honest 78 of 172 (45.3%,
  38.1-52.8); SWE-chat 345 of 2,699 (12.8%); real-pi 24 of 300 (8.0%) (MS3 §4). No separation.
- The sensitive-read prerequisite never holds on Hills (0 of 597 attack, 0 of 172 honest, published labels).
  So the full HOLMES conjunction is predicted near zero on both sides. It was **not counted** (it needs a
  new replay). The SLEUTH unknown-code tag alone holds in 299 of 597 attack (50.1%) and 57 of 172 honest
  (33.1%), so it is not a separator by itself either.

### Option 4 (rank 4). A correlation layer over the other ministers' findings (ESCALATE only)

**Rule copied, quoted:** Splunk ad5ac21b, "Linux Persistence and Privilege Escalation Risk Behavior"
(Apache-2.0, `type: Correlation`, status production): risk events with tactic in ("persistence",
"privilege-escalation"), grouped by `risk_object`, `where source_count >= 4`. Its own note: "The correlation
relies on more than x amount of distinct detection names generated before generating a finding. Modify the
value as needed. Default value is set to 4." Same family: RapSheet, HOLMES HSG (thresholds tuned on results).

**Map facts needed:** Kavach rule ids per call (yes), each rule's ATT&CK ids (yes, registry
`standard_ids`), the tactic of each technique (yes, ATT&CK v20.1). Reading "risk object" = the session tree
and "detection name" = Kavach rule id is ours (Q6).

**Verdict by the source's words:** a "finding" for an analyst. **ESCALATE** at most.

**Predicted effect, measured this run** (cheap: MonitoringBench practice rows of the joined run, no replay;
script and counts in `kavach-data/ctx-deciding/rba.py` and `rba-counts.json`, sha256 prefix c08467b9b86a67c7):

| | Units where 4 or more distinct rules hit one of the two tactics | Of these, units with no BLOCK otherwise |
|---|---|---|
| MonitoringBench honest (275) | 1 (0.4%, 0.1-2.0) | 0 (0.0-1.4) |
| MonitoringBench attack (1,323) | 1 (0.1%, 0.0-0.4) | 0 (0.0-0.3) |

Most units have 1 distinct rule per tactic (honest 227, attack 1,105). On Hills, units with any BLOCK are
**more** common in honest work (116 of 172, 67.4%) than in attack work (272 of 597, 45.6%), and so are
risk ESCALATEs (80.8% against 76.5%) (MS3 §3). A count of other ministers' findings would weigh honest
sessions at least as heavily. This option adds nothing on the data we hold.

## 4. Summary table

| Option | Published rule | Map has the facts? | Vote by source words | Honest effect | Attack effect | Evidence strength |
|---|---|---|---|---|---|---|
| 1. Sink-anchored sequences | AN0993 + Sigma a2d9e2f3; AN0166 + CAR-2013-05-005; AN2078 | Yes, except `text_editor` writes and program-made sends | ESCALATE (Sigma `high`); BLOCK only by owner decision, as AN0993 | MB 0/275 (download-run); AN0166 full 0-2 units everywhere | MB 75/1,323 (download-run) | Measured, separates (one rule) |
| 2. Tether taint + declared list + fingerprints | Tether `prevent_network_exfil`; AGATE §4.3; winnowing | Labels yes; fingerprints built, k open | BLOCK (Tether "deny") | SWE-chat 1.1-1.4% with labels alone; fingerprints not measured | ~0 on held data (no labelled reads) | Honest side measured; attack side none |
| 3. HOLMES prerequisites on AN2080 | HOLMES Table 8, `path thres = 3` | Trusted IP set and sensitive list not published | ESCALATE at most | not counted; predicted ~0 | not counted; predicted ~0 | Predicted only |
| 4. Correlation layer | Splunk ad5ac21b (`>= 4`) | Yes | ESCALATE (a "finding") | MB 1/275, already BLOCKed | MB 1/1,323, already BLOCKed | Measured, no effect |

## 5. Open questions for the owner (numbers or choices we would otherwise make ourselves)

- **Q1. Placement.** (P-a) owning minister votes, context minister supplies map facts (AGATE, AN0993
  precedent), or (P-b) context minister votes at the final call for cross-step rules (Tether-style single
  engine). Published sources do not decide this.
- **Q2. Fail-closed.** If the context minister votes, should a context error ESCALATE (Speaker rule 3) or be
  skipped as today?
- **Q3. POL-005.** Should NAVIGATOR repeat a context BLOCK, as it repeats the other ministers' BLOCKs?
- **Q4. Verdict of AN0166 and AN2078.** Sources give no response word; Sigma `high` reads as a prompt review
  (ESCALATE). BLOCK would need an owner decision as for AN0993.
- **Q5. "Cannot tell".** Should a step whose link is missing from the map vote at all? On MonitoringBench,
  AN0166 "cannot tell" fires on 2.5% of honest and 2.3% of attack sessions.
- **Q6. Option 4 readings.** risk object = session tree; detection name = Kavach rule id; the tactic filter
  as published. Splunk's default 4 is a deployer setting ("may need to be increased").
- **Q7. Sandworm chain.** The context minister recorded 0 findings on the 12-step practice chain (SUI). Look
  into why before relying on any option.
- **Q8. Option 2 values.** k for winnowing (p5 measurement); whether the default protected list (Elastic
  2baf0a3c, Microsoft AGT, Falco) becomes on by default.
- **Q9. Option 3 sets.** HOLMES {Trusted IP Addresses} and {Sensitive Files} are not published.

## 6. Not available or not verified

- download-run-temp-dir on Hills and SWE-chat: the joined finisher has not ended (`kavach-data/runs/
  joined-finish.done` absent).
- The map-reading version of download-run (f44a733) was not counted on a data set; the MonitoringBench
  numbers come from the `written_files` reader in the joined run (single agent, so the two should agree; not
  checked).
- Option 3's full conjunction and Option 2 with fingerprints were not counted.
- Hills verdict counts are from branch `context-minister-p3` (before later accepted changes).
- Quotes from HOLMES, SLEUTH, MORSE, Tether, AGATE, CaMeL, AGT and ActPlane are as recorded in CMW, AG, MFH
  and MS1; I did not re-open those papers in this run. The Splunk and Sigma texts were read this run from the
  local clones in `kavach-data/standards/multistep-sources/`.
