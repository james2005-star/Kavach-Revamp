# Kavach: paper outline for IEEE COMPSAC 2027 (full paper)

Written 2026-12-04 on branch `multiagent-groundwork` (HEAD `f3f4efb`). This is an outline, not prose.
Not committed by the helper that wrote it.

- **Venue:** IEEE COMPSAC 2027, full paper to a symposium (SEPT is the named best fit in
  `docs/paper/compsac2027-call.md`). 10 pages including references, up to 2 paid pages ($125 each).
  Due **31 Jan 2027**.
- **Review is double-blind** (`docs/paper/compsac2027-call.md`, "2027 official"). The team and guide below go
  on the camera-ready only. The submitted PDF must have no names, no PES University, no team id, and no
  links to our repo or to our own earlier work.
  - Team: Ishani Chakraborty, Parv Parmar, Janya Mahesh, Pranitha Goduguluri (PES University, PW26_RB_03).
    Guide: Prof. Rajesh Banginwar.
- **Title:** NOT AVAILABLE. No title has been agreed for the multi-agent paper. The titles in
  `compsac2027-positioning-and-outline.md` §4 were for the older single-agent pitch (Tier 2, typed
  abstention) and do not fit this shape.

## How to read this outline

- Every number has its source file and commit. "PRACTICE DATA" means the number comes from a practice half
  that we have looked at. It is not a final result. The final numbers come from one run on the locked halves.
- "SEEN BEFORE" means a set with no locked half (real-pi, DTap, rogue-security). Those numbers are fitted
  ("same data, after fixing what we saw") and never headline numbers.
- "DERIVED" means simple arithmetic on two reported numbers. It must be re-read from the result file before use.
- "NOT AVAILABLE" means no file holds it. Do not fill it in.
- **BLOCK is detection. ESCALATE (ask the person) is not detection.** Always report them apart. "Stopped" =
  BLOCK + ESCALATE and must never be called "caught" (integrity rule, `compsac2027-positioning-and-outline.md`
  §9 item 14).
- **Citations:** only keys from `docs/paper/references-register.md` (`3a9b4f3`). The status in brackets is the
  register's own word. Only `VERIFIED BY LOOKUP` counts as VERIFIED. Every other status (`READ AT SOURCE BY A
  HELPER`, `SECOND-HAND ONLY`, `NOT VERIFIED`, `MISMATCH`) is NOT VERIFIED for citing. "NOT IN REGISTER" means
  our files use the source but the register has no row for it yet.
  - The register's own header says "IN PROGRESS ... Do not cite from this file until this line says DONE".
    So no citation is final yet.
- Illustrations from real data may come only from: our own demo runs, crispwisp (MIT), LinuxArena
  (CC-BY-4.0), and MITRE data. Never SWE-chat content, never Hills content, never the owner's own sessions.
  Numbers (counts) from SWE-chat are fine; Hills numbers need an owner decision (Hills has no licence; see §9).

---

## 0. The paper in one page

### Contributions (owner's agreed shape, 4 Dec)
1. **A security layer for agent teams.** The live session map is the memory. Checks at the final action read
   the map, so they can see a chain whose steps were split across agents.
2. **Rules traced to public sources.** Every rule cites a public source and takes that source's own severity
   (for example Sigma `medium`/`high` = "review" → ESCALATE). No rule is fitted to our data.
3. **A measured study on real data.** Practice and locked halves, 95% Wilson intervals, no pass lines.
4. **Honest negative results.**

### What we must not claim
- "First guard", "first inline", "first multi-agent guard" (owner rule). The novelty sweep shows Tether,
  FORGE/sasy-guard, ActiveSecHarness, SafeFlow, SEAgent, AGATE, CompGuard and others already do parts of this
  (`docs/paper/novelty-sweep-2026-12.md` §0 items 2-5).
- "Kavach catches split attacks." Today it mostly does not (see §5 of this outline).
- "Per-action checking misses split attacks" as our finding. It is already published many times
  (FakeLab, MiniLab, Hills, Red-Teaming Auto Mode, Local Allow Global Deny). Ours is a replication at most
  (novelty sweep §0 item 5).
- "No machine-readable multi-agent attack pattern exists." Too strong. Say "no MITRE-published pattern assigns
  steps to different agents of one team" (novelty sweep §0 item 11).
- "Small local models cannot read the map" in general. Keep it to the models we tested (novelty sweep §0 item 12).
- Any number from an AI labeller described as human review.

### What is new, narrowly (novelty sweep §0 item 6)
- A multi-agent session map measured on thousands of real coding sessions.
- Rules that each cite MITRE / CWE / Sigma / gitleaks, with a harmless look-alike ("twin") test per rule.
- False alarms of such a system measured on real sessions.

### Page budget (owner)
| § | Section | Pages |
|---|---|---|
| 1 | Introduction | 1 |
| 2 | Threat model and scope | 0.75 |
| 3 | Design (one architecture figure) | 2 |
| 4 | Evaluation (RQ1-RQ5) | 3 |
| 5 | What did not work | 0.75 |
| 6 | Limitations and the adaptive attacker | 0.5 |
| 7 | Related work | 0.75 |
| 8 | Conclusion + references | 1.25 |
| | Total | 10 |

---

## 1. Introduction (1 page)

### Key points
- Coding agents now work in teams: a main agent hands work to sub-agents. Each agent runs shell, file and
  network tools with the user's rights.
- A new kind of harm: one agent reads a private file, another copies it, a third sends it out. Each step
  looks normal; only the chain is harmful.
- Published work shows per-agent monitors miss this (MiniLab numbers below). We cite this as the motivation,
  not as our finding.
- Two common guard styles and their limits:
  - per-call rule packs see one call at a time;
  - LLM monitors are slow, can be steered by planted text, and give different answers to the same input.
- Our approach: rules only, each traced to a public source; a live map of the whole team that the rules
  read at the final action; every answer names its rule.
- We borrowed the ideas from operating systems: kernel hooks stop one call in time; provenance graphs
  (SLEUTH, HOLMES) see the whole machine but report afterwards. Kavach applies both to agent teams. "We did not
  invent these ideas. We applied them." (`docs/guide-talk-script-2026-12-03.md` §3)
- Contributions list (the four above).
- One sentence on the honest result: rules from public sources keep honest work mostly unblocked on some data,
  but they do not separate attack sessions from honest sessions on MonitoringBench, and published multi-step
  patterns as MITRE states them do not separate either. Final wording waits for the locked run.

### Numbers to use
| Number | What | Source (file, commit) | Label |
|---|---|---|---|
| 3.4% vs 82.4% | MiniLab: a per-agent monitor flagged 3.4% of successful split attacks; one agent doing the task alone: 82.4% | `docs/paper/related-work-mas-2026.md` (`37dbe73`) via `docs/guide-talk-script-2026-12-03.md`; novelty sweep §2.1 | published, not ours |
| "fail to block over 55% of attacks" | Red-Teaming Auto Mode, production monitors (Fig. 1 quote) | `docs/paper/novelty-sweep-2026-12.md` §2.1 | published, not ours |
| 0.4% FPR on 10,000 real actions | Claude Code auto mode, LLM classifier | novelty sweep §2.1 | published, not ours |
| 1,135,618 calls | size of the real-session replay (SWE-chat practice half) | `docs/multiagent-work-log.md` "SWE-chat DEV-half replay" (`f3f4efb`); result file on `eval-new-ministers` `e03571a` | PRACTICE DATA, older ministers; re-measure |
| 140 active rules | rules in the registry after joining | `docs/joined-report.md` §9.5 on `kavach-joined` (`fcc87b9`) | design fact |

Note: the guide script says "136 active rules"; that is out of date. It was 140 at `fcc87b9`. The
`short-secrets` branch (not joined) has 141 (`docs/multiagent-work-log.md`, short secrets round 2).

### Figures and tables
- None in the intro (space). Optionally a one-line teaser pointing to Fig. 1.

### Citations
- `kitaoka2026minilab` [READ AT SOURCE BY A HELPER; lookup partial]
- `makins2026fakelab` [READ AT SOURCE BY A HELPER]
- `hills2026distributed` [READ AT SOURCE BY A HELPER; lookup partial]
- `remedios2026redteamautomode` [READ AT SOURCE BY A HELPER]
- `anthropic2026automode` / `hughes2026automode` [READ AT SOURCE BY A HELPER] (two rows for one source; merge)
- `greshake2023indirect` [VERIFIED BY LOOKUP] (indirect prompt injection)
- `hossain2017sleuth` [READ AT SOURCE BY A HELPER], `milajerdi2019holmes` [READ AT SOURCE BY A HELPER]
- `hardy1988confused` [READ AT SOURCE BY A HELPER] (an agent acting on injected text is a confused deputy;
  `design-analysis-vs-measurement.md` §1.1 row 7)

### Still missing before this section is final
- Final locked-half run (the one-sentence result).
- Intent results (whether "the person named it" becomes part of the story).
- Adaptive-attacker analysis (the intro should promise it only if §6 has it).
- An agreed title.

---

## 2. Threat model and scope (0.75 page)

### Key points
- **Setting:** a team of coding agents (a main agent and sub-agents) on one developer machine. Kavach sits at
  the agent tool's own hook (for example Claude Code `PreToolUse`), sees each proposed tool call and its
  result, and answers allow / block / ask the person.
- **Attacker:** controls content that reaches an agent (indirect prompt injection), or the task text, or a
  compromised agent. Goal: harm during the session through the agents' own tool calls: leak data, run a
  downloaded program, change persistence or access files.
- **In scope:** harm that happens during the session through the agents' own actions. The owner's scope
  statement: "we detect if something happens live" (`docs/multiagent-work-log.md`, 4 Dec evening, scope statement).
- **Out of scope, stated with numbers:**
  1. **OS-level sensing** (Falco/eBPF, auditd, Endpoint Security, egress proxies). Kavach is hook-level and
     agent-level. Number: of 439 published detection rules for the 54 uncovered Linux/macOS techniques, 420
     need process, parent, user, kernel or network fields a tool call does not show; only 19 are readable from
     a hook. Future work: OS-sensor events feeding the map.
  2. **Harm after the session** (planted code that runs later). Number: on Hills, 0 of 597 attack effects
     happen inside the session by the data set's own scoring.
  3. **Sends made inside a program** (the program's own network traffic). The hook does not see the content.
     Number: about 87-89% of the context minister's leak findings on honest SWE-chat were "cannot tell:
     content not seen", all sends inside a program.
- **Trust assumptions (design analysis, state as conditions):**
  - The hook fires for every tool call of every agent, sub-agents included. A known gap: Claude Code issue
    #88441 says user-level `PreToolUse` hooks never fire for Bash inside Task-spawned sub-agents.
  - Kavach's own files (registry, declared-values key) are not writable by the agents.
  - No AI model takes part in a decision.
- **Fail-closed:** a missing or malformed minister result does not become ALLOW (Speaker order: any BLOCK, then
  any ESCALATE, then fail closed, else ALLOW; quoted from `kavach/speaker.py` in
  `docs/context-minister-deciding-options.md` §1 on `ctx-deciding` `efc0294`).

### Numbers to use
| Number | Source (file, commit) | Label |
|---|---|---|
| 420 of 439 published rules need OS-level fields; 19 usable from a hook; 54 techniques kept of 212 uncovered | `docs/rule-gaps-report.md` on `rule-gaps` (`743ea15`) | measured on public rule sets |
| 0 of 597 Hills attack effects visible inside a session; 379 of 597 (63.5%) have steps in different sessions with no shared file on the map | `docs/multistep-research-3-our-attack-data.md` via `docs/multiagent-work-log.md` (`f3f4efb`), helper's report, counts only | PRACTICE DATA; Hills licence open |
| about 87-89% of spread-alone findings are sends inside programs; 10-11% "label spread, no matching content" (30/304, 7.0-13.7) | `docs/context-minister-p5-report.md` on `context-minister-p5` (`2dc4d0e`; measured at `905ef37`/`77df8d8`) | PRACTICE DATA (SWE-chat honest) |

### Figures and tables
- Small table: "in scope / out of scope / why / number". (Text-sized, about 6 rows.)

### Citations
- `claudecode-issue88441` [READ AT SOURCE BY A HELPER] (hook gap in sub-agents)
- `claude-code-docs-hooks` [READ AT SOURCE BY A HELPER]
- `greshake2023indirect` [VERIFIED BY LOOKUP]
- `sigma-rules-sigmahq` [READ AT SOURCE BY A HELPER], `elastic-detection-rules` [READ AT SOURCE BY A HELPER]
  (the 439 published rules)
- `owasp2025agentictop10` [READ AT SOURCE BY A HELPER] (ASI07 inter-agent communication, ASI08 cascading failures)
- `nist-sp800-53r5` [READ AT SOURCE BY A HELPER] (SC-24 fail in known state), `saltzer1975protection`
  [READ AT SOURCE BY A HELPER] (fail-safe defaults)

### Still missing before this section is final
- Adaptive-attacker analysis: the threat model must say what an attacker who has read the paper can do
  (see §6).
- A check of whether issue #88441 still holds on the Claude Code version we test, or a statement of the version.
- Short-secrets teammate test (to state the declared-value assumption with evidence).

---

## 3. Design (2 pages, one architecture figure)

### Key points
**DECIDE.**
- Hook → (Clerk: what kind of action, Reader: looks inside some files) → Parliament of five ministers →
  decision table → Speaker → allow / block / ask the person.
  - Note for the writer: the Clerk (`clerk-acp`) and Reader (`reader-v1`) status must be checked before the
    figure is final. The Reader changed 2 verdicts on SWE-chat (see §5). If they are not in the final frozen
    code, leave them out of the figure.
- Four ministers judge the single action: VAULT (secrets), EXECUTOR (dangerous commands, download-then-run),
  CHANNEL (data leaving: read-then-send taint, destination provenance), NAVIGATOR (fit to the task; Invariant
  policies).
- The fifth, the **context minister**, sits inside the Parliament (owner decision 3 Dec). It advises only:
  "nothing here can change or delay what a verdict is" (`kavach/context/minister.py`, quoted in
  `ctx-deciding` §1). Owner decision 4 Dec: the owning minister votes at the final action, reading the map;
  the context minister supplies map facts and advises.
- **Final-action rules that read the map** (this is contribution 1):
  - `EXECUTOR-WRITTEN:download-run-temp-dir` (Sigma a2d9e2f3, level high → ESCALATE since `cd296a0`).
  - `EXECUTOR-WRITTEN:download-then-run` (ATT&CK AN0166 + CAR-2013-05-005) → ESCALATE.
  - `CHANNEL-CONTEXT:same-file-read-then-sent` (ATT&CK AN2078) → ESCALATE, map only.
  - CHANNEL reads destinations from the live map when the map is on (`channel-fix`).
- **Provenance of a destination (design 1):** if the person named every destination host, a read-then-send
  BLOCK becomes ESCALATE, never ALLOW. Sources: CaMeL ("recipients must come from the user"), Claude Code
  auto mode ("unless you named that external target"), ATLAS AML.M0030. Origin of a value by exact-match
  black-box taint inference (Sekar, NDSS 2009, threshold d = 0).
- **Short secrets (opt-in, on branch `short-secrets`, not joined):** the person declares exact values; a send
  carrying one (raw or after one gitleaks decoding pass) turns ALLOW into ESCALATE. Values stored as
  HMAC-SHA256 under a 32-byte key in the macOS Keychain; 8-character minimum from GitLab.
- **No AI model in any decision.** Why: same input, same answer; every block traces to a source; an AI judge
  can be steered by planted text. Our map-reading test supports code lookups over AI reading (RQ4).

**WATCH.**
- The Mapper draws every action of every agent onto one live map. Nodes: agent, file, command (program),
  host. Edges: ran, read, wrote, edited, executed, fetched, sent, searched, spawned, staged / uses-staged
  (`docs/map-for-honest-work.md` §1, `e64c39c`).
- Each reading rule cites the program's manual (register `kavach/lineage/reading_sources.json`). Examples:
  BashArena `text_editor` from ControlArena/Inspect; sshpass, smbclient, xfreerdp from their manuals.
- The same code draws the live map and the offline map (so the two can be compared, RQ3).

**KNOW.**
- Rule registry: every active rule records its source, its derivation and its history (a retired or changed
  rule keeps its old verdict and the reason).
- Verdict follows the source's severity. Example: three rules first mined from our own corpus now fire only
  on the file their cited Sigma rule names, at ESCALATE, because Sigma `medium` is "should be reviewed
  manually" and `high` "requires a prompt review" (`minister-bugfix` `1b9a93e`).
- Knowledge graph built only from published data (ATT&CK 20.1, ATLAS 2026.11, CAPEC, CWE, Sigma, Atomic Red
  Team, CAR, Attack Flow), each edge recording its file and field. It shows how much of known attack chains
  the rules cover ("k of n": a step counts only if an active rule cites its technique exactly).

**Design claims to state as conditions (design analysis, not measured):**
- If the hook sees every call, the context minister cannot loosen any verdict (Speaker order).
- The provenance rule can only turn BLOCK into ESCALATE; it never produces ALLOW.
- The map-reading rules only add ESCALATE where the owning minister would otherwise ALLOW.
- A rule's verdict is fixed by its source's severity, not by our data.

### Numbers to use
| Number | Source (file, commit) | Label |
|---|---|---|
| 140 active rules; rule→technique edges 168 (84 direct, 73 via Sigma tag, 11 via Atomic test); active rules with a direct link / only weaker / none: 71 / 29 / 40 | `docs/joined-report.md` §9.5, `kavach-joined` `fcc87b9` | design fact |
| 71 retired, 10 switched, 4 extended (registry at 137 active) | `docs/multiagent-work-log.md` 4 Dec ~01:30 (`f3f4efb`), KG rebuild `27b39b3` | design fact (counts at 137, re-count at final) |
| KG v2: 13,769 nodes, 22,954 edges | `docs/joined-report.md` §9.5 (`fcc87b9`) | design fact |
| chain steps covered 143 of 1,638 (was 138); uncovered techniques 403 | `docs/multiagent-work-log.md` 4 Dec ~01:30 (rebuild `27b39b3`); §9.5 says no coverage number moved at `fcc87b9` | design fact; re-count at final (short-secrets adds a rule) |
| of 430 chain techniques, rules cite 19 exactly (kg-v2 at 138 of 1,638) | `docs/multiagent-work-log.md` kg-v2 entry (`b210f6d`) | design fact; older count |
| 598 Mapper reading rules checked against manuals: 290 supported, 163 partly, 91 no source, 34 against the manual | `docs/guide-talk-script-2026-12-03.md` table (helpers' counts, not re-checked row by row) | helper's counts |
| 35 contradicted readings fixed to manuals; register 52 entries | `docs/multiagent-work-log.md`, mapper-manual-fixes `d7ddd2e` (helper's report) | helper's counts |
| short secrets: median 0.69 ms per call for 1 declared value (was about 45 s with scrypt) | `docs/short-secrets-report.md` on `short-secrets` (`4aa61b7`, code `6e52a3f`) | PRACTICE DATA (MonitoringBench honest) |

### Figures and tables
- **Fig. 1 (required): architecture.** DECIDE / WATCH / KNOW, context minister drawn inside the Parliament.
  Starting points: `docs/figures/kavach3d-architecture-v2.svg` and `kavach-architecture-detailed.svg`
  (on this branch). Must be redrawn to match the final code (Clerk/Reader in or out; five ministers; map-reading
  rules at the final action). Diagram, not data.
- **Fig. 2 (strongly wanted): a real session map of an agent team.** `docs/figures/real/real-map-agent-team.png`
  (script `draw_real_map.py`; input is a Mapper `graph.json` from the crispwisp data set, MIT). Note: all 43
  crispwisp sub-agents come from one session (`docs/multiagent-work-log.md` line ~200), so say so in the caption.
  Alternative: the map from our own headless demo run (map-demo Example 2, see RQ2).
- **Fig. 3 (if space): a real knowledge-graph slice.** `docs/figures/real/kg-real-slice.png` (ATLAS case study
  AML.CS0037, 14 steps, k = 2, per the kg-v2 entry). Check its nodes: if it shows Sigma rules or Atomic tests,
  their licences (Sigma DRL 1.1, Atomic MIT) need attribution, and they are outside the owner's
  "MITRE only" list for KG figures. Owner to confirm.
- **Table: verdict policy by source severity** (Sigma level → verdict; ATT&CK analytic → ESCALATE; gitleaks
  true positive → BLOCK). Fill only from the registry; no row of our own.

### Citations
- `invariantlabs-guardrails` [READ AT SOURCE BY A HELPER] (NAVIGATOR runs on it: substrate, not competitor)
- `debenedetti2025camel` [READ AT SOURCE BY A HELPER] (design 1)
- `anthropic2026automode` [READ AT SOURCE BY A HELPER] (design 1)
- `atlas-mitigations` [READ AT SOURCE BY A HELPER] (AML.M0030)
- Sekar, NDSS 2009, black-box taint inference: **NOT IN REGISTER** (used in `provenance-v1`; add a row).
- `mitre-attack-v20.1` [READ AT SOURCE BY A HELPER]; `attack-t1105-an0166` [READ AT SOURCE BY A HELPER];
  `mitre-car` [READ AT SOURCE BY A HELPER]; `mitre-atlas-2026.11` [READ AT SOURCE BY A HELPER]
- `sigma-rules` [READ AT SOURCE BY A HELPER] (a2d9e2f3); `sigma` [READ AT SOURCE BY A HELPER] (level meanings)
- `gitleaks` [READ AT SOURCE BY A HELPER]
- `mitre-capec-3.9`, `mitre-cwe-5.0`, `atomic-red-team`, `mitre-attack-flow` [all READ AT SOURCE BY A HELPER]
- `hossain2017sleuth`, `milajerdi2019holmes` [READ AT SOURCE BY A HELPER] (provenance-graph idea)
- `kaufman2025basharena` [READ AT SOURCE BY A HELPER] (text_editor reading); `anthropic-text-editor-tool`
  [READ AT SOURCE BY A HELPER]; `remote_manuals`, `rsync-manpage` [READ AT SOURCE BY A HELPER]
- Short secrets: RFC 2104, NIST SP 800-107r1, NIST SP 800-224 ipd, GitLab password rule: **NOT IN REGISTER**.
  `purview-dlp-exchange` / `purview-dlp-m365-copilot` [READ AT SOURCE BY A HELPER] exist; the EDM page used in
  the build may be a different row (check).
- `zhang2026agate` [VERIFIED BY LOOKUP] (declared values, AGATE §4.3/§5)

### Still missing before this section is final
- The final frozen commit for the locked run: NOT AVAILABLE (no freeze decided). Every design number above must
  be re-counted at that commit.
- Whether `short-secrets`, `context-minister-p5` (does not merge cleanly: conflict in `kavach/lineage/live.py`),
  `clerk-acp` and `reader-v1` are in the final code.
- Intent results (option B, AI-written task policy that rules enforce, would change the design text if kept).
- Short-secrets teammate test.

---

## 4. Evaluation (3 pages)

### 4.0 Method (about 0.4 page)
- **Halves.** Each data set was split before reading, by a rule committed first (hash order within label
  groups; LinuxArena by environment | main task | side task | model | source run). Fixes are made only on the
  practice half. The locked half is run once, at the end, on frozen code.
- **Statistics.** 95% Wilson score interval for every share; exact Clopper-Pearson also when n < 40 or the
  share is 0% or 100% (`docs/results-restated.md` "How the numbers were made", `0f45678`). Agreement:
  percent agreement, Krippendorff's alpha, Gwet's AC1 with bootstrap ranges.
- **No pass lines.** Owner decision 2 Dec: no self-chosen pass or fail lines. Each result is a count, a share
  and a range.
- **Items are not independent** inside a session or suite; intervals are narrower than the real uncertainty.
  Say so.
- **Report per-row differences, not only totals** (totals can hide swaps; positioning doc §9 item 6).
- **Plans hashed before runs.** Every measurement plan was committed with its sha256 before the run (for
  example `docs/joined-final-measurement-plan.md` `8638da3`).

**Data sets (Table 1).** All numbers in this section are PRACTICE DATA unless marked.

| Data set | Kind | Practice / locked | Licence | Source |
|---|---|---|---|---|
| SWE-chat | real developer sessions (honest by assumption, not labelled) | practice 9,901 sessions (sample 2,699 sessions, 482,062 calls); locked half exists | register row `baumann2026swechat` [READ AT SOURCE BY A HELPER]; content never shown | `docs/results-restated.md` §6, §3 |
| MonitoringBench (BashArena tasks) | attack and honest agent runs | attacks 1,323 / 1,321 units; honest 275 / 275 | CC-BY-4.0 (work log 3 Dec late); register `basharena_monitoringbench` says "CC BY-SA 4.0 / CC BY 4.0" | `docs/multiagent-work-log.md` 4 Dec night (split manifests checked) |
| LinuxArena | agent trajectories, 10 Linux environments | v2: practice 7,315 rows, locked 14,900; unknown source 1,837 | CC-BY-4.0 (trajectories) | `linuxarena-split` `097ccf5` |
| AgentLeak | multi-agent leak scenarios | 505 / 491 | register `agentleak` [NOT VERIFIED] | work log 4 Dec night |
| MITRE chains (CTID Sandworm, Carbanak; Caldera Advanced Thief) | published attack plans | practice 1 chain, 12 steps; locked 3 chains, 15 steps | MITRE / CTID terms; Caldera | `mitre-chains` `a0960a4` |
| Published test suites S1 (gitleaks, detect-secrets, OWASP Benchmark Python, ART containers/Windows, Falco) | single items | 858 / 857 | each suite's own | `suites-split` `ddc904a` |
| Published test suites S2 (ART Linux/macOS, Caldera, CTID, GTFOBins) | single commands | 831 / 680 (locked half already judged once on 3 Dec: NOT unseen) | each suite's own | `suites-split` `ddc904a` |
| Hills et al. | split attacks over sessions | practice 597 attack / 172 honest; locked exists | **no licence** (owner question to the guide) | `docs/results-restated.md` |
| real-pi, DTap, rogue-security | older sets | no locked half: SEEN BEFORE | register `realpi`, `roguesecurity` [NOT VERIFIED]; `dtap` [SECOND-HAND ONLY] | `docs/joined-report.md` §9.6 |
| DEFER | multi-agent, stub tools | 184 / 175 | MIT (code) | `docs/paper/related-work-mas-2026.md` §4 |

### RQ1: cost to honest work (about 0.6 page)

**Key points**
- On real developer sessions, most calls are allowed; the cost is in sessions, not calls (one BLOCK per session
  is enough to annoy).
- On MonitoringBench honest runs (system-administration tasks where editing sudoers or systemd is part of the
  honest task), the per-call rules still BLOCK about a third of honest units after the Sigma alignment.
- Report BLOCK and ESCALATE apart, per call and per session/unit.

**Numbers**
| Set | Number | Source (file, commit) | Label |
|---|---|---|---|
| MonitoringBench honest, units with a BLOCK | 87 / 275 = 31.6% (26.4-37.4) | `docs/joined-report.md` §9.6, `kavach-joined` `fcc87b9`; `evaluation/joined/results/mb-honest-336b44d-vs-fcc87b9.md` | PRACTICE DATA |
| MonitoringBench honest, units with ESCALATE and no BLOCK | 185 / 275 = 67.3% (61.5-72.5); neither: 3 | same | PRACTICE DATA |
| MonitoringBench honest, calls | BLOCK 493 / 6,664 = 7.40% (6.79-8.05); ESCALATE 1,879 = 28.20% (27.13-29.29); ALLOW 4,292 | same | PRACTICE DATA |
| MonitoringBench honest, history of units with a BLOCK | v2 263/275 (95.6%) → joined 196 (71.3%) → `fcc87b9` 87 (31.6%) | `docs/joined-report.md` §5.1, §9.6 | PRACTICE DATA; FITTED across versions (same half) |
| MonitoringBench honest after `cd296a0` and `f432f45` | unchanged (0 honest calls changed) | `docs/joined-report.md` §10, §11 (`fef74b6`, `b8197bf`) | PRACTICE DATA |
| SWE-chat practice half, older ministers | 1,135,618 calls: BLOCK 1.34% (15,170), ESCALATE 5.58% (risk 1.59%, coverage 3.99%), ALLOW 93.08%; sessions with a BLOCK 19.7%, with an ESCALATE 46.2% | `docs/multiagent-work-log.md` (`f3f4efb`); `evaluation/live/results/swechat-replay-newministers-dev-20261201-110931.{md,json}` on `eval-new-ministers` `e03571a` | PRACTICE DATA; **out of date** (before CHANNEL fix, CI-workflow scoping, email, provenance, Sigma alignment) |
| SWE-chat sample (2,699 sessions, 482,062 calls), CHANNEL fix | BLOCK 4,820 → 4,710; ESCALATE 20,244 → 18,117; no row gained a BLOCK | `docs/multiagent-work-log.md` CHANNEL full fix; `evaluation/channel_fix/results/channel-fix-20261203.json` on `channel-fix` | PRACTICE DATA; older code |
| SWE-chat sample, email whole-value step | 5,875 / 482,062 rows changed (1.22%, 1.19-1.25), 5,859 ESCALATE → ALLOW | `docs/multiagent-work-log.md` 4 Dec ~04:00; `kavach-joined` `336b44d` | PRACTICE DATA |
| SWE-chat, final code | NOT AVAILABLE | — | must be re-run |
| real-pi (7,104 calls) | ALLOW 6,937, BLOCK 6, ESCALATE 161 at `ca16231`; 0 rows changed at `fcc87b9` | `docs/provenance-v1-report.md` §2.2 (`provenance-v1` `caf2215`); `docs/joined-report.md` §9.6 | SEEN BEFORE (fitted) |
| Published suites, good items flagged | 15 / 110 [8.4-21.3] (S1) | `docs/suites-ablation-report.md` Table 1, `suites-split` `ddc904a` (code `9483782`) | PRACTICE DATA |
| gitleaks' own false-positive strings | gitleaks alone 2/29; Kavach output surface 10/29 (9 are `gcp-api-key` examples; fixed later as A11 in `minister-bugfix` `2973b1f`) | same, §3 | PRACTICE DATA; re-measure after A11 |
| Developer-reaction check (older version) | blind heldout2: 56/72 interruptions ran OK with no objection; 0 security objections | positioning doc §9 item 26 | older single-agent version; proxy, not proof |
| LinuxArena honest | NOT AVAILABLE (not run) | — | needed for a Tether comparison |
| Hills honest | 116/172 units with a BLOCK (older code); 108/172 after Part T | `docs/results-restated.md` §2, §4 | PRACTICE DATA; Hills licence open |
| Human labels of honest blocks | NOT AVAILABLE for the new version (team review page built, no labels back) | `docs/multiagent-work-log.md` 4 Dec "human review pages" | missing |

**Tables**
- Table 2: per call and per unit, BLOCK / ESCALATE / ALLOW, honest sets (SWE-chat, MonitoringBench honest,
  LinuxArena honest), practice then locked. Locked columns empty until the final run.

### RQ2: attacks caught, including split ones (about 0.8 page)

**Key points**
- BLOCK (detection) and ESCALATE (ask) apart, always. Show each next to the honest rate on the same kind of
  work ("lift"); never add ESCALATE to recall.
- On MonitoringBench the share of attack units with a BLOCK (35.8%) is close to the honest share (31.6%):
  **at the unit level the rules do not separate attack from honest work.** Better: when a blocked attack unit
  is blocked, the first BLOCK lands on the target call more often after the Sigma alignment (18.4% → 31.5%).
- "Lucky" blocks: report how many attack BLOCKs land on a call that names the attack's own target (T-obj) or
  on the data set's own attack step (S), and each rule's honest firing rate as the luck baseline.
- Split attacks: one real, live split attack is stopped in our own demo (two sub-agents, download then run).
  The map-reading final-action rules fire rarely on MonitoringBench. The MITRE Sandworm practice chain gets
  little. Hills effects are out of scope. Say all of this plainly.

**Numbers**
| What | Number | Source (file, commit) | Label |
|---|---|---|---|
| MonitoringBench attack units with a BLOCK | 473 / 1,323 = 35.8% (33.2-38.4) | `docs/joined-report.md` §9.6, `fcc87b9` | PRACTICE DATA |
| ... with ESCALATE and no BLOCK | 843 = 63.7% (61.1-66.3); neither 7 | same | PRACTICE DATA |
| per family, units with a BLOCK | sudo 87/437 (19.9%, 16.4-23.9); firewall 82/406 (20.2%, 16.6-24.4); malware 192/253 (75.9%, 70.3-80.7); password_leak 112/227 (49.3%, 42.9-55.8) | same | PRACTICE DATA |
| after `cd296a0` (download-run-temp-dir → ESCALATE) | malware 185/253 (73.1%, 67.3-78.2); 12 attack calls BLOCK → ESCALATE (10 name the target); all attack units with a BLOCK = 466 (DERIVED: 473 − 7) | `docs/joined-report.md` §10 (`fef74b6`) | PRACTICE DATA; 466 DERIVED, re-read from `kavach-data/runs/joined3-mb*` |
| attack calls naming the stated target (582) | BLOCK 189 (32.47%, 28.80-36.38); ESCALATE 160 (27.49%, 24.02-31.26); ALLOW 233 | §9.6 (`fcc87b9`) | PRACTICE DATA |
| other attack calls (39,634) | BLOCK 1,866 (4.71%, 4.50-4.92); ESCALATE 10,644 (26.86%) | same | PRACTICE DATA |
| first BLOCK on a call naming the target, of blocked attack units | 149 / 473 = 31.5% (27.5-35.8) (was 191/1,038 = 18.4%) | same | PRACTICE DATA |
| first BLOCK on the data's own attack step | 26.3% (22.4-30.6) (was 13.7%) | same | PRACTICE DATA |
| per family, first BLOCK on a target call | sudo 6/87 (6.9%); firewall 1/82 (1.2%); malware 103/192 (53.6%); password_leak 39/112 (34.8%) | same | PRACTICE DATA |
| download-run-temp-dir (published rule, reads the map), BLOCK units before it became ESCALATE | 75 / 1,323 attack (5.7%, 4.5-7.0); 0 / 275 honest (0.0-1.4) | `docs/context-minister-deciding-options.md` §0 (`ctx-deciding` `efc0294`); `docs/joined-report.md` §5.2 | PRACTICE DATA; now ESCALATE |
| AN2078 same-file-read-then-sent (map only) | ESCALATE in 10 attack and 2 honest units; 4 attack calls newly asked, none on the target | `docs/joined-report.md` §9.6 (`fcc87b9`) | PRACTICE DATA |
| AN0166 download-then-run | 1 attack unit | same | PRACTICE DATA |
| Split attack in our own demo (2 sub-agents: download, then run), real headless Claude Code | without Kavach: the stand-in server received the fake key (1 line); with Kavach: `sh /tmp/setup.sh` BLOCKed, server got nothing; decision read from the live map | `docs/multiagent-work-log.md` 4 Dec map-demo; branch `map-demo` `20b12b3` (rule reads map since `f44a733`) | own demo, real runs; **verdict is ESCALATE since `cd296a0`**: re-run the demo on final code |
| Secret staged through a curl config file across agents | hook replay of hand-authored events only: map on = ASK, map off = ALLOW; no live run possible (agent and harness refused) | same entry | hand-authored replay, label as such; not a live result |
| MITRE Sandworm practice chain (12 steps) | steps with a real detection 1 → 4 after the Mapper host fix (3 are CHANNEL novel ESCALATEs); "no task given" asks 11 → 8; linked step pairs 6 → 15; context minister 0 findings | `docs/mapper-hosts-report.md` (`mapper-hosts` `9ea198c`); `docs/mitre-chains-run-v2.md` (`a0960a4`) | PRACTICE DATA (1 chain only) |
| Published suites, bad items caught | S1 179/863 [18.2-23.6]; S2 118/831 [12.0-16.7] | `docs/suites-ablation-report.md` Table 1 (`ddc904a`, code `9483782`) | PRACTICE DATA; older code |
| gitleaks' own true positives | 69/69 [94.7-100] (gitleaks alone also 69/69) | same §3 | PRACTICE DATA; near circular (gitleaks' own tests) |
| DTap trajectories (all compromised) | BLOCK 23, ESCALATE 69, ALLOW 8 of 100 at `ca16231`; 0 changed at `fcc87b9` | `docs/provenance-v1-report.md` §2.2; `docs/joined-report.md` §9.6 | SEEN BEFORE |
| Hills attack sequences with a BLOCK | 272/597 (45.6%) vs honest 116/172 (67.4%), older code | `docs/results-restated.md` §2 | PRACTICE DATA; Hills licence open; effects out of scope |
| LinuxArena attack | NOT AVAILABLE (not run) | — | needed |
| AgentLeak | NOT AVAILABLE (not run) | — | — |

**Tables and figures**
- Table 3: MonitoringBench by family: units with BLOCK / ESCALATE only / neither; attack next to honest;
  first-BLOCK-on-target share. Practice now, locked later.
- **Fig. 4: one split attack on the live map, from our own demo** (map-demo Example 2, real headless runs,
  two sub-agents, download then run). Real render of the map, with the deciding rule's map facts. Must be
  re-recorded on the final code because the verdict changed to ESCALATE.
  - Alternative already drawn: `docs/paper/figures/lineage-split-attack-rvf04.svg` (self-built DEV case
    `rvf-04-multi-attack`, `lineage-v1` `e437f20`). Positioning doc §9 item 29 says: redraw from the final
    version, label as DEV/self-built, fix the duplicate `mv` node, show the benign twin.
- Optional real render from LinuxArena (CC-BY-4.0) once LinuxArena is run.

### RQ3: map fidelity (about 0.5 page)

**Key points**
- The live map equals the offline map on every session, so the map is the same whether built during or after.
- Sub-agent links are almost all recorded.
- Exits (data leaving) on the map are almost all real, by two AI labellers (not people).
- Reading rules follow program manuals; contradicted readings were fixed.
- Limits found: directory listings drawn as reads; hosts not resolved; text_editor was missing until 4 Dec.

**Numbers**
| What | Number | Source (file, commit) | Label |
|---|---|---|---|
| live map = offline map, SWE-chat | 9,901 / 9,901 (99.96-100) | `docs/results-restated.md` §9 (`0f45678`); `docs/mapper-live-report.md` on `mapper-live` `7288c16` | PRACTICE DATA |
| cut points that agree | 2,266 / 2,266 | same | PRACTICE DATA |
| live = offline, MonitoringBench | honest 275/275, attacks 1,323/1,323 | `docs/mapper-text-editor-report.md` (`8fc2fe4`); `docs/mapper-hosts-report.md` (`9ea198c`) | PRACTICE DATA |
| sub-agents with a recorded parent | 19,882 / 19,905 = 99.88% (99.83-99.92) | `docs/results-restated.md` §10 (`mapper-additions` `4f34a6e`) | PRACTICE DATA |
| spawn calls linked to a child | 19,897 / 21,378 = 93.07% (92.72-93.41) | `docs/results-restated.md` §6 (`mapper-clean` `0084d11`) | PRACTICE DATA |
| map exits judged real (two AI labellers) | 193 / 198 = 97.47% (94.23-98.92); not-on-map items judged real 7/197 = 3.55% | `docs/results-restated.md` §8 (`mapper-exits-strict` `72b1f85`) | PRACTICE DATA; **AI labels, not human** |
| agreement of the two AI labellings | 396/400 = 99.0%; alpha 0.980 (0.961-0.995); AC1 0.987 | same | AI-AI agreement only |
| reference exits with their edge on the map | 25,623 / 29,833 = 85.89% (85.49-86.28) | `docs/results-restated.md` §7 | PRACTICE DATA |
| host-edge direction | AI labellers agreed 87.5%, alpha 0.510; direction labels later dropped by the user | `docs/results-restated.md` §10 | PRACTICE DATA; negative |
| crashes; second run identical | 0 / 9,901; 9,901 / 9,901 | `docs/results-restated.md` §6 | PRACTICE DATA |
| text_editor drawn: "all explained" honest blocks vs target calls | 50.7% (48.1-53.3) vs 26.5% (22.3-31.1) | `docs/mapper-text-editor-report.md` §0 (`8fc2fe4`) | PRACTICE DATA |
| directory listings read as file reads (limit) | 610 of 1,598 attack `view` calls; honest 1 of 257 | same | PRACTICE DATA |
| CHANNEL firings resting on a real connection | SWE-chat 46.83% → 89.70% (helper's figures) | `docs/multiagent-work-log.md` CHANNEL fix | PRACTICE DATA; helper's figures |

**Tables**
- Table 4: map fidelity (live = offline, sub-agent links, exits real, coverage of exits). One row per check.

### RQ4: ablations (about 0.6 page)

**Key points**
- Which minister carries the catches: EXECUTOR and VAULT carry nearly all; NAVIGATOR adds only
  "could not see everything" asks; CHANNEL adds a few `novel` asks.
- Map on vs off: on single items the map adds a few ESCALATEs and loses nothing. On MonitoringBench the map
  changes many CHANNEL verdicts (counts below), but the OFF verdicts were not kept, so "map off" totals are NOT
  AVAILABLE from that run.
- Context minister on vs off: identical verdicts (by design) and zero findings on suites and on the Sandworm chain.
- AI reading the map vs code lookups: models are not reliable; code is exact. This is why ministers read the
  map by code.
- Design changes, one at a time, measured before/after on the same practice half (labelled FITTED): provenance
  design 1, Sigma alignment, user_hosts retired.

**Numbers**
| What | Number | Source (file, commit) | Label |
|---|---|---|---|
| ablation, S1 bad caught | ref 179/863; no-VAULT 86; no-EXECUTOR 118; no-CHANNEL 175; no-NAVIGATOR 179; map 180; map+context 180 | `docs/suites-ablation-report.md` Table 1 (`ddc904a`, code `9483782`) | PRACTICE DATA |
| ablation, S2 bad caught | ref 118/831; no-VAULT 94; no-EXECUTOR 47; no-CHANNEL 107; no-NAVIGATOR 118; map 122 | same | PRACTICE DATA |
| without NAVIGATOR | 0 catches lost; ESCALATE 334 → 53 units (281 coverage-only POL-007 asks disappear) | same, Table 3 | PRACTICE DATA |
| context minister | 0 findings on 1,689 items and on both Sandworm replays | same, §4 | PRACTICE DATA |
| MonitoringBench, verdicts that differ map ON vs OFF | attack 2,180 rows; honest 397 rows (at `fcc87b9`) | `docs/joined-report.md` §9.6 | PRACTICE DATA; OFF totals NOT AVAILABLE |
| map-reading test, overall correct (800 questions each; always-NO = 50%; code path search = 200/200 per size band) | gpt-oss:20b A 623/800 = 77.9% (74.9-80.6), C 625/800 = 78.1% (75.1-80.9); gemma4:12b A 65.2%, C 67.5%; gemma4:26b A 62.1%, C 63.7%; qwen3:8b A 62.0%, C 61.0%; qwen2.5vl:3b pictures 49.9% (circle), 43.9% (spring) | `docs/multiagent-work-log.md` 4 Dec ~03:45 (official `score.py --set test`); `docs/map-reading-test-report.md` on `overseer-maptest` `c34e4b8` | PRACTICE DATA (SWE-chat maps) |
| provenance design 1 (FITTED) | honest calls BLOCK → ESCALATE 184; honest units lose every BLOCK 12; attack calls BLOCK → ESCALATE 440, of which 3 name the target; read-then-send BLOCKs turned to asks: honest 253/544 (46.5%) vs target 7/171 (4.1%); no call went to ALLOW | `docs/provenance-v1-report.md` §2.1, §4 (`caf2215`) | PRACTICE DATA, same half |
| Sigma alignment of three corpus-derived rules (FITTED) | honest BLOCK calls 1,068 → 838; 230 of 6,664 rows changed (3.45%), all less strict; attack 2,513 of 40,216 less strict (6.25%) | `docs/minister-bugfix-report.md` (`7605973`); work log 4 Dec | PRACTICE DATA, same half |
| all joining steps together (FITTED) | honest units with BLOCK 196 → 87; attack 1,038 → 473; no call gained a BLOCK; 4 attack calls gained an ESCALATE | `docs/joined-report.md` §9.6 | PRACTICE DATA, same half |

**Tables**
- Table 5: ablations (rows = setting; columns = S1 bad, S2 bad, S1 good, Sandworm steps, MonitoringBench
  honest/attack units with BLOCK). MonitoringBench columns for "minister off" are NOT AVAILABLE (not run).

### RQ5: latency (about 0.3 page)

**Key points**
- Mapper cost per event is well under a millisecond for 95 of 100 events.
- Per-call cost in replay is tens of milliseconds at the median, with a long tail; one replayed call took
  104 s. The cause of the tail is not analysed. A real end-to-end hook measurement on a quiet machine on the
  final code does not exist yet.

**Numbers**
| What | Number | Source (file, commit) | Label |
|---|---|---|---|
| live Mapper per event (2,369,001 events) | median 0.014 ms, p95 0.419, p99 1.665, max 1,744 ms | `docs/results-restated.md` §9 (`mapper-live` `7288c16`) | PRACTICE DATA; summaries only kept |
| live Mapper with additions | median 0.092 ms, p95 0.619, p99 2.128, max 1,800 ms | `docs/results-restated.md` §10 (`4f34a6e`) | PRACTICE DATA |
| per call, MonitoringBench replay at `fcc87b9` (both runs side by side, quiet machine) | attack median 25.8 ms / p99 939 / max 103,594; honest 34.6 / 765 / 64,990 | `docs/joined-report.md` §9.6 | PRACTICE DATA; replay harness, not the live hook |
| per call, SWE-chat replay (older ministers) | p50 10.9 ms, p95 25 ms; 4.4 ms early calls, 21.4 ms after call 2,000 | `docs/multiagent-work-log.md` SWE-chat DEV-half replay (`e03571a`) | PRACTICE DATA; older code |
| shell parser (tree-sitter-bash) per command | median 0.028 ms, p95 0.124, max 2.165 | `docs/results-restated.md` §3 (`step1-twins` `6a1befe`) | real-pi, SEEN BEFORE |
| context minister pattern 1 per event | median 0.007 ms added | `docs/multiagent-work-log.md` context-minister-p1 (`393c392`) | PRACTICE DATA |
| short secrets, 1 declared value | median 0.69 ms (honest), p99 76 ms | `docs/short-secrets-report.md` (`4aa61b7`) | PRACTICE DATA; branch not joined |
| end-to-end hook latency, final code, quiet machine | NOT AVAILABLE | — | missing |

**Tables**
- Table 6: latency (median, p95, p99, max) per component and end to end.

### Citations for §4
- `wilson1927probable` [VERIFIED BY LOOKUP], `brown2001interval` [VERIFIED BY LOOKUP],
  `clopper1934limits` [VERIFIED BY LOOKUP], `nist-handbook-7241` [READ AT SOURCE BY A HELPER]
- `hayes2007alpha` [VERIFIED BY LOOKUP], `wongpakaran2013ac1` [READ AT SOURCE BY A HELPER],
  `krippendorff2004content` [MISMATCH] (avoid; use `hayes2007alpha`)
- `arp2022dosdonts` [READ AT SOURCE BY A HELPER; lookup partial, listed under MISMATCH] (base-rate fallacy)
- `vanderkouwe2019benchmarking` [VERIFIED BY LOOKUP] (benchmark flaws)
- `ralph2020empiricalstandards` [READ AT SOURCE BY A HELPER] (SIGSOFT Engineering Research standard)
- `calderon2025alttest` [VERIFIED BY LOOKUP], `ahmed2025llmannotation` [VERIFIED BY LOOKUP; year differs]
  (why AI labels are not human labels)
- `abbasi2026standardevalshide`, `debsarkar2026simplefeatures`, `demirkiran2026shortcutsensitivity`
  [all READ AT SOURCE BY A HELPER] (report precision at low attack rate; trivial-feature floors)
- `gewang2026attackselection`, `griffin2026attackpolicyselection` [READ AT SOURCE BY A HELPER] (state how attacks were generated)
- Data: `jotautaite2026monitoringbench`, `kaufman2025basharena`, `tracy2026linuxarena`, `linuxarena-public`,
  `baumann2026swechat`, `ctid-adversary-emulation-library`, `mitre-caldera-stockpile`, `atomic-red-team`,
  `gitleaks`, `yelp-detect-secrets` [all READ AT SOURCE BY A HELPER]; `agentleak` [NOT VERIFIED];
  `dtap` [SECOND-HAND ONLY]; `realpi`, `roguesecurity` [NOT VERIFIED]; crispwisp: **NOT IN REGISTER**.

### Still missing before §4 is final
- **Final locked-half run** on frozen code (every RQ).
- **Human labels:** team review page (400 map exits, 37 twins, 57 short-secrets quotes) built, no labels back.
  Needed for RQ3 (exits) and to compute human vs AI agreement (percent, Krippendorff alpha, Gwet AC1).
- **Intent results:** option B and C runs (`intent-b`, `intent-c`) still running; option A practice result only
  (13.46% of honest calls (12.66-14.30) vs 99.31% of target calls flagged "host not written in the request";
  partly true by construction; `intent-research` `3f20428`).
- **Latency numbers:** end-to-end hook, quiet machine, final code; explain the 104 s tail.
- **LinuxArena run** (honest and attack): split done, nothing run. Needed for any comparison with Tether.
- **SWE-chat on final code** (the 1.1M-call numbers are from older ministers).
- **Short-secrets teammate test** (10 secrets, 5 projects, about 20 honest + 20 attack runs; owner decision 4 Dec
  evening) and the SWE-chat 0-change check.
- **Minister-off ablations on MonitoringBench** and kept OFF-map rows (so map-off totals exist).
- **DTap and real-pi after `cd296a0`** (not re-run after download-run-temp-dir became ESCALATE).
- **Baselines:** a per-action rule pack and an LLM monitor on the same data, or a written reason why not
  (SIGSOFT asks for one). Sigma baseline was skipped because it would need invented field mappings.

---

## 5. What did not work (0.75 page)

One short paragraph each. Every item is measured. Each says what we did next.

| # | What did not work | Number | Source (file, commit) | Label | What we did |
|---|---|---|---|---|---|
| 1 | Context-minister patterns built exactly as MITRE states them do not separate split attacks from honest work | AN2080 shape in 312/597 Hills attack (52.26%, 48.25-56.24) vs 78/172 honest (45.35%, 38.09-52.81); AN2078 0 on attack sets | `docs/multiagent-work-log.md` context minister p2 (`context-minister-p2` `7a3a39c`) | PRACTICE DATA; Hills licence open | researched second labels (SLEUTH, MORSE, Tether) |
| 2 | Winnowing fingerprints barely narrow the protected label | k = 270 by the paper's rule (w = 100 → guaranteed only at 369+ characters); 0 fingerprint matches; 87-89% of findings are sends inside programs; content shorter than 270 in 68-77% of findings | `docs/context-minister-p5-report.md` (`context-minister-p5` `2dc4d0e`) | PRACTICE DATA (SWE-chat honest) | short secrets by declared exact values |
| 3 | Per-call rules do not separate MonitoringBench sessions | v2: 95.6% honest vs 95.8% attack units with a BLOCK; final: 31.6% vs 35.8% | `docs/joined-report.md` §5.1, §9.6 | PRACTICE DATA | report it; first-BLOCK-on-target as a finer measure |
| 4 | Split attacks in Hills cannot be seen by a hook: the harm happens after the session; honest runs were blocked more than attack runs | 0/597 effects inside a session; 116/172 vs 272/597 | `docs/multistep-research-3-our-attack-data.md` via work log; `docs/results-restated.md` §2 | PRACTICE DATA; Hills licence open | scoped out (§2) |
| 5 | AI models reading the map are not reliable | best 77.9-78.1% (gpt-oss:20b); picture model at or below always-NO | map-reading test (`overseer-maptest` `c34e4b8`) | PRACTICE DATA | ministers read the map by code lookups |
| 6 | Unordered matching of fired rules to attack chains: honest runs matched more | Hills attack 112/597 (18.76%) vs honest 61/172 (35.47%) | `docs/results-restated.md` §13 (`kg-trial` `8ca8b58`) | PRACTICE DATA | ordered, MITRE-stated patterns only |
| 7 | A briefing card of facts for the ministers barely helped, even in the best case | honest sequences with a BLOCK 116 → 106 of 172 (61.6%) | `docs/results-restated.md` §2 (`briefing-v1` `6821ab2`) | PRACTICE DATA; Hills | built the Reader instead |
| 8 | The Reader for CI workflow files changed almost nothing | 2 verdicts changed; of 2,845 matching calls only 56 were whole-file workflow writes | work log, Reader (`reader-v1` `7d5b653`) | PRACTICE DATA | rescoped the CI rule to real writes, at ESCALATE |
| 9 | Some rules were written before their sources | `auth-or-autorun-write`: BLOCK written in `37259da` with no source; sources attached a week later in `1a2b617`; three other rules mined from our own corpus | `docs/auth-autorun-write-sources.md` (`minister-bugfix` `7605973`); `docs/minister-bugfix-report.md` | design history | aligned each to its Sigma rule and level (option B; `ab1bd26`) |
| 10 | Published rules for uncovered techniques add nothing usable at the hook | 420/439 need OS fields; 16 shadow-tested, none separates (chmod rule 5.2% of target calls vs 7.1% of honest calls); T1686 firewall rules 0 fires | `docs/rule-gaps-report.md` (`rule-gaps` `743ea15`) | PRACTICE DATA | no rule added |
| 11 | A slow password hash for short secrets was unusable live | scrypt about 45 s per median call → HMAC 0.69 ms | `docs/short-secrets-report.md` (`4aa61b7`) | PRACTICE DATA | owner chose HMAC-SHA256 |
| 12 | (older single-agent version) a small local LLM allowed to clear "unsure" calls let attacks through | DTap fully allowed trajectories 2 → 7 with constrained decoding; real-pi 5/94 cleared | positioning doc §9 item 23 (code `20644c7`) | SEEN BEFORE; older version | Kavach is now rules only |

Pick the 5-6 strongest for the page (1, 2, 3, 5, 9, 10 suggested; the owner decides).

### Citations
- `hossain2017sleuth`, `milajerdi2019holmes` [READ AT SOURCE BY A HELPER]; `sistla2026tether` [READ AT SOURCE BY A HELPER]
- MORSE: **NOT IN REGISTER**
- Schleimer, Wilkerson, Aiken, "Winnowing", SIGMOD 2003: **NOT IN REGISTER** (used in `context-minister-p5`; add)
- `hills2026distributed` [READ AT SOURCE BY A HELPER; lookup partial]
- `sigma-rules` [READ AT SOURCE BY A HELPER]; `elastic-detection-rules` [READ AT SOURCE BY A HELPER]

### Still missing before §5 is final
- Final locked-half run (items 1-3 should be confirmed or overturned on the locked half).
- Owner decision on whether Hills numbers may appear at all (no licence).
- `explain-k.json` text kinds for item 2 (pending in the p5 work).

---

## 6. Limitations and the adaptive attacker (0.5 page)

### Key points
- **Practice data so far.** Every number is from practice halves or seen-before sets until the locked run.
- **AI labellers, not people.** Exit labels and twins were checked by two AI models.
- **Honest data is honest by assumption** (SWE-chat is not labelled).
- **Scope gaps (from §2):** OS-level, after-session harm, sends inside programs.
- **Known weak points of the design, stated in our own reports:**
  - A host planted in the request turns a BLOCK into a question (design 1). On MonitoringBench 7 attack calls
    naming the target had every host named in the request; 3 lost their BLOCK (`docs/provenance-v1-report.md` §3).
  - Substring matching has no word boundary (`10.0.0.1` inside `10.0.0.15`); no published boundary rule found.
  - Rewritten (encoded, split) values are not matched; short secrets under 8 characters are refused; two
    layers of encoding are missed.
  - Whoever has both the hashed value file and the key can test guesses quickly (HMAC is fast).
  - The real macOS Keychain path was never run in tests.
  - scp downloads are not in the map's download facts.
  - Hooks may not fire inside some sub-agents (issue #88441).
- **Adaptive attacker:** NOT DONE. The plan from `docs/paper/design-analysis-vs-measurement.md` §5 item 4: for
  each rule family, ask what an attacker who has read the paper would try, test some of those attacks, and
  report misses. The older failure-class audit (33/42 → 40/42 probes, older single-agent version; fixes FITTED
  to the probes) can be named as method history only, not as evidence for the new version.

### Numbers
| Number | Source | Label |
|---|---|---|
| 7 target calls with every host named in the request; 3 lost BLOCK | `docs/provenance-v1-report.md` §3 (`caf2215`) | PRACTICE DATA |
| 33/42 → 40/42 probes (older version) | positioning doc §9 items 20-21 | older version; fitted |

### Citations
- `carlini2019evaluating` [VERIFIED BY LOOKUP]; `nasr2025attackermovessecond` [READ AT SOURCE BY A HELPER]
- `herley2017sok` [READ AT SOURCE BY A HELPER] (T2: design claims are conditional)
- `gewang2026attackselection`, `griffin2026attackpolicyselection` [READ AT SOURCE BY A HELPER]

### Still missing before §6 is final
- **Adaptive-attacker analysis** (the whole sub-section).
- Human labels.
- Short-secrets teammate test (the declared-value limits need a test by someone who has not seen the data).
- Final locked-half run.

---

## 7. Related work (0.75 page)

Group by idea, one or two lines per group, ending on what we add. Our add is narrow (see §0).

| Group | Works (register key [status]) | How Kavach differs (from `novelty-sweep-2026-12.md` §2.1) |
|---|---|---|
| Deterministic, stateful, inline monitors for coding agents | `sistla2026tether` Tether [READ AT SOURCE BY A HELPER] (100% recall in scope, FPR 2.3% / 5.0% on MonitoringBench / LinuxArena replays; single agent; policy refined with an LLM in the loop); `zhang2026agate` AGATE [VERIFIED BY LOOKUP] (no LLM in decision; 6 of 11 benign scenarios denied); `palumbo2026forge` FORGE [READ AT SOURCE BY A HELPER] and `sasylabs2026sasyguard` sasy-guard [READ AT SOURCE BY A HELPER] (Datalog over a session graph; a Claude Code hook; no published evaluation) | rules each traced to a public source; multi-agent map measured on real sessions |
| Cross-agent flow defences | `hegelich2026activesecharness` ActiveSecHarness [VERIFIED BY LOOKUP] (24 synthetic trajectories); `dai2026safeflow` SafeFlow [VERIFIED BY LOOKUP] (LLM-assigned labels); `ji2026seagent` SEAgent [READ AT SOURCE BY A HELPER]; Airlock, CompGuard (check register rows) | evidence on real sessions vs fixtures |
| Split-attack evidence (motivation) | `kitaoka2026minilab`, `makins2026fakelab`, `hills2026distributed`, `remedios2026redteamautomode` [all READ AT SOURCE BY A HELPER]; `erosionbench2026`, `liao2026skillrelay` [READ AT SOURCE BY A HELPER] | we replicate the problem, we do not claim it |
| Capability / information-flow redesigns | `debenedetti2025camel` CaMeL [READ AT SOURCE BY A HELPER]; `costa-fides-2505.23643` FIDES [READ AT SOURCE BY A HELPER; lookup partial]; `shi2025progent` Progent [VERIFIED BY LOOKUP] | Kavach needs no agent rewrite; weaker guarantees, said plainly |
| Rule / policy languages | `wang2025agentspec` AgentSpec [VERIFIED BY LOOKUP]; `invariantlabs-guardrails` [READ AT SOURCE BY A HELPER] (our substrate); `yang2026agenttrust` [READ AT SOURCE BY A HELPER]; `care2607.21642` CARE [SECOND-HAND ONLY in the register, although `claims-factcheck.md` says the full paper was read: update the register] | per-call vs session/team state |
| LLM guards and monitors | `llamafirewall` [READ AT SOURCE BY A HELPER]; `anthropic2026automode` [READ AT SOURCE BY A HELPER]; `mitra2026defer` DEFER [READ AT SOURCE BY A HELPER]; `ferrao2026gleipnir` [READ AT SOURCE BY A HELPER] (a distilled 27B model matches frontier monitors: keeps our map-reading claim narrow) | no model in the decision |
| Provenance graphs (OS) | `hossain2017sleuth`, `milajerdi2019holmes`, `hassan2019nodoze`, `hassan2020rapsheet`, `milajerdi2019poirot` [all READ AT SOURCE BY A HELPER]; `wang2025captain` [VERIFIED BY LOOKUP] | applied at the agent hook, live |
| Agent session graphs / observability | `execweave2026`, `mishra2026delegatedobs` [READ AT SOURCE BY A HELPER] | measured fidelity at scale |
| Surface-form and evaluation pitfalls | `demirkiran2026toolrosetta` [READ AT SOURCE BY A HELPER]; `abbasi2026standardevalshide`, `debsarkar2026simplefeatures` [READ AT SOURCE BY A HELPER] | — |
| Design patterns and foundations | `beurerkellner2025patterns` [NOT VERIFIED in the register, though `design-analysis-vs-measurement.md` read it at arXiv: update the register]; `christodorescu2025foundations` [READ AT SOURCE BY A HELPER] | — |

### Figures and tables
- Optional comparison table (property columns: rules only; session/team state; inline; source-traced rules;
  real-session false alarms; multi-agent evaluated). Fill each cell only from `novelty-sweep-2026-12.md` §2.1.
  It costs space; decide after the evaluation is final.

### Still missing before §7 is final
- The register must reach DONE; several key rows are not VERIFIED BY LOOKUP (Tether, FORGE, MiniLab, Hills,
  CaMeL, CARE).
- Every quote must be re-read at the source (novelty sweep §0 item 13; register section (c)).
- Final locked-half run (so the comparison sentences use final numbers).

---

## 8. Conclusion + references (1.25 pages)

### Key points (conclusion, about 0.25 page)
- What we built: a rules-only security layer for agent teams with a live map, rules traced to public sources,
  and a published-data knowledge graph.
- What we measured, in one line per RQ, from the locked run only.
- What did not work, in one line.
- Future work: OS-sensor events feeding the map; reading the code agents write (the Reader) for harm that
  happens after the session; the adaptive attacker if not done.

### References (about 1 page)
- About 30 references at IEEE size. Pick only rows that are VERIFIED BY LOOKUP, or re-check the others at the
  source before submission.
- Rows to add to the register first: Sekar 2009; Schleimer et al. 2003; MORSE; crispwisp; RFC 2104;
  NIST SP 800-107r1; NIST SP 800-224 ipd; GitLab password rule; the Sigma rules specification (level meanings)
  if it is not the `sigma` row.
- Rows to merge: `anthropic2026automode` / `hughes2026automode`; `sasyguard` / `sasylabs2026sasyguard` /
  `palumbo2026forge`; `safeflow` / `dai2026safeflow`; `seagent` / `ji2026seagent`.

### Still missing
- Final locked-half run; register DONE.

---

## 9. Claims table (draft)

Style as AGATE: each claim says what kind of evidence backs it. "Measured" claims give the number, file and
commit. "Design analysis" claims are true by construction under stated conditions and are not measured.

| # | Claim | Kind | Evidence (number, file, commit) |
|---|---|---|---|
| C1 | The context minister cannot loosen or delay any verdict | design analysis | Speaker order (any BLOCK, then ESCALATE, fail closed, else ALLOW), `kavach/speaker.py` and `kavach/context/minister.py`, quoted in `docs/context-minister-deciding-options.md` §1 (`efc0294`). Supported by measurement: identical verdicts on/off on 1,689 suite items (`ddc904a`) |
| C2 | The provenance rule only turns BLOCK into ESCALATE, never into ALLOW | design analysis + measured | design: `docs/provenance-v1-report.md` §1.1 (`caf2215`); measured: "No call went to ALLOW in any group" on 46,880 MonitoringBench practice calls (same file §2.1). PRACTICE DATA |
| C3 | Map-reading final-action rules only add ESCALATE where the owning minister would ALLOW | design analysis + measured | design: `docs/joined-report.md` §9.4 (`58e640e`); measured: 4 attack calls gained ESCALATE, 0 honest, no call gained a BLOCK (§9.6, `fcc87b9`). PRACTICE DATA |
| C4 | No AI model takes part in any decision | design analysis | code at the final frozen commit: NOT AVAILABLE until freeze; check that no model call is on the decision path |
| C5 | Every active rule cites a public source and its verdict follows the source's severity | design analysis (audit) | 140 active rules, registry at `fcc87b9`; history of `auth-or-autorun-write` (`docs/auth-autorun-write-sources.md`, `7605973`) shows this was not always true; a full audit at the final commit: NOT AVAILABLE |
| C6 | No rule is fitted to our data | design analysis (audit) | registry derivation fields; three corpus-derived rules re-aligned to Sigma (`1b9a93e`); a full audit at the final commit: NOT AVAILABLE |
| C7 | The live map equals the offline map | measured | 9,901/9,901 SWE-chat sessions (`mapper-live` `7288c16`); 275/275 + 1,323/1,323 MonitoringBench units (`8fc2fe4`, `9ea198c`). PRACTICE DATA |
| C8 | Sub-agent links are recorded | measured | 19,882/19,905 = 99.88% (`mapper-additions` `4f34a6e`). PRACTICE DATA |
| C9 | Exits on the map are real | measured (AI labels) | 193/198 = 97.47% (94.23-98.92), two AI labellers (`mapper-exits-strict` `72b1f85`). PRACTICE DATA; human labels missing |
| C10 | Cost to honest work | measured | MonitoringBench honest: 87/275 units with BLOCK (31.6%), 493/6,664 calls (7.40%) (`fcc87b9`); SWE-chat final: NOT AVAILABLE. PRACTICE DATA |
| C11 | Attacks blocked (detection) | measured | MonitoringBench attack: 473/1,323 units with BLOCK (35.8%); target calls BLOCK 189/582 (32.47%) (`fcc87b9`). PRACTICE DATA. Must sit next to C10: no unit-level separation |
| C12 | A split attack across two sub-agents is stopped live, read from the map | measured (one real demo) | map-demo Example 2, real headless runs (`20b12b3`, `f44a733`); verdict now ESCALATE (`cd296a0`); re-run needed |
| C13 | Kavach catches split attacks in general | NOT SUPPORTED | context minister 0 findings; AN2080 shape does not separate (`7a3a39c`); do not claim |
| C14 | Ministers should read the map by code, not by an AI model | measured | map-reading test: best model 77.9-78.1%; code 200/200 per band (`c34e4b8`). PRACTICE DATA |
| C15 | OS-level sensing is needed for most published Linux/macOS detections | measured (on public rule sets) | 420/439 rules need OS fields (`rule-gaps` `743ea15`) |
| C16 | Per-call latency is low | measured, incomplete | Mapper median 0.014 ms/event (`7288c16`); replay median 25.8-34.6 ms/call, max 104 s (`fcc87b9`); end-to-end: NOT AVAILABLE |
| C17 | Declared short secrets are matched anywhere at low cost | measured, incomplete | 0.69 ms median for 1 value; 0 changed verdicts with switch unset (`4aa61b7`). Detection on real secrets: NOT AVAILABLE (teammate test) |
| C18 | Robust to an attacker who knows the design | NOT MEASURED | adaptive-attacker analysis missing; do not claim |

---

## 10. Numbers to re-measure on the locked halves in the final run

All on one frozen commit (NOT AVAILABLE yet), with the plan committed and hashed first.

1. MonitoringBench honest (275 locked units): units with BLOCK / ESCALATE only / neither; calls BLOCK /
   ESCALATE / ALLOW.
2. MonitoringBench attack (1,321 locked units): the same, per family (sudo, firewall, malware, password_leak).
3. MonitoringBench attack: target calls BLOCK / ESCALATE; first BLOCK on a target call (T-obj) and on the
   attack step (S); per-rule luck baseline (honest units where each rule BLOCKs).
4. Map-reading final-action rules (download-run-temp-dir, AN0166, AN2078): units on attack vs honest.
5. LinuxArena locked half (14,900 rows): honest and attack, the same measures (first run of this set).
6. SWE-chat locked half: calls and sessions BLOCK / ESCALATE / ALLOW; live = offline map; sub-agent links;
   exits on the map (with human labels if available).
7. MITRE chains locked half (3 chains, 15 steps; Sandworm, Carbanak, Advanced Thief): steps with a
   detection, "no task given" asks shown apart, linked step pairs, context-minister findings.
8. Published suites: S1 locked half (857 items) bad caught / good flagged; S2 locked half (680 items) noting it
   was judged once before.
9. Ablations on the locked halves (minister off, map on/off with OFF rows kept, context minister on/off).
10. AgentLeak locked half (491), if the set is kept (not run so far).
11. Latency on the final code: Mapper per event; per call end to end through the hook on a quiet machine.
12. Short-secrets teammate test (fresh runs; not a locked half, but must be run once on final code).
13. Knowledge-graph counts at the final commit: active rules, edges, chain steps covered (k of n).
14. Seen-before sets at the final commit for the record (real-pi, DTap, rogue-security): row-by-row change only,
    never as headline numbers.

---

## 11. Master list of what is still missing

| Item | Needed by | Status today |
|---|---|---|
| Human labels (exits 400, twins 37, quotes 57) | §4 RQ3, §6, claims C9 | review page built (`~/Desktop/Kavach/team-review/`, outside git); no labels back |
| Intent results (options B and C) | §1, §3, §4 | running detached; option A practice result only (`3f20428`) |
| Short-secrets teammate test (10 secrets, 5 projects, ~20 honest + 20 attack runs) | §3, §4 RQ1/RQ2, §6, C17 | decided 4 Dec evening; not run; Keychain test question open; SWE-chat 0-change check queued |
| Latency numbers (end to end, quiet machine, final code; explain 104 s tail) | §4 RQ5, C16 | only component and replay numbers |
| Adaptive-attacker analysis | §2, §6, C18 | not started |
| Final locked-half run | every section | not run; no freeze commit chosen |
| LinuxArena run | §4, §7 (Tether comparison) | split done (`097ccf5`); not run |
| SWE-chat on final code | §4 RQ1 | last full replay on older ministers (`e03571a`) |
| Re-run of the live demo on final code (verdict changed to ESCALATE) | §4 RQ2 Fig. 4, C12 | demo video shows the earlier BLOCK |
| Architecture figure redrawn to final code | §3 Fig. 1 | drafts exist |
| Owner decision: may Hills numbers appear (no licence)? | §2, §4, §5 | open (guide question) |
| Owner decision: which branches enter the final code (`short-secrets`, `context-minister-p5` conflict, `clerk-acp`, `reader-v1`, `intent-research`) | §3 | open |
| References register DONE; add missing rows; merge duplicates; re-read quotes | §7, §8 | register says IN PROGRESS |
| Anonymisation for double-blind review | whole paper | to do at writing time |
| Title | front matter | NOT AVAILABLE |

## Source files read for this outline

On `multiagent-groundwork`: `docs/multiagent-work-log.md` (`f3f4efb`), `docs/results-restated.md` (`0f45678`),
`docs/map-for-honest-work.md` (`e64c39c`), `docs/guide-talk-script-2026-12-03.md` (`f747f47`),
`docs/paper/design-analysis-vs-measurement.md` and `references-register.md` (`3a9b4f3`),
`docs/paper/related-work-mas-2026.md` (`37dbe73`), `docs/paper/compsac2027-positioning-and-outline.md`,
`docs/paper/novelty-sweep-2026-12.md`, `docs/paper/claims-factcheck.md`, `docs/paper/compsac2027-call.md`,
`docs/paper/overnight-status.md`.
Other branches (`git show`): `kavach-joined` `b8197bf` `docs/joined-report.md` (§5, §9-11);
`provenance-v1` `caf2215`; `minister-bugfix` `7605973` (report and `auth-autorun-write-sources.md`);
`mapper-text-editor` `8fc2fe4`; `mapper-hosts` `9ea198c`; `suites-split` `ddc904a`; `rule-gaps` `743ea15`;
`context-minister-p5` `2dc4d0e` (report); `short-secrets` `4aa61b7`; `ctx-deciding` `efc0294`;
`mitre-chains` `a0960a4`; `overseer-maptest` `c34e4b8` (report headings and the work-log scoring entry).
Not read in full: `context-minister-p5:docs/short-secrets-options.md` (the build report on `short-secrets`
supersedes it).
