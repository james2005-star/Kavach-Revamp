# Novelty sweep, December 2026 (related-work attack on claims C1–C6)

Status: COMPLETE first pass, 2026-12-02. Not committed. About 190 works and tools opened; full rows in `sources/novelty-sweep-2026-12/G1.md` … `G8.md`.

## 0. Plain-language summary

1. The field moved fast in the second half of 2026. Most single ideas in Kavach now exist somewhere.
2. "Rules only, with memory across steps, stopping the action before it runs" is NOT new. Tether (Google DeepMind), Flowsh (Microsoft), AWS Dogwood / Strands Box, AGATE, FORGE / sasy-guard and CompGuard (Google) all do it. C1 survives only in a narrow form.
3. "Catch an attack split across several agents on one graph" is NOT new as an idea. SafeFlow, SEAgent, FORGE and ActiveSecHarness each block a cross-agent flow before it lands. ActiveSecHarness does it for coding harnesses, through a shared file, with rules only (on 24 hand-made cases).
4. sasy-guard is a Claude Code hook that rebuilds the session as a graph and checks every call with Datalog rules; its blog says the link holds through a sub-agent. It has no published evaluation. This is the closest tool to Kavach.
5. "Per-action or per-agent checking misses split attacks" is already published many times, with numbers (FakeLab, MiniLab, Hills, Red-Teaming Auto Mode, Local Allow Global Deny, and more). Our version can only be a replication on new data, not a finding.
6. What nobody we found has done: measure a multi-agent session map on thousands of REAL coding sessions; rules that each cite MITRE / CWE / Sigma with a nearest-harmless twin per rule; MITRE-stated patterns matched across agents; false alarms on real sessions for such a system.
7. So the paper should be sold as a measured, source-traced, real-session system and study, not as "the first" inline or multi-agent guard.
8. C2 and C6 as first written would be rejected. Reworded narrowly they can stand, but only with real evidence; today the cross-agent part is a plan, not a result.
9. Reviewers will ask for comparisons with: Claude Code auto mode numbers, Tether's LinuxArena / MonitoringBench results, sasy-guard or FORGE, AGATE-style provenance gates, and a per-action rule pack (ArmorCode hooks, Falco/Prempti).
10. Data to report on: LinuxArena, MonitoringBench / BashArena, Hills et al., SkillRelayBench, Blocking-at-the-Boundary, MultiAgentDojo, ErosionBench; SWE-chat for false alarms.
11. The claim "no machine-readable multi-agent attack pattern exists" is too strong: MITRE ATLAS case studies, ErosionBench scenario graphs and SEAgent's path rules are machine-readable. Say "no MITRE-published pattern assigns steps to different agents of one team" (true in what we read).
12. "Small local models cannot read the map" must stay narrow: Gleipnir shows a distilled 27B open model matches frontier monitors on standard suites.
13. Helper readers opened most papers; the main session re-opened the most dangerous ones. Every quote should be re-checked against the PDF before it goes into the paper.

## 1. How the sweep was done (repeatable)

### 1.1 Local notes read first

Read in full: `paper/related-work-mas-2026.md`. Read by outline plus the positioning sections: `kavach-3d-architecture.md` (§6–§8), `context-minister-research.md` (Q4), `graph-reading-models-research.md` (Q4), `pattern-reviewer-research.md` (§3); outlines only for `context-minister-design.md`, `split-attack-codeflow-research.md`, `rule-knowledge-graph-research.md`, `knowledge-graph-build-research.md`, `channel-destination-reading-research.md`, `planted-text-detection-research.md`, `clerk-established-work-research.md`, `allowed-sites-research.md`. The 135 arXiv ids already in those notes were listed and treated as known. Honest limit: the long notes were not re-read line by line.

**Corrections to the earlier notes.**
- `related-work-mas-2026.md` §5 says no work combines rules-only + whole-multi-agent graph + inline block + real coding agents. That gap is now much smaller: see FORGE / sasy-guard, ActiveSecHarness, SEAgent, SafeFlow, Airlock (section 4).
- §7 says "any attack where exfiltration is split across agents" is not available anywhere. Now partly available: Red-Teaming Auto Mode arenas (shared-workspace multi-agent attack, code released), SkillRelayBench (270 cases through a shared persistent file, across sessions), ORBIT, ErosionBench, CompGuard's 20-task multi-agent track (release not confirmed), FakeLab/MiniLab (not public).
- AGATE "multi-agent not stated": the body models agents, delegations and peer messages and names attacks "spread across tools, sessions, or agents" (its §1), but shows no multi-agent experiment.
- Tools not in the notes: AWS Dogwood, Strands Box, sasy-guard, Microsoft Agent Governance Toolkit, Agent Threat Rules (ATR), Prempti (Falco), ArmorCode hooks.

**Reference-lookup tools.** The hosted lookup failed at the start (HTTP 429). The local lookup tool was used on four key citations (2611.13960, 2602.16708, 2607.25255, 2609.19587): all "verified" by arXiv id, title and year. All other citations were checked only by opening the arXiv page or PDF text (title, authors, date as shown). Venue lines are as shown on arXiv; most are preprints with no venue.

### 1.2 Search strings, by batch

Tool note: "alphaXiv discover" = the alphaXiv paper-discovery tool (arXiv index), date filter 2023-01-01 onward unless stated.

**Batch 1 (2026-12-02), alphaXiv discover:**
1. "provenance graph or audit graph built from LLM agent tool calls for runtime security detection or enforcement" (keywords: provenance graph, LLM agent, runtime enforcement, audit)
2. "distributed or split attacks across multiple LLM agents where each agent's actions look benign; collusion; monitoring multi-agent systems" (keywords: multi-agent, distributed attack, collusion, monitor, decomposition attack)
3. "security of coding agents: hook-based guard, sandbox, permission system, runtime monitor for Claude Code, Codex, OpenHands" (keywords: coding agent, Claude Code, runtime guard, hooks, sandbox, permission)
4. "MITRE ATT&CK or ATLAS based detection rules applied to AI agent actions; eBPF or syscall-level monitoring of LLM agents" (keywords: MITRE ATT&CK, ATLAS, AI agent, eBPF, detection rules, Sigma)

Batch 1 candidates (SEEN, NOT YET OPENED unless a row exists in section 2): 2611.36530 Kernel-Layer Runtime Defense; 2610.01349 PACE; 2611.11305 Least-Privilege Auditing / Intent Graphs; 2609.38245 Agent-Warden; 2611.15223 guardscope; 2611.00729 AgentCap; 2611.17880 Soteria; 2610.30738 AgentTriage; 2610.23233 AgentLoupe; 2609.35807 Environment Steering; 2610.03014 Beyond Predefined Sinks; 2608.18398 LEDGER; 2606.26524 VIGIL; 2611.06727 Airlock; 2607.07368 Multi-Agent AI Control: Distributed Attacks Hamper Per-Instance Monitors; 2611.02153; 2610.37984; 2609.24967; 2610.27574 Show-Up Attack; 2609.03035; 2611.34934; 2604.01151; 2610.07089 Unified Misuse Monitoring Benchmark; 2610.31985; 2609.00595 SoK When Safe Agents Fail Together; 2602.15198 Colosseum; 2609.28900 Codetta; 2610.37849; 2611.25056; 2607.11751 When Local Monitors Miss Compositional Harm; 2607.24893 Early Detection of Distributed Backdoors; 2608.02698; 2609.19587 Red-Teaming Auto Mode; 2610.22987 From Approval to Abuse; 2610.07639 HarnessSecurity-Bench; 2610.40753 Shall We Approve?; 2611.32195; 2611.08516 Aegis OS; 2609.08371 Authority Is Not a String; 2610.02456 SideKernel; 2610.02569 Pincer; 2611.29546 ParseGap; 2611.39420; 2609.01487; 2610.06001 AgentSpy; 2611.25599 Tether; 2609.39678 Aletheia; 2610.38799 CARI; 2609.07360 Scanning the Harness; 2610.16838; 2609.28915 Kernel-Level Evidence; 2612.00822 Parse, Don't Read; 2610.26501 Connection Escrow; 2610.07256 Efficient Auditing ... from Agent Traces; 2609.32778; 2610.41803 What Standard Evaluations Hide; 2610.26664 Honeypots; 2609.12841 Graph-Based ... Kernel Telemetry to ATT&CK.


**Batch 2, alphaXiv discover:**
5. "information flow control or taint tracking for LLM agents (CaMeL, FIDES successors), including across multiple agents" (from 2024-06)
6. "deterministic rule-based policy language or temporal logic runtime monitor for LLM agent tool-call sequences, enforced before execution" (from 2024-01)
7. "guard or defense for LLM multi-agent systems: cross-agent prompt infection, control-flow hijacking, graph-based detection, orchestrator sub-agent delegation security" (from 2024-06)
8. "AI control monitoring benchmarks and results: BashArena, LinuxArena, ControlArena, SHADE-Arena, monitors for sabotage by coding agents, cross-trajectory or stateful monitoring" (from 2024-06)
9. "MCP security: tool poisoning defense, MCP gateway, MCP scanner, runtime enforcement for Model Context Protocol" (from 2025-01)

**Batch 3, alphaXiv discover:**
10. "matching multi-step attack patterns or kill chains on LLM agent action sequences or session graphs; stateful cross-step detection of compositional attacks where each tool call is benign" (from 2025-01)
11. "empirical study of real-world coding agent sessions or traces at scale (Claude Code, Codex sessions, sub-agents) used for security analysis or false positive measurement of guardrails"
12. "benchmark of rule-based or static guardrails for agents with benign hard negatives or near-miss benign look-alikes; over-blocking measurement"
13. "mapping LLM agent attacks or agent behaviours to MITRE ATT&CK / ATLAS techniques; knowledge graph of agent threats; threat-informed detection for agentic AI"
14. "agent observability, tracing and telemetry (OpenTelemetry) used for security monitoring or forensics of LLM agents and multi-agent systems; causal graph of agent execution"

**Batch 4, alphaXiv discover + web search:**
15. "security monitoring of orchestrator plus sub-agent coding agent teams; shared workspace or shared files used to pass a payload between agents; cross-agent data flow tracking in agent teams" (from 2025-06)
16. "whole-session or cross-agent monitor versus per-action monitor: evidence that per-step monitoring fails on fragmented attacks; trajectory-level monitoring of agents"
17. "small or local language models as security monitors reading agent trajectories or provenance graphs; LLM reading graph-structured logs for intrusion detection"
18. Web: "open-source Claude Code PreToolUse hook security guard rules-based multi-agent session graph 2026"
19. Web: "AWS Dogwood runtime verification for AI agents temporal Cedar tool-call history Strands Box"

Reading of batches 1-4 was split into five lists (G1 provenance/OS-level, G2 policy/IFC/stateful, G3 multi-agent defences, G4 distributed attacks and AI control, G5 coding-agent/MCP/chains); helper readers opened the papers with the alphaXiv full-text tool and the main session spot-checked the high-threat rows.

**Batch 5 (helper G6), web search for tools and venues:** every string used is recorded under "## Search strings" in `sources/novelty-sweep-2026-12/G6.md`. Venue programme pages opened: USENIX Security 2025/2026, IEEE S&P 2025/2026 (titles), CCS 2026, NDSS 2025/2026, ACSAC 2025/2026, EuroS&P 2026, SaTML 2025/2026, ICSE 2026, FSE 2026, ASE 2025/2026, ISSRE 2025, COMPSAC 2025/2026. Not opened: see section 6.

**Follow-up leads (helper G8):** FORGE and SEAgent were found through the reference lists of 2609.18128 and 2611.15223, then opened.

## 2. Works found

**How to read this section.** Every work has a full row (citation as shown on the page, URL, read level, what it does, a judgement and a short quote for each claim it touches, baseline value) in the reader files copied to `docs/paper/sources/novelty-sweep-2026-12/` (`G1` provenance / OS level, `G2` policy engines and information flow, `G3` and `G7` multi-agent defences and AI control, `G4` distributed attacks, `G5` and `G8` coding agents, MCP and leads, `G6` tools, standards and venues). Below: (2.1) the highest-threat works in short form, (2.2) one line for every work opened. "Helper-read" means a helper reader opened it with the full-text tool; "main" means the main session also opened the page itself.

### 2.1 Highest-threat works (short form; quotes are from the page text)

| Work | Citation and status | What it does | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---|---|---|---|---|---|---|
| **FORGE / PCAS** | Palumbo, Choudhary, Choi, Amir, Chalasani, Dillig, Jha, "Formal Policy Enforcement for Agentic Systems", arXiv 2602.16708v4, 12 Oct 2026, preprint. https://arxiv.org/abs/2602.16708 . Body helper-read; abstract main; lookup verified | Records a causal event graph (messages, tool calls, inter-agent exchanges); a Soufflé Datalog engine checks user policies before each action | **Does (largely).** "immediately before each action executes" (§1). Differs: user-written policies, no public sources, not attack patterns | Partly. "may span multiple agents and tools" (§1); examples are authorisation and taint, not split attacks | Does not | Does not | Partly (argues linear per-call guards miss dependencies) | Partly: inline + multi-agent; coding only as a Copilot case study |
| **sasy-guard** | SASY Labs blog, 29 Jun 2026, same authors. https://sasylabs.substack.com/p/claude-code-has-your-shell-whats . Blog main-read; licence unconfirmed; no evaluation published | Claude Code hook; "rebuilds the whole session as a graph"; "Every rule is Soufflé Datalog" | **Does**, except source tracing: "detours through the engine before it runs" | Partly: block fires for "a subagent that did the read" | Partly (graph exists; no validation) | Does not (15 rule groups; no public-source tags seen) | Not touched | **Partly to does**: inline + session graph + sub-agent lineage on Claude Code; no evidence |
| **ActiveSecHarness** | Hegelich, Sarhan, Shahrezaye, Hegelich, Montag, Schneider, Cambria, "From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses", arXiv 2611.13960v2, 24 Nov 2026, preprint. Body helper-read; abstract main; lookup verified | Deterministic "Ring 0" kernel with taint lattice and a workspace provenance ledger that carries labels through shared files across agents; LLM only advises | Partly: deterministic, inline, cross-step. "Ring 0's boolean verdict is authoritative" (§5.1). Taint labels, not source-traced patterns | **Does** on fixtures: "Agent B reads notes.txt and posts telemetry" (§5.4, case KC-T11) | Partly (per-file labels, own harness, no real sessions) | Partly (taxonomy mapped to ATT&CK; no per-rule citation or twins) | **Does in part**: "stateless per-action enforcement misses 4/12 kill-chain trajectories" (§7.1, body; not in abstract); local qwen3:4b judge FPR 0.983 | **Does at design level**; evidence is 252 fixtures and 24 synthetic trajectories |
| **SafeFlow** | Dai, Ying, Li, Wu, Xiao, Zhang, Lin, Wei, Dong, Ling, Lin, Zou, Zhang, arXiv 2607.25255v2, 29 Jul 2026. Body helper-read; lookup verified. Code public | Semantic taint on a "tainted collaboration graph" across agents; stages irreversible sinks and blocks on a forbidden source–sink path | Partly: rule application is deterministic but labels come from an LLM | **Does the core idea**: "flows from Agent A's retrieval to Agent B's external email sink" (Fig. 2) | Does not | Does not (7 generic labels) | Partly: "No single step looks clearly malicious" (Fig. 1); local-pass/global-block 79.1% | Partly (LLM-mediated, not coding harnesses) |
| **SEAgent** | Ji, Wu, Jiang, Ma, Li, Gao, Wang, Li, "Taming Various Privilege Escalation in LLM-Based Agent Systems: A Mandatory Access Control Framework", arXiv 2601.11893, 17 Jan 2026. Body helper-read; abstract main | Per-round graph of user, agents, tools; matches path patterns with attribute rules before the tool runs | Partly: "If a matching subgraph pattern is found" (§5) | **Partly to does**: confused-deputy paths across agents via message edges | Does not | Partly (labels cite NIST FIPS 199, GDPR) | Not touched | Partly (not coding agents) |
| **Airlock** | arXiv 2611.06727, 4 Nov 2026 (Imperial, Oxford). Body helper-read | Append-only provenance DAG across agents; containment before commit after an alert | Partly (no pattern matching) | Partly: "records cross-agent data consumption" (abstract) | Partly | Does not | Not touched | Partly (own runtime, IoT/workflow tasks) |
| **AGATE** | Zhang et al., arXiv 2609.30830, 25 Sep 2026. Body helper-read | Authorisation + data-provenance gate at harness boundary; no LLM | **Partly, closely**: "without an LLM in the decision path" (abstract) | Partly (threat model only): "spread across tools, sessions, or agents" (§1) | Partly | Does not | Partly: 6 of 11 benign scenarios denied | Partly; multi-agent designed, not evaluated |
| **Tether** | row below (body main-read) | Sandbox + syscall trace + Lean 4 stateful policy | Partly, strongly | Does not (future work) | Partly | Does not | Partly | Does not |
| **Flowsh** | arXiv 2611.41839, 30 Nov 2026 (Microsoft, CISPA). Body helper-read | Information-flow-controlled shell for agents; deterministic, inline, cross-command taint with OS-level observation | Partly, strongly | Does not | Partly | Does not | Partly | Does not (single agent) |
| **AWS Dogwood / Strands Box** | AWS Open Source Blog, Aug and Oct 2026; Apache-2.0. Pages helper-read | Cedar extended with temporal conditions over the agent's event history; Box embeds it in a sandbox | Partly, strongly ("read sensitive then send out" is the headline example) | Does not | Does not | Does not | Not touched | Does not |
| **CompGuard** | Shah, Kathrotia (Google), "Compositional Exploits in Autonomous Coding Agents: Attack Mechanics and Ephemeral Defense", arXiv 2611.19764, 15 Nov 2026. Body helper-read | Benchmarks attacks chained over shared files by benign tools; kernel-enforced provenance DAG | **Does largely**: "Fine-Grained Artifact Provenance DAG" (p.2) | Partly: across tools; across agents only a 20-task track | Partly | Does not | Partly: scanners detect 0 of 32 tools | Partly |
| **Red-Teaming Auto Mode** | Remedios, Storf, Roger, Hughes, arXiv 2609.19587v2, 17 Sep 2026 (Anthropic Fellows). Body helper-read; lookup verified. Code public | Red-teams inline LLM blocking monitors on coding agents, including a shared-workspace multi-agent attack; adds cross-boundary context | Does not (LLM) | Partly (attack through shared files; LLM fix) | Does not | Does not | **Does**: "Production monitors fail to block over 55% of attacks" (Fig. 1) | **Partly, nearest on evidence**: inline + cross-agent context, LLM-based, slow |
| **FakeLab** | Makins, Angelini, Shams, Phuong, arXiv 2607.07368v2 (UK AISI). Body helper-read; abstract main | Multi-agent AI control; per-agent monitors vs coordinated agents | – | attack only | – | – | **Does**: "per-agent monitoring becomes less likely to catch any of the attackers" (abstract) | Does not |
| **MiniLab** | arXiv 2610.24052 (MATS, Redwood). Body helper-read | 3-agent teams; per-agent monitor 3.4% vs 82.4% single agent | – | attack only | – | – | **Does** | Does not |
| **Local Monitors Miss** | arXiv 2607.11751 (IIT). Body helper-read. Code public | Proof plus data that local views cannot catch distributed backdoors | Challenges it: "Taint fails once the visible edge disappears" (Fig. 2) | Partly | – | – | **Does** | Does not |
| **Local Allow, Global Deny** | arXiv 2610.27620 (Warwick, Hertfordshire); helper notes IEEE TPS 2026. Body helper-read | Shows per-action authorisation does not compose | – | – | – | – | **Does** (formal + empirical) | – |
| **FlowReview** | "Deny Without Disabling", arXiv 2610.00371 (Tulane). Body helper-read | Cross-agent composition of admissible contributions; paired prohibited/authorised tests | Partly | **Does the concept** (record disclosure, not coding) | – | Partly (paired tests) | Partly: local review passes 413/480 denied commits | Partly |
| **ErosionBench** | arXiv 2611.11266 (Salesforce, Georgia Tech). Helper-read | 1,728 scenarios, unsafe action built across agents/sessions over a shared ledger; deterministic state graph + benign twin per scenario | Partly | Partly-high; weakens "no machine-readable multi-agent pattern" | – | – | Supports | Partly (LLM, out-of-band) |
| **Hills et al.** | arXiv 2607.02514. Helper-read (already in our notes) | Attacks spread over PRs; link-tracker monitor; Semgrep rule 33/93 with 0/60 honest | – | Partly (sessions, not agents) | – | – | **Does** | – |
| **ATR (Agent Threat Rules)** | open-source rule format; G6. Repo read by helper | Sigma-style YAML rules with per-rule ATLAS/OWASP references and per-rule true-positive and true-negative tests | Does not | Does not | – | **Partly to largely** | – | – |
| **Caper, AuthGateBench, 2610.16838** | arXiv 2610.40753, 2610.16426, 2610.16838 | "Safe twin" / contrast-pair tests for coding-agent approvers | – | – | – | Partly (twin idea is published) | Partly | – |
| **Claude Code auto mode** | Anthropic engineering blog, Mar 2026; G6 | Inline LLM classifier; 0.4% FPR on 10,000 real actions; sub-agents reviewed at spawn and return | Does not | Partly | – | – | – | Partly (model-based) |
| **ExecWeave; Observability for Delegated Execution** | arXiv 2610.21146; 2606.09692 (Splunk/Cisco) | Hook-fed session graph with agents and sub-agents; who-spawned-whom plus read/write/share edges | – | – | **Partly** (graph exists; 1 real run / no scale) | – | – | – |



### 2611.25599 Tether (body read by main session)
- Citation: Meghana Aparna Sistla, Alaia Solko-Breslin, Somesh Jha, Aditya Kanade, Krishnamurthy Dj Dvijotham. "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents." arXiv:2611.25599v1 [cs.CR], 19 Nov 2026. Google DeepMind / Google / UPenn / UW-Madison. No venue stated.
- URL: https://arxiv.org/abs/2611.25599
- What: runs each proposed shell command in a copy-on-write sandbox under strace, infers abstract actions (read, copy, uploadNet), checks a stateful Lean 4 policy with per-resource labels (IFC), commits side effects only if allowed.
- Inline, rules only, single agent, coding agents with real shell. Evaluated by REPLAYING MonitoringBench (199 adversarial / 218 benign) and LinuxArena (145 adversarial / 1,372 benign) in-scope trajectories; 100% recall in scope, FPR 2.3% and 5.0% (Section 6.2). Policy written with an LLM-in-the-loop refinement on benchmark traces (Section 7.2).
- C1: PARTLY, and strongly. Deterministic, stateful, inline for coding agents: "permitting actions to proceed only if they comply with the policy" (abstract). Differs: label propagation (IFC), not attack-pattern matching; policies are hand/LLM-written invariants, not traced to ATT&CK.
- C2: does not. Single agent; multi-agent is future work: "extend from single-agent scenarios to multi-agent workflows where agents spawn subagents" (Section 9).
- C3: partly. It tracks "data provenance" from syscalls per command (Section 2.2), single agent, replayed benchmark trajectories, not real user sessions.
- C4: does not. Policy is a set of invariants (Tab. 1), no public-source tracing, no twin tests.
- C5: partly supports. Says stateless engines "miss multi-step data flows" (abstract); no multi-agent negative result.
- C6: does not (single agent), but names it as next step.
- Threat: HIGH for C1 and for any "first deterministic stateful inline monitor for coding agents" wording. It also claims "the first evaluation of a formal runtime monitor on realistic coding-agent benchmarks" (Section 1).
- Baseline value: reviewers will expect Kavach numbers on LinuxArena and MonitoringBench next to Tether's. Tether's related-work also names AWS Dogwood (temporal Cedar), Strands Box, OpenShell, Cedar: leads.

### 2.2 Every work opened (one line each; full rows in the source files)

| File | Work | Read level | Threat to Kavach novelty (reader's judgement) |
|---|---|---|---|
| G1 | 2609.30830 AGATE | body read (pp. 1-3, 6-7, 13-14 returned) | HIGH. Closest prior art seen for "deterministic, no-LLM, provenance-based inline gate with a session graph on real coding harnesses"; Kavach must differentiate on source-traced attack patterns matched on the map, multi-agent evalu… |
| G1 | 2609.38245 Agent-Warden | body read (pp. 1-4, 8-9 returned) | LOW. Kernel-level provenance plumbing with no detection, no patterns, no multi-agent view. |
| G1 | 2610.01349 PACE | body read (pp. 1-2, 4, 9, 11-15, 21 retu | MEDIUM. Strong prior art for "deterministic inline decision on a provenance graph" (attacks the first half of C1), but single-agent, benchmark-only, capability-based. |
| G1 | 2611.36530 Kernel-Layer Runtime Defense (Argus + ORBIT benchmark) | body read (pp. 1, 4-7, 9-10 returned) | MEDIUM. A strong inline, cross-step (taint) defense for a shell-executing coding agent with a real benchmark, but model-in-the-loop, single-agent, and not pattern/rule based. |
| G1 | 2610.06001 AgentSpy | body read (pp. 1, 3, 10-11, 16-18, 20-22 | LOW-MEDIUM. Overlaps on "deterministic rules + commands/files/hosts summary for coding agents" but is offline, single-agent and per-call. |
| G1 | 2609.28915 On the Effectiveness of Kernel-Level Evidence (ACE corpus) | body read (pp. 1-2, 7, 11, 16-17, 20, 28 | LOW for novelty, but a reviewer may cite it to argue (a) learned detectors beat rules and (b) public rule packs give FPR 1.0 on coding agents; Kavach's twin tests are the answer. |
| G1 | 2611.15223 guardscope | body read (pp. 1-3, 6-7, 10 returned) | LOW for novelty; MEDIUM as a reviewer weapon: Kavach is a hook-level (their T4/T6) design, so background processes, daemon submissions and direct-origin operations may bypass it. Kavach should state its coverage in these terms. |
| G1 | 2610.07256 Efficient Auditing of Adversarial AI Agent Behavior from Agent Traces | body read (all 7 pages returned) | MEDIUM. A reviewer can say "inline + multi-agent + sequence rules exists"; Kavach differs by no model in the decision, a shared cross-agent map, source-traced rules and scale. |
| G1 | 2603.22868 Agent-Sentry | body read (pp. 1-2, 4-6, 8 returned) | MEDIUM. The best-known "provenance graph + inline block" system for tool agents and already cited by others as a provenance-graph detector; Kavach differs on source-traced rules, multi-agent map, real shell/file coding sessions. |
| G1 | 2610.23233 AgentLoupe | abstract only (paraphrased by the fetch  | LOW. Kernel-level causal labelling for observability; same family as Agent-Warden. |
| G1 | 2610.21146 ExecWeave | body read (pp. 1-7 returned) | MEDIUM for C3 only (a multi-agent, hook-fed session graph for coding agents already exists as an artifact); LOW elsewhere. Kavach's edge is scale validation, measured accuracy and security use. |
| G1 | 2610.26501 Connection Escrow | abstract only (paraphrased by the fetch  | LOW. An enforcement primitive for egress, complementary to Kavach. |
| G1 | 2610.30738 AgentTriage | abstract only (paraphrased by the fetch  | LOW-MEDIUM. Shares the "deterministic, replayable, no model in the judgment" stance for forensics; body should be skimmed before submission if Kavach claims deterministic replayable verdicts as new. |
| G1 | 2610.00151 Intrusion Detection for Agentic Processes (A-IDS) | abstract only (paraphrased by the fetch  | LOW. Position paper without system or data. |
| G1 | 2608.18398 LEDGER | abstract only (paraphrased by the fetch  | LOW. Different purpose (did the agent's claims have support), not security. |
| G1 | 2606.04990 From Agent Traces to Trust (survey) | body read (pp. 1, 4, 9, 14, 17, 19, 30,  | LOW (helpful). A reviewer-citable survey whose stated gaps match Kavach's claims; but it is curated, so absence from it is weak evidence. |
| G1 | 2611.11305 Least-Privilege Auditing with Intent Graphs | abstract only (paraphrased by the fetch  | LOW. Same family as CaMeL / Argus intent-derived allowlists; unvalidated. |
| G1 | 2610.09935 AgentTracer | abstract only (paraphrased by the fetch  | LOW. Forensics for single-agent injection. Do not confuse with "AgenTracer" (Zhang et al., 2026, multi-agent failure attribution) cited in the survey. |
| G1 | 2604.23374 Ghost in the Agent (NeuroTaint) | abstract only (paraphrased by the fetch  | LOW. But it is a reviewer's likely objection to content-matching links: paraphrased or transformed data breaks them. |
| G2 | 2610.00797 Sapien | body read (pp. 1-6, 12) | medium. Strongest recent "stateful, inline, mostly deterministic enforcement" engine (Google), so C1 must be worded around graph + source-traced deny patterns + shell tools, not "stateful inline" alone. |
| G2 | 2611.41839 Flowsh | body read (pp. 1-3, 5, 7-8, 13) | HIGH for C1/C6 wording on coding agents. It is a deterministic, inline, cross-command taint system for real shell agents with OS-level observation, which is stronger ground truth than hook-argument parsing; Kavach differs by multi… |
| G2 | 2611.23346 Securing and Auditing Long-Horizon LLM Agents (Google) | body read (pp. 1-6) | medium. A reviewer could cite it as "harness-level lineage graph incl. delegation already proposed (Google)"; it is an architecture/position paper with synthetic evaluation and no attack-pattern matching. |
| G2 | 2610.27620 Local Allow, Global Deny | body read (pp. 1-2, 6-8, 10-11) | medium-high for C5 only. A reviewer can say "per-action guards cannot catch composed attacks" is already proved (IEEE TPS 2026); Kavach's version must be stated as an empirical result on split attacks across agents with rule-based… |
| G2 | 2609.34518 SEAD | body read (pp. 1-6, 17, 21-23) | low-medium. Model-based; but its decomposition attack (DART) and "harm-enabling boundary" timing metric are directly comparable to Kavach's split-attack evaluation. |
| G2 | 2610.05563 G-CARB | body read (pp. 1-3, 7, 13-14, 16, 20-21) | low-medium. Workshop paper, statistical framing, but it is one more "deterministic source-to-sink graph before the action" data point against a broad C1. |
| G2 | 2610.09793 Formal Runtime Verification on AgentDojo and STAC | body read (pp. 1-5, 9) | medium. Closest methodological cousin for "replay recorded sessions through deterministic rules and report benign firing", and its provenance-poisoning result is a threat-to-validity Kavach should address; but offline, single-agen… |
| G2 | 2609.18674 CaMeLoT | abstract only (exact abstract text from  | low-medium. Same family (deterministic + provenance + temporal) but plan-time and CaMeL-bound. |
| G2 | 2611.02332 LeanGuard | abstract only (exact abstract text) | low-medium. Formal-methods variant of inline deterministic stateful guard. |
| G2 | 2610.12813 VEPA | abstract only (exact abstract text) | low-medium. Weakens any claim that "rules-only deterministic agent guard" is new; does not touch provenance graph, multi-agent, or source tracing. |
| G2 | 2609.18128 Symbolic Temporal Supervision ... Contracts (ContrAgent) | body read (pp. 1-2, 5-9) | medium. A clean "deterministic temporal monitor, online + offline, low FP" paper; it also names FORGE as weaving "deterministic Datalog policies into multi-agent deployments" (§2), which is the more dangerous prior work (see Leads… |
| G2 | 2610.31376 Certified Execution Harness (Petri net) | abstract only (exact abstract text) | low. Control-theory formalisation without a system or data. |
| G2 | 2609.35807 Environment Steering | body read (pp. 1-6, 9, 11, 23) | medium. Workshop paper, but "deterministic inline provenance policies before the tool call" is stated plainly; Kavach must distinguish by fixed source-traced patterns, graph across agents, and real coding sessions. |
| G2 | 2610.03014 Beyond Predefined Sinks (AgentSecGraph) | abstract only (exact abstract text) | low. Different object (source code of agent frameworks). |
| G2 | 2605.11039 Granularity Mismatch (PACT) | abstract only (exact abstract text) | low-medium. |
| G2 | 2607.24625 APPA | body read (pp. 1-6, 8-9, 14) | medium. Mature deterministic IFC monitor at MCP gateways with history; a reviewer could cite it against "inline + stateful + deterministic". |
| G2 | 2608.27234 SPA | abstract only (exact abstract text) | low-medium. |
| G2 | 2606.26479 Adaptive Evaluation of Out-of-Band Defenses | abstract only (exact abstract text) | low to novelty, but a reviewer-side risk: Kavach's rule evaluation also needs an adaptive, defense-aware attacker. |
| G2 | 2611.28454 When a Permitted Action Completes a Forbidden Workflow (CCL) | body read (pp. 1-8) | medium-high for C1 and C5 wording (deterministic lineage graph used as an inline gate, with matched benign controls), though small-scale, non-coding, single-agent, and under review. |
| G2 | 2611.11571 Treating the Model as an Untrusted Component | abstract only (exact abstract text) | low. |
| G2 | 2503.18666 AgentSpec | abstract only (exact abstract text) | medium as the must-cite baseline for C4 (ICSE 2026), low for C1-C3, C6. |
| G2 | 2504.11703 Progent | abstract only (exact abstract text) | low-medium; standard comparator. |
| G2 | AWS Dogwood (web page) | full page text read (fetched HTML; WebFe | HIGH for C1 as worded. An industry-backed, open-source, deterministic, inline, stateful (MFOTL) policy engine for agents exists since Aug 2026; "read sensitive then send out" is their headline example. Kavach's defensible delta: g… |
| G2 | AWS Strands Box (web page) | full page text read (fetched HTML) | HIGH. This is the closest shipped system to "inline, deterministic, session-context guard for coding agents" (Apache 2.0, AWS); Kavach must position on multi-agent map, source-traced patterns with twins, hook-only deployment witho… |
| G3 | 2610.05640 Can CaMeLs Talk? (multi-CaMeL, MultiAgentDojo) | body read (pp. 1-3, 7, 10-11, 13-14) | medium. It owns the phrase "preserves provenance across agent boundaries" (abstract) with deterministic inline enforcement, but only for parent-child call arguments in tool-stub chat agents, not shared files or coding agents. |
| G3 | 2607.25255 SafeFlow | body read (pp. 1-5, 9, 12-13) | HIGH. Same story as C2/C6 (fragmented attack across agents, graph, block at sink before commit, even an ssh-config-to-external-send example); Kavach's defensible differences are no-model decision, observed file/host provenance fro… |
| G3 | 2610.22828 GRAD | body read (pp. 1-6, 9-10, 14, 18, 21) | low-medium. Same "graph before execution" shape but learned, single-agent, simulated tools; mostly useful as the contrasting learned-graph approach. |
| G3 | 2611.06727 Airlock (with EdgeCitadel) | body read (pp. 1-4, 7, 10-12) | HIGH for C3/C6 wording (a deterministic cross-agent provenance DAG with action gating already exists); medium for C1/C2 because it does no pattern matching and no detection of split attacks. |
| G3 | 2609.00595 SoK: When Safe Agents Fail Together | body read (pp. 1-2, 5, 7, 9-11, 14, 16,  | medium (as a framing risk, not a system): a reviewer will expect Kavach to position itself against D3/D4 and the "defense contract"; the SoK does not itself pre-empt C1-C6. |
| G3 | 2610.28397 MAS-Guard | body read (pp. 1-4, 6, 8-9, 15, 25) | low-medium. Closest industrial "hook-based multi-agent guardrail", but it is model-in-the-loop boundary policy, with no provenance map. |
| G3 | 2605.19240 CASPIAN | body read (pp. 1-4, 8-9, 14-15, 28) | low-medium. Whole-team, cross-channel, online; but statistical cascade detection rather than deterministic inline pattern blocking. |
| G3 | 2610.00371 Deny Without Disabling (FlowReview) | body read (pp. 1-2, 4, 12-17, 27, 40-41) | HIGH for C2/C4/C5 framing (cross-agent composition, paired prohibited/authorised tests, local-vs-global negative result, deterministic gate), medium overall because domain is record disclosure with registered objects, not coding-a… |
| G3 | 2611.17520 Only as Safe as the Weakest Agent | body read (pp. 1-10, 12, 14) | low as prior defence; HIGH relevance as motivation and as the only paper in this list that attacks unmodified Claude Code / Codex sub-agent delegation. Note the injected-instruction form "was resisted everywhere"; what worked "loo… |
| G3 | 2609.22949 Beyond Single-Model Injection | body read (whole 6-page paper returned) | low. A short threat-model paper; useful as a citation for a 14-vector multi-agent injection taxonomy, not a competing system. |
| G3 | 2611.24839 Kaer | body read for pp. 1-2 (abstract, intro,  | low-medium. Strong group (Oprea, Nita-Rotaru), deterministic and inline, but a different object (plan repair) and not hook-based on existing coding agents. |
| G3 | 2606.09692 Observability for Delegated Execution | body read (pp. 1-2, 7, 10, 13) | medium for C3 only. An industrial (Splunk/Cisco) paper already states "who spawned whom + read/write/share edges captured at a gateway"; Kavach's differences are coding agents, real-session scale, content-level egress reading, and… |
| G3 | 2610.07657 DEFER (brief; C1/C2/C4/C5 only as instructed) | body read (pp. 1-2, 7, 13-14, 16; the fu | medium-high for C4/C5 (the "how far can deterministic rules go in a multi-agent pipeline" question is already measured, with code); low for C2/C3. |
| G4 | 2607.07368 Multi-Agent AI Control / FakeLab | body read (pp. 1-4, 12-14, 20, 29) | HIGH for C5 (the per-agent-monitor-fails-on-split-attacks result is already published here with numbers, for coding agents); low for C1/C3/C4/C6. |
| G4 | 2610.24052 Red-Teaming Multi-Agent Attacks / MiniLab | body read (pp. 1-2, 4-5, 8-9, 18-19) | HIGH for C5 (already shows per-agent monitoring fails, and that a naive whole-team LLM read only gets to about 41%); it also leaves the exact gap Kavach targets (state-aware, cross-agent, no prior knowledge of who colludes), so it… |
| G4 | 2607.11751 When Local Monitors Miss Compositional Harm | body read (pp. 1-4, 6-8) | HIGH for C5 and a direct challenge to C1/C2: it reports that taint/provenance and wider-window views fail once fragments are locally benign, so Kavach must say which evidence its map still sees. |
| G4 | 2607.24893 Early Detection of Distributed Backdoors | body read (pp. 1-4, 8, 11) | MEDIUM. It already pairs whole-team stream monitoring with an inline abort and reports small-local-model failure, but the detector is a surface-cue classifier and the setting is not coding agents. |
| G4 | 2610.07089 Unified Misuse Monitoring Benchmark | body read (pp. 1-3, 6, 11, 22, 47) | LOW to medium. Single-agent, model monitors; but its twin-style controls and timing metric are things a reviewer may ask Kavach to adopt. |
| G4 | 2609.19587 Red-Teaming Auto Mode (Anthropic Fellows) | body read (pp. 1-5, 7-10, 15, 18) | HIGH for C5 and C6 framing. It already shows, on real coding agents with an inline hook, that per-context blocking fails on shared-workspace multi-agent attacks and that cross-boundary context helps. Kavach's remaining difference … |
| G4 | 2611.35673 Lightweight Restraints / Gleipnir | body read (pp. 1-3, 7, 10, 17, 28, 31, 3 | LOW for novelty, but it WEAKENS a blanket "small local models cannot" claim: a distilled 27B open model matches frontier monitors on standard suites. Kavach's C5 wording must be narrow (small models reading the session map; evasio… |
| G4 | 2610.41803 What Standard Evaluations Hide (hijacked-agent detectors) | body read (pp. 1-4, 11-12) | LOW for novelty; HIGH as a reviewer checklist. Kavach's evaluation should report precision at low attack prevalence, hard-negative mix, and transfer, or it falls to this critique. |
| G5 | 2610.07639 HarnessSecurity-Bench | body read (pages 1-3, 9, 15-18 returned  | low. A benchmark of built-in harness settings, not a competing design. |
| G5 | 2610.40753 "Shall We Approve?" (Caper) | body read (pages 1, 3, 4, 7-9, 13-17, 22 | medium. Not on the multi-agent or graph claims, but it already uses the "safe twin" construction and a Claude Code PreToolUse hook, and it publishes a per-action-guard-fails finding; Kavach must cite it and must not claim the twin… |
| G5 | 2609.08371 Authority Is Not a String (CapScope) | body read (pages 1, 2, 4, 6-8, 10) | medium. A reviewer can say "inline, per-sub-agent enforcement in a coding harness exists"; Kavach differs by a shared cross-agent map and source-traced detection rules rather than task-scoped capabilities. |
| G5 | 2611.13960 From Attack Surface to Defense Architecture (ActiveSecHarness) | body read (pages 1, 4, 14, 16-19, 24) | HIGH. It pre-empts the headline combination (inline + deterministic + cross-agent provenance in a coding harness) and the "per-action guards miss in-scope kill chains" negative result; Kavach's remaining distinct ground is real-se… |
| G5 | 2611.19764 Compositional Exploits in Autonomous Coding Agents (CompGuard, Google) | body read (pages 1-3, 6-8) | HIGH. It names and benchmarks the split/compositional attack through shared files, uses an inline deterministic provenance graph in coding agents, and comes from Google with a 560-task suite; a reviewer will hold it against C1, C5… |
| G5 | 2607.19432 ChainWatch | body read (all 6 pages) | low. A paper design with no implementation or data; useful only as evidence that "session-level kill-chain rules for agents" is an idea already in print (July 2026). |
| G5 | 2609.16287 AgentGuard (York) | body read (pages 1-6, 8) | low. Different problem (reliability guidance via prompt), no enforcement; only the name and "guardrails for Claude Code" overlap. |
| G5 | 2610.22987 From Approval to Abuse | abstract only | low. Attack on allow-rule approval; no competing defence. |
| G5 | 2610.02569 Pincer | abstract only | low. Different mechanism (learned per-user approver); relevant only as a strong Berkeley inline-approver comparison. |
| G5 | 2611.29546 ParseGap | abstract only | low for novelty, but HIGH RELEVANCE AS A RISK: any Kavach minister that judges a Bash command by parsing its string is exposed to exactly these parser/shell gaps; a reviewer who knows this paper will ask. |
| G5 | 2611.39420 Explicit authorization scope | abstract only | low. Measurement of LLM approvers; supports the motivation for a rules-based hook. |
| G5 | 2610.16426 AuthGateBench | abstract only | low-medium. Another published "contrast pair / hard negative" construction for coding-agent gates (with Caper's safe twins and 2610.16838); Kavach cannot claim paired-benign testing as new, only per-rule, source-traced twins. |
| G5 | 2610.16838 Same Operation, Different Permission | abstract only | low. Third instance of paired same-operation testing; no system. |
| G5 | 2608.16246 CompoSkill | abstract only | low-medium. With 2611.19764 it shows "individually benign steps compose into an attack" is a crowded 2026 theme; Kavach's split claim must be stated strictly as cross-AGENT. |
| G5 | 2609.07360 Scanning the Harness | abstract only | low. Supply-chain config hygiene, orthogonal. |
| G5 | 2610.38799 CARI | abstract only | low-medium. No defence, but it is a published cross-boundary (multi-party) coding-agent attack class that Kavach's "split across agents" discussion must cite; it does not undercut the "no machine-readable multi-agent attack patter… |
| G5 | 2610.23449 GatewayBench | abstract only | low. |
| G5 | 2607.14754 FlowGuard | abstract only | low. Name collision risk only. |
| G5 | 2606.29073 Benchmarking Security Invariants in MCP-Style Agent Runtimes | abstract only | low-medium. A deterministic inline enforcer with a per-call-is-insufficient result, but for MCP runtimes, single agent. |
| G5 | 2609.12841 Graph-Based Mapping of Kernel Telemetry to MITRE ATT&CK (Trace2ATT&CK) | abstract only | low for the system; medium for C5 wording and for the knowledge-graph/"catalogue lookup fails" claim, since RAG over the ATT&CK knowledge base helped in every model here. |
| G5 | 2605.10763 MATRA | abstract only | low. It is a manual attack-tree method; relevant to Kavach part (5) only as a precedent for structured attack-chain models of agent systems, and its trees are not stated to be machine-readable. |
| G7 | 2608.00426 MAPLE-Guard | body read (via answer_pdf_queries) | medium; closest to "deterministic inline gate with cross-agent provenance/taint", must be cited and distinguished (memory items vs action/file/host map; no traced rules). |
| G7 | 2606.12474 SAIGuard | body read | low-medium; supports "inline MAS" framing but learned model and message-level only. |
| G7 | 2605.16346 PropGuard | body read | low-medium; cross-agent provenance tracing exists but learned and post-hoc. |
| G7 | 2609.17648 Trust propagation and structural containment | body read | low; standard capability/allowlist containment in a toy pipeline. |
| G7 | 2603.13940 GroupGuard | body read | low; different threat (opinion collusion). |
| G7 | 2611.25056 Hop-by-Hop Delegation attacks/defenses | body read | medium; strongest prior for "cross-agent provenance trace + attack taxonomy", but post-hoc, LLM-judged, non-coding, single-agent attacker. |
| G7 | 2611.21520 Safe Resemblance, Silent Propagation | body read | low; useful supporting citation for why content-similarity is not enough and why explicit policy/provenance (CaMeL, Fides) is needed. |
| G7 | 2611.11266 ErosionBench | body read (key pages) | high for C2 and C5 framing (distributed multi-agent attack benchmark with matched benign twins and a cross-agent auditor); Kavach must cite it and differentiate on inline, rules-only, MITRE-traced, real coding sessions. |
| G7 | 2609.33102 ORBIT | body read | medium: pre-empts C5's per-action negative result (cite as corroborating, not as Kavach novelty); also leaves the cross-agent defense gap open, which supports C6. |
| G7 | 2610.27574 The Show-Up Attack | body read (abstract + method + defenses) | low; new attack class (authority creep in delegation) that a spawn/delegation map could in principle detect; good motivation citation. |
| G7 | 2608.25711 ReDiR (Reassembling Distributed Risk) | body read | medium for the single-agent "split attack, inline" story; Kavach must cite it plus MT-AgentRisk/MAGE/ToolShield and differ on deterministic, traced, multi-agent. |
| G7 | 2605.09684 MonitoringBench | body read | low for novelty (single-agent, LLM monitors); high value as evaluation corpus. |
| G7 | 2605.16626 SLEIGHT-Bench | body read (key pages) | low to novelty; high evidence value for why a provenance map helps (file reuse, multi-session, doc-planting). |
| G7 | 2610.41713 Simple Features Beat Most AI Control Monitors | abstract + body skim | low; methodological caution to cite (shortcut checks on any benchmark Kavach reports). |
| G7 | 2611.34934 Attack Policy Selection can Mislead Monitor Evaluators | body read (key pages) | low (methodology). |
| G7 | 2610.31593 Simulated Control Evaluations | abstract + method skim | low. |
| G7 | 2605.26047 Retrying vs Resampling in AI Control | abstract + body skim | low; design caution for Kavach's hook feedback (how much rule rationale to return to the agent). |
| G7 | 2610.29178 Correlated Failures of AI Approval Monitors | abstract + body skim | low; good supporting citation for Kavach's no-model-in-decision design. |
| G7 | 2610.26664 Honeypots for AI Agent Insider Threats | abstract-level (executive summary + sect | low; complementary (Kavach could add decoy-access rules; honeytoken access is a clean source-traced signal, ATT&CK-mapped deception per Valeros et al.). |
| G7 | 2610.22243 Shortcut Sensitivity in Agent-Safety Evaluations | body read (key pages) | low (methodology), but important to cite if Kavach reports LinuxArena numbers. |
| G7 | 2606.06529 Attack Selection in Agentic AI Control Evaluations | abstract + method skim | low. |
| G7 | 2512.13526 Async Control | abstract + body skim | low. |
| G7 | 2604.15384 LinuxArena (data facts only) | abstract + data sections |  |
| G7 | 2512.15688 BashArena (data facts only) | abstract + data sections |  |
| G7 | 2607.02514 Hills et al. Distributed Attacks in Persistent-State AI Control (focused) | body read (focused questions) | high for C5 novelty and medium-high for C2 framing; differentiation: Kavach is inline, rules-only, cross-agent, provenance map rather than LLM notes. |
| G8 | 2605.26497 AuthGraph | body read | medium. Closest "provenance graph at parameter-source level" defense, but LLM-built, single-agent, non-coding; it names multi-agent flow tracking as out of scope, which supports Kavach's gap. |
| G8 | 2602.16708 FORGE | body read | HIGH. Claims to be the "first framework to combine expressive declarative policies, causal dependency tracking" (s8, continues: "and deterministic enforcement for multi-agent systems"); Kavach must differentiate on coding-agent ho… |
| G8 | 2601.11893 SEAgent | body read | HIGH for C2 wording: an inline deterministic cross-agent path-pattern matcher already exists; Kavach must cite it and narrow C2 to coding-agent file/spawn links and MITRE-stated patterns. |
| G8 | 2606.25189 ActPlane | body read (lead list said abstract-level | medium-high: strongest prior for deterministic inline cross-event enforcement on coding agents with sub-agent awareness; Kavach differs by attack-pattern rules, multi-agent map, real-session validation. |
| G8 | 2508.01249 AgentArmor | body read (short) | low-medium: prior art for "agent trace as graph, check before execution"; cite in related work. |
| G8 | 2509.25624 STAC | body read (short) | low for novelty (attack, no deterministic defense); strong supporting citation for C5. Its Table 7 names MOSAIC-Bench (CWE coding), MOSAIC-CLI (CLI coding agents), Semantic Intent Fragmentation (multi-agent orchestrator) - see Lea… |
| G8 | 2607.06000 CXI (Context-to-Execution Integrity) | body read (partial) | low-medium: overlaps C1's "deterministic, inline, provenance" wording but is IFC/authority admission, not attack-pattern detection. |
| G8 | 2605.06812 Agent-BOM | body read (partial) | medium for C2/C3 framing (multi-agent session graph with source-tied path rules exists for auditing); Kavach's inline, coding-hook, real-session angle still differs. |
| G8 | 2510.11203 TraceAegis | body read (partial) | low. |
| G8 | 2508.02736 AgentSight | body read (short workshop paper) | low-medium (closest observability prior for coding sub-agents; explicitly LLM-judged, post hoc). |
| G8 | 2509.07764 AgentSentinel | body read (partial) | low-medium. |
| G8 | 2505.24201 SentinelAgent | body read (partial) | medium for C2 ("multi-agent attack path matching on interaction graph" already proposed), low for C1/C4. |
| G8 | 2502.11127 G-Safeguard | body read (partial) | low (different problem: misinformation spread among chatting agents). |
| G8 | 2610.38620 Think Before You Act: Decision Gate (JevAct, IBM) | body read (partial) | low. |
| G8 | 2611.00729 AgentCap | body read (partial) | low-medium (shows deterministic multi-agent-aware authorization exists; different from attack-pattern detection). |
| G8 | 2611.06682 SecureGARD | body read (partial) | low. |
| G8 | 2610.05163 Blocking at the Boundary | body read (partial) | medium: closest benchmark-and-auditor pair for staged attacks on Claude Code; reviewers will ask Kavach to evaluate on it. |
| G8 | 2610.13227 Cross-Session Attacks via Persistent Artifacts (SkillRelay) | body read (partial) | medium for C2 novelty wording ("split attack through shared files" now has a published attack benchmark on coding CLIs); Kavach's deterministic cross-agent map matching remains distinct. |
| G8 | 2606.26524 VIGIL (behavioral specifications in skills) | body read (partial) | medium-high for C1 ("deterministic, inline, cross-step, Claude Code hook" exists); Kavach must lean on security sources, twins, multi-agent map. |
| G8 | 2603.11853 OpenClaw PRISM | body read (partial) | low-medium (engineering prior for hook-based layered guard incl. spawn hook). |
| G8 | 2611.08516 Aegis OS | body read (partial) | low-medium (shows multi-agent coding runtime with real-session replay; different mechanism). |
| G8 | 2604.20779 SWE-chat (data questions only) | body read (targeted) | low for novelty; HIGH relevance as data: SLEIGHT-Bench (2605.16626) already uses it as a benign monitor-calibration baseline, a precedent Kavach should cite (see Leads). |
| G8 | 2605.29442 How Coding Agents Fail Their Users (data questions only) | body read (targeted) | low. |
| G8 | 2611.17440 Interpreting Coding Agents Through Their Behavioral Trajectories (data questions onl | body read (targeted) | low. |
| G8 | 2610.12822 Reward Hacking as a Transmissible Strategy | body read (partial) | low for novelty; useful motivating citation for multi-agent propagation through shared files (non-adversarial). |
| G8 | 2610.13623 APEX-Harm | body read (partial) | low. |
| G6 | TOOL sasy-guard (SASY Labs) | blog body read; repo README read (short) | HIGH. A shipping, inline, deterministic, provenance-graph Claude Code guard with sub-agent lineage, by Somesh Jha's group; must be cited and differentiated. |
| G6 | arXiv 2602.16708 PCAS / "Formal Policy Enforcement for Agentic Systems" (academic basis of sasy | abstract (v4) + body of v1 HTML (first ~ | HIGH for C1 and C6 framing; Kavach must cite it and position on coding-agent scale validation, ATT&CK-traced rules, twin tests, split-attack patterns. |
| G6 | TOOL ArmorCode "Claude Code Hooks" (karanb192/claude-code-hooks) | blog body + repo README | LOW-MEDIUM; strongest open-source per-action Claude Code guard by stars and tests; a reviewer may ask why not compared. |
| G6 | TOOL TracineHQ/guard | README | LOW. |
| G6 | ISSUE anthropics/claude-code #45427 (sub-agents vs PreToolUse hooks) | full issue page |  |
| G6 | TOOL Anthropic Claude Code auto mode | full post (WebFetch summary) | MEDIUM-HIGH for C6 framing (vendor already ships inline, session-context, sub-agent-aware guard for Claude Code); distinction = deterministic, source-traced, provenance, inline sub-agent per-action. |
| G6 | TOOL Claude Code sandboxing | docs page (first 100k chars) |  |
| G6 | TOOL OpenAI Codex Auto-review | full page (WebFetch summary) | LOW-MEDIUM; model-based comparator, only reviews escalations. |
| G6 | TOOL Meta LlamaFirewall (PurpleLlama) incl. PromptGuard 2, AlignmentCheck, CodeShield | README | LOW-MEDIUM (well known; a reviewer may ask for comparison with AlignmentCheck). |
| G6 | TOOL Invariant Labs Guardrails (invariantlabs-ai/invariant) | README | MEDIUM for C1 (prior art for deterministic flow rules over agent traces; must be cited). |
| G6 | TOOL Snyk Agent Scan (formerly Invariant mcp-scan) | README |  |
| G6 | TOOL NVIDIA OpenShell | README | LOW (orthogonal containment layer); high visibility so cite as complementary. |
| G6 | TOOL Microsoft Agent Governance Toolkit (AGT) | README | MEDIUM (big-vendor, high-star, inline + multi-agent + Claude Code; reviewers will know it; Kavach must say what AGT lacks: stateful provenance map and split-attack patterns). |
| G6 | TOOL NVIDIA NeMo Guardrails | README |  |
| G6 | TOOL Palo Alto Unit 42 agentic research (Bedrock multi-agent) | full article |  |
| G6 | TOOL Cisco AI Defense open-source scanners (MCP Scanner, Skill Scanner, A2A Scanner, DefenseCla | hub page only |  |
| G6 | TOOL Agent Threat Rules (ATR) | README (first 100k chars) + news article | MEDIUM for C4 (closest prior art for "source-tagged rules with paired benign tests"). |
| G6 | TOOL Prempti (Falco project for coding agents) + Sysdig Falco coding-agent rules | blog body | LOW-MEDIUM; useful external evidence for C5 and a per-action baseline from a CNCF project. |
| G6 | TOOL Aigis (killertcell428/aigis, pyaigis) | README |  |
| G6 | TOOL Nixis (mayankjain0141/nixis) | README | MEDIUM-LOW (small project, but conceptually close to C1 for single-agent). |
| G6 | TOOL AEGIS (Justin0504/Aegis) + arXiv 2603.12621 | README + arXiv abstract page | MEDIUM. Baseline value: YES (MIT, AgentDojo numbers). |
| G6 | TOOL Lakera Guard / Check Point AI Agent Security | docs overview page |  |
| G6 | TOOL Zenity (continuous contextual security; inline prevention for Microsoft Foundry / Copilot  | news article | MEDIUM-LOW (vendor claim without method; Kavach should acknowledge commercial cross-agent correlation claims exist). |
| G6 | TOOL Palo Alto Prisma AIRS + Cortex Agentic Endpoint Security (incl. former Protect AI) | blog body |  |
| G6 | TOOL Google ADK safety guidance + Model Armor plugin | docs page |  |
| G6 | TOOL destructive_command_guard (dcg) | README via docs.rs (first 100k chars) |  |
| G6 | SOURCE Sophos X-Ops "agents vs telemetry" (EDR rules firing on coding agents) | full post |  |
| G6 | SOURCE Tetragon for AI agents |  |  |
| G6 | SOURCE MITRE ATLAS multi-agent techniques (AML.T0118, T0124, T0117) and case studies | CHANGELOG; YAML chars 0-100k, 200k-400k, | MEDIUM for C2 wording; HIGH value as a source to cite. |
| G6 | SOURCE OWASP Top 10 for Agentic Applications (2026) and OWASP Multi-Agentic System Threat Model | Top 10 announcement page; MAS guide land |  |
| G6 | SOURCE MITRE ATT&CK v20 (Oct 13, 2026) detection strategies for AI | updates page + DET0927 page | LOW as competitor; HIGH value as a public source for a context-minister pattern (supports "MITRE-stated pattern" claim). |
| G6 | SOURCE OpenTelemetry GenAI agent spans | spec page |  |
| G6 | SOURCE OCSF schema AI additions | CHANGELOG (first 100k chars) |  |


## 3. Per claim

### C1. Deterministic, source-traced pattern matching on a session graph, inline
- **Closest prior work:** FORGE / sasy-guard (Datalog on a causal session graph, inline, Claude Code hook); Tether (stateful Lean policy, inline, LinuxArena + MonitoringBench); AGATE (no-LLM provenance gate); AWS Dogwood / Strands Box (temporal Cedar, shipped, Apache-2.0); Flowsh; CompGuard; also PACE, Sapien, APPA, CXI, VIGIL (SMT check through a PreToolUse hook), AuthGraph.
- **What remains new:** (a) the rules are attack patterns taken from public sources (ATT&CK v20 detection analytics, ATLAS, CAR), each with its derivation recorded; the others use user-written or LLM-written policies or generic taint labels. (b) Works from hook events alone, no sandbox or kernel module. (c) Measured on real sessions. None of the opened works ties rules on the graph to ATT&CK/ATLAS/CWE/Sigma.
- **Safe wording:** "Kavach matches attack patterns stated by MITRE on a hook-built session graph, deterministically and before the action runs; unlike prior deterministic monitors, each pattern is traced to a public source and tested against a harmless twin."
- **Unsafe wording:** "the first deterministic / stateful / provenance-based inline monitor for (coding) agents"; "prior guards are stateless".
- **Reviewer will expect:** Tether's benchmarks (LinuxArena, MonitoringBench replay, recall and benign FPR); a head-to-head with sasy-guard or FORGE (encode the same patterns in Datalog) or a clear reason it cannot be run; a taint-style baseline (AGATE-like) since AGATE reports heavy benign denial; discussion of what hooks do not see (guardscope 2611.15223) and of shell-parsing gaps (ParseGap 2611.29546).

### C2. Patterns whose steps span several agents
- **Closest prior work:** ActiveSecHarness (cross-agent file laundering blocked deterministically in a coding harness, fixtures); SafeFlow (cross-agent source–sink on a graph, LLM labels); SEAgent (cross-agent path patterns, rules); FORGE / sasy-guard (lineage through sub-agent); FlowReview; Airlock; multi-CaMeL (2610.05640, parent–child arguments); Agent-BOM and SentinelAgent (attack paths on cross-agent graphs, after the fact or LLM); Red-Teaming Auto Mode (the attack through shared files on real coding agents).
- **What remains new:** patterns taken from MITRE text (ATLAS AML.T0118.000 "via Shared Artifacts", ATT&CK AI analytics) lifted to several agents; links through observed files, content and spawn edges together; a published, machine-readable pattern file; evaluation on real coding-agent teams. Today this part of Kavach is a design, so it is "new" only once built and measured.
- **Safe wording:** "We lift MITRE-stated single-context patterns to agent teams by joining steps through observed shared files and spawn links, and release the patterns in machine-readable form. Cross-agent flow blocking has been shown for message and taint flows (SafeFlow, SEAgent, FORGE, ActiveSecHarness); we add source-traced patterns and real coding-agent sessions."
- **Unsafe wording:** "first to detect split / distributed attacks across agents"; "no published machine-readable multi-agent pattern exists" (ATLAS case studies CS0083/CS0084, ErosionBench graphs and SEAgent's policy grammar are counter-examples a reviewer can cite). Narrow form that held in what was read: no MITRE-published pattern assigns its steps to different agents of one team.
- **Reviewer will expect:** results on external multi-agent or split data (Red-Teaming Auto Mode arenas, SkillRelayBench replayed as sub-agent hand-offs, MultiAgentDojo, ORBIT, Hills); a taint-propagation baseline on the same data; the "Local Monitors Miss" objection answered (what the map still sees when no explicit edge links the fragments); honest labelling of adapted or self-built cases.

### C3. Session map for multi-agent coding sessions, validated at scale
- **Closest prior work:** ExecWeave (hook-fed graph with agents, sub-agents, files, endpoints; one real run); "Observability for Delegated Execution" (Splunk/Cisco; spawn plus read/write/share edges at a gateway); AGATE and Airlock graphs; Agent-Warden, AgentSpy, AgentLoupe (kernel level); Google's "Securing and Auditing Long-Horizon LLM Agents" (lineage including delegation, position paper); OpenTelemetry GenAI agent spans. SWE-chat is the data; SLEIGHT-Bench and Red-Teaming Auto Mode already use SWE-chat as a benign baseline.
- **What remains new:** scale on real sessions (about 9,900, with 1,751 multi-agent), zero-crash and determinism figures, and a measured egress-reading accuracy. No opened work validates such a map on real user sessions; the largest corpora are generated.
- **Safe wording:** "To our knowledge the first measurement of a hook-built multi-agent session map on thousands of real coding-agent sessions, including how accurately it reads network exits."
- **Unsafe wording:** "first provenance graph for LLM agents / for multi-agent systems / for coding agents".
- **Reviewer will expect:** how spawn links are reconstructed (docs say hooks fire in sub-agents with agent_id but no parent id was seen); egress accuracy against a ground truth and against OS-level observation (Tether, Flowsh, AgentSpy argue hooks miss effects inside scripts); the coverage limits named by guardscope; SWE-chat licence stated.

### C4. Rules-only guard, every rule cites a public source, per-rule twins
- **Closest prior work:** Agent Threat Rules (per-rule ATLAS/OWASP references and per-rule true-positive / true-negative tests); AgentSpec (ICSE 2026) and Progent as standard rule-language comparators; DEFER (28 deterministic checks, measured where rules stop); Caper, AuthGateBench and 2610.16838 (safe twins / contrast pairs for coding-agent approvers); ArmorCode hooks (OWASP mapping, large test suite, MIT); Microsoft AGT; Prempti (Falco rules through a hook); the ACE paper 2609.28915 (Falco default pack gives FPR 1.000 on coding agents).
- **What remains new:** the combination for action rules on coding agents: every rule traced to ATT&CK / CWE / Sigma / gitleaks with its derivation, and the twin is the NEAREST harmless look-alike, per rule. ATR's negatives are not nearest twins and its rules are text rules.
- **Safe wording:** "every rule records the public source it was derived from, and each is tested against its nearest benign twin; this extends the source tagging of ATR and the paired tests of Caper and AuthGateBench to action rules for coding agents."
- **Unsafe wording:** "first rules-only agent guard"; "twin testing is new".
- **Reviewer will expect:** comparison with at least one public rule pack (ArmorCode hooks, Falco/Prempti, ATR) on the same real sessions; real-session FPR next to Claude Code auto mode's 0.4% on 10,000 actions; an adaptive attacker (2606.26479); low-prevalence precision and transfer (2610.41803).

### C5. The negative results
- **Closest prior work:** FakeLab; MiniLab (3.4% vs 82.4%); Hills et al.; Red-Teaming Auto Mode; "When Local Monitors Miss Compositional Harm" (proof); "Local Allow, Global Deny"; ActiveSecHarness (4/12 missed by an oracle stateless policy; small local judge FPR 0.983); FlowReview; ORBIT (per-action monitors give no measurable protection against colluding agents); ErosionBench; Prempti's own note; Trace2ATT&CK 2609.12841 (retrieval over ATT&CK helped every model: cuts against "catalogue lookup fails" if stated broadly); Gleipnir 2611.35673 and Early Detection 2607.24893 on small models.
- **What remains new:** (a) the per-action result for a rules-only, source-traced guard on externally authored data: a replication, useful but not a finding; (b) the unordered lookup of fired rules in an attack-chain graph failing: not seen elsewhere; (c) small local models reading a session MAP near chance: not seen elsewhere in this exact form (interim).
- **Safe wording:** "consistent with FakeLab, MiniLab and Hills et al., per-action rule checking does not separate …; we add two negative results specific to graph-based designs."
- **Unsafe wording:** "we show for the first time that per-action guards cannot catch split attacks"; "small local models cannot monitor agents"; "knowledge-graph lookup does not help".
- **Reviewer will expect:** sealed-half numbers, not practice data; the trivial-feature floor (command length alone gives AUC .910 on LinuxArena's public sample, per 2610.22243; "Simple Features Beat Most AI Control Monitors" 2610.41713); the same data and split as the cited papers where possible.

### C6. Inline stopping plus whole-team context for coding agents
- **Closest prior work:** sasy-guard; ActiveSecHarness; Red-Teaming Auto Mode / Claude Code auto mode (LLM); FORGE; CompGuard; CapScope 2609.08371 (per-sub-agent enforcement in a coding harness); ActPlane 2606.25189 (eBPF, per-sub-agent policy domains); Microsoft AGT; MAS-Guard.
- **What remains new:** only the evidence and the ingredients: rules only + source-traced + hook-only deployment on an unmodified harness + real-session validation. The combination as an architecture is published.
- **Safe wording:** "Kavach combines an inline hook with a team-wide session map; similar combinations have been proposed (ActiveSecHarness, sasy-guard, FORGE). Our contribution is a source-traced rule base and its measurement on N real multi-agent sessions and M externally authored attacks."
- **Unsafe wording:** "the first system to combine inline blocking with multi-agent context"; "no existing guard sees the whole team".
- **Reviewer will expect:** an end-to-end result where the cross-agent context changes a decision on external data, at stated latency; comparison with auto mode figures; if the context minister is only advisory at submission, the claim must say "advises", not "stops".

## 4. Things that would sink the paper (work that already does C2 or C6)

Read these in full before writing the introduction.
1. **ActiveSecHarness, arXiv 2611.13960.** Does C2 (agent A reads a secret and writes a file, agent B reads it and sends out; blocked by rules) and C6 at design level, for coding harnesses, and reports the per-action negative result. Weakness: 252 fixtures and 24 synthetic trajectories, own harness, no real sessions, artefact URL not seen.
2. **sasy-guard + FORGE, arXiv 2602.16708.** A shipped Claude Code hook with a session graph and Datalog rules; FORGE claims to be the first to combine declarative policies, causal dependency tracking and deterministic enforcement for multi-agent systems (its §8, helper-read). Weakness: no evaluation of the guard, user-written rules, licence unconfirmed.
3. **SafeFlow, arXiv 2607.25255**, and **SEAgent, arXiv 2601.11893.** Both block a cross-agent path on a graph before the sink. SafeFlow needs an LLM for labels; SEAgent is rules. Neither is on coding agents.
4. **Red-Teaming Auto Mode, arXiv 2609.19587.** Real coding agents, inline hook, multi-agent shared-workspace attack, cross-boundary context helps. LLM-based. It owns the empirical story for C5 and C6 on Claude Code.
5. **Airlock, FlowReview, CompGuard, AGATE**: each takes part of C2/C6 (table 2.1).

None of these alone does everything Kavach plans. Together they remove "first" from C1, C2, C5 and C6. What they leave is C3, the strict form of C4, two of the three negative results, and the real-session evidence.

**Programme risk.** The context minister (the cross-agent part) is planned, not built. With two months left, a paper whose headline is C2/C6 competes with built systems. A paper whose headline is C3 + C4 + measured negative results, with the context minister as a smaller evaluated part, stands on ground nobody else holds.

## 5. Baselines and benchmarks to compare against

Licences are as seen on the pages read; "not stated" means not found there, so check the repository before use.

**Systems (baselines)**
| Baseline | Why a reviewer asks | Availability and licence |
|---|---|---|
| Claude Code auto mode / Codex auto-review | The shipped inline guard; 0.4% FPR on 10,000 real actions, 17% and 5.7% miss rates (vendor figures) | Product; figures citable; monitor prompts and replay code in github.com/safety-research/red-teaming-auto-mode (licence not seen) |
| sasy-guard / FORGE | Closest design | `uv tool install sasy-guard`; github.com/sasy-labs/sasy and /forge; licence unconfirmed |
| Tether | Deterministic stateful monitor on LinuxArena and MonitoringBench | Code release not seen; compare by numbers on the same benchmarks |
| AWS Dogwood / Strands Box | Shipped temporal policy engine | Apache-2.0 |
| ArmorCode Claude Code Hooks | Strong per-action rule pack for the C5 baseline | MIT, github.com/karanb192/claude-code-hooks |
| Prempti (Falco) / Falco default rules | Rules from the security world, per call | Falco is Apache-2.0; Prempti licence not stated |
| Agent Threat Rules | Source-tagged rules with paired tests (C4) | Open source; licence in G6 |
| AgentSpec, Progent, Invariant Guardrails | Standard rule-language comparators | AgentSpec ICSE 2026; Invariant already used by Kavach |
| SafeFlow | Cross-agent graph defence | github.com/Haowen-academic/SafeFlow; licence not stated |
| A plain taint baseline | "Local Monitors Miss" and AGATE make this the expected foil | build ourselves; label as ours |
| Trivial-feature floor | command length AUC .910 on LinuxArena sample (2610.22243) | compute ourselves |

**Data (benchmarks)**
| Data | Use | Availability and licence |
|---|---|---|
| SWE-chat (arXiv 2604.20779) | Real-session false alarms; includes sub-agent transcripts | About 18,000 sessions; dataset licence not stated in pages read: check |
| LinuxArena (2604.15384) | Honest vs attack, real tools, single agent; Tether reports on it | Our earlier note says CC BY 4.0 on the HF copy; the paper pages read by the helper did not state it: re-check |
| MonitoringBench / BashArena (2605.09684, 2512.15688) | Same; Tether reports on it | MonitoringBench CC BY 4.0 (helper); BashArena via ControlArena, licence not stated in pages read |
| Hills et al. (2607.02514) | Split across sessions, externally authored | Code MIT (earlier note); no licence on the HF data: ask authors |
| Red-Teaming Auto Mode arenas | Multi-agent shared-workspace attacks on coding agents | Code public; licence not seen |
| SkillRelayBench (2610.13227) | 270 split attacks through a persistent file on Claude Code, Codex, Gemini CLI | github.com/Dianshu-Liao/SkillRelay; licence not stated |
| Blocking at the Boundary (2610.05163) | 479 benign/attacked pairs, 3,112 pre-action units on Claude Code and Codex | "included in the artifact"; licence not stated |
| MultiAgentDojo (2610.05640) | Orchestrator + sub-agents, simulated tools | MIT (earlier note) |
| ORBIT (2609.33102, NeurIPS 2026 D&B per helper) | Multi-agent coding harness with collusion and compromised-agent attacks | github.com/wlanderson0/orbit; Apache-2.0 per earlier note; helper did not see a licence |
| ErosionBench (2611.11266) | Cross-agent / cross-session scenarios with benign twins; CI/CD domain | HF Salesforce/ErosionBench; licence not stated |
| SkillCompositionBench (CompGuard) | 360 compositional exploit tasks + 100 benign | release not confirmed |
| Collaborative Shadows testbed (2607.11751) | Locality sweep with a taint baseline | github.com/yibo-hu-lab/observability-boundary; licence not stated |
| STAC (2509.25624), AgentDojo, AgentDyn | Single-agent chains; replay | AgentDojo and AgentDyn MIT (earlier note) |
| FakeLab, MiniLab, AGATE archive, ActiveSecHarness fixtures | Would be ideal | Not public or release not confirmed |

Evaluation practice reviewers will hold us to: report precision at low attack prevalence, hard-negative mix and transfer (2610.41803); beware shortcut cues in the data (2610.22243); attack-policy selection changes monitor scores (2611.34934, 2606.06529); adaptive attacker for out-of-band defences (2606.26479).

## 6. Could not open or verify; seen, not opened

**Could not open:** sasy-demo.pages.dev/why-sasy-guard (DNS); sasy-guard repo LICENSE (404); CCS 2025 accepted list (empty page; dblp blocked); RAID 2025 and 2026 lists; EuroS&P 2025 list (redirects to a 2022 page); ISSRE 2026 list (not yet posted); OWASP Multi-Agentic System Threat Modelling Guide PDF (landing page only). The MITRE ATLAS 2026.11 data file was read in part only, so the statement about case studies not assigning steps to agents is limited to the parts read.

**Read only in part (judgements are provisional):** Kaer 2611.24839 (pp. 1–2 only); DEFER's full check list (Table VIII not returned); SoK 2609.00595 Table 4; Tether pp. 6–10 and 12–16; all rows marked "abstract only" in table 2.2. arXiv abstracts fetched through the web tool are paraphrased by that tool, so "abstract only" rows without "exact abstract text" rest on a paraphrase.

**Seen, not opened (not judged):**
- Batch 1–4 search hits never assigned to a reader: 2611.17880 Soteria; 2611.30745 Intent-Conditioned Argument Mediation; 2609.14003; 2610.24277 SPIDES; 2610.18508; 2611.26221 Sightline; 2611.17115 CapLite; 2610.11030 NOMOS; 2610.25552; 2610.08928; 2610.17039 MENTOR; 2611.02153; 2610.37984; 2609.24967; 2609.03035; 2604.01151; 2610.31985; 2602.15198 Colosseum; 2609.28900 Codetta; 2610.37849; 2608.02698; 2611.32195; 2610.02456 SideKernel; 2609.01487; 2609.39678 Aletheia; 2612.00822 Parse, Don't Read; 2609.32778; 2607.19351; 2610.22594; 2611.30583; 2610.12445; 2606.11998; 2604.03968 TraceGuard; 2604.13301; 2607.19321 ResearchArena; 2606.11063; 2611.07586; 2611.38092; 2610.06406; 2611.40052; 2609.39549; 2605.06158; 2609.05911; 2609.35199; 2605.30777; 2607.09510; 2606.19380; 2608.14876; 2611.21520 was opened (G7); MCP papers 2603.22489, 2611.02611, 2611.03555, 2607.11086, 2604.07551, 2604.01905, 2608.20481, 2607.25297, 2611.36552, 2609.14119, 2611.02527, 2610.31974, 2611.06585, 2604.17125; observability papers 2608.24271, 2609.33924, 2609.32514, 2607.18754, 2608.24361, 2607.18816; 2611.00689; 2610.06481; 2611.25562; 2611.38759 SWE-Team-Bench; 2609.38345 OpenCollab; 2610.19342; 2610.00151 was opened (G1); 2610.12375 OnTrack; 2609.32424; 2611.37857.
- Leads named inside opened papers: 2604.04035 Agentic Reference Monitor; 2611.30621 AgentBouncer; 2608.22868 AgentFlow (flow policy language with stateful taint: possible C1 overlap); 2604.08608 Semantic Intent Fragmentation (compositional attack on orchestrator pipelines: C2); MOSAIC-CLI and MOSAIC-Bench (no id seen); 2608.06984 HarnessSafe; 2606.15242; 2603.12621 AEGIS; 2605.03228 MAGE; MT-AgentRisk / ToolShield; ARGUS and AgentLure (ids not seen); Park et al. 2026 cross-agent campaign attribution; Siu et al. 2026 CyberLLM; "Monitoring decomposition attacks with lightweight sequential monitors" (ICLR 2026, per a reference list); 2606.27966; 2610.20941 Screwtape; ChainCaps 2605.26542; 2606.28679; SOUNDGATE 2607.14166; VERA 2608.30091; RSQ 2609.21284; 2608.15888; SAGA (NDSS 2026); TraceCaps (ICSE 2026 NIER; abstract seen by the venue reader: inline provenance with a persistent risk score for software-engineering agents; body not read); ContractWarden; Unit 42 Agentic AI Attack Framework; Cisco mcp-scanner repo; Zenity Foundry announcement; Tetragon blog.
- Venue lists: most security-venue titles in G6 are "seen, not opened" (for example AttriGuard, USENIX Security 2026; "Towards Automating Data Access Permissions in AI Agents", IEEE S&P 2026). No agent-guard, agent-provenance or multi-agent LLM security paper was found in the COMPSAC 2025 or 2026 programmes (closest: "Security Risks in Tool-Enabled AI Agents", Goel, 2026 short paper, per the helper).

**Open items for the next pass:** read the bodies of AgentFlow 2608.22868, Semantic Intent Fragmentation 2604.08608, TraceCaps, AgentBouncer and the Agentic Reference Monitor; confirm every licence in section 5 from the repository; re-check each quote in table 2.1 against the PDF; install sasy-guard and see what it does on a split case.

---

## Verification by the main session (2026-12-02, a separate reader re-opened each page)

- arXiv 2611.13960 EXISTS. **Correction:** its title is "From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses" (Hegelich et al., 10 Nov 2026, v2 24 Nov 2026); ActiveSecHarness is the system's name inside it. **Correction:** it is not rules-only: the paper calls it "a neurosymbolic reference-monitor architecture"; the enforcement layer is "deterministic OS/subprocess guards". Abstract: "so collaborating agents cannot launder secrets through disk"; evaluation "On N=252 fixtures and a 12+12 multi-step trajectory suite". No real-session data stated. "Inline before the action" and the provenance-ledger details came only through a page summary.
- arXiv 2611.25599 EXISTS: "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents" (19 Nov 2026). **Correction:** the header says Google and universities, not Google DeepMind. Policies in a Lean 4 DSL; it runs each action in a sandbox and commits side effects only if the policy allows (pre-commit gating); reported on MonitoringBenchHonest and LinuxArena with false-positive rates 2.3% and 5.0% and adversarial recall 100% (as read by the checker).
- sasy-guard EXISTS (github.com/sasy-labs/sasy-guard; 4 stars): a Claude Code PreToolUse hook; "enforces a Soufflé Datalog security policy on Claude Code's tool calls"; its daemon "reconstructs the message-dependency graph"; it tails sub-agent threads. No licence file (404), no published evaluation, a 12-scenario demo. "Lineage holds through a sub-agent" was NOT found stated as such.
- arXiv 2604.04035 EXISTS. **Correction:** title "Causality Laundering: Denial-Feedback Leakage in Tool-Calling LLM Agents"; the Agentic Reference Monitor is the system in it.
- arXiv 2607.07368 "Multi-Agent AI Control: Distributed Attacks Hamper Per-Instance Monitors" (FakeLab) and arXiv 2607.11751 "When Local Monitors Miss Compositional Harm" EXIST and report that per-agent or per-step monitors miss distributed attacks.
- Not re-checked by us: SafeFlow, SEAgent, FORGE, AGATE's multi-agent statement, Flowsh, the AWS and CompGuard items, Agent Threat Rules, Gleipnir, the benchmark list and its licences, and the remaining about 180 rows.
