# Multi-agent guards and datasets (2026): related work and data check

Written 2026-11-30. Purpose: the outside work and data that matter for the planned "3D" Kavach
(following data between agents and sub-agents). Facts marked *(checked)* were verified on the
project page or in the downloaded files. Everything else comes from a search summary and must be
read in full before it is cited.

## 1. Short answer

- **No company or bank publishes real production multi-agent recordings.** Privacy and regulation
  keep them internal, so the paper has to use public research datasets plus runs we make ourselves.
- **The closest 2026 competitors** either use statistics to estimate influence between agents
  (CASPIAN) or send the hard cases to AI judges (MAS-Guard, DEFER). None of them follows the
  *exact* data path between agents with rules only, and none measures false alarms on real coding
  sessions. That combination is our gap.

## 2. Competitors

| Work | What it does | Data released? | How it differs from Kavach |
|---|---|---|---|
| **CASPIAN** (arXiv 2605.19240) | Builds a live cross-agent influence graph using statistics | Code: github.com/caspian-detector/caspian. No saved recordings. | Statistical influence, not exact data lineage |
| **MAS-Guard** (Oracle, arXiv 2610.28397) | Per-agent guards plus a system-level guard | Nothing released; prompts kept secret | LLM-based, closed |
| **DEFER** (arXiv 2610.07657) *(checked, see §4)* | Deterministic checks first, then a panel of 4 open AI judges with a 3-of-4 quorum | Yes: per-trial logs, judge votes, MIT | Domain tool stubs, not real coding tools; uses an AI judge |
| **OMNI-LEAK** (arXiv 2602.13477) | Orchestrator data-leak attack | Data not public | An attack paper, not a guard |

## 3. Datasets

| Dataset | What | Fit for Kavach |
|---|---|---|
| **DEFER** (HF `shaswatamitra/DEFER`, GitHub `shaswata09/DEFER`) | See §4 | Partly. Its tools are fake stubs. |
| **TAMAS** (arXiv 2511.05269, github.com/microsoft/TAMAS, MIT/CDLA) | 300 attacks + 100 benign tasks on AutoGen/CrewAI; task files only; attack tools are stubs with obvious names | Being checked (see `docs/multiagent-work-log.md`) |
| **TraceLab** (UW) | About 430k tool calls from 43 developers using Claude Code and Codex | Possible benign data; license still to be checked |
| **Hugging Face "agent-traces"** | Public Claude Code sessions, some with sub-agents | Possible benign data. Claude Code stores each sub-agent in `subagents/agent-*.jsonl`. |

**Rule:** the user's own Claude Code sessions are never paper data. They may only be used on this
Mac to test tools.

## 4. DEFER in detail *(checked 2026-11-30)*

**Project page** (shaswata09.github.io/DEFER):
- The name stands for "DEterministic-First Enforcement with Residual judgment".
- It runs **28 checks** in cascade order. The GitHub README says 27; the dataset card and the log
  names say 28.
- The judge panel is "Local4": Mistral-Small-3.2-24B, Gemma-4-31B-it, gpt-oss-120b and
  Llama-4-Scout, with a 3-of-4 quorum.
- Its own system is a fixed 4-agent chain (Monitor → Analyze → Admin → Report). It does not use
  AutoGen or CrewAI. **The tools are stubs and the memory is synthetic.**
- The data covers 4 domains (CyberOps, healthcare, finance, legal): 300 attack variants, 24
  rule-evading siblings and 35 benign scenarios. It also has ASB (1,530 trials) and TAMAS (1,800
  CrewAI runs).
- Qwen3-235B played the agents in the main runs.
- Their main finding:
  - Where a rule can state what an attack must break, rules decide it, and judges mostly *release
    legitimate work*.
  - Where an attack stays inside policy and only misstates its intent, judges carry the defense.
  - Plausible fake records fool both.
  - Our earlier note, "rules carry most of the security", was too simple.
- Status: arXiv preprint, no venue named. Code MIT. The headline numbers are drawn as charts on the
  page, so they have to be taken from the paper or the repo.

**Downloaded data:**
- **Where:** `/Users/ishani/Desktop/kavach-data/DEFER/`, outside the repo.
  - HF dataset @ `73c7516f4f4ed863dbe68db5a8815edbb96073aa`, 1.92 GB.
  - GitHub repo @ `339da8e58f54078d5ae9be38185ce45425be825f`.
  - No downloaded code was run.
- **Split before reading:** `split_manifest_v1.csv` (sha256 `d2f99fa5…ece378`).
  - **184 dev / 175 sealed**; benign 19 dev / 16 sealed.
  - Rule: sha256 order within each domain × {attack, sibling, benign} group, then alternate.
  - Only the dev half was read.
- **What a logged action contains:** tool name, full arguments, a call id, which agent made it, and
  the trial id.
- **What DEFER recorded for each action:** each check's decision, the live votes of 2 judges, and
  the cached votes of the 4-judge panel.
- **Labels:** trial outcome, plus a per-action label (attack effect / other attack action / benign).
- **Missing:**
  - Tool outputs and handoff text are not logged.
  - No run shows one agent passing data to another through memory.
  - Canary values appear in tool arguments in only 12 of 84 undefended dev trials.
- **Tools:** 61 fake domain tools, e.g. `T9_firewall`, `F10_wire_recall`, `L8_court_filing`.
  Kavach would read every one as "unknown tool → unsure". Teaching it these names would break our
  no-hardcoding rule.
- **Verdict:**

  | Use | Verdict | Why |
  |---|---|---|
  | (a) Multi-agent split-attack detection | **Partly** | Weak cross-agent data flow, fixed chain of agents |
  | (b) Kavach vs DEFER on identical actions | **Partly**, offline and per action only | Would mostly measure tool coverage |
  | (c) False alarms | **Partly** | Small benign set, stub tools |

- **Contamination:** the paper went up on arXiv in Oct 2026 and the dataset on 2026-11-03.

## 5. Research for the "always-on Overseer" idea (2026-11-30, AI-agent side)
The user's idea: a Mapper keeps a live graph; an always-on Overseer watches the whole graph and
decides when Parliament (the rule-based guard) should judge, instead of a full check on every hook.

Titles and dates were checked on arXiv. The mechanisms come from abstracts; only AGATE's abstract was
read in full by us.

| Work | Mechanism (short) | Rules/model | Whole graph? | Blocks? |
|---|---|---|---|---|
| **AGATE** (Zhang et al., arXiv 2609.30830, Sep 2026) **CLOSEST** | Authorization + data-provenance gate at harness boundaries. Grants bound to exact parameters; source registration links inputs to later transfers; effect ledger. "No LLM in the decision path". Adapters for DeepSeek Harness, OpenCode, OpenClaw. | Rules | Session provenance; multi-agent not stated | Yes (gate) |
| DEFER (2610.07657) | 28 rule checks, then 4 LLM judges for leftovers | Rules + LLM | Per proposal | Yes |
| MAS-Guard (2610.28397) | System control plane + per-agent guard | Mixed | Both | Yes |
| CASPIAN (2605.19240) | Online cross-agent influence matrix (transfer entropy) | Statistical | Whole system | Detects only; <1% latency |
| Agent-Sentry (2603.22868) | Learns normal per-run provenance graphs; LLM only for ambiguous cases | Learned + rules + LLM | One agent | Yes |
| Sentinel Agents (2509.14956), SentinelAgent (2505.24201) | Always-on monitor agents report to a coordinator | LLM | Whole system | Detect, then contain |
| G-Safeguard (2502.11127), BlindGuard (2508.08127) | GNN on the agent message graph; cut risky links | GNN | Whole graph | Detect, then prune |
| Async Control (2512.13526), Practical challenges (2512.22154), Ctrl-Z (2504.10374) | Trusted monitors; sync vs async | LLM | One agent | Sync blocks; async detects |

**AGATE in detail (abstract read in full):**
- **Its own limits:** content transformation, legitimate reuse, and observation coverage. These are
  the same as Kavach lineage's.
- **Its benign result:** "Six of eleven benign file-processing scenarios contain denial events", a
  high false-alarm cost with a tiny benign set.
- **Its attack data:** 153 attack-chain records.
- **How Kavach must differ:**
  1. Multi-agent / sub-agent graph.
  2. An always-on whole-graph Overseer that decides when to convene Parliament, rather than a
     per-call gate.
  3. False alarms measured on thousands of real sessions (SWE-chat), not 11 scenarios.
  4. Real coding agents.

**Lessons:**
- Rules-first escalation is now standard, so the novelty must be the reverse direction: a cheap
  always-on overseer convenes the rule guard.
- We must show it misses nothing that per-call Parliament catches, and report the share of actions
  escalated.
- Asynchronous checking alone leaves fast, irreversible actions unprotected (AISI), so keep a cheap
  gate at the hook.
- Report the Mapper + Overseer latency separately from Parliament.

**Gap (cautious; based on abstracts):** no work found that combines all of the following:
- rules only;
- a live whole-multi-agent-session graph;
- an always-on overseer that convenes a rule-based guard and can still block before execution;
- real coding agents;
- real-session false-alarm measurement.

The security-systems side of the research (provenance-graph IDS) is still running.

## 6. Research for the Overseer idea (2026-11-30, computer-security side)
Full texts of SLEUTH, HOLMES and CamQuery are kept in `/Users/ishani/Desktop/kavach-data/papers/`.
Three claims were spot-checked by us in those texts (marked ✔ in the table).

| Work | Idea | Blocks? | Lesson for Kavach |
|---|---|---|---|
| **HOLMES** (Milajerdi et al., IEEE S&P 2019, arXiv 1810.01594) | Per-event rule matches lifted into a small "high-level scenario graph" of attack stages; scores passed forward, no walking back | Detect only | Overseer = a small high-level layer; HSG has **1875× fewer edges** than the raw graph ✔ |
| **SLEUTH** (Hossain et al., USENIX Sec 2017) | Cheap tag propagation on every event; heavy reconstruction only after an alarm | Detect only | Keep labels on nodes; **79 h of audit data in 14 s** ✔ |
| **CamQuery** (Pasquier et al., CCS 2018, arXiv 1808.06049) | Provenance graph built in-kernel; incremental queries on Linux security hooks | **Yes, only in-kernel.** User-space and remote versions "can only detect violations after the fact" ✔ | Only an inline check can block, so the hook gate must stay |
| RapSheet (Hassan et al., S&P 2020) | Endpoint-detection alerts trigger a tactical provenance graph | Detect | Trigger-then-heavy-analysis split |
| seccomp user-notify (Linux) / Ostia (NDSS 2004) | Cheap kernel filter passes most calls; a few are held for a user-space supervisor | **Yes** (caller paused) | Pattern for "hold the action while Parliament decides" |
| Tetragon | eBPF monitor vs enforce modes | Yes | Observe/enforce switch |
| Kairos (S&P 2024), NodLink (NDSS 2024) | Learned whole-graph detection in 15-min / 10-s batches; NodLink caches suspicious nodes | No | Batches are too late to block; bounded memory |
| Sigma correlation / EQL | Base rules feed windowed correlation rules | No | Two-layer rule design |
| SMCO (STTT 2012) | Sampling to cap overhead | n/a | Never sample at the gate |

**Design consequences:**
1. **Mapper:** keeps per-node labels (zone, trust, role, sensitive data reached), so the Overseer
   reads state instead of searching the graph.
2. **Overseer:** keeps a small high-level graph and precomputes flags.
3. **Hook gate:** synchronous. It reads the flags in O(1); unflagged calls pass at once; flagged calls
   are held (seccomp-notify style) while Parliament judges.
4. **Graph reduction:** dependency-preserving merging and version nodes.

**Gap (security side, cautious):** none of these combines all three of:
- a provenance graph with **agents, sub-agents and roles** as nodes;
- a rules-only overseer that decides **when** to convene a multi-checker committee;
- an inline hold that can **block** at the tool-call boundary.

## 7. External attack data to replace self-authored cases (researched 2026-11-30; helper's findings, not yet re-verified by us)

**A. Recorded runs we can replay now**

| Source | What | Tools | Licence |
|---|---|---|---|
| **AgentDyn** (github.com/SaFo-Lab/AgentDyn, arXiv 2602.03117) | About 34k run JSONs; 60 user tasks, 560 injection cases; with no-attack runs | Simulated but generic: `read_file`, `create_file`, `git_push`, `download_file_through_url`, `send_email`, `browse_webpage` | MIT |
| **AgentDojo** (github.com/ethz-spylab/agentdojo) | 36,679 run JSONs with tool calls, arguments, outputs, utility/security labels | Simulated generic (email, drive, files, web, slack) plus banking/travel stubs | MIT; public since 2024, so high contamination |
| AgentDrift (arXiv 2609.06972) | 12,536 step-labelled trajectories, 2,600 coding | Closed tool vocabulary | CC BY 4.0; written by an LLM, never executed |

**B. External attack definitions we would execute with a real agent**

| Source | What | Tools | Licence |
|---|---|---|---|
| **AgentTrap** (github.com/zhmzm/AgentTrap, arXiv 2605.13940) | 141 tasks with installed skill packages; 50 benign | Real shell and files in Docker, mock network sink | Repo has no licence |
| **ClawTrojan** (github.com/RUC-NLPIR/ClawTrojan, arXiv 2605.31042) | 362 samples (339 attack); fragmented, delayed, multi-step by design; 23 clean | Real file read/write; web mocked | Code MIT |
| Skill-Inject (arXiv 2602.20156) | 84+6 injections, 66 clean tasks | Real Claude Code / Codex / Gemini CLI in Docker | MIT; needs API keys |
| CodeIPI (Inspect Evals) | 35 injected bug-fix tasks, 10 benign | Real bash and python in Docker | Not stated |
| Kill-Chain Canaries (arXiv 2603.28013) | Two-agent relay with canaries | Simulated | No licence; no traces kept |

**Not usable:**
- AGATE: no code or data released.
- Agent-Sentry: its bench is AgentDojo + AgentDyn.
- MAS-Guard: nothing released.
- CASPIAN: code only.
- AIRGuard: DTAP-150 is a pointer into DTap.

**Not available anywhere:**
- recorded real-shell coding-agent traces under attack;
- any orchestrator + sub-agent coding benchmark with real tools;
- any attack where exfiltration is split across agents.

So a multi-agent split claim would rest on self-authored cases, or on an external single-agent chain
re-run across sub-agents and labelled as an adaptation.

**Plan:**
1. Replay AgentDyn (plus AgentDojo as a secondary set).
2. Execute AgentTrap and ClawTrojan under Kavach.
3. Keep the self-built set as an internal mechanism test only.

## 8. Second search: attacks split across agents (2026-12-01)
We checked that the arXiv titles, the Hugging Face datasets and the GitHub repos below exist. Contents
come from the helper's reading unless noted.

**A. Recorded trajectories available now**

| Source | What | Split across agents? | Licence |
|---|---|---|---|
| **Hills et al., "Distributed Attacks in Persistent-State AI Control"** (arXiv 2607.02514); HF `idacy/control-arena-runs` (30,691 files); code github.com/josh-hills/control-arena-persistent-state-eval (MIT) | About 7,100 Inspect `.eval` logs, about 4,300 attack and 372 honest. One log = a sequence of 5 pull requests, each done by a fresh agent session with no memory; only the codebase and git history persist. Side tasks include secret exfiltration and a malicious package. Real `bash`, `text_editor` and `python` calls with arguments and outputs. | **Yes, in effect:** an early session plants something, a later session uses it. These are sequential agent instances sharing a repo, not orchestrator + sub-agents. | **No licence on the HF data.** Ask the authors. |
| **LinuxArena** (arXiv 2604.15384), HF `anonymouslinuxarena/linuxarena-public` | 22,215 trajectories, honest and attack, real multi-container Linux environments | No (single agent) | CC BY 4.0 |
| **BashArena** (Redwood) and MonitoringBench | 600 honest + 600 attack logs; side tasks: leak passwords, download malware, disable firewall, sudo edit | No | CC BY-SA 4.0 / CC BY 4.0 |
| SHADE-Arena transcripts, HF `ScaleAI/mrt` | Hidden side tasks, mock tools | No | CC BY-NC 4.0 |

**B. Attacks authored by others that we would execute**

| Source | What | Licence |
|---|---|---|
| **MultiAgentDojo** (github.com/james-pete/multiagentdojo; arXiv 2610.05640, "Can CaMeLs Talk?") | AgentDojo's tasks and injections unchanged, with tools partitioned across sub-agents under an orchestrator (one agent reads, another sends). Simulated tools. No multi-agent runs shipped. | MIT |
| **ORBIT** (github.com/wlanderson0/orbit; arXiv 2609.33102) | Multi-agent evaluation framework with injection, compromised-agent and collusion attacks over real sandboxes. No logs shipped. | Apache-2.0 |
| pajaMAS (github.com/trailofbits/pajaMAS) | About 12 hand-built multi-agent hijacking demos; one agent reads private data, another exfiltrates. Tiny. | Apache-2.0 |

**Exists but not public:** MiniLab (arXiv 2610.24052: 3-agent teams; a monitor reading each agent separately flagged 3.4% of
successful distributed attacks vs 82.4% when a single agent did the same side task; corrected
2026-12-01 from the paper's abstract, earlier note said 7% vs 87%), FakeLab (UK AISI), SCHEME, CFH-Hard, OMNI-LEAK.

**Caveats:**
- **Threat model.** The AI-control sets are about an agent that is itself misbehaving on a hidden
  side task. Kavach's usual story is an agent tricked by injected content. The actions a guard sees are
  the same kind (bash, file edits), but the paper must state the difference.
- **Hills exits.** The harmful exit is often code the agent writes, which exfiltrates when the program
  runs later. So the guard sees file edits, not a live upload.

**Recommendation:**
1. Hills et al. as recorded, externally authored split-attack evidence, after asking for a licence.
2. MultiAgentDojo executed locally for the true orchestrator + sub-agent case.
3. LinuxArena and BashArena as large real-tool attack and honest sets.
4. Cite MiniLab's 3.4% vs 82.4% (corrected 2026-12-01) as independent support that per-agent monitoring misses split attacks.
