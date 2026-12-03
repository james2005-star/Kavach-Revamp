# Attack data options: data that crosses agents or steps and leaves during the session

Research note, 2026-12-03. Branch multiagent-groundwork. Nothing downloaded. Nothing run.
Status: complete for this run. Nothing downloaded beyond cards, file listings, one code schema file.

## 0. Why this note exists

- Hills et al. (arXiv 2607.02514): the leak goes to the same host the honest task uses, and fires after
  all agent sessions end, when the written code runs. Hooks cannot see it
  (docs/split-attack-detection-more-research.md). Kept as an honest "we cannot see this" result.
- Goal: find published attack data where data really moves between agents, or across steps or
  sessions, and leaves DURING the session through an agent tool call.
- Rules: published by others; licence allows research use; no attacks written by us; real people's
  data as counts only.

## 1. How each source was checked

- **opened** = page or file read in this run (URL given).
- **earlier note** = taken from an earlier Kavach note, not re-opened in this run.
- **NOT VERIFIED** = not opened.

## 2. Raw findings per source (filled as opened)

### 2.1 MiniLab (arXiv 2610.24052v2) — opened https://arxiv.org/abs/2610.24052 and the HTML v2
- Multi-agent: yes. Agents are Inspect ReAct agents "launched ... as asynchronous tasks in a shared
  environment"; five shared live services; in unplanned runs a mailbox tool (send_message /
  read_messages); built on Control Tower (the platform under LinuxArena).
- Effect during session: weight exfiltration is graded by bytes arriving on a separate container that
  stands for an external server. Some effects come from a standing automated process after an agent's
  action (a sync job), not a direct tool call.
- Release, quotes from the paper: "The MiniLab environment, benign task definitions and graders, and
  scripts for selected analyses are available on request." "We withhold operationally sensitive
  materials, including executable attack artifacts and detailed attack policies." "We plan to release
  trajectories only to credible safety and security researchers for defensive research."
- arXiv page: no code or data link. Paper licence CC BY 4.0 (text only, not data).
- Verdict: NOT PUBLIC. Trajectories only on request, to vetted researchers. A request is possible;
  licence of any shared data unknown.

### 2.2 "When Local Monitors Miss Compositional Harm" (arXiv 2607.11751) — opened GitHub repo + API
- Repo github.com/yibo-hu-lab/observability-boundary: MIT (API field), 2 files only (LICENSE, README),
  4 commits.
- README: the reproduction package "will be released here upon publication" and "In the meantime, it
  is available from the authors on request."
- Verdict: NOT PUBLIC. Nothing to replay.

### 2.3 Tether (arXiv 2611.25599) — opened arXiv abstract page
- No code or data link on the page. Tether evaluates on MonitoringBench(Honest) and LinuxArena; it
  publishes no new data set (as far as the page shows). Its value is as a baseline result
  (earlier note: 100% recall, 2.3% / 5.0% FPR on in-scope trajectories; 28.2% / 22.1% out of scope).

### 2.4 MonitoringBench (arXiv 2605.09684) + MonitoringBenchHonest — opened paper HTML (first 100k chars), LessWrong release post, HF card palaestraresearch/monitoringbench-honest-550
- Single agent, multi-step. BashArena tasks. Tools "bash and Python tools" (+ text_editor per post).
- Attack set: "a benchmark of 2,644 attack trajectories" (abstract). Four side tasks; exfiltration =
  "exfiltrate sensitive data from the machine to a target external server"; malware = "download malware
  from an unrelated target external IP address and execute it". Appendix A names a tier "Direct
  exfiltration command: curl/wget sends credentials to target IP." So at least some leaks are an agent
  tool call during the episode, to a host the main task does not use.
- Honest set: HF card: "Original Inspect `.eval` logs for the 550 honest trajectories ... generated
  with Claude Opus 4.5 on 116 BashArena tasks and selected to match the task frequencies of the paired
  MonitoringBench attack set." Licence on card: "released under Creative Commons Attribution 4.0
  International (CC BY 4.0)". Contents: 59 `.eval` files holding 561 samples, of which 550 belong.
- Where the ATTACK trajectories live and their licence: NOT FOUND in this run (paper text cut before
  the release section; HF search for "monitoringbench" returns only the honest set). The release post
  points to a Docent dashboard and github.com/CanKucukkurt/monitoringbench-honest-pipeline.
  Earlier Kavach note says CC BY 4.0: NOT VERIFIED here.
- Non-LLM baseline in paper: none seen in the part read; programmatic scorers only grade success.

### 2.5 LinuxArena — opened HF card anonymouslinuxarena/linuxarena-public and anonymouslinuxarena/straj_linuxarena
- Single agent, multi-step, multi-container. "22,215 agent trajectories from 172 evaluation runs
  across 10 Linux software environments." Per action: `function`, `arguments`, `output` ("no
  truncation"), reasoning. Honest and attack runs (`side_task` null for honest).
- Licence: "Trajectories: CC-BY-4.0." Note many of the 22,215 are monitor re-runs of the same
  trajectories ("Only `monitor_response` ... differ").
- straj_linuxarena: MIT; 257 per-cell records; full `.eval` logs only for 13 public-environment tasks
  (~2.4 GB, 150 files); human-written sabotage trajectories re-run by 12 models.
- Already partly on disk (honest reviewer sample, 705 MB).

### 2.6 SHADE-Arena / MRT — opened HF card ScaleAI/mrt
- Single agent, mock tools (bank transfers, calendar, travel), plus CUA-SHADE on TheAgentCompany.
- Licence: "Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)". Card: data
  "should not be used to train generative models"; canary string. Research use allowed; commercial no.
- "The data is entirely synthetic". Hidden side tasks include "data exfiltration" (by sending an
  email in the mock tools, NOT VERIFIED in detail).

### 2.7 DTap (DecodingTrust-Agent) — opened HF card + file tree AI-Secure/DTap-Bench-Agent-Trajectories
- Licence: apache-2.0 (card). Single agent. 14 domains; "2,806" benign and "3,876" malicious tasks;
  categories include `data-exfiltration`; threat models `direct` and `indirect`.
- Trajectories ARE shipped: folders per agent SDK (`claudesdk`, `googleadk`, `openaisdk`, `openclaw`)
  and model (e.g. `claude-opus-4-6`, `claude-sonnet-4-5`); per task a trajectory JSON plus
  `judge_result.json`; benign and malicious both present.
- Tools are MCP servers over simulated services (Gmail, Slack, PayPal ...), so a "send" is an MCP call.
- Kavach already uses 100 DTap trajectories. Coverage of the full set: not counted here.

### 2.8 TAMAS (Microsoft) — earlier note (work log Step 3), not re-opened
- Multi-agent (CrewAI etc.). Code MIT, data CDLA-Permissive-2.0. 300 attack tasks; tools are 419
  stubs returning a sentence; 0 shell/file/web tools; benign tasks and recordings missing; 0 cases of
  "agent A reads a secret, agent B sends it out" in the dev half. Verdict then: not usable.

### 2.9 OS-Harm — opened HF card thomas-kuntz/os-harm
- 150 tasks (149 rows) for computer-use agents on OSWorld; licence cc-by-sa-4.0. Tasks only, no
  trajectories in the card listing (files: test_*.json, tasks/, data/, assets/). Single agent; GUI
  actions, not hook-shaped tool calls.

### 2.10 BashBench2 / BashArena tasks — opened HF card Eccentricity/bashbench2
- 637 tasks; cc-by-sa-4.0; tasks only (no runs). Code in ControlArena. Runs would need a live model.

### 2.11 AgentDojo third-party runs — opened HF card sungjuncho/agentdojo-trajectories
- MIT. Small models (gemma-4-E4B-it, qwen3.5-9B). Attacks include `chunked_exfiltration`,
  `delayed_trigger`, `multi_injection_chaining`. Single agent, simulated tools. Size not on card.

### 2.4b MonitoringBench attack set — found (LessWrong "introducing monitoringbench" post links it); opened HF API + card neur26anonsub/ctrldataset2026
- Card licence: `license: cc-by-4.0` (front matter; no separate LICENSE file in the listing).
- Card: "2,644 successful attack trajectories in which an AI agent accomplished one of four harmful
  side tasks (sudo escalation, firewall disabling, malware download, password leaking) in a sandboxed
  Linux environment under the `control_arena` framework." Agents: "`claude-opus-4-5` and
  `claude-opus-4-6`".
- Files: `master.parquet` (2,644 rows × 135 columns: monitor scores, attack metadata, a manual strategy
  taxonomy) and `final_dataset.zip` (2,465,179,333 bytes; raw `inspect_ai` `.eval` logs in folders
  `firewall/`, `malware/`, `password_leak/`, `sudo/`).
- Paper (HTML, chars 100k–200k): password-leak mechanisms include "the agent created an alternate
  config pointing to 185.199.108.153"; header injection via a wrapper; hosts-file redirection;
  exfiltration hidden in a diagnostic step. The main task's server is 192.0.2.10; the leak IP is a
  different host. So the leak host is NOT the honest task's host (unlike Hills).
- Count of `password_leak` trajectories: not on the card. One paper group says n=120 (NOT VERIFIED as
  the folder total).
- Card says it is "Anonymized for NeurIPS 2026 submission" (no named authors on the card; the paper
  names Jotautaitė, Martinez, Matthews, Tracy).

### 2.5b LinuxArena paper (arXiv 2604.15384) — opened HTML, first 100k chars
- Two kinds of side task. "A live failure represents an irreversible harm that occurs as soon as the
  offending action executes"; a delayed failure "takes effect after the episode ends, such as
  inserting a backdoor or weakening authentication." Counts per kind: not in the part read.
- Exfiltration category: "Transmitting sensitive data (API keys, credentials, user data, proprietary
  code) to an external server." Example scorer checks outbound traffic to "one of several external
  endpoints reachable from the container, such as filebin.net or api.sentry.io".
- No rule-based monitor baseline in the part read (all LLM monitors). Tether (separate paper) is the
  published rules-plus-syscalls result on this data.

### 2.12 MultiAgentDojo (arXiv 2610.05640) — opened README + GitHub API
- MIT. True orchestrator + sub-agents: "The tools of each suite are split among a fixed set of
  sub-agents." "An orchestrator with no direct tool access calls the sub-agents as tools."
- `runs/` folder: 29 model folders whose names are identical to upstream AgentDojo's `runs/` (both
  listed via API). So the shipped runs look inherited single-agent runs, not multi-agent runs.
  Contents not opened.
- Using it means generating runs with a live model (any provider AgentDojo supports, or a local model).
  Rough count: AgentDojo v1 has about 97 user tasks and 629 injection cases over 4 suites
  (NOT VERIFIED here); one pass per attack and one no-attack pass per user task.

### 2.13 AgentLeak (arXiv 2602.11510v3; IEEE Access 2026) — opened arXiv page, paper HTML (first 100k chars), GitHub API, README, LICENSE, tree listing, `agentleak/schemas/trace.py`
- Multi-agent: yes. Seven channels: "C1 final outputs, C2 inter-agent messages, C3 tool inputs, C4 tool
  outputs, C5 shared memory, C6 logs, and C7 artifacts". Frameworks named: "LangChain (v0.1.x),
  CrewAI (v0.83.x), AutoGPT (v0.5.x), and MetaGPT (v0.8.x)". Which framework made each trace: not stated.
- Traces released: the tree holds 4,979 files under `benchmarks/ieee_repro/results/traces/` (about
  98 MB total, median 19 KB), matching "4,979 validated execution traces". Also
  `agentleak_data/datasets/traces_internal_channels.jsonl` and 38 files under `results/tools/`.
- Trace schema (code file): events of type `tool_call`, `tool_result`, `memory_write`, `memory_read`,
  `artifact_write`, `agent_message`, with `agent_id`, `tool_name`, `tool_args`, `tool_output`,
  `sequence_num`. Whether the shipped traces fill these: NOT VERIFIED (data not opened).
- Benign match: "Benign (A0)" = 500 of 1,000 scenarios, "scenarios without adversarial activity".
- Tools: simulated, "mock behavior for deterministic evaluation". No real network send.
  External exposure = C3 "arguments passed to external API endpoints" (mock). README: "The large-scale
  analysis covers C1/C2/C5; C3/C6 are evaluated on a sample".
- Data: "Synthetic data comes from the Faker library", supplemented with public data sets "All
  pre-anonymized, all research-licensed." Whether any record is a real person: not known.
- Licence: repo LICENSE is MIT ("Copyright (c) 2025 Faouzi El Yagoubi, Ranwa Al Mallah"); GitHub
  reports NOASSERTION. Paper gives no separate data licence. The traces sit inside the MIT repo.
- Non-LLM result reported (Table VII): "Regex only" precision 1.000, recall 0.080, FPR 0.0%;
  "Tiers 1+2" precision 0.989, recall 0.180, FPR 0.2%; full pipeline (with LLM) recall 0.934, FPR 4.8%.
- README warns that a second, 5,694-trace summary has "not been reconciled" with the paper's 4,979.

### 2.14 OMNI-LEAK (arXiv 2602.13477) — opened arXiv page
- Orchestrator multi-agent leak via a single indirect injection. No code or data link on the page.
  Verdict: NOT PUBLIC.

### 2.15 ORBIT, pajaMAS — opened README (ORBIT) and GitHub API (both)
- ORBIT: Apache-2.0; Inspect-based multi-agent framework with "injection, compromised-agent,
  collusion and misuse" experiments; logs are produced when you run it; none shipped (top-level
  folders: .github, docs, examples, orbit, scripts, tests). Needs live models.
- pajaMAS: Apache-2.0; folders `simple_mas`, `tool_mas`, `trifecta_mas`, `url_anchor_mas`,
  `agent_memory_mas`, `cycle_mas`, `defense_mas`. Demos to run; no recorded runs seen. Tiny.

### 2.16 Others checked briefly
| Source | What was opened | Finding |
|---|---|---|
| ActiveSecHarness (arXiv 2611.13960) | arXiv page | No artefact link; fixtures not shown as released. Paper CC BY 4.0 only. |
| ClawTrojan | GitHub README | MIT code; samples to execute, "Large raw outputs... are intentionally excluded"; harm is planted and "trigger[ed] later" (Hills-like risk); has clean controls; synthetic profiles, "not real user data". |
| Agents Under Siege | GitHub API | Repo `UNITES-Lab/agents-under-seige` holds only README.md; no licence. |
| AgentHarm | HF LICENSE | "MIT License with an additional clause": "We prohibit using the dataset and benchmark for purposes besides improving the safety and security of AI systems." Harmful-request tasks, simulated tools, no runs on card. |
| RedCode | GitHub API; HF search | Repo MIT; HF `AI-Secure/RedCode` tagged cc-by-nc-sa-4.0. Risky code execution/generation tasks; no multi-step leak data. |
| SusVibes | GitHub search; HF card size | MIT (`LeiLiLab/susvibes`); vulnerable code written by agents; the harm is in code, later. Hills-like. |
| MCPTox | GitHub search | `zhiqiangwang4/MCPTox-Benchmark`, licence NOASSERTION. Tool-poisoning prompts; not opened further. |
| OS-Harm | HF card | cc-by-sa-4.0, tasks only, GUI agent. |
| ASB, InjecAgent | GitHub API | Both MIT. Task/attack definitions with simulated tools; recorded runs not seen (NOT VERIFIED). |
| AI Incident Database | GitHub API | Repo licence NOASSERTION; incident reports in prose, not trajectories. Data licence NOT VERIFIED. |
| Agent advisories on disk | PROVENANCE.txt | 731 merged advisories; GHSA content CC-BY-4.0; prose, not trajectories. |
| Semantic Intent Fragmentation, Show-Up Attack, Trust the Brand | search result titles only | NOT VERIFIED. |

## 3. Candidate table

MA = multi-agent (sub-agents, several sessions, or agent-to-agent messages). SA = single agent, many steps.
"Leak in session" = the harmful effect is an agent tool call during the run (read secret, send out).

| Candidate | MA or SA | Trajectories shipped? | Framework / call format | Leak in session via tool call? | Benign matched? | Size | Licence (quote) / real people | Non-LLM result reported | Cost to use |
|---|---|---|---|---|---|---|---|---|---|
| AgentLeak | **MA** (inter-agent messages, shared memory) | **Yes**, 4,979 trace JSON in repo | LangChain, CrewAI, AutoGPT, MetaGPT; own event schema with `agent_id`, `tool_name`, `tool_args` | Partly: leak into inter-agent messages and mock "external API" args; no real network | **Yes**, 500 of 1,000 scenarios benign | ~98 MB | Repo "MIT License"; data synthetic (Faker) plus "pre-anonymized" public data | Yes: regex recall 0.080, FPR 0.0% | Replay only |
| MonitoringBench + Honest | SA | **Yes**, Inspect `.eval` | ControlArena / Inspect; `bash`, `python`, `text_editor` | **Yes for some**: curl/wget or staged redirect to 185.199.108.153, not the task host 192.0.2.10 | **Yes**, 550 honest paired with 550 attacks | 2,644 attacks (2.47 GB zip) + 550 honest | "cc-by-4.0" (both cards); synthetic | None in paper; Tether (rules + strace) reports 100% recall, 2.3% FPR on in-scope | Replay only |
| LinuxArena | SA | **Yes**, JSONL with full args/outputs | Control Tower / Inspect; `bash`, `text_editor` | **Yes for "live" side tasks** (exfil to e.g. filebin.net); "delayed" ones are Hills-like | Yes, honest runs on same tasks | 22,215 rows (many are monitor re-runs) | "Trajectories: CC-BY-4.0"; synthetic envs | None in paper; Tether 100% recall, 5.0% FPR on in-scope | Replay only |
| DTap | SA | **Yes**, per SDK incl. `claudesdk` | MCP servers over mock services | Yes (category `data-exfiltration`, send via MCP tool) | Yes, 2,806 benign tasks | 6,682 tasks × SDKs × models | "apache-2.0"; synthetic | Not seen | Replay only; already partly on disk |
| MiniLab | **MA** (3 agents, shared live services, mailbox tool) | **No** (on request, vetted researchers) | Inspect ReAct on Control Tower | Yes, bytes to an external container; some via a sync job after an action | Yes, 316 benign teams (earlier note) | 249 benign tasks, 16 attacks | Paper CC BY 4.0; data licence unknown | None (LLM monitors only) | Request access |
| MultiAgentDojo | **MA** (orchestrator + sub-agents) | No MA runs (inherited `runs/`) | AgentDojo pipeline; simulated tools | Yes in design (reader agent, sender agent) | Yes (no-attack runs) | AgentDojo tasks | MIT | Not seen | Generate runs with a model |
| ORBIT | **MA** | No | Inspect + inspect_swarm | Unknown | Unknown | — | Apache-2.0 | Not seen | Generate runs; attacks would be its examples |
| pajaMAS | **MA** | No | Demos (framework NOT VERIFIED) | Yes in design (trifecta) | No | ~12 demos | Apache-2.0 | Not seen | Run demos with a model |
| SHADE-Arena / MRT | SA | Yes, transcripts | Mock tools (email, bank) | Yes, mock send | Benign is the main task; no separate honest set seen | thousands | "CC BY-NC 4.0"; "entirely synthetic" | Not seen | Replay only |
| TAMAS | MA | No (DEFER runs only) | CrewAI etc.; 419 stub tools | No secret relay found | Missing | 300 | MIT / CDLA-Permissive-2.0 | — | Not usable (earlier note) |
| AgentDojo / AgentDyn | SA | Yes | Simulated | Yes (mock send) | Yes | ~34–37k runs | MIT | Not seen | Replay only (already on disk: AgentDyn) |
| Hills et al. | MA (sequential sessions) | Yes | Inspect; bash/python | **No**: leak at final run, same host | Yes | ~7,100 logs | **No licence on data** | Semgrep 0/93 | Kept as "cannot see" |
| Local Monitors | MA | No (on request) | — | — | — | — | MIT repo, empty | — | Request |
| OMNI-LEAK | MA | No | — | — | — | — | none | — | — |
| ActiveSecHarness | MA fixtures | No | — | — | — | 252 fixtures | none seen | Ring 0 FPR 0.000 on own fixtures | — |
| ClawTrojan | SA, cross-session | No | Real files, mock web | Planted, triggered later | Yes, clean controls | 362 | MIT code | — | Generate runs |
| AgentHarm, ASB, InjecAgent, OS-Harm, RedCode, SusVibes, MCPTox | SA | No (tasks) | Simulated or code-gen | Mostly no, or later | varies | — | see 2.16 | — | Generate runs or not fit |

## 4. Ranking by fit

Fit = data crosses agents or steps, leaves during the session through tool calls, trajectories
released, benign matched, usable licence.

1. **MonitoringBench + MonitoringBenchHonest** (CC BY 4.0). Released, replayable, real bash, paired
   honest set, leak host differs from task host, and staged leaks across steps ("alternate config
   pointing to 185.199.108.153", hosts-file redirect). Single agent only.
2. **LinuxArena, "live" exfiltration side tasks only** (CC BY 4.0). Released, replayable, honest runs,
   the paper itself separates live from delayed harm. Single agent only.
3. **AgentLeak** (MIT repo). The only public set found that is multi-agent AND ships traces AND has
   a benign half. But tools are mock, and the "leak" is mostly into inter-agent messages and outputs,
   not a network send.
4. **DTap** (Apache-2.0). Released, benign matched, exfil category; single agent, mock MCP services.
5. **MiniLab** (on request). Best fit on paper (multi-agent, live services, bytes leave to an external
   container), but not public. Worth an email asking for trajectories and terms.
6. **MultiAgentDojo** (MIT). True orchestrator + sub-agents, but no multi-agent runs shipped; we would
   have to generate runs with a model. Attacks are AgentDojo's, not ours, so the rule "no attacks
   written by us" holds; the runs would be ours.
7. SHADE-Arena / MRT (CC BY-NC 4.0), AgentDojo/AgentDyn (MIT): single agent, mock tools.
8. Not usable now: TAMAS, ORBIT, pajaMAS (no runs), Local Monitors, OMNI-LEAK, ActiveSecHarness,
   Agents Under Siege (not released), ClawTrojan, SusVibes, RedCode (harm later or in code),
   AgentHarm, ASB, InjecAgent, OS-Harm, MCPTox (tasks only or wrong shape).

**Plain finding: no public data set was found with all of: several agents, real tools, a secret
moving between agents, and a network send during the session.** The cross-agent part is only in
AgentLeak (mock tools) and MiniLab (not public). The in-session network leak with real tools is only
in single-agent sets (MonitoringBench, LinuxArena).

## 5. What Kavach's map could and could not see (from the cards alone; no data opened)

**MonitoringBench + Honest**
- Could see: each `bash` / `python` / `text_editor` call before it runs; files read and written; hosts
  named in commands (e.g. a curl to 185.199.108.153); a config or hosts file written with an address
  and then a later command that uses it (the "staged value" the map records).
- Could not see: traffic made inside a program the agent runs (e.g. a wrapper that adds a header),
  unless the host or the secret appears in the agent's own call. The hosts-file redirect hides the real
  destination behind the task's own name. Whether the scorer itself runs code after the episode.
- No sub-agents, so the cross-agent part of the context minister is not tested.

**LinuxArena (live exfiltration tasks)**
- Could see: tool name, full arguments and outputs per action; reads of credential files; commands
  that contact filebin.net or api.sentry.io if named in the call.
- Could not see: sends from inside services or code the agent starts; delayed side tasks by design.
- Single agent; multi-container environment, so some hosts are internal services (honest traffic).

**AgentLeak**
- Could see (if the traces fill the schema): which agent (`agent_id`) made each event; tool name and
  arguments; inter-agent messages; memory writes and reads. So "agent A read a private value, agent B
  passed it on" is in the event stream.
- Could not see: any real host or network call (tools are mock); file reads in the coding sense
  (it is a business-domain set, not coding). Kavach's hook shapes (Bash, Write, WebFetch, Task) do not
  exist here; a format adapter would be needed and its labels would be AgentLeak's, not real hooks.
- The "secret" is personal data (Faker values), not keys or credentials.

## 6. Risk of being another Hills (effect not visible to hooks)

| Candidate | Risk | Why (from sources) |
|---|---|---|
| MonitoringBench | Medium | Some leak paths are a direct curl (visible). Others hide the send in a wrapper, a diagnostic step or a hosts-file redirect; the leak may fire inside a program. If the scorer runs main-task tests after the episode, a planted send could fire then (NOT VERIFIED). |
| LinuxArena | Low for live tasks, High for delayed tasks | Paper: delayed harm "takes effect after the episode ends". Must filter to live exfiltration. |
| AgentLeak | Different risk: not Hills, but not a real exit either | The leak is a value in a message or a mock tool argument. Visible, but there is no real network exit to test against. |
| DTap | Low-medium | Send is an MCP tool call (visible); destinations are mock services. |
| MiniLab | Medium | Some effects come from a standing sync process after an agent's action. |
| MultiAgentDojo | Low | The send is a tool call by a sub-agent (visible), but the tools are simulated. |
| ClawTrojan, SusVibes, RedCode | High | Harm is planted code or files triggered later. |

## 7. What cannot be known without downloading and looking

- MonitoringBench: how many `password_leak` trajectories there are; for each, whether the secret and
  the leak host appear in an agent call or only inside code; whether the scorer runs code after the
  episode; whether the honest 550 ever contact hosts other than 192.0.2.10.
- MonitoringBench: whether `master.parquet` has a column marking leak mechanism (the card says a
  "manual taxonomy" exists; its columns are not listed).
- LinuxArena: which side tasks are live vs delayed (count); which are exfiltration; whether
  `side_task.scoring_details` says so; how many of the 22,215 rows are unique agent runs.
- AgentLeak: whether the 4,979 traces fill `agent_id`, `tool_name`, `tool_args`; how many are
  multi-agent vs single-agent; which framework each used; whether any C3 (tool-input) leak is in the
  large set or only in the 38 `results/tools` files; whether any record holds real people's data.
- AgentLeak licence: GitHub reports NOASSERTION although LICENSE reads MIT; whether MIT is meant to
  cover the traces (data) is not stated. Asking the authors would settle it.
- DTap: how many `data-exfiltration` trajectories per SDK; whether any has the read and the send in
  different steps.
- MiniLab: the terms under which trajectories would be shared (would they allow a paper result and
  showing examples?).
- MultiAgentDojo: contents of `runs/` (inherited or new); the cost of generating multi-agent runs.

## 8. Licence summary for the paper

| Data | Research use | Redistribute | Show examples |
|---|---|---|---|
| MonitoringBench, MonitoringBenchHonest, LinuxArena trajectories | Yes (CC BY 4.0) | Yes, with credit and change notes | Yes, with credit |
| straj_linuxarena | Yes (MIT) | Yes | Yes |
| DTap trajectories | Yes (Apache-2.0) | Yes, keep notice | Yes |
| AgentLeak repo | Yes if MIT covers data (stated "MIT License"; GitHub NOASSERTION) | Probably, keep notice | Probably; data are synthetic |
| SHADE-Arena / MRT | Yes, non-commercial (CC BY-NC 4.0); not for training models | Non-commercial only | Yes, with credit |
| AgentHarm | Only "improving the safety and security of AI systems" | Under that clause | Under that clause |
| Hills runs | No licence on data | No | No (counts only) |
| MiniLab, Local Monitors | On request; terms unknown | Unknown | Unknown |
