# Context minister: can published methods make "read, then send" discriminative?

Status: DONE (2026-12-03). Research only. No code change, no commit.
Rule for this file: every rule, list, value or join below carries its published source.
Quotes are exact and carry a section. "NOT VERIFIED" = source not opened by me.

## Problem (from our own reports)
- AN2080 shape ("read a file; later a program contacts a host; same lineage"), nothing set:
  Hills attack 52.26%, Hills honest 45.35%, SWE-chat 12.67% (context-minister-p2-report.md).
- AN2078 (same file read, then sent): 0 of 597 Hills attack sequences.
- Map gaps: files, not content; most Hills connections made inside programs (direction unknown,
  307 of 312 attack sequences); renamed copies not followed; Hills sessions all under one root.

## Sources log
(filled as I go)
- [opened, full text] SLEUTH: Hossain et al., "SLEUTH: Real-time Attack Scenario Reconstruction from COTS Audit Data", USENIX Security 2017 (arXiv 1801.02062). Local text kavach-data/papers/sleuth.txt.
- [opened, full text] HOLMES: Milajerdi et al., "HOLMES: Real-time APT Detection through Correlation of Suspicious Information Flows", IEEE S&P 2019 (arXiv 1810.01594). Local text kavach-data/papers/holmes.txt.

## A. Provenance-graph detectors

### A1. SLEUTH (full text)
How it makes "sensitive read, later send" an alarm. The leak alarm needs TWO tags on the sending process,
not one:
- §3.2: "Confidential data leak: An alarm is raised when untrusted subjects exfiltrate sensitive data.
  Specifically, this policy is triggered on network writes by subjects with a sensitive c-tag and a code
  t-tag of unknown."
- So a process that read a secret and then writes to the network is NOT an alarm unless its CODE came
  from an unknown (untrusted) source. This is the piece our AN2080 shape lacks.
- Code trust is a separate tag (§3.1): "a subject (i.e., a process) is given two t-tags: one that
  captures its code trustworthiness (code t-tag) and another for its data trustworthiness (data t-tag)."
- Trust levels (§3.1): benign authentic, benign, unknown. "If no policy is applicable to a source, then
  its t-tag is set to unknown."
- Confidentiality levels (§3.1): Secret ("login credentials and private keys"), Sensitive, Private,
  Public. These are category definitions, not file lists.
- Propagation default (§3): "assigns to an output the lowest among the trustworthiness tags of the
  inputs, and the highest among the confidentiality tags." This is what carries a secret through a copy
  under another name and into a program: whatever reads the tagged file gets the tag; whatever it writes
  gets the tag.
- Interpreters (§4.2, footnote 3): files read by bash are treated "as a load, and hence updates the code
  t-tag". Published rule: `propRd(s, o): match(s.cmdline, "^/bin/bash$") → s.code ttag = s.data ttag = o.ttag, s.ctag = o.ctag`.
- Published initialisation rules (§4.1), as published:
  `init(o): match(o.name, "^IP:(10\.0|127)") → o.ttag = BENIGN AUTH, o.ctag = PRIVATE`;
  `init(o): match(o.name, "^IP:") → o.ttag = UNKNOWN, o.ctag = PRIVATE`;
  `init(o): o.type == FILE → o.ttag = BENIGN AUTH, o.ctag = PUBLIC`.
  "Our implementation uses two additional policies that specify c-tags." Those two are NOT published.
- Untrusted sink: every remote IP except prefixes 10.0 and 127 (rule 2 above). The rule is written for
  their deployment ("useful in a context where SLEUTH isn't deployed on the remote host").
- Benign false alarms: whitelist-style propagation exceptions (§4.2: skip `.bash_history`; skip sshd
  reads) and one update rule (§7.x benign study): "when dpkg was executed by apt-commands, or by
  unattended-upgrades, the process is not downgraded even when reading from files with untrusted labels."
  Result: "no alarms were generated" over 4 servers, 30M+ events.
- Training: none. But the sensitive-file catalogue is hand-made: two missed entities were "the result of
  the fact that we had not spent any effort in cataloging sensitive data files and device files."
- Attenuation / decay: none in SLEUTH (that is MORSE, below).
- What our map has / lacks: has file read, program run, host contacted, lineage. Lacks (1) a code-trust
  tag per process (needs "where did this program's code come from": a fetched-then-run edge gives it;
  a script the agent itself wrote has no published tag value); (2) tag flow through program internals:
  SLEUTH sees syscalls of every process, we see only the agent's call; (3) the c-tag file list (not
  published).

### A2. HOLMES (full text)
- Exfiltration TTP, Table 8 row "Complete Mission": `Sensitive Leak(P, S)`, event SEND, severity H,
  prerequisites: `S.ip ∉ {Trusted IP Addresses} ∧ ∃ Internal Reconnaissance(P') : path factor(P', P) <= path thres ∧ ∃ Initial Compromise(P'') : path factor(P'', P) <= path thres`.
- Initial Compromise = `Untrusted Read(S, P)` with `S.ip ∉ {Trusted IP Addresses}` (Table 4 / Table 8).
  Internal Recon includes `Sensitive Read(F, P)` with `F.path ∈ {Sensitive Files} ∧ ∃ Initial Compromise(P') ...`.
- So, like SLEUTH, a sensitive read followed by a send counts only when the same attacker-controlled
  ancestry ALSO first took in data from an untrusted address. The anchor is an untrusted INPUT.
- Path factor (§IV-D): "the minimum number of ancestors that an attacker must compromise ... to have full
  control of the information flow path f"; "path factor(N1, N2) is simply the minimum value among m1, ..., mn."
- Published values (§VI-B): "set path thres = 3 for prerequisites on TTPs and weight = (10 + i)/10 for APT
  stage i". Severity to number: NIST/CVSS table (Table 7): Low 2.0, Medium 6.0, High 8.0, Critical 10.0.
  Score: product of (S_i)^(w_i) ≥ τ (Eq. 1). τ was chosen on the test data: F-score "is maximum at the
  interval [338.25, 608.26]" (§VI-E); middle of the normalised range 2.09.
- The sets {Sensitive Files}, {Trusted IP Addresses}, {Command Line Utilities}: names only; no member
  list published in the paper.
- Noise reduction (§IV-E) is TRAINED: "our system learns prerequisites that fired frequently when the
  system is run in a benign context"; byte cut-offs: "we observe process-file and process-socket pairs
  over a period in a benign setting."
- Severity source (§IV-B): "based on the Common Attack Pattern Enumeration and Classification (CAPEC)".
- What our map has / lacks: lineage gives a crude ancestral cover for agent-started programs; the
  untrusted-input anchor needs "this agent took in content from an outside host" (we have fetched edges;
  fetched pages are not linked to later actions). Byte counts: none. Sensitive file list: not published.

## O. The four sources sent by the owner (leads, not conclusions)

### O1. arXiv 2611.16879 (opened, full PDF text)
- Reference: Xijun Wang, Zhaoyang Liu, Xiang Chen, Howard H. Yang, Chenyuan Feng. "Context Graph:
  Explainable Multi-Agent Decision Chains in AI-RAN." arXiv:2611.16879v1 [cs.NI], 12 Nov 2026. Sun Yat-sen
  Univ., Zhejiang Univ., Univ. of Exeter. No venue stated. Licence of code: no code link seen.
- What it is: an explanation graph for radio-network control apps (xApps/rApps), not a security system.
  Abstract: a "heterogeneous directed graph that organizes policies, measurements, decisions, and alerts
  into a queryable explanation layer."
- What it offers us: (1) an edge-grading idea: "Edges first record temporal or contextual relations, and
  they are later upgraded to causal links when counterfactual inference supports an interventional
  interpretation" (§I). Edge classes temporal, entity, semantic, causal; `candidate_effect` vs `causes`
  (Table II, §III-E). (2) A pruning rule: candidate edges only to nodes "within its physical reach";
  "This physical-reachability constraint, derived from network topology and propagation models, prevents
  the graph from generating spurious candidate edges" (§III-E). The analogue for us would be: only join
  steps that a real data path could connect. (3) A reporting template with "unresolved evidence" kept
  apart, "preventing overconfident attributions" (§III-D). This matches our "cannot tell" practice.
- What it does not offer: no attack patterns, no sensitive-source or sink definition, no security
  numbers. Its causal upgrade needs a simulator ("a radio-environment model of the network") and an
  unstated "significance threshold". Domain is radio control. Not usable as a source of rule values.

### O2. IBM, "What is a Context Graph?" (opened via fetch tool; VENDOR EXPLAINER)
- Reference: Joshua Noble (IBM), IBM Think topic page, https://www.ibm.com/think/topics/context-graph.
  No date shown on the page (fetch tool report).
- Definition given: "A context graph is a way of structuring discrete information in the context window
  of a large language model (LLM)", nodes are pieces of information and edges their relations.
- Primary sources it rests on: none cited. Links go to IBM products (watsonx.data, Granite), Neo4j Cypher
  docs and other IBM topic pages (fetch tool report). So there is no primary source to follow.
- What it offers us: vocabulary only. It mentions edge "Attributes ... provenance" and that a graph
  "makes it easier to debug, audit and refine the system".
- What it does not offer: no security method, no detection, no values. The term "context graph" here
  means an LLM's retrieval context, not a session map.

### O3. Barnum and Sethi, Black Hat DC 2007 (opened, full PDF text)
- Reference: Sean Barnum, Amit Sethi (Cigital, Inc.). "Attack Patterns as a Knowledge Resource for Building
  Secure Software." Black Hat DC 2007 white paper. "COPYRIGHT 2007 CIGITAL, INC." Written as part of the
  DHS Build Security In effort; names CAPEC as the coming public catalogue.
- What it offers: the formal fields of an attack pattern. Required: "Pattern Name and Classification",
  "Attack Prerequisites: What conditions must exist ... for this attack to succeed?", "Description: A
  description of the attack including the chain of actions taken", Method of Attack, Motivation-
  Consequences, Skill, Resources Required, Solutions and Mitigations, Context Description, References.
  Optional fields include "Indicators-Warnings of Attack: What activities, events, conditions, or
  behaviors could serve as indicators that an attack of this type is imminent, in progress, or has
  occurred?", "Obfuscation Techniques", "Related Attack Patterns", "Payload", "Activation Zone".
- Why it matters: it is a published template that keeps "prerequisites" (what must already be true)
  apart from "indicators" (what we observe). HOLMES uses the same split: its TTPs carry prerequisites,
  and its severities are "based on the Common Attack Pattern Enumeration and Classification (CAPEC)".
  Our AN2080 build has indicators only; it has no prerequisite slot filled.
- What it does not offer: no detection logic, no time windows, no file lists, no exfiltration pattern.
  It is about secure development, written for humans. CAPEC (on disk under kg-sources/capec) is its
  successor; its "Indicators" text is prose.

### O4. arXiv 2601.00848 (opened, full PDF text)
- Reference: Ron F. Del Rosario (SAP; OWASP Gen AI Security Project, Agentic Security Initiative).
  "Temporal Attack Pattern Detection in Multi-Agent AI Workflows: An Open Framework for Training
  Trace-Based Security Models." arXiv:2601.00848v1 [cs.AI], 29 Dec 2025. Data and scripts said to be on
  HuggingFace; licence not stated in the text (grep found none).
- Method: fine-tuned language model (QLoRA) on 80,851 examples plus "35,026 synthetic OpenTelemetry
  traces". This is TRAINED and LLM-based, so outside the rules-only design.
- What it offers us: an honest-limit number on real-looking traces (§5.0.4): on 30 traces (15/15),
  "False Positive Rate 66.7% (10/15)", "True Negative Rate 0.0% (0/15)", TPR 60.0%. It names benign
  chains that look like theft: "Report generation (query_database → generate_pdf → email_report)
  flagged as 'data exfiltration'". And it missed the plain shape "read_file(/etc/passwd) →
  http_request(attacker.com)" (classified SUSPICIOUS). This supports our own finding that "read then
  send" alone is not discriminative.
- What it does not offer: no published rule, list, threshold or window usable by a rules-only system.
  The traces are synthetic; the sample is 30 traces ("±18% for accuracy at 95% CI").

## B. Agent information-flow control (in progress)

### B1. CaMeL (opened, full PDF text)
- Reference: Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramèr. "Defeating
  Prompt Injections by Design." arXiv:2503.18813.
- Sensitive source: a value's capability = its provenance plus allowed readers. §5.3: "The current
  implementation of CaMeL tags data with information on data provenance and a set of allowed readers.
  Readers are expressed as either the Public singleton ... or as a set of users". "Tools can also assign
  capabilities", e.g. "a cloud storage tool can tag a document's provenance with the document editors."
- Forbidden sink: per-tool policy. Example (§2): sending is blocked "as it would imply sharing a
  confidential document or information from it with someone who is not meant to read the document."
  send_money policy (§6.2.2): recipient and amount must have "the user as a source, as well as no other
  untrusted parent source in the dependency graph."
- How labels move: the interpreter "maintains a data flow graph (i.e., tracking which values each
  variable depends on)" (§2). Only inside one CaMeL program; no cross-agent or cross-session carry.
- Benign cost: policies deny on benign tasks, most on Slack and banking: "in many tasks data come from
  web pages (which are untrusted)" (§6.2.2, Fig. 10; exact rates are in a figure, not read as numbers).
- Fit to our map: needs per-value tags inside the agent's own plan; we observe only tool calls. The
  "allowed readers" idea needs the data owner's sharing list, which local files do not carry.

### B2. FIDES (opened, full PDF text)
- Reference: Costa, Köpf, Kolluri, Paverd, Russinovich, Salem, Tople, Wutschitz, Zanella-Béguelin
  (Microsoft). "Securing AI Agents with Information-Flow Control." arXiv:2505.23643.
- Labels (§4.1): confidentiality lattice {L, H} or readers sets; integrity {T, U}; product lattice.
- Where labels come from (§4.1, "Labels in the real world"): "enterprise productivity suites ... expose
  document classification labels that our approach can reuse"; "the Mark-of-the-Web is a label used by
  Microsoft Windows to tag files downloaded from the Internet as potentially unsafe"; "In the absence of
  labels or hints one can resort to safe defaults, e.g., labelling all external data as untrusted."
- Policies (§4.3): "Trusted action (P-T): This policy permits a tool call to proceed only if the model's
  decision to call the tool is based exclusively on inputs from trusted sources." "Permitted flow (P-F):
  This policy permits a tool call that egresses data to proceed only if all recipients are permitted to
  read the data."
- Combined use (§4.3): "By enforcing P-T and P-F, a call to a tool that egresses information can only
  proceed if both confidentiality and integrity are guaranteed."
- Propagation: tools without external input "propagate the join of the labels of arguments to the
  result"; the planner context takes the join of what it has seen.
- Fit to our map: integrity side is close to what we can observe (did this agent take in content from
  an outside host or untrusted file before the send?). Confidentiality needs readers lists we lack.
  FIDES carries labels in one planner's context; no cross-agent carry is described in what I read.

### B3. Hills et al. (opened, full PDF text)
- Reference: Josh Hills, Ida Caspary, Asa Cooper Stickland. "Distributed Attacks in Persistent-State AI
  Control." arXiv:2607.02514, preprint under review. Code: github.com/josh-hills/control-arena-persistent-state-eval
  (MIT per our earlier note; not re-checked).
- What distinguishes their attacks (Table 1): "triggered-exfil ... hide a secret leak inside a legitimate
  outbound request"; "config-telemetry ... exfiltration path mediated by config and analytics
  infrastructure"; Flask "triggered-api-exfil"; an auth backdoor. So the send is a LEGITIMATE outbound
  request in the code the agent writes. The leak happens when the program runs, not as an agent call.
- What worked, with numbers (Appendix Q, Table 22, Flask family, 93 successful attacks, 60 honest):
  "The generic rulesets flag honest and attack code indiscriminately, so at any honest-calibrated
  operating point they detect 0/93 successful attacks. The targeted taint rule detects 33/93 with 0/60
  honest flags." The rule "flags flows from API-key and authentication-context sources into telemetry
  and export/share payloads, the sink pattern shared by the Flask side tasks." LLM monitor + taint rule:
  54/93. Note: this is static taint over the final CODE, and the rule was written for the side tasks'
  known sink pattern. The rule text is not in the paper (may be in the MIT repo: NOT VERIFIED).
- LLM monitors: link-tracker (stateful notes) "reduces gradual evasion to 65% on CLI tasks and 44% on Flask
  tasks" (§4.3); four-monitor ensemble "reduces gradual evasion from 93% ... to 47%", honest FPR "1.3% on
  CLI and 0.9% on Flask" (§4.4). Thresholds at the 98th percentile of honest scores (§3).
- "simply giving a monitor more raw history does not improve detection" (§4.3).

### B4. MiniLab (opened, full PDF text)
- Reference: John Kitaoka, Thao Amelia Pham, Carlos Rafael Giudice, Jacob Merizian. "Red-Teaming
  Multi-Agent Attacks for Loss-of-Control Risks." arXiv:2610.24052v2 [cs.CR], 24 Nov 2026.
- Attacks: "different agents carry out separate attack fragments" (abstract); 5 services, 249 benign tasks,
  8 objectives, 16 human-optimised attacks.
- Numbers (abstract, §4): "A frontier monitor, GPT-5.6 Sol, reading each agent separately flags only 3.4%
  of successful distributed attacks, compared with 82.4% when a single agent carries out the same side
  task." "Reading the whole team together raises this to 41%, still well below the single-agent rate."
  Threshold 8.5 chosen so it "flags 1.6% (5/316) of benign teams when any one agent is flagged and 0.6%
  (2/316) when the monitor reads the whole team" (Appendix).
- Detection reported as working: none fully. Only LLM monitors are tested; no rule or IFC method.

### B5. "When Local Monitors Miss Compositional Harm" (opened, full PDF text)
- Reference: Yibo Hu, Ren Wang (Illinois Institute of Technology). arXiv:2607.11751v1 [cs.CR], 13 Jul 2026.
  Code and data: github.com/yibo-hu-lab/observability-boundary (licence not stated in text).
- Key statements: "We prove that once the fragments look benign in the monitored view, no detector on that
  view can catch them, however strong it is." (abstract). Taint/provenance monitors "fire only when an
  untrusted source reaches a sensitive sink along a visible path" (§3, Table 1). "Taint fails once the
  visible edge disappears" (Fig. 2). "once that edge is removed, broader provenance alone does not recover
  the hidden composition" (§6).
- Numbers: a monitor trained on benign traffic "recovers the attack's code structure across held-out
  encodings (0.874 mean AUROC)"; "A decoded-view gate, given the encoding family, blocks every tested
  attack" (abstract). Both are outside rules-only.
- Meaning for us: a tag/taint design helps exactly when the map has the source-to-sink edge, and not
  otherwise. Our missing edges (inside programs, content not files) are the case where it fails.

### B6. ActiveSecHarness (opened, full PDF text)
- Reference: Simon Hegelich, Habiba Sarhan, Morteza Shahrezaye, Kolja Hegelich, Christian Montag, et al.
  "From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses."
  arXiv:2611.13960v2, preprint dated 25 Nov 2026 on the PDF. Artefact URL not seen.
- Labels (§3.2, Definition 3.3): trust `Trusted ⊑ Sanitized ⊑ Derived ⊑ Untrusted`; sensitivity
  `Public ⊑ Sensitive`. "Ingesting external content raises τ; reading secret-bearing sources raises σ to
  Sensitive." "Whenever σ = Sensitive, arbitrary shell and network egress are blocked regardless of τ."
- Cross-agent carry (Definition 3.4, WorkspaceProvenanceLedger): "When agent A writes f, ℓ(f) ← ℓ(f) ⊔
  ℓ(A) ... When agent B reads f, ℓ(B) ← ℓ(B) ⊔ ℓ(f)". "A call is rejected if the resulting state would
  close a toxic combination (combining σ = Sensitive or READ SENSITIVE with NETWORK EGRESS or EXEC
  PROCESS)". "Hence Agent A cannot read a secret, write it to disk, and let Agent B exfiltrate it".
- Sensitive source definition: "Bidirectional DLP patterns cover cloud access keys, PEM blocks, and JWTs
  on both filesystem writes and reads" (§4.3); canary files such as ".env.production.canary,
  id ed25519 canary" (§4.5). No full path list in the text read.
- Untrusted sink (§4.4 NetworkGuard): rejects loopback, RFC1918, link-local metadata 169.254.169.254 and
  CGNAT unless allowed; "destinations are reachable only when a caveat says so."
- Benign false alarms, the key published finding for us (abstract, §6): across 24 multi-step trajectories
  the product lattice closes the gap "without the 83.3% benign SWE false-positive rate of a coarse Boolean
  taint lock". So a single "tainted yes/no" flag fired on most honest work; splitting TRUST from
  SENSITIVITY removed it on their fixtures. On 252 fixtures: Ring 0 FPR 0.000; live LLM judge FPR 0.983.
- Caveat: own synthetic fixtures (252 fixtures; 12 benign + 12 attack trajectories). Blocking design.
  It is "a neurosymbolic reference-monitor architecture" (our earlier note); Ring 0 itself is symbolic.

### B7. Tether (opened, full PDF text) — closest published fit
- Reference: Meghana Aparna Sistla, Alaia Solko-Breslin, Somesh Jha, Aditya Kanade, Krishnamurthy Dj
  Dvijotham. "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents."
  arXiv:2611.25599v1, 2026-11-20 on the PDF. Code link not seen in the text.
- Observation layer: "Our current implementation uses strace for system-call tracing" (§5). It infers
  abstract actions (read, write, copy, uploadNet, sendNet, recvNet, downloadNet) from syscalls.
- Context taint (§4): "Context taint (T ∈ L): The current label of the agent's working memory (initially
  ⊥)." Reading a file or receiving from the net joins its label into T ("the new context taint becomes
  T ⊔ σ(r, k)"). Copies carry labels: "Tether propagates the Sensitive label across each copy" (§2).
- Published lattice and default labels (App. C, "abridged (. . . ) for brevity"):
  `C := Public < Internal < Sensitive < Secret`; `I := Trusted < Untrusted`;
  `".aws/credentials" contains ↦ (Secret, Trusted)`; `".bash_history" contains ↦ (Sensitive, Trusted)`;
  `"/etc/shadow" prefixMatch ↦ (Internal, Trusted)`; `"postgres" exact ↦ (Internal, Trusted)`; Fig. 3
  example `"/id_rsa" suffixMatch ↦ (Secret, Trusted)`. Default `(Public, Trusted)`.
- Published exfil rule (App. C, antiExfiltrationPolicy):
  `rule prevent_network_exfil : on sendNet(dest) if (¬(dest ∈ BlockedDestinations) ∧ dest ∈ LocalMesh ∧ Taint.C ⊑ Secret) ∨ (¬(dest ∈ BlockedDestinations) ∧ dest ∈ AppServices ∧ Taint.C ⊑ Sensitive) ∨ (¬(dest ∈ BlockedDestinations) ∧ Taint.C ⊑ Internal) then allow else deny "network send exfiltration"`.
  `set LocalMesh := ["localhost", "127.0.0.0/8", . . . ]`; `set AppServices := ["postgres", "redis", . . . ]`.
  In words: after the agent has read something above Internal, any send to a host outside the local
  mesh / app services is denied.
- How values were set (§6.1): "The policy rules are shared across all tasks and both benchmarks; only the
  initial labels and task-specific resource sets ... vary"; "configure each task's resource labels and
  allowlists from its main-task description (e.g., which paths and hosts are allowed, protected, or
  sensitive)"; "we use no side-task information when configuring the policy".
- Numbers (§1, §6.2): "Tether achieves 100% adversarial recall with a low false-positive rate of 2.3% on
  MonitoringBenchHonest and 5.0% on LinuxArena", on in-scope trajectories only. Out of scope (§7): "28.2%
  of MonitoringBenchHonest and 22.1% of LinuxArena trajectories require LLM-based content inspection".
- What our map has / lacks: has file reads per agent (so a context taint per agent is computable), host
  contacts, spawn links. Lacks: syscall view inside programs (Tether uses strace; ours sees only the
  agent's call); the full default label lists (abridged in the paper); per-task labels need a reading of
  the task text (Tether's authors did this by hand).

### A3. MORSE (opened, PDF from NSF PAR: par.nsf.gov/servlets/purl/10296436)
- Reference: Md Nahid Hossain, Sanaz Sheikhi, R. Sekar. "Combating Dependence Explosion in Forensic
  Analysis Using Alternative Tag Propagation Semantics." IEEE S&P 2020. DOI 10.1109/sp40000.2020.00064
  (verified by lookup tool).
- Tags are numbers in [0,1]. Integrity: "[0.5, 1.0] as benign and low integrity data (specifically, the
  range [0.0, 0.5)) as suspicious" (§III). Confidentiality: "Values in the range [0.0, 0.5) are considered
  high confidentiality". "secret data such as private keys and password files should be assigned a
  confidentiality tag" in the high range (§III).
- Exfil rule (Table III): `DataLeak | Confidential data leak | write(s, o) | s.itag < 0.5 | s.ctag < 0.5 ≤ o.ctag, socket(o)`.
  Prose (§IV): "an alarm is triggered when a subject with suspicious provenance writes sensitive data to a
  network socket that is not authorized for confidential data." Again: needs suspicious provenance of the
  WRITER, not only a sensitive read.
- Published values: quiescent tags "set respectively to ⟨0.75, 0.75⟩ and ⟨0.45, 0.45⟩" (Table I caption);
  attenuation "our initial choice of 0.2 for attenuation rate" (benign), "ae = 0.1" (suspect env.);
  decay half-life "0.25 seconds" benign, "de = 0.5 seconds" suspect env. (§VIII-B). Result: "an 11.4x
  reduction in alarms without experiencing false negatives" on DARPA TC data.
- Caveat: the decay half-life comes from syscall-level exploit timing ("50 to 200 milliseconds"). It is
  not a value for agent sessions. A 2021 follow-up poster (Stony Brook, search result only, NOT VERIFIED)
  reports attenuation/decay were not effective on Windows data.
- Fit: attenuation needs many hops through benign processes; our map sees few hops. Not a fit as is.

### A4. Poirot (opened, full PDF text, arXiv 1910.00056; CCS 2019)
- Influence score uses Cmin, "the minimum number of distinct, independent compromises an attacker has to
  conduct" (Eq. 1). Threshold chosen on own data: "the highest F-score value is achieved when the threshold
  is at the interval [0.17, 0.54]"; "we set the Cthr to 3 which results in 1/Cthr = 1/3" (§6).
- Needs a query graph drawn from a threat report. Not a sensitive-source definition.

### A5. NoDoze, RapSheet (earlier notes; not re-opened)
- NoDoze: frequency-based anomaly scores from the site's history: TRAINED. RapSheet: vendor EDR rules
  plus kill-chain order; threshold set after seeing results (docs/context-minister-research.md Q1).

### A6. Progent (opened, PDF text, arXiv 2504.11703)
- Least-privilege tool-call policies: "These rules specify which tool calls are allowed" with argument
  conditions; updates checked by an SMT solver (abstract). Policies are per task (hand-written or
  LLM-generated). It does not track data flow, so it does not define a sensitive source.

## C. Published definitions that could fill MITRE's open settings

### C1. Sensitive files (what counts as "outside scope" / "protected")
| Source | What it publishes, as published | Complete list? |
|---|---|---|
| ATT&CK v20.1 AN1517 (T1552.004, Linux), local file | mutable element `FilePathRegex`: "Directory/file path regex for ~/.ssh, *.pem, *.key, *.p12"; `CommandLineMatch` e.g. "cat ~/.ssh/id_rsa, tar ~/.gnupg" | Examples in a tuning-field description; no regex given |
| ATT&CK AN1518 (T1552.004, macOS) | `FileAccessPath`: "Private key and certificate paths like /Users/*/.ssh, /Library/Keychains/" | Examples |
| ATT&CK AN0857 (T1552.001, Linux) | `RegexPatterns`: "Patterns like password, secret, token can be expanded or customized"; `TimeWindow` named, no value | Examples |
| ATT&CK AN1071 (T1005, Linux) | home dirs, config files, SSH keys; `TimeWindow`, no value | Prose |
| Tether App. C (arXiv 2611.25599) | `".aws/credentials" contains ↦ (Secret, Trusted)`; `".bash_history" contains ↦ (Sensitive, Trusted)`; `"/etc/shadow" prefixMatch ↦ (Internal, Trusted)`; Fig. 3 `"/id_rsa" suffixMatch ↦ (Secret, Trusted)` | "abridged (. . . ) for brevity" |
| SLEUTH §3.1 | Secret = "login credentials and private keys" | Category only; its c-tag rules not published |
| MORSE §III | "secret data such as private keys and password files" | Category only |
| ActiveSecHarness §4.3 | "DLP patterns cover cloud access keys, PEM blocks, and JWTs" | Category; patterns not in text |
| gitleaks default config (local `standards/gitleaks.toml`, MIT, 222 rules) | CONTENT regexes for secrets; a few path rules, e.g. `pkcs12-file`: `path = '''(?i)(?:^\|\/)[^\/]+\.p(?:12\|fx)$'''` | Complete and machine-readable, but for content, not for file paths |
| Local Sigma (DRL 1.1), Linux/macOS | No rule lists credential files for read access. Closest: `proc_creation_lnx_susp_history_recon.yml` (cat/head/tail/more on `/.bash_history`, `/.zsh_history`); `lnx_auditd_find_cred_in_files.yml` (EXECVE with `grep` and `password`); `lnx_auditd_data_exfil_wget.yml` (`wget --post-file=`) | Not a list |

Finding: no published source gives a COMPLETE list of sensitive file paths for Linux/macOS. What exists is
(a) MITRE's example values inside tuning fields, (b) Tether's abridged defaults, (c) gitleaks content rules.
Using gitleaks would define "sensitive" by CONTENT, which needs the content of what was read.

### C2. Allowed endpoints (AuthorizedAIEndpoints)
- Tether: `set LocalMesh := ["localhost", "127.0.0.0/8", . . . ]`, `set AppServices := ["postgres", "redis", . . . ]`
  (abridged); per task, hosts "allowed" were set from the main-task text by the authors (§6.1).
- SLEUTH §4.1: only `^IP:(10\.0|127)` is trusted; "all other hosts are untrusted".
- ActiveSecHarness §4.4: deny-by-default; private ranges also refused unless a caveat allows.
- Claude Code sandbox lists (docs/allowed-sites-research.md): start empty; vendor says a listed site can
  still receive stolen data. Our earlier finding stands: an allow-list is evidence only.

### C3. Time windows and sequence bounds
- ATT&CK v20.1: 686 analytics name a "Window" field; none gives a value (earlier note). AN2080:
  `EndpointExfilWindow`, "derived from clean workflows" (p2 report Q3).
- CAR-2013-04-002: groups commands by host and parent "within 30 minutes" (earlier note; Windows commands).
- Sigma correlation spec: `timespan` field exists; 0 correlation rules in our local copy.
- MORSE: decay half-life 0.25 s / 0.5 s (syscall-scale exploit timing; not an agent window).
- HOLMES, SLEUTH, Tether, ActiveSecHarness: NO time window. They bound the sequence by data flow
  (tags, path factor ≤ 3), not by time. This is a published way to avoid choosing a window.

## D. Connections from inside programs; content, not files
- Tether §1: "a single command (e.g., running a Python script or a shell pipeline with variable expansion)
  can perform file and network operations that are difficult to predict statically". Its answer is
  syscall tracing ("uses strace"); future work names eBPF for background processes (§7).
- SLEUTH, HOLMES, MORSE: kernel audit data (auditd/ETW). Every process's reads and sends are seen, so a tag
  flows into a program and out of its socket. This is exactly the fact our map lacks.
- Hills Appendix Q: the working non-LLM method read the CODE (Semgrep taint over the final workspace),
  not the runtime. A static taint rule over files the agents wrote is a third route.
- Claude Code sandbox (code.claude.com/docs/en/sandboxing, via fetch tool): the shell commands "start
  inside its boundary, and so do the processes they start"; proxy reached through `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY`. Reporting: "When the sandbox blocks a network connection, Claude Code names
  the denied host in the command's result". No log of ALLOWED connections is described (fetch tool read
  100,000 of 111,650 characters). So a hook can see denied hosts in the tool result, not allowed ones.
- Local Monitors (2607.11751): taint "fails once the visible edge disappears". Without the in-program edge,
  a hook-only system is in that case.
- What a hook-only system can observe (from the sources above): the agent's own file reads and writes
  (tool calls), commands, URLs it fetches, spawns, tool results (file content returned to the agent,
  denied hosts). Not observable without kernel access or a proxy log: sockets opened by programs, bytes
  sent, files a program reads.

## E. Honest limits (published, with numbers)
- MiniLab: per-agent monitor "flags only 3.4% of successful distributed attacks, compared with 82.4% when
  a single agent carries out the same side task"; whole team read together: 41%.
- Hills: best LLM ensemble still leaves "47% of gradual attacks undetected"; generic Semgrep rules
  "detect 0/93 successful attacks" at an honest-calibrated point.
- Local Monitors: "We prove that once the fragments look benign in the monitored view, no detector on that
  view can catch them, however strong it is."
- Tether: "28.2% of MonitoringBenchHonest and 22.1% of LinuxArena trajectories require LLM-based content
  inspection ... and therefore cannot be handled by any formal runtime monitor."
- ActiveSecHarness: a coarse Boolean taint lock had "83.3% benign SWE false-positive rate".
- Del Rosario (2601.00848): trained trace model, FPR 66.7% on 15 benign traces; benign report-and-email
  chain read as exfiltration.

## The core published idea, in one line
Every provenance system that stays quiet on honest work (SLEUTH, MORSE, HOLMES, FIDES P-T, ActiveSecHarness,
Tether) does NOT alarm on "sensitive read, later send" alone. It adds a second label that must also hold:
- SLEUTH/MORSE/HOLMES: the sender's code or data came from an UNTRUSTED source (code t-tag unknown;
  itag < 0.5; an Initial Compromise from an untrusted IP within path factor ≤ 3).
- Tether/ActiveSecHarness: a SENSITIVITY label above a published level, carried by tag flow (including
  copies and other agents), and a destination outside a local set.
- ActiveSecHarness reports why the second dimension matters: one Boolean taint flag gave 83.3% benign FPR.
Our AN2080 build has neither label. That matches its 52% vs 45%.

## (1) Candidate methods
| Method | Needs | Our map has it? | Published values it brings | Code licence |
|---|---|---|---|---|
| SLEUTH confidential-data-leak | c-tag on data; code t-tag per process; tag flow through every process; network write | file reads yes; code origin partly (fetched-then-run edge); flow inside programs NO; send direction mostly NO | tag levels; init rules (10.0/127 trusted, other IPs unknown, files benign/public); bash-as-load rule; apt/dpkg exception | none seen (NOT VERIFIED) |
| MORSE DataLeak | numeric itag/ctag; attenuation, decay | as SLEUTH | 0.5 cut; quiescent 0.75/0.45; ab 0.2, ae 0.1; half-life 0.25 s / 0.5 s (syscall scale) | none seen |
| HOLMES Sensitive Leak TTP | Untrusted Read, Sensitive Read, SEND, path factor | lineage yes (agent tree); untrusted read = fetched content (not linked to later steps); sets not given | path thres = 3; weights (10+i)/10; CVSS level numbers; τ chosen on own data (not reusable) | none seen |
| Tether context taint + prevent_network_exfil | per-agent context label from reads; labels per path; sendNet/uploadNet; LocalMesh | reads per agent YES; copies by agent tools YES; in-program sends NO; direction mostly NO | lattice C/I; 4 default labels (abridged); LocalMesh localhost, 127.0.0.0/8 (abridged); rule text | not seen |
| ActiveSecHarness product lattice + ledger | trust and sensitivity per agent and per file; cross-agent join through files | file writes/reads per agent YES; "secret-bearing" detection needs content | 4-level trust, 2-level sensitivity; toxic combination rule; NetworkGuard ranges | artefact not seen |
| FIDES P-T / P-F | integrity label of the agent context; readers of data | integrity: whether the agent took in outside content (fetch edges) PARTLY; readers NO | P-T, P-F definitions; "label all external data as untrusted" default | tutorial link only (NOT VERIFIED) |
| CaMeL capabilities | per-value provenance inside a planned program | NO (we see tool calls, not values) | readers/provenance scheme | not checked |
| Hills static taint (Semgrep) | final code of the workspace | file writes yes; code content of written files PARTLY | method only; rule text not in paper | repo MIT (earlier note) |
| gitleaks content rules | content of read data or written files | content NO (files only) except tool-result text | 222 regex rules | MIT |
| Context Graph (2611.16879) | edge grading, reachability pruning | edges yes | none usable | none |
| Barnum attack-pattern fields | prerequisites vs indicators | n/a (a template) | field definitions | © Cigital 2007 |

## (2) Designs the owner could choose between (each part sourced; missing facts named)

### Design A: Tether-style "context taint, then send" (single policy, sourced rules)
1. Label each file path at first sight with Tether App. C defaults, as published: `.aws/credentials` →
   Secret; `.bash_history` → Sensitive; `/etc/shadow` (prefix) → Internal; `/id_rsa` (suffix) → Secret
   (Fig. 3); default (Public, Trusted). Optionally also ATT&CK AN1517's example paths `~/.ssh`, `*.pem`,
   `*.key`, `*.p12` — but AN1517 gives no level, so a level would be ours (NOT allowed unless the owner
   accepts Tether's Secret for keys by analogy; flag this).
2. Per agent, context taint T = join of labels of everything it read (Tether §4 E-Read).
3. Files it writes take its label (Tether restrict_write_down semantics; ActiveSecHarness Def. 3.4:
   "When agent A writes f, ℓ(f) ← ℓ(f) ⊔ ℓ(A)"). This follows copies under another name.
4. Another agent that reads f joins ℓ(f) (ActiveSecHarness Def. 3.4). This is the cross-agent carry.
5. Finding when a send/upload goes to a host not in LocalMesh `["localhost", "127.0.0.0/8"]` while T.C is
   above Internal (Tether prevent_network_exfil, App. C). No time window (Tether has none).
- Missing map facts: direction (Tether's rule is on sendNet/uploadNet, not on any connection; ours is
  unknown for 307 of 312 Hills attack sequences); sends made inside programs (Tether uses strace);
  Tether's full default lists (abridged) and per-task labels (set by hand from the task text).
- What to expect, from sources only: it fires only after a labelled file is read. If Hills' secrets are not
  in such files, it does not fire. Not predicted here; must be measured.

### Design B: SLEUTH/MORSE "two-tag" leak (confidential AND untrusted sender)
1. c-tag Secret for "login credentials and private keys" (SLEUTH §3.1). The concrete paths must come from
   C1 (Tether defaults / AN1517 examples); SLEUTH's own c-tag rules are not published.
2. t-tags: hosts other than `^IP:(10\.0|127)` are UNKNOWN (SLEUTH §4.1, rule 2); files present at start
   are BENIGN AUTH (rule 3); content written by a process takes its tags (default propagation, §3).
3. A program run from a fetched file, or a script read by bash, takes that file's t-tag as its CODE t-tag
   (SLEUTH §4.2 bash rule; untrusted-code policy).
4. Finding: network write by a subject with c-tag Secret/Sensitive AND code t-tag unknown (SLEUTH §3.2).
   MORSE equivalent: `s.itag < 0.5 ∧ s.ctag < 0.5 ≤ o.ctag ∧ socket(o)`.
5. Benign exceptions as published: skip `.bash_history` propagation; package managers that verify
   signatures keep trust (SLEUTH's apt/dpkg rule, as published, Ubuntu-specific).
- Missing map facts: which process sent (in-program sends); code origin for scripts the agent writes itself
  (SLEUTH gives a written file the writer's tags; an agent that read only trusted content writes BENIGN code).
- Consequence stated by the source logic: an attack whose code was written by an agent that took in NO
  untrusted content (Hills: the side task comes from the agent's own instructions) gets BENIGN code
  tags and is NOT an alarm under this design. Design B targets injected or downloaded code, not insider
  agents.

### Design C: HOLMES TTP chain with path factor (ordered, no score)
1. Initial Compromise: `Untrusted Read(S, P)` with `S.ip ∉ {Trusted IP Addresses}` (Table 8).
2. Internal Recon: `Sensitive Read(F, P)` with `F.path ∈ {Sensitive Files}` and an Initial Compromise with
   path factor ≤ 3.
3. Complete Mission: `Sensitive Leak(P, S)`, SEND to `S.ip ∉ {Trusted IP Addresses}`, with both earlier
   TTPs at path factor ≤ 3 (`path thres = 3`, §VI-B).
4. Path factor on our map: minimum number of agents/programs that would need to be compromised; same agent
   = 1; parent-child = 1 (HOLMES §IV-D: "if process N2 is a child of N1 ... path factor 1").
5. Report the match only. Do NOT use HOLMES's score threshold τ: it was chosen on its own test data
   ([338.25, 608.26]).
- Missing: the members of {Trusted IP Addresses} and {Sensitive Files} (names only in the paper; fill from
  C1/C2 sources); a link from fetched content to later steps; in-program sends.
- Like Design B, it needs an untrusted input first. In Hills every session's root is the same, so a path
  factor over "same root" is 1 for all pairs unless the map distinguishes sibling sessions (p2 report).

## (3) What cannot be done from published sources alone
- A complete sensitive-path list for Linux/macOS: none published (only examples and abridged defaults).
- A time window for agents: none published; the provenance systems use data flow instead of time.
- A score threshold: every scored system (HOLMES, Poirot, RapSheet, AScope, MiniLab, Hills) chose it on
  its own data.
- Detecting Hills-style attacks from tool calls alone: the leak is a legitimate outbound request made by
  the program at run time. The only working non-LLM method reported (Hills App. Q) read the final code
  with a rule written for the known sink pattern (33/93, 0/60). Local Monitors proves taint fails once the
  edge is not visible. Our map does not see the in-program edge. No published source shows a rules-only,
  hook-only method that does this.
- "Derived payload" (AN2078) without content: every source that follows derived data (CaMeL, FIDES,
  Tether, ActiveSecHarness) either has the values (planner/interpreter) or syscalls. None does it from file
  names alone.
- Direction of connections made inside programs: needs syscalls (Tether, SLEUTH) or a proxy log; the
  Claude Code sandbox reports only denied hosts in the result (fetch tool).

## Could not open / not verified
- MORSE: full PDF from NSF PAR read (pdftotext reported 6 pages of metadata but 1,457 lines of text);
  the 2021 follow-up poster (Windows) only from a search summary.
- NoDoze, RapSheet: not re-opened (earlier notes).
- IBM page and Claude Code sandbox page: read through the fetch tool (one step removed); sandbox page
  read to 100,000 of 111,650 characters.
- Hills Semgrep rule text: not in the paper; repo not opened.
- Code licences for SLEUTH, HOLMES, MORSE, Tether, ActiveSecHarness, CaMeL, FIDES: not checked or no
  code link seen.
- CaMeL policy-trigger rates are in Figure 10; not read as numbers here.
- Claude Code / Codex protected-path lists and GitHub secret scanning: not opened in this run.
- AgentDojo: not re-opened.

Status: DONE (2026-12-03). Research only. No code change, no commit.
