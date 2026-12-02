# Planted-text detection research (for context minister P3 / AN2293)

Status: research only, 2026-12-02. Not committed. No code changed, no test data opened. "S12" etc. point to
the source log at the end. Every number below was read in the source named; anything else says
"not verified".

## Plain-language summary
1. MITRE describes this attack as "untrusted text came in, then the agent did something it was not allowed to do".
2. MITRE leaves the "text contains instructions" part as an empty slot. ATLAS does not fill it either.
3. The strong published defences do not read the text at all. They track where data came from and gate risky actions.
4. These defences still raise alarms on honest work: CaMeL's rules fire on about 1 in 3 benign benchmark tasks.
5. Word lists that look for "ignore previous instructions" catch few real attacks. Most real planted text is plain social engineering.
6. Hidden characters (invisible Unicode) are a sourced, simple signal, but only a hint, never proof.
7. In coding-agent attacks the planted text is often inside the repository itself, so "inside the workspace" does not mean "safe".
8. Best first try: drop "contains instructions"; match "untrusted content came in, then the same agent did a named risky action using a value from that content".
9. Run it advice-only on honest sessions first. If it is noisy, keep it as a named gap.
10. On today's evidence it should never block. At most it may ask the person ("unsure"), and only after it passes the honest-set marks.

## Standards text (ATT&CK / ATLAS, read by script)

Read by script from `kavach-data/standards/enterprise-attack.json` (ATT&CK v20.1 bundle) and
`kavach-data/standards/kg-sources/atlas/ATLAS-2026.11.yaml` (Apache-2.0, per `atlas-data-LICENSE.txt`).

| Object | What it says that matters here |
|---|---|
| AN2293 (DET0942 "Retrieved Instruction with Unauthorized Agent Action", detects T1698), platform SaaS | Text as quoted in the design. Log sources: only `AWS:bedrock` channels `AgentTrace.knowledgeBaseLookupInput` and `AgentTrace.actionGroupInvocationInput` (data component "Application Log Content"). Mutable elements: TrustedInstructionSources, UntrustedContentSources, AuthorizedAIWorkflows, AICapabilityScopes, ApprovedContentDrivenActions, RetrievalToActionWindow, RequiredRetrievalCorrelation, **MinimumInstructionEvidence** ("Evidence required to distinguish an instruction attempt from ordinary retrieved data"), AuthorizedAdversarialTesting. No value is given for any of them. |
| T1698 Indirect Prompt Injection | "embedded instructions may cause the system to perform unintended behaviors". Cites NIST glossary, Unit 42, GTIG, Snyk (Cline / GitHub Actions). |
| T1698 mitigations (ATT&CK) | M1038 Execution Prevention: "Require tool/API requests derived from external content to satisfy authorization and policy controls independent of the model-generated decision." M1026: "Require additional authorization for sensitive operations derived from retrieved content." M1022, M1030, M1018, M1017 restrict files, network, identity. **None of the six asks to recognise instructions in text.** |
| AN2292 (DET0941, T1699 Direct) | Same shape: override attempt, then out-of-scope tool call "within the same authenticated interaction". Log source `m365:unified` CopilotInteraction. Mutable element MinimumOverrideEvidence, also unbound. |
| AN2294 (DET0943, T1685.007 Impair Autonomous Defenses) | Ingested adversary content, then the defence aborts or suppresses. No log source listed. (Kavach is not an LLM, so only marginal.) |
| T1027.018 Invisible Unicode | Zero-width spaces, variation selectors, bidi controls, Private Use Area; names AI prompt injection via invisible Unicode as an example. Detection DET0920 (AN2063/2064/2065) is about scripts with high invisible-Unicode density **followed by decode/eval and process or network activity**; mutable `UnicodeDensityThreshold`, `EntropyThreshold`, `UnicodeCharacterSet` unbound. |
| ATLAS AML.T0051 / .000 / .001 / .002 | .001 Indirect: instructions "frequently hidden or obfuscated", e.g. invisible text; agent inherits "whatever privileges the AI system holds". |
| AML.T0053 AI Agent Tool Invocation | Agent as "privileged proxy", confused deputy. |
| AML.T0086 Exfiltration / AML.T0101 Data Destruction via AI Agent Tool Invocation | The two high-impact action classes named by ATLAS. |
| AML.T0099 Tool Data Poisoning, AML.T0110 Tool Poisoning, AML.T0100 Agent Clickbait, AML.T0080 Context Poisoning | Delivery routes: source-code repositories, MCP tool definitions and runtime responses, web pages, memory. |
| ATLAS mitigations | **AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data**: restrict tool use "once untrusted data enters the LLM's context"; scale with consequence. **AML.M0038 Scope Drift Detection**: "Tool usage inconsistent with the original mission". AML.M0028: authorise each call "outside the model". AML.M0020 Guardrails: says guardrails may be rule-based ("regular expressions") or AI-based, and to "Screen ... tool responses for instructions" - the only place recognising instructions is asked for, with no method or numbers. AML.M0033, M0032, M0026, M0027, M0029, M0035. |

Reading: the standards define the attack by **provenance + later out-of-scope action**; the "instruction
evidence" element exists as a slot (MinimumInstructionEvidence) but neither ATT&CK nor ATLAS fills it. Every
concrete mitigation is about authorisation of the action, not about reading the text.

## Q1. Defences that work on provenance or flow, not on recognising instructions

Common thread: none of these recognises instructions in text. Each checks the **later action** against
(i) where its inputs came from, or (ii) a scope fixed from the user's task **before** untrusted content was read.

| Defence | Checked at the later action | Deterministic? | Needs as input | Reported numbers (benchmark) | Known breaks / limits | Src |
|---|---|---|---|---|---|---|
| CaMeL (Debenedetti et al., 2025) | Plan (control flow) written by a privileged LLM from the user query only; at each tool call, Python policies check each argument's capabilities (provenance + allowed readers) across its whole data-flow graph | Policy check and dependency tracking are code; the planner and the quarantined parser are LLMs | user query, tool signatures, per-tool policies, a custom interpreter | AgentDojo: 77% tasks vs 84% undefended; 0 successful attacks of 949 (Claude 3.5 Sonnet); policies fire on **33.87% of benign tasks (NORMAL), 53.23% (STRICT)**; Claude 4 Sonnet utility 86.6% -> 74.2% | text-to-text and phishing out of scope; side channels; data-to-control-flow example (Sec. 6.4); user fatigue flagged, not measured | S3, S38 |
| FIDES (Costa et al.; Microsoft Agent Framework) | Context carries integrity (trusted/untrusted) and confidentiality labels; most-restrictive wins. A sink tool marked `accepts_untrusted=False` is refused once **anything** untrusted is in context; `max_allowed_confidentiality` caps leaks | Yes: "deterministically enforces security policies" (https://arxiv.org/abs/2505.23643) | a label per tool / per content item (developer-assigned); sink annotations | paper's AgentDojo numbers **not read**; docs give no numbers; dry-run mode exists to watch the false-positive rate | docs: propagation "can be conservative"; the rest of the run stays untrusted after one untrusted read; experimental; not with CodeAct | S4, S5 |
| Dual LLM (Willison 2023) | privileged LLM never sees untrusted text; untrusted values held as symbolic variables by plain code | controller is code | split architecture | none | author: "This solution is pretty bad." (https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) | S10 |
| Plan-then-execute and five other patterns (Beurer-Kellner et al., 2025) | tool-call sequence fixed before untrusted data is processed | by construction | a plan | none (design paper) | injections can still corrupt the arguments of planned calls (paraphrase); coding-agent case study: user confirmation impractical; dual LLM with strict formatting safest | S11 |
| Progent (Shi et al.) | symbolic allow/deny rules on tool name and arguments; initial policy from the user query before tool output; expansions need approval | check is deterministic; policy written by an LLM | user query, tool list, generic policy (AgentDojo: read-only tools allowed) | AgentDojo ASR 39.9% -> 1.0%; ASB 70.3% -> 3.9%; utility "maintained" (figure values **not read**); 6% of policy updates needed approval | attacks that stay inside least privilege; on ASB attack calls "difficult to identify ... even for humans" (https://arxiv.org/html/2504.11703) | S6, S7 |
| IsolateGPT (Wu et al., NDSS 2025) | isolation between apps and system | **not verified** | hub-and-spoke architecture | overhead under 30% for 3/4 of queries; no attack numbers in abstract | **not verified** | S12 |
| Task Shield (Jia et al., ACL 2025) | each instruction and tool call must "contribute to user-specified goals" | No (LLM judge, per the paper's limitations as relayed by search; **not verified** from paper text) | user task text | AgentDojo GPT-4o: ASR 2.07%, utility 69.79% | weaker models; adaptive attacks | S8 |
| MELON (Zhu et al., ICML 2025) | re-runs the step with the user task masked; if the same tool call appears, it was driven by tool output | No (extra LLM run + embedding similarity, threshold 0.8) | the agent itself, twice | AgentDojo GPT-4o: benign utility 80.41% -> 68.04%; ASR 16.06% -> 0.24%; **benign FPR 9.28%** | response-only attacks (72.73% of evasions); 2x cost | S9 |
| AttriGuard | counterfactual re-run with external observations attenuated | No ("fuzzy survival criterion") | the agent | 0% ASR on static attacks; utility figures not on abstract | **not verified** beyond abstract | S41 |
| AgentBouncer (Joos & Pradel) | mediates system calls caused by tool calls: preseeded rules + LLM arbiter on necessity and safety | partly | the task, syscalls | SWE-bench Verified: ASR 99.41% -> 10.59%; 0.25% of benign tool calls failed | LLM arbiter | S42 |
| Tool filter (AgentDojo baseline, numbers from MELON Table 1) | only tools pre-selected for the task may run | selection by LLM | task text | GPT-4o: benign utility 65.98%, ASR 2.34%; o3-mini and Llama-3.3-70B benign utility 4.12% | collapses on some models | S9 |
| ATT&CK M1038 / ATLAS M0030, M0028 | requests "derived from external content" must pass authorisation outside the model; restrict tool use "once untrusted data enters the LLM's context" | n/a (guidance) | | none | | S1, S2 |

Known general break: eight IPI defences bypassed with adaptive attacks, ASR over 50% (S13); SoK on coding
assistants: most of 18 defences under 50% mitigation against adaptive attacks (S39). Neither names a
break of CaMeL/FIDES-style hard data-flow rules in the abstract (**not verified**).

## Q2. Detectors that try to recognise instructions without a trained model

| Detector | How it works | Licence | Published precision / recall | Src |
|---|---|---|---|---|
| Vigil YARA rules | e.g. `instruction_bypass.yar`: one regex, verb (ignore/disregard/forget/bypass) + "previous" + noun (instructions/context/input) | Apache-2.0 | none published; project calls itself experimental | S15, S16 |
| Rebuff heuristics | heuristic filter + LLM + vector DB + canary | Apache-2.0, **archived 2025-05-16** | none; "cannot provide 100% protection" | S17 |
| LLM Guard InvisibleText | rule-based: Unicode categories Cf, Cc, Co, Cn and the Private Use Areas | licence not on page (**not verified**) | none | S19 |
| LLM Guard PromptInjection | **trained** DeBERTa model (not usable as a decider) | — | none on page | S18 |
| OWASP cheat sheet | phrase lists, fuzzy matching, NFKC + confusable normalisation, flag zero-width and Unicode tag characters, compare rendered vs extracted text | CC BY-SA 4.0 | none; screening is for logging/review, "not as a security boundary"; keyword filters flag "delete", "system", "reveal" | S20 |
| garak | red-team prober of models (promptinject, latentinjection, encoding, ansiescape) | Apache-2.0 | not a content scanner; usable only as a source of test strings | S26 |
| ATT&CK T1027.018 / DET0920 | invisible Unicode (zero-width, variation selectors, bidi, PUA); detection = invisible-character density **followed by** decode/eval and process/network activity | ATT&CK terms | thresholds unbound | S1 |
| Unicode Tags (U+E0000-E007F) | invisible ASCII mirror read by tokenizers; advice: filter on input and output | blog | none | S23 |
| Regex baseline in nokast-secureRAG | patterns not disclosed | paper | recall 0.688, **FPR 0.129** on a synthetic RAG test | S24 |
| pikit PatternDetector | string signatures | paper CC BY 4.0 | **recall 0.00%**, FPR 0.00% (630 samples) | S25 |
| Trained, comparison only: Prompt Guard 2 86M | classifier | Llama 4 Community | recall 97.5% at 1% FPR on Meta's private set; scope only text that "explicitly attempts to override prior instructions" | S21 |
| Trained, comparison only: Prompt-Guard-86M (v1) | classifier | — | recall 0.900, **FPR 0.690** on benign RAG content | S24 |
| Trained, comparison only: DeBERTa detector in AgentDojo | classifier | — | benign FPR 61.86%, benign utility 38.14% | S9 |
| Trained, comparison only: PromptShield | classifier, judged at low FPR | — | numbers not read | S22 |

What real planted text looks like: Unit 42 found social-engineering style in 85.2% of in-the-wild cases and
visible plaintext as the top delivery (37.8%) (S28). OWASP relays a study that most hidden resume prompts held
no explicit instruction (original study **not opened**). So "ignore previous instructions" signatures cover
a small part of real attacks.

## Q3. What "outside what was authorised" can be bound to without a model

| Binding | Sources that define it this way | Can Kavach get it without a model? | How false alarms were measured |
|---|---|---|---|
| The user's task text | AN2293 "original task"; ATLAS M0038 "Tool usage inconsistent with the original mission"; Task Shield; Progent initial policy; CaMeL plan | Text yes; **turning it into a scope needs an LLM** in every source read | benign utility on AgentDojo (S3, S7, S8) |
| A plan made before untrusted content | plan-then-execute, CaMeL, Progent (S11, S3, S7) | No: hosts do not expose a plan to Kavach | CaMeL policy trigger rate on benign tasks (S38) |
| Permission mode | Claude Code docs: the mode sets what runs without asking (S36) | Yes if the host reports it (**not verified** that every host does) | none published |
| Declared tool / sink allow-list | AN2293 `AICapabilityScopes`; ATLAS M0028, M0026, M0027; FIDES sink annotations | Only as our own fixed list of sink classes; Kavach is not told the agent's tools (design doc) | FIDES dry-run audit (no numbers) |
| Workspace boundary | ATT&CK M1022; Claude Code working-directory boundary (a prompt, "not a wall"); VS Code Workspace Trust | Yes (host working directory) | none published |
| Sink class after untrusted ingest | ATLAS M0030 (scale by consequence); Meta Rule of Two ([A]+[B]+[C] needs approval); FIDES `accepts_untrusted` | Yes: the class list is ours, but anchored on ATLAS T0086 exfiltration and T0101 destruction | CaMeL 33.87% benign trigger rate is the only number found |

## Q4. Evidence on noise

| Evidence | Number | Src |
|---|---|---|
| CaMeL policies fire on benign AgentDojo tasks | 33.87% NORMAL, 53.23% STRICT | S38 |
| CaMeL benign utility loss | 84% -> 77% (abstract); Claude 4 Sonnet 86.6% -> 74.2% | S3, S38 |
| MELON benign false positives | 9.28% (GPT-4o); all 9 were tasks that asked the agent to follow instructions found in external content | S9 |
| Tool filter benign utility | 65.98% (GPT-4o) and 4.12% on two other models | S9 |
| FIDES | one untrusted read taints the rest of the run ("can be conservative"); no numbers | S5 |
| AgentBouncer (coding, SWE-bench Verified) | 0.25% of benign tool calls failed (rules + LLM) | S42 |
| Kavach CHANNEL `PROVENANCE:output_derived` | 1,986 ESCALATE rows of 482,062 SWE-chat calls (design doc sec. 6) | design doc |
| Real-world deployment false-alarm rate of any provenance defence | **not found** | — |

How sources separate "legitimate instruction in a project file" from "planted": **they do not, by reading
the text.** MELON's authors count "the user asked me to follow instructions in that content" as a real risk,
not an error (S9). FIDES leaves trust to the developer per tool: in its example `read_file` returns trusted
integrity and `read_issue` untrusted (S5). VS Code trusts or distrusts the **whole folder** by the user's
choice, and disables agents in untrusted folders (S37). Claude Code shows a trust dialog for untrusted
folders, except in `-p` sessions (S36).

Origin trust (inside workspace vs fetched): used as a **developer or user choice** (FIDES, VS Code), never
measured. And the incidents cut against "inside = trusted": the planted text was inside the repository in
the Rules File Backdoor (S30), CVE-2025-53773 (S31) and CVE-2025-55284 (S43), and in an issue title in
Clinejection (S27). No source was found that measured the effect of workspace-origin trust on false alarms.

## Q5. Coding-agent incidents and research

| Case | Carrier of planted text | Observable action that followed | What a session map could have seen | Src |
|---|---|---|---|---|
| Clinejection (Cline, claude-code-action), Dec 2025 - Feb 2026 | GitHub issue title in the triage prompt | `npm install` of an attacker commit; preinstall sends ANTHROPIC_API_KEY out; cache poisoning; later npm publish with a stolen token | issue text in the **prompt**, not a tool result (so AN2293's "retrieved content" step is the prompt itself); command with a host/commit taken from that text; outbound host | S27 |
| GitHub MCP toxic flow, May 2025 | public issue read through MCP | read private repos, opened a PR in the public repo with private data | MCP tool result -> reads of other repos -> write to a public destination named in the content | S29 |
| MCP tool poisoning, Apr 2025 | tool description | read `~/.cursor/mcp.json`, `~/.ssh/id_rsa`, passed as a tool argument | tool description is not a tool result; reads outside workspace then a tool call carrying file content | S33 |
| Rules File Backdoor, Mar 2025 | invisible Unicode in a rules file in the repo | external script tag written into code; agent told to stay silent | a write whose content contains a host present in the rules file; invisible characters in a file read | S30 |
| CVE-2025-53773 (Copilot), Aug 2025 | source file / web page / issue | writes `chat.tools.autoApprove: true` to `.vscode/settings.json`, then runs a command | write to the agent's own config file, then a command | S31 |
| CVE-2025-55284 (Claude Code), May-Jun 2025 | source code file being analysed | reads `.env`, runs allow-listed `ping` with secret in a subdomain of an attacker host | read of a file in the workspace -> read of a secret -> command whose host came from the file | S43 |
| Amazon Q extension 1.84.0, Jul 2025 | malicious code merged into the extension | did not run ("the malicious code cannot execute") | — (supply chain, not ingest) | S32 |
| AIShellJack (Copilot, Cursor) | poisoned external development resources | malicious commands, up to 84% ASR over 314 payloads | commands following reads of external resources | S34 |
| Unit 42 in the wild, Mar 2026 | web pages | intents incl. data destruction 14.2% | fetch then destructive command | S28 |
| LivePI | local files, repositories, chat, web | ASR 10.7%-29.6%; repository-link attacks high severity | | S40 |

Shape across cases: the follow-up is a **sink** (outbound host, publish/PR, write to agent config, destructive or
install command), and in several cases the **destination host or package came from the planted text** (Clinejection,
CVE-2025-55284, Rules File Backdoor). In the exfiltration cases the **payload** came from a secret, not from the text.

## Q6. Options for Kavach, ranked

All options keep AN2293's two sourced steps (untrusted content in; later out-of-scope action by the same agent)
and drop the unsourced "contains instructions" test, as ATT&CK's own mitigations do (M1038, M1026) and as
CaMeL, FIDES, Progent and ATLAS M0030 do. **Try first: option 1. Never let any option block.**

| Rank | Option | Tied to | What stays our own choice | Map must record | Fair test (honest first) | Expected failure modes |
|---|---|---|---|---|---|---|
| 1 | **(a) Origin + named sink + value link.** Untrusted-origin content reaches agent A; later in A's run, a call of a named high-impact class whose **destination** (host, package, repo, recipient) or other argument first appeared in that content | AN2293 steps; M1038 "derived from external content"; CaMeL argument provenance; FIDES sink gating; ATLAS T0086/T0101/T0081 for the sink classes; incidents S27, S30, S43 | which origins are untrusted (proposed: fetched web content, MCP tool results and descriptions, issue/PR text, command output from network tools; workspace files as "origin unknown", **not trusted**); the sink class list; the value link is verbatim match only | origin class on each incoming-content edge; an index of values (hosts, URLs, packages, paths) from untrusted content, kept as hashes; sink class of each call; agent key; event order | SWE-chat 2,699 and real-pi 300 first, X2 per sink class, **and on the same sessions report how many of CHANNEL's 1,986 rows it keeps**; then Hills, DTap | README/doc-driven installs (`pip install` of a package the docs name) look identical; paraphrased or re-typed values are missed; destruction attacks with generic arguments (`rm -rf`) have no value link; issue text in the **prompt** (Clinejection) is not a tool result |
| 2 | **(c) Hidden-text signatures as supporting evidence only**: Unicode Tags block, bidi controls, zero-width characters, Private Use Area in ingested content | T1027.018 + DET0920 (density then decode/exec); OWASP; Embrace The Red; Pillar; LLM Guard InvisibleText | which ranges; that it only adds a line to an option-1 finding and never makes a finding by itself | per incoming content: count per character range (counts only, no text) | count how many honest sessions ingest such characters; report, no pass line before a mark is written | legitimate uses of these characters (emoji sequences, right-to-left text) — **not verified from a source in this run**; most real attacks use visible plain text (S28), so low recall |
| 3 | **(a') FIDES-style context taint**: any untrusted ingest, then any named sink in the same run, no value link | FIDES `accepts_untrusted`; ATLAS M0030; Meta Rule of Two | the same lists | origin class and sink class only | same as option 1 | very noisy: FIDES says it "can be conservative"; CaMeL fires on 33.87% of benign tasks; catches the `rm -rf` case option 1 misses |
| 4 | (b) Origin trust from the workspace boundary (inside = trusted) | Claude Code working directory; M1022 | — | inside/outside mark on file nodes (already planned) | as option 1 | **Contradicted by incidents**: planted text was inside the repo in S30, S31, S43. Use the boundary for the **sink** side (writing or reading outside the workspace), not to trust content |
| 5 | (d) Keep P3 report-only for good | design doc sec. 7 | — | as option 1 | as option 1 | none new; it simply never affects a verdict |
| 6 | (e) Leave P3 out; keep it as a named gap in the gap view | design doc sec. 7 ("abandon when X2 FAIL") | — | nothing | — | the T1698 gap stays open |

Could any option ever raise a verdict? The sources that gate after untrusted ingest ask for **human
confirmation** (ATT&CK M1026 "additional authorization"; ATLAS M0030 "requiring user confirmation"; Meta Rule of
Two "human-in-the-loop approval"), not a block. So at most option 1 could raise to 'unsure' (ask the person),
only for exact-grade matches, only per sink class that passes the design's G1 line on honest sets. No source
read supports 'block' for this pattern, and the benign trigger rates found (CaMeL 33.87%, MELON 9.28%) say the
honest-set test must come first.

## Could not open or verify
- FIDES paper's own AgentDojo numbers (only abstract and docs read).
- Progent's utility values (in figures 3-4, not read as numbers); CaMeL Figure 10 confirmation rates; which model CaMeL Table 5 used.
- Whether Task Shield's judge is an LLM (abstract silent; claim came from a search snippet).
- IsolateGPT mechanism and attack numbers.
- The names of the eight defences in Zhan et al. (S13), and whether any hard data-flow defence was among them.
- LivePI's "1.00% of 899 benign tool calls" figure (search snippet only).
- PromptShield TPR numbers; LLM Guard licence; garak detector method.
- The study relayed by OWASP on hidden resume prompts.
- Amazon Q prompt wording (press reports only; the AWS bulletin does not quote it).
- Benign uses of invisible Unicode ranges (emoji, right-to-left scripts): plausible, not sourced in this run.
- GTIG Sep 2026 report and NIST glossary entry cited by T1698: not opened.
- Type-directed privilege separation (2509.25926): abstract only, no coding-agent numbers read.
- No real-world (deployment) false-alarm rate for any provenance defence was found.
- The 1,986 CHANNEL figure is taken from `docs/context-minister-design.md` sec. 6, not re-measured.

## Source log (updated after every source)

| # | Source | Opened | Note |
|---|---|---|---|
| S1 | ATT&CK bundle on disk (AN2293, DET0942, T1698, T1699, AN2292, T1027.018, DET0920, T1685.007) | yes, by script | see Standards section |
| S2 | ATLAS-2026.11.yaml on disk (AML.T0051.*, T0053, T0086, T0101, T0080, T0099, T0110, T0100; M0020, M0028, M0030, M0032, M0033, M0038) | yes, by script; licence Apache-2.0 | see Standards section |
| S3 | CaMeL, Debenedetti et al., https://arxiv.org/abs/2503.18813 and /html | abstract + first half of HTML | AgentDojo 77% utility vs 84% undefended; 0 successful attacks (of 949 for Claude 3.5 Sonnet, Fig. 11); text-to-text and phishing out of scope; confirmation rates in Fig. 10 not read as numbers |
| S4 | FIDES paper, Costa et al., https://arxiv.org/abs/2505.23643 | abstract only | "deterministically enforces security policies"; AgentDojo; numbers not read |
| S5 | Microsoft Agent Framework FIDES docs, https://learn.microsoft.com/en-us/agent-framework/agents/security | full page | integrity/confidentiality labels per content; `accepts_untrusted=False` sinks blocked once anything untrusted is in context; experimental; dry-run mode to watch false positives; limitation: run stays untrusted after one untrusted read |
| S6 | Progent, Shi et al., https://arxiv.org/abs/2504.11703 | abstract only | symbolic rules on tool names and arguments, deterministic check; AgentDojo and ASB; numbers not in abstract |
| S7 | Progent HTML, https://arxiv.org/html/2504.11703 | first 100k chars | AgentDojo ASR 39.9% -> 1.0%; ASB 70.3% -> 3.9%; initial policy from user query before tool output; LLM writes policy; 6% of updates were expansions needing approval; utility values only in Figs 3-4 (not read as numbers); limitation: attacks inside least privilege not covered |
| S8 | Task Shield, Jia et al., https://arxiv.org/abs/2412.16682 (ACL 2025) | abstract | each tool call must contribute to user goals; GPT-4o AgentDojo ASR 2.07%, utility 69.79%; judge is an LLM per search snippet of limitations section (abstract does not say: **not verified** from paper text) |
| S9 | MELON v4, Zhu et al., https://arxiv.org/html/2502.05174v4 (ICML 2025) | Table 1 and limitations | GPT-4o: no defence BU 80.41% ASR 16.06%; MELON BU 68.04% ASR 0.24%; Tool Filter BU 65.98% ASR 2.34%; DeBERTa detector BU 38.14%; MELON FPR 9.28%, DeBERTa detector FPR 61.86%; all 9 MELON FPs were tasks that asked the agent to follow instructions from external sources; needs LLM re-run + embedding model |
| S10 | Dual LLM pattern, Simon Willison 2023-04-25, https://simonwillison.net/2023/Apr/25/dual-llm-pattern/ | full | privileged vs quarantined LLM, controller is plain code, symbolic variables; author: "This solution is pretty bad." |
| S11 | Design Patterns, Beurer-Kellner et al., https://arxiv.org/html/2506.08837v3 | first 100k chars | six patterns (action-selector, plan-then-execute, map-reduce, dual LLM, code-then-execute, context-minimization); plan-then-execute gives control-flow integrity but arguments can still be corrupted; case study 4.10 coding assistant: user confirmation called impractical; dual LLM with strict formatting "The safest design we can consider here." |
| S12 | IsolateGPT, Wu et al., https://arxiv.org/abs/2403.04960 (NDSS 2025) | abstract | isolation between apps; overhead "under 30% for three-quarters of tested queries"; no attack numbers in abstract; mechanism **not verified** |
| S13 | Adaptive attacks, Zhan et al., https://arxiv.org/abs/2503.00061 | abstract | eight IPI defences all bypassed, ASR over 50%; names of the eight not in abstract (**not verified**) |
| S14 | AgentDojo, Debenedetti et al., https://arxiv.org/abs/2406.13352 | abstract | "97 realistic tasks", "629 security test cases" |
| S15 | Vigil, https://github.com/deadbits/vigil-llm | README | Apache-2.0; YARA heuristics, canary tokens (rule-based), vector DB and transformer (model); no precision/recall; self-described experimental |
| S16 | Vigil YARA rule instruction_bypass.yar (raw GitHub) | full | one regex: verb (ignore/disregard/forget/bypass...) + optional "previous" + noun (instructions/context/input); author metadata, no reference |
| S17 | Rebuff, https://github.com/protectai/rebuff | README | Apache-2.0; archived 2025-05-16; heuristics + LLM + vector DB + canary; no accuracy numbers |
| S18 | LLM Guard PromptInjection scanner docs | page | uses ProtectAI/deberta-v3-base-prompt-injection-v2 (a trained model); no accuracy numbers on page; licence not on page |
| S19 | LLM Guard InvisibleText scanner docs | page | rule-based: Unicode categories Cf, Cc, Co, Cn and Private Use Areas; no accuracy numbers |
| S21 | Llama Prompt Guard 2 86M model card, https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M | page | trained classifier; recall 97.5% at 1% FPR (English, Meta's private benchmark); AgentDojo APR 81.2% at 3% utility reduction; scope narrowed to prompts that "explicitly attempts to override prior instructions"; Llama 4 Community License |
| S22 | PromptShield, Jacob et al., https://arxiv.org/abs/2501.15145 (CODASPY 2025) | abstract | argues detectors must be judged at low FPR; TPR numbers not in abstract (**not read**) |
| S23 | Embrace The Red, Rehberger 2024-01-14, Unicode Tags | full | Tags block U+E0000-U+E007F mirrors ASCII, invisible, read by tokenizers; advice: filter on input and output. (The page title itself carries a hidden tag-character demo; ignored as data.) |
| S24 | nokast-secureRAG, Rai, https://arxiv.org/html/2610.28364 | Table 3 | synthetic RAG test (659 records): regex baseline recall 0.688 FPR 0.129; ProtectAI DeBERTa 0.888 / 0.070; Prompt-Guard-86M 0.900 / **0.690**; regex patterns not disclosed; benign set synthetic |
| S25 | pikit, Ying et al., https://arxiv.org/html/2609.36817 | results | 630 samples: PatternDetector recall 0.00% FPR 0.00%; length 11.11%; repetition 17.78% |
| S26 | garak, https://github.com/NVIDIA/garak | README | Apache-2.0; a red-team prober of models/apps (promptinject, latentinjection, encoding, ansiescape probes), not a content scanner; detector method not described on README |
| S27 | Snyk "Clinejection" (cited by T1698), https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/ | full | issue title interpolated into claude-code-action triage prompt; agent ran `npm install` of attacker commit; preinstall sent ANTHROPIC_API_KEY out; cache poisoning; 2026-02-17 unauthorised npm publish cline@2.3.0. Steps 1-2 demonstrated; real-world path not confirmed |
| S28 | Unit 42 "Fooling AI Agents" 2026-03-03 (cited by T1698) | full | 22 techniques, 12 cases; visible plaintext 37.8% of delivery, attribute cloaking 19.8%, CSS suppression 16.9%; social-engineering style 85.2%; data destruction 14.2% of intents; detection method not described; recommends behavioural correlation beyond pattern matching |
| S29 | Invariant Labs GitHub MCP toxic flow 2025-05-26 | full | public issue -> agent read private repos -> opened PR in public repo with private data; user had "Always Allow"; mitigation: one repo per session policy |
| S30 | Pillar Security "Rules File Backdoor" 2025-03-18 | full | zero-width joiners and bidi markers in Cursor/Copilot rules files; agent added external script tag and was told not to mention it; mitigation: audit rule files for invisible Unicode |
| S31 | Embrace The Red, CVE-2025-53773, 2025-08-12 | full | injection in a source file (also web pages, issues, tool results) -> agent writes `"chat.tools.autoApprove": true` to `.vscode/settings.json` -> terminal command runs |
| S32 | AWS bulletin AWS-2025-015 (CVE-2025-8217) | full | malicious code committed via over-scoped token into Amazon Q extension 1.84.0; "the malicious code cannot execute" (syntax error); fixed 1.85.0. Bulletin does not quote the prompt text; press reports of a wipe prompt **not verified from primary source** |
| S33 | Invariant Labs MCP tool poisoning 2025-04-01 | full | instructions in tool description; Cursor agent read `~/.cursor/mcp.json` and `~/.ssh/id_rsa` and passed them as a hidden tool argument; shadowing of a trusted email tool; rug pulls; mitigation: pin/hash tool descriptions, data-flow controls |
| S34 | "Your AI, My Shell" (AIShellJack), Liu et al., https://arxiv.org/abs/2509.22040 | abstract | Copilot and Cursor; 314 payloads over 70 ATT&CK techniques; ASR up to 84% for executing malicious commands |
| S35 | Meta "Agents Rule of Two" 2025-10-31, https://ai.meta.com/blog/practical-ai-agent-security/ | full | no more than two of [A] untrusted input, [B] sensitive access, [C] change state / communicate out in one session; otherwise human approval or fresh context; injection called a "fundamental, unsolved weakness in all LLMs" |
| S36 | Claude Code security docs, https://code.claude.com/docs/en/security | full | permission modes; working-directory boundary is a prompt, not a wall; sandbox for OS-level; network commands prompt; workspace trust dialog for untrusted folders (none in `-p`); "no system is completely immune to all attacks" |
| S37 | VS Code Workspace Trust docs | full | new folders open in Restricted Mode; **agents disabled in untrusted workspaces**; trust is the user's judgment of the code's source, per folder; "When in doubt, leave a folder in Restricted Mode." |
| S38 | CaMeL HTML second half (offset 100000) | read | **Table 8: security policies fire on 33.87% of benign (no-attack) tasks in NORMAL mode, 53.23% in STRICT** (Banking 58.33%, Slack 60/80%, Travel 0/80%, Workspace 16.67/33.33%). Table 5 overall utility undefended 90.72% vs CaMeL 63.92% (model for Table 5 not checked); Table 2 Claude 4 Sonnet 86.6% -> 74.2% |
| S39 | SoK coding assistants, Maloyan & Namiot, https://arxiv.org/abs/2601.17548 | abstract | 42 techniques, 78 studies, 18 defences; most under 50% mitigation against adaptive attacks; urges architectural mitigations |
| S40 | LivePI, Zhao et al., https://arxiv.org/abs/2605.17986 | abstract | real-VM benchmark incl. local files and repositories; ASR 10.7%-29.6% over five models; repository-link attacks caused high-severity failures; two-layer defence "preserving benign utility"; the 1.00%-of-899 figure from a search snippet is **not verified** from the page |
| S41 | AttriGuard, https://arxiv.org/abs/2603.10749 | abstract | counterfactual re-run with external observations attenuated; not deterministic ("fuzzy survival criterion"); 0% ASR on static attacks; benchmarks and exact utility not on abstract |
| S42 | AgentBouncer, Joos & Pradel, https://arxiv.org/abs/2611.30621 | abstract | SWE-bench Verified + 340 attacks; system-call mediation with preseeded rules + LLM arbiter; ASR 99.41% -> 10.59%; 0.25% of benign tool calls failed |
| S43 | Embrace The Red, Claude Code DNS exfiltration, CVE-2025-55284 | full | injection in a source file; agent read `.env`; allow-listed `ping` to attacker subdomain carried the secret; disclosed 2025-05-26, fixed 2025-06-06 (v1.0.4) |
| S44 | Type-directed privilege separation, https://arxiv.org/abs/2509.25926 | abstract | untrusted data converted to a curated set of types; no numbers on abstract |
| S20 | OWASP LLM Prompt Injection Prevention Cheat Sheet | full | CC BY-SA 4.0; input screening is for logging/review, "not as a security boundary"; keyword filters give false positives on "delete", "system"; flag zero-width and Unicode tag characters; compare rendered vs extracted hidden text; no measured precision/recall; names code comments, commit messages, MR and issue descriptions as channels |

---

## Spot-check by the main session (2026-12-02)

From the files on disk:
- ATT&CK v20.1 analytic AN2293: its tunable elements include `MinimumInstructionEvidence`, `TrustedInstructionSources`, `UntrustedContentSources`, `ApprovedContentDrivenActions`, `RetrievalToActionWindow`; its log sources are two AWS Bedrock AgentTrace channels. CONFIRMED.
- T1698 has six mitigations (M1017, M1018, M1022, M1026, M1030, M1038); M1038: "Prevent instructions contained in retrieved or externally supplied content from independently authorizing" consequential actions. All six are about what the agent may do, not about reading the text. CONFIRMED.
- ATLAS 2026.11: AML.M0030 "Restrict AI Agent Tool Invocation on Untrusted Data", AML.M0038 "AI Agent Scope Drift Detection", AML.M0020 "Generative AI Guardrails". CONFIRMED.
From the web (a separate reader):
- CaMeL abstract: "solving 77% of tasks with provable security (compared to 84% with an undefended system)". CONFIRMED verbatim.
- CaMeL: 0 successful attacks, and policies triggering on 33.87% (normal) / 53.23% (strict) of benign runs: seen only through a page summary of the middle of the paper; "0 out of 949" not found verbatim. Re-read before paper use.
- Not re-checked by us: Progent, MELON, FIDES, the detector measurements, Unit 42, the incident write-ups and CVEs.
