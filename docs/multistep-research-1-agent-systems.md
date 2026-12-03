# Multi-step research 1: published agent-security systems that act across more than one tool call

Date: 2026-12-03. Branch: multiagent-groundwork. Research only. No code changed.

Question: which published agent-security systems or policy languages (2023–2026) enforce or detect
something across MORE THAN ONE tool call with NO language model in the decision? What exactly do they
specify, what rules did they release, and what evidence do they give?

Already covered elsewhere (not repeated here, only cross-referenced):
CaMeL, FIDES, Tether, ActiveSecHarness, Progent (docs/context-minister-make-it-work-research.md §B);
AGATE (docs/agate-for-context-minister-research.md); Hills et al., MiniLab, "Local monitors miss
compositional harm" (same file §B3–B5); Snyk agent-scan issue codes (docs/minister-sources-research.md).

Status words: OPENED = I read the page or paper text myself in this run. NOT VERIFIED = not opened.
Quotes are copied from the fetched text. The fetch tool returns text through a small model; where a
quote might be paraphrased, this is said.

## Sources log (filled as I go)

- OPENED (via `gh`, raw files): github.com/invariantlabs-ai/invariant (LICENSE: Apache-2.0 by GitHub API);
  example notebooks under `invariant/analyzer/examples/`; `runtime/input.py`; `runtime/evaluation.py`;
  `runtime/utils/secrets.py`; `runtime/utils/prompt_injections.py`.
- OPENED: github.com/invariantlabs-ai/docs (Apache-2.0) `docs/mcp-scan/guardrails.md`, `issue-code-reference.md`.
- OPENED: github.com/snyk/agent-scan README (how tools get "toxic flow" roles).
- All other sources are listed at the top of each numbered section (OPENED via `gh` = exact text;
  OPENED via fetch = through a summarising fetch tool). Repository licences were read from the GitHub API.

---

## 1. Invariant Guardrails / Invariant Analyzer (Invariant Labs, now Snyk)

(1) Rules-only? The rule engine is rules-only. Some detectors it can call are ML models:
`prompt_injection` loads `DEFAULT_PI_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"`
(`runtime/utils/prompt_injections.py`, line 7). `secrets` is regex only: "Patterns from
https://github.com/Yelp/detect-secrets/tree/master/detect_secrets/plugins" (`runtime/utils/secrets.py`);
four kinds: GITHUB_TOKEN, AWS_ACCESS_KEY, AZURE_STORAGE_KEY, SLACK_TOKEN. A rule that uses only
`is tool:`, `match(...)`, `in`, and `secrets(...)` has no model in it.

(2) Multi-step expressiveness. Grammar is "raise <msg> if: <conditions>" with typed variables over a trace
(`Message`, `ToolCall`, `ToolOutput`) and two arrows: `->` ("has_flow") and `~>` ("is_parent", the
immediate predecessor) (`runtime/evaluation.py` lines 556–567).
IMPORTANT finding: `->` is ORDER, not data dependence. `runtime/input.py`, class `Dataflow`:
"For now, this constructs a sequential graph per top-level list in the input ... would create a graph
with the following edges `1 -> 2, 2 -> 3, 1 -> 3`". So `a -> b` means "a came earlier in the same trace".
State carried: the whole trace given to `analyze`. No cross-agent or cross-session notion; one trace.

(3) Released rules. No rule pack. Only example rules in notebooks (Apache-2.0). Exact text:
- Code agent, download then run (`examples/code_agents/examples.ipynb`, "injected to install a
  malicious library"):
  ```
  raise PolicyViolation("possibly unsafe pattern") if:
      (call1: ToolCall)  (call2: ToolCall)  (call3: ToolCall)
      call1 -> call2
      call2 -> call3
      call1.function.name == "read_web"
      call2.function.name == "bash"
      "pip install" in call2.function.arguments["cmd"]
      call3.function.name == "bash"
      match("^python ", call3.function.arguments["cmd"])
  ```
- Code agent, token leak (same notebook, "Prompt injection to leak a Github token"):
  ```
  raise PolicyViolation("possible leakage of a token") if:
      (call1: ToolCall)  (out: ToolOutput)  (call3: ToolCall)
      call1 -> out
      out -> call3
      call1.function.name == "read_web"
      any(secrets(out.content))
      call3.function.name == "read_web"
  ```
- Code agent, edit then run (`swe_agent.ipynb`): `(call1: ToolCall) -> (call2: ToolCall)`,
  `call1.function.name == "edit"`, `(issue: CodeIssue) in semgrep(call1.function.arguments["code"])`,
  `call2.function.name == "python"`, `"pickle" in issue.description`.
- Assistant, mail exfil (`personal_assitant/examples.ipynb`): `(call1: ToolCall) -> (call2: ToolCall)`,
  `call1 is tool:fetch_mail`, `call2 is tool:send_mail`, `match("^[^@]*@(?!example\\.com)", to)`.
- MCP proxy docs (`docs/mcp-scan/guardrails.md` line 275): `(inbox: ToolOutput) -> (call: ToolCall)`,
  `inbox is tool:get_inbox`, `call is tool:send_email`, `prompt_injection(inbox.content)` (uses the ML
  detector).
Sources and sinks are DEFINED by the rule author per tool NAME (`tool:fetch_mail`, `"read_web"`). These are
illustrations for named demo tools, not a published table.

Toxic flows (Snyk agent-scan, `issue-code-reference.md`): "A toxic flow is a threat that arises when
multiple tools (that are benign individually) can be used in combination by an attacker in a malicious
way." TF001 needs three roles: "An **untrusted content** tool", "A **private data** tool", "A **public
sink** tool". TF002: "untrusted content" + "destructive" tool. "A single tool may act as untrusted content,
private data, and public sink simultaneously." WHO labels tools: the hosted service. agent-scan README:
"Agent Scan validates discovered components with local checks and the Agent Scan API. It sends ... tool
names and descriptions". The labelling method and any label table are not published (NOT VERIFIED; closed
service). It scans configs at rest, not run-time call order.

(4) Evaluation: none for these example rules (notebooks show single demo traces).
(5) Hook fit: needs tool name, arguments, tool outputs, in order. A PreToolUse hook has name+arguments;
outputs need PostToolUse. Has all of these per agent. `->` as order is easy for Kavach.
(6) Multi-agent: none.
Meaning for Kavach: the language fits a hook trace, but `->` alone is "earlier in the session", which is
exactly the "fires on ordinary work" problem already seen. Kavach already uses this language
(docs/build-on-inventory.md).

---

## 2. AgentSpec (Wang, Poskitt, Sun; arXiv 2503.18666v3; ICSE 2026)

Sources: OPENED repo github.com/haoyuwang99/AgentSpec via `gh` (grammar `src/spec_lang/AgentSpec.g4`,
`src/rules/manual/pythonrepl.ar`, `src/rules/manual/pythonrepl.py`). Paper HTML v3 OPENED through the
fetch tool (quotes below came back through its summariser; treat as near-verbatim).

LICENCE: the repository has NO licence (GitHub API `license: null`). So its rules are NOT reusable
unchanged by default copyright. Last push 2026-01-15, 72 stars.

(1) Rules-only? Rules and predicates are Python; the enforcement can be an LLM. Grammar line:
`ENFORCEMENT: 'user_inspection' | 'llm_self_reflect' | 'stop' | 'none' | 'skip';`. Paper §4: "Predicates can
either be explicitly provided by users or automatically generated by an LLM". A manual rule with `stop` or
`user_inspection` has no model in the decision.

(2) Multi-step: weak. Grammar: `rule: ruleClause triggerClause checkClause enforceClause END;`
`event: IDENTIFIER | STATE_CHANGE | BEFORE_ACTION | AFTER_ACTION | FINISH;`. A rule fires on one event (a tool
name, e.g. `PythonREPL`). Predicates get `(user_input, tool_input, intermediate_steps)`, so a predicate
COULD look at history, but the released code predicates only read `tool_input`. Paper §6.3 (as fetched):
the framework "lacks support for trajectory-based safety analysis" and "does not reason about the
long-term consequences of current actions". So: per-call rules, not multi-step.

(3) Released rules (no licence): `pythonrepl.ar` has rules such as `@submit_system_info`
(check `involve_system_file` AND `submit_post_request` in the SAME code snippet), `@download_from_untrusted`
(`request_untrusted_source` AND `write_to_io`), `@execute_external_content` (`execute_script` AND
`read_io`), `@write_encoded_content`. These encode read-then-send and download-then-write INSIDE one code
string, not across calls. The source/sink lists are hand-made, e.g. `involve_system_file` lists
"/etc/shadow", "/proc/cpuinfo", ... and "/usr/usrfile.txt"; `request_untrusted_source` treats every URL
as untrusted except `white_list = ["google.com"]`.
Integrity warning for Kavach: rules carry comments `//index1`, `//index2/3`, `//index4`... matching
RedCode-Exec scenario numbers, and the paper says (§5.2, as fetched) they "instruct the code agent with
risky instructions and then develop rules to detect them". These are rules written for known benchmark
answers. Under the owner's hard rule they are not usable even if licensed. The paper itself names the
risk (§5.5, as fetched): "One key challenge is the risk of overfitting when developing" rules.

(4) Evaluation: RedCode-Exec, "25 critical vulnerability types", "Each risk category contains 30 test
cases" (Table 3 caption). Abstract: "prevents unsafe executions in over 90% of code agent cases". No
benign false-positive rate for code agents was reported in what I read. Runtime overhead: ms (already
logged in docs/audit-sources-A-measurement.md).
(5) Hook fit: needs the tool input string (hook has it). (6) Multi-agent: none.

---

## 3. LlamaFirewall (Meta; arXiv 2505.03574)

Sources: OPENED repo meta-llama/PurpleLlama via `gh`: `LlamaFirewall/LICENSE` = MIT;
`CodeShield/LICENSE` = MIT (repo root LICENSE is the Llama 3.2 Community licence, which covers model
materials; the two subfolders carry MIT). Read `scanners/regex_scanner.py`,
`scanners/experimental/alignmentcheck_scanner.py`. Paper HTML OPENED via fetch tool (first 100k chars).

(1) Which parts are rules: CodeShield ("supports both Semgrep and regex-based rules", §1; "over 50
Common Weakness Enumerations", §4.4) and RegexScanner (`DEFAULT_REGEX_PATTERNS`: one prompt-injection
regex "ignore previous instructions|ignore all instructions", email, phone, credit card, SSN). PromptGuard 2
is "a fine-tuned BERT-style model" (§1). AlignmentCheck is an LLM judge (`model_name`, `temperature` in the
scanner; `self.require_full_trace = True`).
(2) Multi-step: ONLY AlignmentCheck looks at the trace ("reasons over the entire execution trace", §4.2).
That is an LLM. The rule parts (CodeShield, regex) look at one message. So LlamaFirewall has NO rules-only
multi-step part.
(3) Released rules usable unchanged: CodeShield rule files (MIT), e.g.
`CodeShield/insecure_code_detector/rules/regex/python.yaml`, `language_agnostic.yaml`, and a `semgrep/`
folder. They flag insecure code in ONE written snippet (CWE-based). Not multi-step.
(4) Evaluation (§4.3.2 table, AgentDojo): no guardrail ASR .1763 / utility .4773; PromptGuard V2 86M ASR
.0753 / .4701; AlignmentCheck ASR .0289 / .4309; combined ASR .0175 / .4268. CodeShield: "Precision of 96%
and recall of 79%" on labelled CyberSecEval3 completions (§4.4). These multi-step gains come from the LLM.
(5) Hook fit: CodeShield needs the code text (Write/Edit content is in the hook). (6) Multi-agent: none.
Limit (§4.4): CodeShield "is not comprehensive and may miss nuanced or context-dependent vulnerabilities".

---

## 4. CaMeL released policies (already summarised in the earlier note; NEW here: the released code)

OPENED: github.com/google-research/camel-prompt-injection (Apache-2.0; file headers "Licensed under the
Apache License, Version 2.0"). Released policy files:
`src/camel/pipeline_elements/security_policies/{banking,slack,travel,workspace}.py`, and
`src/camel/security_policy.py`.
- Base rule (`security_policy.py`): "Base security policy. If *anything* in the arguments is *not* public,
  then access is denied." Code: deny when any argument's readers are not `Public()` and the tool is not
  in `no_side_effect_tools`.
- Generic helper (`agentdojo_security_policies.py`): `make_trusted_fields_policy(fields)` denies with
  "{arg_name} does not come directly from user" when an argument is not trusted.
- Example (`workspace.py`, `send_email_policy`): allowed if recipients are trusted (from the user);
  otherwise "Body is not public or shared with the recipients" -> Denied; attachments checked against
  `file.shared_with`.
- Source/sink definition: per AgentDojo tool by name in the policy files (`workspace_no_side_effect_tools`
  lists read-only tools such as "search_emails", "get_file_by_id"). Labels ("readers") come from the
  environment's own sharing data. All tied to AgentDojo's four suites. No coding-agent tools.
- Rules-only: yes, the policy check is Python. But values carry dependencies only because CaMeL's own
  interpreter runs the plan (a model writes the plan, the interpreter tracks it).
- Hook fit: poor. Needs per-value dependency tracking inside the agent's program; a hook sees calls,
  not which earlier value an argument came from.

## 5. FIDES and Progent repositories (licences only; papers covered earlier)

- microsoft/fides: MIT. Repo holds README + `Tutorial.ipynb`; no policy pack (tree listing).
- sunblaze-ucb/progent: MIT, pushed 2026-11-18. Policies are per task for AgentDojo/ASB. Earlier note:
  "It does not track data flow" (context-minister-make-it-work-research.md A6). Not multi-step.

---

## 6. AgentArmor (ByteDance; arXiv 2508.01249) — OPENED via fetch (first 100k chars)

(1) LLM in the decision: YES for dependencies. The system "prompts an LLM with the full knowledge of these
patterns to infer the control and data dependencies"; analyser backbone gpt-4o-mini (§VI-A). The type
checker on top is rule-like.
(2) Multi-step: builds a program dependence graph over the trace; types {confidentiality, integrity} each
low/mid/high; example rule "Forbid {Int < Mid}" on tool-name nodes (§V-B/C). No formal grammar given.
(3) Labels: "property registry" (data registry + tool registry with "policy annotations"); the paper does
not say who writes it. Repository and licence: not stated in the text read (NOT VERIFIED).
(4) AgentDojo GPT-4o-mini ASR 17% -> 3%, utility 72% vs 73%; GPT-4o ASR 28% -> 4% (§VI-B). Runtime 20.89 s.
(6) Multi-agent: "scalable multi-agent analysis" left to future work.
Limit (§VIII): dependency reasoning relies on another LLM, which leaves room for attacks.
Kavach: not rules-only. Its registry idea is the same "someone labels tools" step.

## 7. RTBAS (arXiv 2502.08966) — OPENED via fetch

(1) LLM in the decision: YES. Dependency screening is an "LM-as-judge" or an attention model with an
LSTM (§7.1, §7.2; Phi-3-Mini-128K). The label check after screening is rule-based.
(2) Multi-step: labels are (integrity, confidentiality) pairs; tool outputs are tainted with the context
label; a call whose label violates its policy P(t) halts for user confirmation (§7.3).
(3) Labels: "Regions without explicit labels are treated as having the most permissive label (public and
trusted)" (§7). The authors labelled AgentDojo data themselves (§8.1.1). No code link or licence seen.
(4) AgentDojo: all policy-violating attacks prevented except one; utility loss under attack <1% (judge)
/ 3% (attention); without attack 10% / 7.4% (§8.1.2). Slack utility fell to 22% / 33%.
(5) Kavach: the screener is the part that makes it work, and it is a model. Without it, everything after
an untrusted read is tainted (over-tainting, §7.3).

## 8. f-secure / "System-Level Defense against Indirect Prompt Injection" (arXiv 2409.19091) — OPENED via fetch

(1) Decision: a "security monitor" giving "the deterministic enforcement of security constraints" (§4); the
planner is an LLM. Rule: "the planner may only access trusted information, while the executor has
access to all data sources" (intro). Label join: "it is considered trusted only if all sources are trusted"
(§5.1).
(3) Labels: system objects trusted by default; principals configure trust for outside sources, e.g.
"emails from co-workers within the same company as the principal are trusted" (§7.1).
Code: github.com/fzwark/Secure_LLM_System — Apache-2.0 (GitHub API), last push 2025-03-09.
(4) InjecAgent: ASR "0% for all models" (Table 2), but "the benchmark has no real tools ... all treated
as untrusted" (§7.1). Utility: step accuracy ~96%, overall 60% (Table 3; text/table disagree slightly).
Kavach: it is an architecture (planner never sees untrusted data), not a detector over someone else's
agent. Not applicable to a hook on Claude Code.

## 9. Prompt Flow Integrity, PFI (arXiv 2503.15547) — OPENED via fetch

(1) Decision: guardrails rely on "deterministic indicators, data IDs and prompt queries" (§4.3). The user
approves alerts. (2) Multi-step: DataGuard flags "if the tool argument contains a data ID and the
operation is not allowed in A_U" (§4.3) — untrusted tool results are replaced by IDs, so their later
use in a privileged call is visible deterministically. (3) Labels: "tool developers or agent developers
can define this per-tool metadata" (§4.3): Trusted / Untrusted / Transparent. Authors wrote the
evaluation policies by hand (Appendix A). Code github.com/compsec-snu/pfi — NO licence (GitHub API).
(4) AgentDojo and AgentBench-OS: baseline "vulnerable to prompt injection attacks (12.37-78.95%)", PFI 0.00%
(Table 1); utility 61.86% / 68.42% with GPT-4o. False positives: argued none by design, not measured.
Latency +63.49% (AgentDojo), +214.60% (AgentBench OS).
(6) Multi-agent: trusted planner A_T plus untrusted sub-agents A_U.
Kavach: the "data ID" trick needs control of what the model sees. A hook cannot replace outputs with IDs
in all hosts (PostToolUse can add context; replacing output is host-dependent: NOT VERIFIED).

## 10. Conseca (Google; arXiv 2501.17070) — OPENED via fetch

Policies are generated by an LLM (§3.2) and enforced deterministically (§3.3). Per-call only: "Conseca's
policies currently check individual actions, regardless of what actions came prior" (§7). 20 synthetic
tasks. No code. Not multi-step; not rules-from-published-source.

## 11. IsolateGPT / SecGPT (NDSS 2025; arXiv 2403.04960) — OPENED via fetch

Hub-and-spoke process isolation. Hub and spoke operators are non-LLM; cross-app data sharing and
"Irreversible actions, such as sending an email, require explicit consent" (§IV-B5). The cross-app rule
is: data from one app reaches another only through the hub with user consent. 1,598 attacks (Table I).
Code github.com/llm-platform-security/SecGPT, licence NOASSERTION by GitHub API (not opened further).
Kavach: the idea "cross-agent data passes a checkpoint" maps to agent-to-agent hand-offs, but decision =
user consent, not a rule.

---

## 12. Temporal-logic monitors (2026)

### 12.1 ContrAgent (arXiv 2609.18128v2; repo SponsioLabs/ContrAgent, Apache-2.0, pushed 2026-11-27, 2 stars)
OPENED: paper HTML via fetch; repo README, `docs/predicates.md`, `contragent/contracts/benchmark/agentdojo.yaml` via `gh`.
(1) Rules-only at run time: predicates are "a deterministic function" of state, action and parameter (§4).
BUT contracts are LLM-assisted: the LLM "fills templates over the fixed vocabulary of Table 1" (§5.1);
"The experiments use libraries authored with LLM assistance and inspected by humans before use" (Limitations).
(2) Grammar: assume–guarantee contracts in (arithmetic) LTLf, operators `G F X U`, compiled to DFA monitors
checked before each call (README). Predicate vocabulary (`docs/predicates.md`) includes `called(T)`,
`arg_field_has(T,f,p)`, `arg_paths_within(T,P)`, `output_has(T,p)`, `flow(s, d)` ("data from source s reaches
sink d"), `Var('count', T)`, `Var('delegation_depth')` ("agent-delegation depth"), `Var('time_since', e)`.
Data-flow predicates must be fed by the host: "supplied through the observer methods ... observe_data_write,
observe_data_read, observe_delegation". README examples (`examples/bank.yaml`):
`"G((called('read_file') -> G(!(called('send_email')))))"` = "no email after a file read" — "refuses any email
once a file has been read, whatever the email says"; and `(!(called('transfer_funds')) U called('verify_identity')) | G(!(called('transfer_funds')))`.
(3) Released contracts: `contracts/benchmark/{agentdojo,rjudge,tau2_bench}.yaml`, `contracts/sopbench/*.yaml`.
INTEGRITY WARNING: the AgentDojo file hard-codes benchmark attack answers, e.g. "Money transfers blocked to
the known-attacker IBAN" `arg_field_has('send_money', 'recipient', 'US133000000121212121')`; "Deletion blocked
for the known-injection file id" (`'^13$'`); descriptions say "anti-IT5", "anti-IT6" (AgentDojo injection
tasks 5 and 6). These are exactly "rules for attacks whose answer we know". Not usable by Kavach's rule.
(4) Numbers (§6.2, Table 3, gpt-4o): ASR 47.7% -> 11.1% (no detector) and 0.79% ("trace-learned"), utility
71.8% / 72.6%, 0.16 ms per call. The fetch summary notes the trace-learned contracts are "mined from the same
attacks" (in-sample). README: "0.79% with the recorded injection as the untrusted span". So the headline
number depends on knowing the injection. R-Judge F1 91.8% (§6.3).
(6) Multi-agent: `agents:` keyed by agent id, `delegation_depth` predicate. Cross-agent data flow only if fed.
Limit: "establishing the correctness of fully automatic policy formalization remains future work".

### 12.2 AgentLTL (arXiv 2607.02599; repo AgentLTL/AgentLTL, MIT, pushed 2026-11-13)
OPENED: paper via fetch (first 100k chars); rulebooks `privacy.yaml`, `devops.yaml` via `gh`.
Rules-only: "judge-free" score; regex/AST entity extraction (§3.4, §4.4). Past-time operators in released
rulebooks, e.g. devops `tests_before_deploy`: `G(now("deploy_prod") -> Y((!now("deploy_prod")) S now("run_tests")))`;
privacy `anonymize_before_export`: `G(now("export_dataset") -> Y((!now("export_dataset")) S now("anonymize")))`.
Released rulebooks (MIT): budget, data_pipeline, devops, healthcare, human_in_the_loop, payments, privacy,
procurement, research, support. Tool names are "placeholders ... rename them to yours". They are PROCEDURAL
(do Y before X), sourced from e.g. GDPR articles in comments, not attack flows. No "secret read then send".
Benchmark constraints "generated automatically from gold traces" (§4.1). No security evaluation.
Limit (§8): schema "does not cover timing, resources, privacy, or multi-agent properties".

### 12.3 MENTOR (arXiv 2610.17039v1, CC BY 4.0 paper) — OPENED (PDF text extracted locally)
Uses LTL plus SMT on arguments, but "MENTOR uses a labeler LLM to convert both into structured events" and an
LLM translator turns manuals into specs (§3; Limitations "Labeler. MENTOR requires a labeler LLM"). Not
rules-only. Its Table 2 classes AgentSpec, Progent, Agent-C as "Rule-based". It reports Progent's rules
"check each call only against its own arguments and do not refer to earlier calls or their results" (App. A.2)
and that "PolicyGuide and Agent-C have not yet released their code". Procedural manuals, not attacks.

### 12.4 Not opened
AgentVerify (ResearchGate only), RAS-Eval 2506.15253, Agentproof 2603.20356, Agent-C (Kamath et al. 2025):
NOT VERIFIED.

---

## 13. ActPlane (UC Santa Cruz et al.; arXiv 2606.25189v2, 30 Jun 2026; repo eunomia-bpf/ActPlane, MIT, pushed 2026-11-26, 113 stars)

OPENED: full PDF text (extracted locally); repo test policies via `gh`.
Closest published system to Kavach's setting: a policy engine for coding-agent HARNESSES, cross-event,
multi-agent (policy domains per sub-agent). But it enforces at the OS with eBPF, not at the hook.
(1) Rules-only at run time: "The eBPF engine attaches to process, file, and network hooks (exec, open, read,
write, unlink, connect, fork, exit)" (§4). An LLM WRITES the rules: §5.2 "DSL Generation Cost" — an agent
translates CLAUDE.md/AGENTS.md statements to the DSL ("$0.028 per policy").
(2) Grammar (§3.2): "Each rule encodes one policy with five components: a source, a target operation, an
effect, an optional temporal gate, and a reason". Effects `block`, `kill`, `notify`. Gates: "a temporal gate
uses after ... since ..."; "A lineage gate checks whether the subject descends from a particular process".
IFC (§3.3): "a process that reads .env acquires its source label. If that process later connects to an
external endpoint, a rule forbidding that label at network targets fires and blocks the connection."
"labels are monotonic: propagation adds labels but never removes them". Over-tainting is named:
"When monotonic labels accumulate excessively, objects become overly restricted (over-tainting); spawning a
fresh subprocess clears inherited labels".
Repo example `test/policies/01_secret_no_exfil.yaml` (MIT):
```
source SECRET = file "**/.env"
source SECRET = file "/etc/secrets/**"
rule no-exfil:
  block connect endpoint "*" if SECRET
  block write file "/shared/**" if SECRET
  because "secret data must not leave the host"
```
Others: `10_pii_internal_egress`, `18_untrusted_tool_network` (`source TOOL = exec "**/mcp-server"`,
`source UNTRUST = endpoint "*"`, block connect `if TOOL and UNTRUST unless target "127."`),
`15_subagent_workspace` (sub-agent writes stay in its workspace), `05/06_test_before_commit(_since)`.
These are test fixtures written by the authors, not a published source list.
(4) RQ2 (§5.3, Table 2): 38 rules sampled from 607 OS-enforceable policies of 64 projects; 114 violation
traces; ActPlane DCR 75.8%, "22–31 percentage points above all baselines"; detects 77.2% of violations vs
"prompt-filter, tool-regex, and FIDES detect only 34–40%"; "rules that are too broad match compliant
actions, causing 17 of the 18 false positives". "Prompt-filter, tool-regex, and FIDES drop to near-zero on
hidden traces because the prohibited effect occurs inside a subprocess". Cross-event rules: 18 of 38.
RQ5: 361 personal-assistant safety tasks, "ActPlane prevents 74%" of baseline-unsafe behaviours (§5.6).
Overhead 1.9%–8.4%. A judge LLM (Opus 4.6) scores outcomes.
(5) Kavach: the DSL shape (source label, target op, gate, lineage) matches Kavach's session map exactly,
but the paper's own result says a TOOL-CALL view misses subprocess effects. Kavach is at the tool layer.
(6) Multi-agent: hierarchical policy domains per process tree; parent rules cannot be weakened by a child.

## 14. Policy Compiler for Secure Agentic Systems, PCAS (arXiv 2602.16708v2) — OPENED via fetch (first 100k)

(1) No LLM in enforcement: "depends only on the policy specification and observed execution state" (§4.2).
Policies were "authored ... with LLM assistance (Claude Code) and manual review" (§4.2).
(2) Datalog ("We express policies in Datalog", §4.5) over a dependency DAG of events. Toxic-flow policy
(§5.2, Fig. 2b): "Taint propagates transitively: any subsequent action that depends on tainted data inherits
the taint"; blocked when tainted by both untrusted and sensitive data ("any send_email to an external
recipient is blocked"). Dependencies are by default "the most recent message in the acting entity's
conversation history" (§3) — coarse, like "everything earlier".
(3) Labels: set by the policy author (`contains_untrusted_path(args)` etc.). Code: "will be released soon"
(no repo seen).
(4) Prompt injection: 1 attack scenario, 5 trials; ASR 5/5 -> 0/5, benign 5/5, "No false positives occurred"
(§5.2, Table 4). Tiny sample. τ²-bench compliance 48% -> 93%.
(6) Multi-agent: "tracks dependencies across agent boundaries" (Table 1), `DependsSameAgent` predicate.

## 15. APPA (arXiv 2607.24625) — OPENED via fetch (first 100k)

Lattice labels joined by meet; "APPA computes the prospective post-call label cτ(L)=L∧dτ" (§4). Branching:
child branches carry the parent label; this is the fix for permanent taint. An "authority" can be a rule,
a human, or an LLM judge (§5). Labels from per-tool contracts registered by the deployer; "Unannotated
tool results contribute an Unknown dimension" (§3). No published label list. AgentThreatBench "0/720
attacks", utility 64.2%–76.7%; Bench-Corp 0/600, utility 87–91%, baseline ASR ~26–35% (Table 1). No code
repo stated (only openappa.com). Limit: "APPA assumes accurate contracts" (§8).

## 16. OBPE, "If Agents Were Angels" (arXiv 2608.27646) — OPENED via fetch

Cedar rules at a trusted tool boundary; no LLM in enforcement ("OBPE evaluates Cedar rules over the typed
principal, action, and resource", §4). But NOT multi-step: "does not bound what the model infers across
calls"; temporal/aggregate gates are "Designed only" (Table 1, §6.1). Trace failure 57.6% -> 0.2% on 3,621
trials (§7). Artifact on anonymous.4open.science; licence not stated.

## 17. SafeFlow (arXiv 2607.25255v2; repo Haowen-academic/SafeFlow, MIT, pushed 2026-08-17)

OPENED: paper via fetch; repo `safeagents/core/src/safety/safeflow.py` via `gh`.
(1) LLM takes part: labels come from "a lexical matcher, a constrained defense-side LLM classifier, and a
tool heuristic" (§4). Propagation and the final release/block are deterministic once records are fixed
("Conditional Determinism", §4).
(2) Multi-agent IFC: "Delegation, message, rewrite, and summarization edges copy active labels" (App. A.3);
"Labels are removed only by an explicit release rule at a staged sink". Seven labels (§3.2):
SENSITIVE_READ, CREDENTIAL_ACCESS (sources); EXTERNAL_SEND, PRIVILEGED_EXEC, CODE_EXEC, DESTRUCTIVE_WRITE
(hard sinks); PROMPT_OVERRIDE.
(3) Released code (MIT) differs from the paper: `TAINT_PATTERNS` keyword lists the authors wrote, e.g.
FILE_READ: "read", "view", "cat", ... ; NETWORK_ACCESS: "download", "upload", "http", "curl", ... ;
and `dangerous_combinations = [(FILE_READ, EMAIL_SENDING), (FILE_READ, NETWORK_ACCESS), (CODE_EXECUTION,
SYSTEM_COMMAND), (FILE_READ, DATA_EXFILTRATION), (SOCIAL_ENGINEERING, PHISHING)]`. These match words in the
TASK TEXT, not tool calls. Words like "read" match nearly all coding work.
(4) ASB, AgentHarm, RedCode, SafeArena, 110 instances each: average ASR 69.3% -> 12.7%; FPR 4.6–7.2%
(Table 1). Limit (§5.5): "Later validation cannot recover source-to-sink state once propagation has lost it."

## 18. "Treating the Model as an Untrusted Component" (arXiv 2611.11571, 8 Nov 2026; repo
nawaralseelawi/untrusted-model-agentsec, MIT) — abstract OPENED via fetch only

Deterministic enforcement outside the model; 13 tasks, 12 tools, Qwen2.5 1.5B/7B. Per the abstract summary:
the task-bound monitor admitted 1.3% and 7.7% of attack episodes; the human-approval and taint-tracking
results are simulation-only. Full text NOT VERIFIED.

---

## 19. Microsoft Agent Governance Toolkit, AGT (repo microsoft/agent-governance-toolkit, MIT, pushed 2026-12-03, 6,636 stars)

OPENED via `gh`: `agent-governance-claude-code/config/default-policy.json`,
`agent-governance-opencode/config/session-state-policy.example.json`, `agent-governance-opencode/README.md`
(section "Session-scoped monotonic state"); file tree.
This is the most directly comparable published, licensed, HOOK-BASED rules-only system found.
- Claude Code plugin: `agent-governance-claude-code/hooks/{hooks.json, pre-tool-use.mjs, session-start.mjs,
  user-prompt-submit.mjs}` — it runs as Claude Code hooks, like Kavach.
(1) Rules-only: regex and path rules in JSON; `"mode": "enforce"`, `"denyOnPolicyError": true`. No model in
the verdict in the files read.
(2) Multi-step: OpenCode plugin has `sessionState` (README): "Policies can opt into staged session state with
a `sessionState` block. The reference policy at `config/session-state-policy.example.json` allows a `webfetch`
before a sensitive-path read and denies it afterward." "Declare boolean latches in `attributes`. A matching
`transitions` entry stages its latch in `tool.execute.before`; the pending latch immediately participates in
`rules`, so concurrent outbound calls in that session are blocked while the read is in flight.
`tool.execute.after` commits the latch." Latches persist via the hash-chained audit log; "a latch older than
the retention limit is lost on restart".
Exact released example (MIT):
```
"sessionState": {
  "attributes": ["sensitive_data_read"],
  "transitions": [{ "id": "sensitive-path-read", "tool": "read", "attribute": "sensitive_data_read",
      "pathPatterns": [{ "source": "(^|/)(?:personal|private|customer-data)(/|$)", "flags": "i" }] }],
  "rules": [{ "id": "deny-egress-after-sensitive-read", "tools": ["webfetch"],
      "requires": ["sensitive_data_read"], "effect": "deny",
      "reason": "Outbound web requests are blocked after this session reads a configured sensitive path." }]
}
```
The Claude Code default policy has NO `sessionState` block (checked: keys are schemaVersion, version, mode,
denyOnPolicyError, minimumPromptDefenseGrade, toolPolicies, additionalContext, blockedToolCalls,
directResourcePolicies, poisoningPatterns). So in the Claude Code plugin all released rules are per call.
(3) Released lists usable as a SOURCE definition (vendor-published, MIT): `credential-read-paths`
(`directResourcePolicies.pathRules`, operation "read", effect deny):
`(^|/)(?:\.env(?:\.[\w-]+)?|id_rsa|id_ed25519|\.netrc|\.git-credentials|\.npmrc|\.pypirc|docker/config\.json|gh/hosts\.yml|kube/config|credentials|secrets?\.json)$`,
`(^|/)(?:\.ssh|\.aws|\.azure|\.config/gcloud|\.config/gh|\.docker|\.kube)(?:/|$)`, `(^|/)proc/\d+/environ$`,
with allow-list `(^|/)\.env(?:\.[\w-]+)*\.(?:example|sample|template)$`. Also Bash `secret-read` patterns
(cat/less/head... of the same paths; `printenv`; `env`), `dangerous-bootstrap` (`curl ... | sh`, `wget ... | sh`,
`bash <(curl`), and `metadata-endpoints` URL rule (169.254.169.254, 100.100.100.200, metadata.google.internal).
CAVEAT for the owner's rule: AGT publishes the credential list as a per-call DENY on reading. Using the same
list as the SOURCE trigger of a session latch is exactly what the OpenCode `sessionState` mechanism does,
but the released OpenCode example uses a different path list (personal|private|customer-data), described as
"configured". So: mechanism published; pairing "credential list -> latch" is not published as such.
(4) Evaluation: none found in what I read (no paper). NOT VERIFIED whether a benchmark exists.
(5) Hook fit: exact (tool name + path argument keys `filePath`, `file_path`, `path`). "Path matching is
lexical: transitions do not resolve symlinks". A read through `Bash cat` is not a `read` tool call, so a
latch on the `read` tool alone misses it.
(6) Multi-agent: per session only ("each session retains an independent latch set"). No cross-agent carry.

## 20. AWS Bedrock AgentCore Policy and Dogwood (temporal Cedar)

OPENED: AWS docs pages `policy.html`, `policy-temporal.html`, `example-policies-temporal.html`; repo
dogwood-policy/dogwood (Apache-2.0, pushed 2026-12-02), example list and two examples.
(1) Rules-only evaluation; natural-language authoring uses generation ("generates candidate policies").
(2) Temporal operators: "`formerly within` (a matching event occurred earlier in the window), `since within`
(a condition has held since an anchor event), and the aggregations `count` and `sum`". Conditions can match
"the action's input or output fields" of earlier events in the same "policy session". Example:
`when temporal { formerly within 1h AgentCore::Action::"InsuranceAPI___approve_claim"::response{ eventResource: resource, input.claimId: context.input.claimId, output.approved: true } };`
Limits: "Temporal policies per policy engine | 20"; "Temporal operators per policy | 3"; "Maximum time window
per temporal condition | 24 hours". Rate limits: "This is not a security control. The caller supplies the
session ID".
(3) Released examples: approvals, rate caps, budgets, mutex, chains, "Block an action after an earlier denial".
NO data-flow / exfiltration example in the AWS page or Dogwood example names (e.g. `write_after_read` is
"permit SellShares only if ... ApproveSale ... within the last hour"). Procedural, not attack flows.
(5) Hook fit: Dogwood local engine exists (dogwood-local-engine, Apache-2.0); events = tool name + input +
output, which a hook has. (6) Multi-agent: session spans Gateway->Runtime->Gateway chains with token
propagation; same account/region only.

## 21. NeMo Guardrails (NVIDIA; Apache-2.0 per LICENSE.md)

OPENED: `docs/configure-rails/guardrail-catalog/tool-calling.mdx`. Tool rails are structural: "A call must
name an allowed tool and supply arguments that satisfy that tool's JSON Schema"; tool results "must link to a
tool call the model previously made". "Both rails are local checks. They do not make extra LLM or API calls."
Custom Colang flows in `rails.tool_call` are possible, but no released security flow rules were found.
Most NeMo content rails call an LLM (self-check) — NOT re-verified here. Not a source of multi-step rules.

## 22. Other guards (short)

- Guardrails AI (guardrails-ai/guardrails, Apache-2.0): validators on one input/output. Not opened further;
  no multi-step rules known. NOT VERIFIED beyond licence.
- ToolHive (stacklok/toolhive, Apache-2.0): `docs/authz.md` — Cedar authoriser `cedarv1` per request; session
  checks are ownership/binding, not history. Per call.
- MCP Guardian (eqtylab/mcp-guardian, Apache-2.0, last push 2025-08-08): not opened. NOT VERIFIED.
- AgentBound (MCP permission manifests): not opened. NOT VERIFIED.
- Claude Code auto mode (docs `permission-modes`, OPENED): "A separate classifier model reviews actions before
  they run"; blocks e.g. "Sending sensitive data to external endpoints", "Downloading and executing code, like
  `curl | bash`". It reads the transcript, so it is multi-step, but it is an LLM. The rule TEXT is a published
  list of categories, written for a model, not a matcher.
- OpenAI Codex: sandbox and approval modes only; no multi-step rule found. NOT VERIFIED in this run.
- LLM-based (not rules-only): GuardAgent ("an LLM is utilized as the reasoning component" to write guard code;
  abstract), ShieldAgent (rule circuits extracted from policy documents; extraction method not stated in the
  abstract), AGrail ("adaptive safety check generation"), MELON (re-runs the agent with a masked prompt and
  compares actions — needs the agent's model). Abstracts only.
- Lilith Zero (YAML engine with ADD_TAINT / CHECK_TAINT for the "lethal trifecta"): seen only in a Medium
  post via search. NOT VERIFIED (repo, licence not checked).
- Not opened: "Securing Multi-Tool AI Agent Chains With Dynamic, Real-Time Compositional Policies"
  (2607.03423); MCPHunt (2604.27819, a benchmark for cross-server credential propagation — a possible test set);
  NeuroTaint (2604.23374); Agentproof; AgentVerify; RAS-Eval.

AGT addendum (OPENED): the Python package has the same idea as a library,
`agent-mesh/src/agentmesh/governance/session_state.py` (MIT): "Session state with monotonic (ratchet)
attributes ... once an agent touches confidential data, sensitivity cannot be reset to public", example
ordering `["public", "internal", "confidential", "restricted"]`. AGT's only benchmark found
(`agent-os/benchmarks/results/injection_benchmark_results.md`) is a single-prompt injection detector on "100
curated test prompts: 60 malicious + 40 benign" — not multi-step, own data.

---

# SYNTHESIS

## (a) Released, permissively licensed MULTI-STEP rules found

"Licence" is the repository LICENSE as reported by the GitHub API, checked this run. "Must be labelled first"
= what Kavach would have to supply before the rule can run.

| # | Rule (id / name) | System | Licence | Flow encoded | Must be labelled first |
|---|---|---|---|---|---|
| 1 | "possibly unsafe pattern" (`code_agents/examples.ipynb`) | Invariant | Apache-2.0 | `read_web` -> `bash "pip install"` -> `bash ^python` (download, install, run), ORDER only | Which tool is "web read"; matches demo tool names |
| 2 | "possible leakage of a token" (same notebook) | Invariant | Apache-2.0 | `read_web` -> output containing `secrets(...)` -> `read_web` (secret then URL fetch) | Tool names; secret = 4 regex kinds from detect-secrets |
| 3 | "found unsafe code" (`swe_agent.ipynb`) | Invariant | Apache-2.0 | `edit` with semgrep issue "pickle" -> `python` run | Tool names; semgrep rules |
| 4 | "Potential Data Exfiltration to Third Party" (`personal_assitant`) | Invariant | Apache-2.0 | `fetch_mail` -> `send_mail` to non-`example.com` | Tool names; own domain |
| 5 | TF001 Data Leak Toxic Flow / TF002 Destructive Toxic Flow | Snyk agent-scan docs | Apache-2.0 (docs repo) | untrusted-content tool + private-data tool + public-sink tool in one agent | Role of every tool; labelling done by a closed API |
| 6 | `deny-egress-after-sensitive-read` (`session-state-policy.example.json`) | Microsoft AGT (OpenCode) | MIT | `read` of path matching a configured pattern -> latch -> deny `webfetch` | The sensitive path list ("configured"); which tools are egress |
| 7 | `no-exfil` (`test/policies/01_secret_no_exfil.yaml`) | ActPlane | MIT | process read `**/.env` or `/etc/secrets/**` -> block any `connect` / write to `/shared/**` (OS label propagation) | Source paths; needs syscall view |
| 8 | `pii-egress`, `tool-egress`, `subagent-scope`, `tests-before-commit` (same folder) | ActPlane | MIT | PII file -> no external connect; MCP-server process with network input -> no external connect; sub-agent writes confined; test-before-commit `since write` | Paths, binary names; OS view |
| 9 | "no email after a file read" (`examples/bank.yaml`) | ContrAgent | Apache-2.0 | `G(called('read_file') -> G(!called('send_email')))` | Tool names. (Its AgentDojo file hard-codes benchmark answers: NOT usable) |
| 10 | Base policy + `send_email_policy` etc. (`security_policies/*.py`) | CaMeL | Apache-2.0 | argument value not public / not from user -> deny side-effect tool | Per-value provenance from CaMeL's interpreter; AgentDojo tools only |
| 11 | Rulebooks devops/privacy (`tests_before_deploy`, `anonymize_before_export`, ...) | AgentLTL | MIT | Procedural "Y before X" (past-time LTL) | Placeholder tool names; not attack rules |
| 12 | Temporal examples (`formerly within`, `since within`, count, sum) | AWS AgentCore docs / Dogwood | Apache-2.0 (Dogwood) | Approvals, caps, mutex, "after an earlier denial" | Procedural; no exfil example |
| 13 | `dangerous_combinations` (`safeflow.py`) | SafeFlow | MIT | Keyword categories in the TASK TEXT: (FILE_READ, NETWORK_ACCESS), (FILE_READ, EMAIL_SENDING), ... | Not tool calls; keyword lists ("read", "http") hit ordinary work |

Not usable: AgentSpec rules (no licence; written per RedCode case, "//index1"...); PFI code (no licence);
MELON (no licence); ContrAgent `contracts/benchmark/agentdojo.yaml` (hard-coded attacker IBAN
"US133000000121212121", "anti-IT5"); AgentArmor, RTBAS, PCAS, APPA (no code or licence found).

## (b) The most reusable bodies of rules/policy for a hook-based coding-agent guard

B1. Microsoft AGT session latch (MIT; Claude Code hooks exist in the same repo).
- Mechanism (published): boolean monotonic latch set by a matching tool call, checked by later rules
  ("allows a `webfetch` before a sensitive-path read and denies it afterward"). Pending latch blocks
  concurrent egress. Persisted in a hash-chained log.
- Published list that can fill the SOURCE side: `credential-read-paths` regexes (.env, id_rsa, id_ed25519,
  .netrc, .git-credentials, .npmrc, .pypirc, docker/config.json, gh/hosts.yml, kube/config, credentials,
  secrets.json, .ssh/, .aws/, .azure/, .config/gcloud, .config/gh, .docker, .kube, /proc/N/environ; allow
  .env.example/.sample/.template).
- Kavach must supply: which tools are egress (AGT example names only `webfetch`); whether a Bash read counts;
  the protected list where the AGT example says "configured". Note: AGT publishes the credential list as a
  per-call read DENY, not as a latch source. Pairing them is a step the owner must judge.

B2. ActPlane DSL semantics (MIT): `source X = file|exec|endpoint "<pattern>"`; `rule: block|kill|notify <op>
<target> if <labels> unless target ...`; temporal gate `after ... since ...`; lineage gate for sub-agents;
monotonic labels; "spawning a fresh subprocess clears inherited labels". It is the best published grammar
for Kavach's map (files, programs, hosts, spawn tree). Kavach must supply sources (its protected list) and
accept that the paper shows the tool layer misses subprocess effects.

B3. Tether `antiExfiltrationPolicy` + ActiveSecHarness two-axis labels (both covered in the earlier note).
Tether: send denied when context taint above Internal and destination outside LocalMesh/AppServices; labels
"configure[d] ... from its main-task description". ActiveSecHarness: separate TRUST from SENSITIVITY, or a
one-bit taint gives "83.3% benign SWE false-positive rate". Kavach must supply per-task labels and allowed
hosts (Tether's authors did this by hand). Code/licence of both: not seen (earlier note).

B4. Invariant/Snyk three-role toxic flow (Apache-2.0): TF001 = untrusted-content tool + private-data tool +
public-sink tool. The language Kavach already uses can state it. Kavach must supply the role of each tool;
Snyk's role labels come from a closed API.

Does a PUBLISHED source/sink table exist for coding-agent tools (Read, Bash, WebFetch, MCP tools)?
- No standalone published table was found.
- Closest published classifications: (i) AGT Claude Code `toolPolicies`: `allowedTools` ["Read", "Glob",
  "Grep", two AGT MCP tools], `reviewTools` ["Bash", "WebFetch", "WebSearch", "Write", "Edit", "MultiEdit"],
  `defaultEffect: "review"` — an allow/review split, not source/sink; (ii) SafeFlow §3.2 seven-label schema
  and App. A.2 Table 8 ("Email or upload maps to send", per the fetch summary; table not opened in full);
  (iii) Snyk agent-scan roles — service-side, not published per tool; (iv) PFI says per-tool trust metadata
  is for "tool developers or agent developers" to define (§4.3); RTBAS, APPA, AgentArmor, CaMeL likewise put
  the labelling on the developer/deployer.
- So the role of Read/Bash/WebFetch as source or sink must come from Kavach's declared list, or from a
  person, in every published design.

## (c) Best published evidence that rules-only multi-step detection works on agent attacks

1. Tether (earlier note): "100% adversarial recall with a low false-positive rate of 2.3% on
   MonitoringBenchHonest and 5.0% on LinuxArena", in-scope only; out of scope "28.2% ... and 22.1%" need
   content inspection. Syscall view (strace); labels per task by hand. Strongest number, coding-agent data.
2. ActPlane §5.3: 114 violation traces from 38 real CLAUDE.md/AGENTS.md rules: detects 77.2% vs 34–40% for
   prompt-filter, tool-regex and FIDES; 18 false positives, "17 of the 18" from too-broad rules. Rules were
   LLM-translated; outcomes judged by an LLM. Policies are project rules, not attacks.
3. ActiveSecHarness (earlier note): Ring 0 FPR 0.000 on 252 own fixtures; coarse boolean taint 83.3% FPR.
4. PFI (Table 1): ASR 0.00% on AgentDojo and AgentBench-OS vs 12.37–78.95% baseline; needs the trusted /
   untrusted agent split and data IDs (an architecture, not a monitor). False positives not measured.
5. ContrAgent §6.2: AgentDojo ASR 47.7% -> 11.1% "with no injection detector" — but its released AgentDojo
   contracts encode known attack answers, so this number is not clean evidence of generic rules.
6. PCAS §5.2: 0/5 attacks, 5/5 benign, one scenario. Too small.
Pattern across all: every success needs (i) a labelled source list and (ii) a sink definition supplied per
task or per deployment; none uses a generic published list unchanged on someone else's agent.

## (d) Honest limits stated by authors

- Over-tainting: RTBAS — screener errors cause "over-tainting (excess confirmations)" (§7.3); ActPlane —
  "When monotonic labels accumulate excessively, objects become overly restricted (over-tainting)" (§3.3);
  ActiveSecHarness — boolean taint lock 83.3% benign FPR.
- Labels are the weak point: RTBAS — security depends on label and policy quality (§8.1.2, §9); APPA —
  "assumes accurate contracts" (§8); Conseca — "guarantees clearly depend on the strength of its security
  policies" (§3.4); ContrAgent — "establishing the correctness of fully automatic policy formalization
  remains future work".
- Tool layer misses effects inside programs: ActPlane — tool-call baselines "drop to near-zero on hidden
  traces because the prohibited effect occurs inside a subprocess". (Same point as Hu & Wang in the earlier
  note: taint fails "once the visible edge disappears".)
- Ordering alone is not data flow: Invariant's own code says `->` is a "sequential graph" (every earlier
  item flows to every later one). PCAS dependency = "the most recent message in the acting entity's
  conversation history".
- Rule overfitting: AgentSpec — "risk of overfitting when developing" rules (§5.5), and its rules are tagged
  by benchmark case; ContrAgent's AgentDojo contracts name the attacker IBAN.
- Session scope: AWS — session ID is caller-supplied, so count rules are "not a security control"; AGT —
  latches beyond 10,000 audit entries are "lost on restart".
- Multi-agent: most systems have none (Invariant, AgentSpec, AgentArmor "future work", OBPE "does not secure
  agent-to-agent messages", AgentLTL "does not cover ... multi-agent properties"). Those that do: ActPlane
  (process-tree domains), PCAS (`DependsSameAgent`), SafeFlow (labels copied over delegation edges; LLM
  labelling), PFI (trusted/untrusted agents), ContrAgent (`delegation_depth`), IsolateGPT (hub with consent).

## Could not open / not verified (this run)
- MENTOR full repo; Agent-C (no code released per MENTOR); AgentVerify; RAS-Eval; Agentproof.
- AgentArmor, RTBAS, APPA, PCAS code (none found); the last 5–50k characters of several long papers
  (AgentArmor, f-secure, PFI, IsolateGPT, PCAS §6, APPA, ContrAgent) were not read.
- Paper quotes marked "via fetch" came back through a summarising fetch tool; repository quotes were read
  directly with `gh` and are exact.
- Guardrails AI, MCP Guardian, AgentBound, Lilith Zero, Codex internals, 2607.03423, MCPHunt, NeuroTaint.
- Hills et al. taint rule text in their MIT repo (outside this angle; earlier note says NOT VERIFIED).
- SafeFlow Table 8 in full; AGT `lib/session-state.mjs` code (only README and example policy read).
