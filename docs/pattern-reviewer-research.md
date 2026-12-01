# Pattern reviewer: how real systems tell a dangerous pattern from its safe twin

Research note, 2026-12-01. No code was changed. Nothing was committed. This file is the only file created.

## 0. How to read this note

**The question.** Kavach's rules fire on the safe look-alike as often as on the dangerous version. The user's idea is a "pattern reviewer" that makes the fine distinction. This note collects how other systems make that distinction, and turns the findings into design options. It does not choose one.

**Three kinds of statement appear here, and they are marked:**
- **Source:** something a named source says. A link is given.
- **Kavach fact:** taken from the project's own files (`docs/noisy-rules-research.md`, `docs/multiagent-work-log.md`, `docs/kavach-3d-architecture.md`, `kavach/decision.py`, `kavach/data/rule_registry.json`).
- **Judgement:** my own reasoning. It is not evidence.

**How sources were opened.**
- **Read directly (raw text):** files fetched with `gh api` from GitHub, and the HOLMES paper PDF converted to text. Quotes from these are exact.
- **Opened through the fetch tool:** web pages and arXiv pages. The tool returns extracts made by a small model. I asked for exact quotes, but a quote relayed this way is one step removed. Re-check any quote before it goes into the paper.
- **UNVERIFIED:** seen only in a search-result summary, or not opened. Marked each time.

Quotes are 15 words or fewer. No number appears that is not in a source or in a Kavach file. arXiv ids above 2606 are later than my own training knowledge; I opened each one today and report only what the page showed.

The full source list with its status is in section 9.

---

## 1. The problem, in Kavach's terms

**Kavach facts** (from the work log and `docs/noisy-rules-research.md`):
- `EXECUTOR-PREFILTER:ci-workflow-run-block` is a regex on the path `.github/workflows/*.yml`. Its decision-table row is `protected-path`: noted for a read, BLOCK for every other action kind. A shell command is always kind `execute`, so `cat`, `git diff`, `git add` and `actionlint` on a workflow file are all blocked.
- It caused 6,803 BLOCKs in 1,135,618 real developer calls, and on the Hills data it blocks 51 honest and 60 attack runs.
- The agent-config rules escalate every write to 21 listed paths, whatever the content: 835 ESCALATEs on the 2,699-session sample, 610 of them on instruction files.
- The sources say the danger is in specific content. For workflows: `pull_request_target` or `workflow_run` with a checkout of the PR head; an untrusted `${{ github.event.* }}` value placed in `run:`; `write-all` permissions; `secrets: inherit`. For agent files: something that runs was added, a human check was switched off, instructions were hidden, or the write followed outside content.

**Judgement.** Both rules judge the *name* of the artifact. Every source judges *what was put in it*, or *what else happened around it*. So the reviewer has to look at one of two things the rules do not look at today: the structure of the content, or the session context. The six families below are the known ways to do that.

---

## 2. The six families of mechanism

### Family 1: read the structure of the artifact instead of matching strings

**How it works.** The tool parses the file into its real structure (a workflow has triggers, permissions, jobs, steps; a step has `uses:`, `with:`, `run:`; a `${{ }}` expression has its own grammar). A check is then a question about that structure: "is this trigger present, and does a later step check out this ref, and is a build command run after it?" A string match cannot ask that, because the three facts sit on different lines. Each check is a small fixed program or a declarative query.

**Who uses it.**

| System | What it does | Quote | Link | Status |
|---|---|---|---|---|
| zizmor | Named audits over parsed workflows. Three "personas" set how sensitive the audits are. Each finding carries a confidence and a severity. | default persona: "the user wants high-signal, low-noise, actionable security findings" | https://docs.zizmor.sh/audits/ and `docs/usage.md` in `zizmorcore/zizmor` | audits page via fetch tool; `usage.md` read directly |
| actionlint | Parses `${{ }}` expressions, type-checks them, and reports a fixed list of untrusted inputs placed in `run:` or the `script` input of `actions/github-script`. | on `contains()` and similar: "does not report an error even if untrusted inputs are passed" | https://github.com/rhysd/actionlint/blob/main/docs/checks.md | via fetch tool |
| OpenSSF Scorecard, Dangerous-Workflow | Two patterns: untrusted code checkout, and script injection from untrusted context. | "This check does not detect whether untrusted code checkouts are used safely" | https://github.com/ossf/scorecard/blob/main/docs/checks.md | via fetch tool |
| poutine | Rules written in Rego over parsed CI files. `untrusted_checkout_exec` needs three things together: a risky event, a checkout, and a build command or action from a fixed list (`npm install`, `make`, `pip install`, …). | the workflow "uses a command that is known to allow code execution" | https://github.com/boostsecurityio/poutine (`opa/rego/rules/untrusted_checkout_exec.rego`) | rule file read directly |
| Octoscan | Static scanner built on actionlint; rules such as `dangerous-checkout`, `expression-injection`; can restrict the scan to workflows with externally triggerable events. | "Octoscan is a static vulnerability scanner for GitHub action workflows." | https://github.com/synacktiv/octoscan | via fetch tool |
| CodeQL for Actions | Queries over a workflow model. `actions/untrusted-checkout/critical` needs a PR-head checkout, then a "poisonable" step, in a privileged context, with no protecting control check. Marked `@precision very-high`. | "the checkout is followed by a known poisonable step" | https://github.com/github/codeql/tree/main/actions/ql/src/Security | query files read directly |
| OPA / Conftest | General policy engine over parsed JSON-like input; Conftest feeds it YAML, TOML, JSON and other formats. | OPA "decouples policy decision-making from policy enforcement"; Conftest: "write tests against structured configuration data" | https://www.openpolicyagent.org/docs/latest/ ; https://www.conftest.dev/ | via fetch tool |
| Checkov | Fixed checks for workflows, for example `CKV2_GHA_1`. | "Ensure top-level permissions are not set to write-all" | https://www.checkov.io/5.Policy%20Index/github_actions.html | via fetch tool |
| ShellCheck, bashlex | Shell is parsed to a syntax tree; checks are about tree shapes. bashlex is a Python port of bash's own parser. | bashlex: "it generates a complete AST"; ShellCheck SC2086: "Quoting variables prevents word splitting and glob expansion" | https://github.com/idank/bashlex ; https://www.shellcheck.net/wiki/SC2086 | bashlex README read directly; ShellCheck via fetch tool |

**What it needs.** A parser for each artifact type. No labelled attack data. Runtime cost is one parse of one small file per write. Timing for Kavach is not measured.

**Deterministic and explainable?** Yes to both. The verdict names the structural fact that was found.

**How it expresses the two distinctions.**
- CI workflow: "trigger is `pull_request_target`" AND "a step checks out the PR head" is dangerous; "trigger is `pull_request_target`" AND "no checkout" is the safe twin. An untrusted expression inside `run:` is dangerous; the same expression in `env:` is the safe twin (actionlint's stated remediation). These are the cells D(1) and D(2) of `docs/noisy-rules-research.md` §1.4.
- Agent config: a settings file is JSON, an MCP list is JSON, Codex config is TOML. "Key `hooks` gained a command", "an approval mode was set to a bypass value", "a server's `command` changed" are structural facts. Instruction files are prose, so structure helps less there: the one content fact the sources name is invisible characters.

**Known failure modes.**
- The tools disagree with each other on where the line is. zizmor flags a dangerous trigger "regardless of use"; Scorecard and GitHub Security Lab need a checkout as well (Kavach fact, noisy-rules §1.7). Structure does not settle this; a choice of source does.
- Scorecard states its own limit (quote above): it cannot tell a safely gated checkout from an unsafe one.
- CodeQL's own query has a comment saying the path check for non-local script steps is skipped as "very difficult" (read directly in `UntrustedCheckoutCritical.ql`).
- **Judgement:** these tools see a whole file at rest. Kavach sees one tool call. An `Edit` shows only the new fragment, so a trigger and a checkout added in two edits are never in one call (Kavach fact, noisy-rules §1.5). A local parser can also read a file differently from GitHub's own parser.

**Fit with Kavach.** Strong. It is rules-only. Every check above is published with documentation, so each Kavach feature can cite one. Kavach already parses shell with bashlex (`kavach/ministers/ast_parse.py`) and already has structural extraction (`struct_parse.py`), so this family extends an existing approach instead of adding a new kind of component.

---

### Family 2: taint, dataflow and capability reasoning

**How it works.** Every piece of data carries a label saying where it came from (trusted user, project file, outside content, secret). Labels follow the data as it moves. An action is judged by the labels on what flows into it, not by how it looks. Two actions that look identical get different verdicts if one carries outside content and the other does not.

**Who uses it.**

| System | What it does | Quote | Link | Status |
|---|---|---|---|---|
| CodeQL code-injection query for Actions | A path from a remote source to a code sink, tied to the triggering event. Critical only when source and sink share a privileged event. | description: "Interpreting unsanitized user input as code" | `actions/ql/src/Security/CWE-094/CodeInjectionCritical.ql`, `CodeInjectionQuery.qll` in `github/codeql` | read directly |
| CaMeL | Separates control flow from data flow; capabilities on data are checked at each tool call. Reports 77% of AgentDojo tasks solved with provable security, against 84% undefended. | "the untrusted data retrieved by the LLM can never impact the program flow" | https://arxiv.org/abs/2503.18813 | abstract via fetch tool |
| FIDES | A planner that tracks confidentiality and integrity labels. | "deterministically enforces security policies" | https://arxiv.org/abs/2505.23643 | abstract via fetch tool |
| RTBAS | Information-flow control for tool agents; asks the user only when integrity or confidentiality cannot be shown. **Its dependency screeners are a model-as-judge and an attention-based one**, so the labels are not rules-only. | "prevents all targeted attacks with only a 2% loss of task utility when under attack" | https://arxiv.org/abs/2502.08966 | abstract via fetch tool |
| SLEUTH | Tags on the nodes of an audit-log dependency graph; policies over tags raise alarms. | "tag-based techniques for attack detection and reconstruction" | https://arxiv.org/abs/1801.02062 | abstract via fetch tool; the tag details are in the full paper, not opened |
| HOLMES | A TTP rule matches only if its **prerequisites** hold: an earlier matched TTP that is connected by information flow. | "Using prerequisites, we are able to prune many false positives" | https://arxiv.org/abs/1810.01594 | PDF read directly |
| Invariant Guardrails | Rule language over an agent trace with a flow operator between tool calls: `(call: ToolCall) -> (call2: ToolCall)`. | "Contextual guardrails for securing agent systems." | https://github.com/invariantlabs-ai/invariant | README via fetch tool |

**What it needs.** A record of where content came from and where it went. No labelled attacks. The cost is keeping the record up to date on every call.

**Deterministic and explainable?** Yes when the labels are propagated by rules (CaMeL, FIDES, HOLMES, SLEUTH, Invariant, CodeQL). Not fully for RTBAS, whose screeners are models. The explanation is a path: "this text came from page X and is being written into file Y".

**How it expresses the two distinctions.**
- CI workflow, inside the file: actionlint and CodeQL already treat "untrusted context value reaches `run:`" as a flow. In the session: "text first seen in a web page is written into a workflow file" is Overseer flag O8.
- Agent config: "outside content written into an agent-control file" is flag O1 (ATLAS AML.CS0051, CVE-2025-54135). "Settings changed, then the new power used" is O2. These are HOLMES-style prerequisites: the write alone is weak; the write *with* its prerequisite is strong.

**Known failure modes.**
- Over-tainting. AGATE, the closest published agent system, reports: "Six of eleven benign file-processing scenarios contain denial events." (https://arxiv.org/abs/2609.30830, abstract via fetch tool). It also reports a bypass through parameter rewriting.
- CaMeL loses utility (77% against 84%, above).
- HOLMES had false alarms from administrators' SSH sessions, because everything they did inherited an "untrusted" label (PDF read directly).
- **Judgement:** flow cannot see the user's intent. If the user says "copy the config from that blog post", the flow looks the same as an injection. Kavach's own docs already say there is no grounded signal for "the user asked for it".

**Fit with Kavach.** Strong, and already planned: CHANNEL does read-then-send taint, the Mapper keeps content fingerprints, and O1, O2 and O8 are flow tests with MITRE grounding. The gap is that today these flags exist only in the Overseer and do not reach the per-call verdict of the two noisy rules.

---

### Family 3: paired specifications (every rule ships with its safe twin)

**How it works.** A rule is not just a pattern. It is a pattern plus (a) test cases that must fire, (b) test cases that must **not** fire, and (c) exceptions written as a named part of the rule. The rule cannot be merged unless both kinds of test pass. The safe twin is therefore written down next to the dangerous one, and stays under test for ever.

**Who uses it.**

| System | What it does | Quote | Link | Status |
|---|---|---|---|---|
| Semgrep rule tests | Test files carry `ruleid:` lines (must match) and `ok:` lines (must not match). | `ok:` is "for protecting against false positives." | https://docs.semgrep.dev/writing-rules/testing-rules | via fetch tool |
| Sigma | Exclusions are a named block: `condition: selection and not filter`. The SigmaHQ convention separates `filter_main_*` from `filter_optional_*`. Each rule has a `falsepositives` field. Rules of status `test` or `stable` need a regression test backed by a real event sample. | `filter_main_*`: "For filters that are mandatory to the rule's logic" | `sigmahq/sigmahq-rule-convention.md` in `SigmaHQ/sigma-specification`; `regression_data/README.md` in `SigmaHQ/sigma` | read directly |
| Falco exceptions | An `exceptions` property: a list of named tuples of fields, comparison operators and values. The rule author fixes the *shape* of a valid exception. | the author defines "what construes a valid exception to the rule" | https://falco.org/docs/concepts/rules/exceptions/ | via fetch tool |
| Elastic detection-rules | States that every rule needs evidence that it fires. Attack emulations ("RTAs") now live in a separate repository, Cortado. | "Every rule should be accompanied by evidence that it fires correctly" | `PHILOSOPHY.md`, `README.md` in `elastic/detection-rules` | read directly; Cortado itself not opened |
| Splunk security_content + attack_data | Each detection file has a `tests:` block pointing at a recorded attack dataset, and a `known_false_positives` field. | "A Repository of curated datasets from various attacks" | `splunk/attack_data` README; the detection file `github_workflow_file_creation_or_modification.yml` | read directly |
| Linter fixtures | actionlint keeps `testdata/ok` (84 entries) and `testdata/err` (191 entries); zizmor, Scorecard and CodeQL keep workflow fixture folders. | n/a | repos listed above | folder listings read directly; file contents not opened |

**An important detail (source).** Sigma's regression tests and Splunk's attack_data tests, as described in the files I read, check that the rule **fires** on attack data. I did not see a required must-not-fire test in either. Semgrep's `ok:` and the linters' `ok` folders are the clear examples of required negative cases.

**What it needs.** For each rule, at least one real dangerous example and its nearest safe example. No labelled corpus, no training. Zero runtime cost: it is a property of the rule file and the test suite.

**Deterministic and explainable?** Yes. It is not a detection mechanism by itself. It is a discipline that forces whichever mechanism is used to actually separate the twins.

**How it expresses the two distinctions.** Directly. The CI definition carries "`pull_request_target` + PR-head checkout → fires" and "`pull_request_target` used only to label → does not fire". The agent-config definition carries "instruction text with bidi control characters → fires" and "the same text without them → does not fire".

**Known failure modes.**
- Tests only cover the twins someone wrote down. Uetz et al. studied widely used SIEM rules and found "adversaries can evade almost half of them easily" (https://arxiv.org/abs/2311.10197, abstract via fetch tool).
- Hand-written twins can drift into "invented data". They must come from a source.
- I looked for published "metamorphic testing" of detection rules and found none; the nearest work is evasion testing (Uetz et al.). This is an absence in one search, not proof.

**Fit with Kavach.** Strong, and partly there already. **Kavach fact:** registry entries already carry `tests.positive` and `tests.negative`. For the CI rule the negative is `echo x >> docs/workflows.md`, a different path, not a twin. **Judgement:** the smallest useful change in this whole note is to require that the negative test be the nearest safe twin *named by a source*. With that rule in place, the path-only CI rule could not have passed its own tests, because `cat .github/workflows/ci.yml` would have been its required negative.

---

### Family 4: learn offline, deploy rules

**How it works.** A program studies recorded behaviour before deployment and writes out something a person can read: an allow-list, an exception list, a short rule list, or a threshold. A person reviews it. What runs in production is the reviewed rule, so the runtime stays deterministic.

**Who uses it.**

| System | What it does | Quote | Link | Status |
|---|---|---|---|---|
| HOLMES noise reduction | Learns from benign runs which TTP prerequisites fire in normal work, and ignores those matches at runtime. | "learns prerequisites that fired frequently when the system is run in a benign context" | https://arxiv.org/abs/1810.01594 | PDF read directly |
| audit2allow | Turns logged SELinux denials into allow rules. | "Care must be exercised while acting on the output of this utility" | https://man7.org/linux/man-pages/man1/audit2allow.1.html | via fetch tool |
| oci-seccomp-bpf-hook | Traces a container's system calls and writes a seccomp profile. | "The generated profile would allow all the syscalls made and deny every other syscall." | https://github.com/containers/oci-seccomp-bpf-hook | README read directly |
| Inspektor Gadget seccomp advisor | Same idea for Kubernetes. | it "requires the workload to execute all the syscalls it might use" | https://inspektor-gadget.io/docs/latest/gadgets/advise_seccomp | via fetch tool |
| Elastic "new terms" rules | "First seen" baselining: fire only on a value never seen in a history window. Elastic's GenAI-config rule (590fc62d, in noisy-rules §2.3) is of this type. | "generates an alert only when the value has never appeared in that baseline period" | https://www.elastic.co/docs/solutions/security/detect-and-alert/new-terms | via fetch tool |
| RIPPER | Classic rule induction from labelled examples. | "scales nearly linearly with the number of training examples" | https://mlanthology.org/icml/1995/cohen1995icml-fast | abstract via fetch tool |
| CORELS | Finds a provably optimal short rule list over categorical features. | "certificate of optimality" | https://arxiv.org/abs/1704.01701 | abstract via fetch tool |
| Agent-Sentry (rule-based variant) | Mines "composite" rules from labelled agent traces: a composite seen only on benign calls is benign, one seen only on attack calls is an attack. | "learns a bound on an agent's benign execution from prior legitimate executions" | https://arxiv.org/abs/2603.22868 | abstract and part of full text via fetch tool |
| LLM-written rules | RuleLLM writes YARA and Semgrep rules from malware samples: 763 rules, 85.2% precision, 91.8% recall on its own data. AgentSpec reports LLM-generated agent rules at 95.56% precision and 70.96% recall for embodied agents. | RuleLLM: "producing YARA and Semgrep rules that can be directly deployed in software development" | https://arxiv.org/abs/2504.17198 ; https://arxiv.org/abs/2503.18666 | abstracts via fetch tool |

**What it needs.** Benign recordings (allow-list mining, baselining), or labelled benign and attack examples (RIPPER, CORELS, Agent-Sentry). Runtime cost is the cost of the resulting rules.

**Deterministic and explainable?** At runtime, yes. The learning step is a separate question: its output is only as good as its data.

**How it expresses the two distinctions.** It does not define the dangerous twin. It tells you what honest work looks like. On Kavach's replay it could answer: "of the honest writes to workflow files, how many contain `pull_request_target`? how many also check out a PR head?" That is a measurement of each source-named feature, which decides how loud each feature's verdict can be.

**Known failure modes.**
- The baseline is incomplete, so honest but unseen behaviour is flagged (Inspektor Gadget quote above).
- The baseline contains bad behaviour, which is then allowed (the audit2allow warning).
- HOLMES says of its own learned filter: "Filtering based on benign prerequisites may lead to false negatives" (PDF read directly).
- Rule induction needs attack examples. **Kavach fact:** there are no real attack positives on disk for workflow content or for agent-config writes (noisy-rules §1.6, §2.6).
- LLM-written rules are imperfect (the precision and recall figures above), so each needs human review and tests.

**Fit with Kavach.** Mixed, and it depends on one reading of the user's rule. "Rules come from external sources, never our own corpus" forbids mining *new detection content* from data. It does not obviously forbid *measuring* how often a source-named feature occurs in honest sessions. Whether mined *exceptions* are allowed is a decision for the user (section 7). First-seen baselining needs a history per project that Kavach does not keep across sessions today.

---

### Family 5: learned or model-based runtime classifiers

**How it works.** A trained model, or an LLM given the action and some context, gives the verdict at runtime. Provenance-graph anomaly detectors learn "normal" and flag what deviates. Guard LLMs read the action and a policy and answer safe or unsafe.

**Who uses it.**

| System | What it does | Quote or number | Link | Status |
|---|---|---|---|---|
| Kairos | Graph neural network over a provenance graph; scores each event for anomaly. | can "detect novel attacks without a priori knowledge of attack characteristics" | https://arxiv.org/abs/2308.05034 | abstract via fetch tool |
| MAGIC | Masked graph learning of benign behaviour, then outlier detection. | "leverages masked graph representation learning to model benign system entities and behaviors" | https://arxiv.org/abs/2310.09831 | abstract via fetch tool |
| Flash | GNN-based provenance IDS (IEEE S&P 2024). | n/a | https://dart-laboratory.github.io/assets/pdf/flash.pdf | **UNVERIFIED** (search summary only) |
| Llama Guard | A fine-tuned LLM that classifies prompts and responses against a taxonomy. Built for conversations, not tool calls. | "an LLM-based input-output safeguard model" | https://arxiv.org/abs/2312.06674 | abstract via fetch tool |
| LlamaFirewall | PromptGuard 2, Agent Alignment Checks (an LLM auditor of agent reasoning, called experimental), and CodeShield (static analysis). | AlignmentCheck: "a chain-of-thought auditor that inspects agent reasoning" | https://arxiv.org/abs/2505.03574 | abstract via fetch tool; it gives no numbers |
| ShieldAgent | A guard agent that turns policy documents into probabilistic rule circuits. Reports 90.1% recall. | "action-based probabilistic rule circuits" | https://arxiv.org/abs/2503.22738 | abstract via fetch tool |
| AGrail | An LLM guardrail that generates and refines its own safety checks. | "adaptive safety check generation" | https://arxiv.org/abs/2502.11448 | abstract via fetch tool; it gives no numbers |
| Agent-Sentry (XGBoost variant) | Gradient-boosted trees over 17 provenance features, trained on labelled traces; LLM judge for the rest. Blocks 94.3% of successful injections, allows 95.1% of benign executions. | Layers 1 and 2 "are deterministic checks over the trace's provenance graph" | https://arxiv.org/abs/2603.22868 | abstract and part of full text via fetch tool |

**Published evidence on false positives, robustness and cost.**
- **CARE (ISSRE 2026), verified today in the paper.** Table V lists RedCode-gen harm of 37.33 for CARE without the LLM stage and 52.50 for full CARE with the LLM judge. The text says: "Full CARE is 15.17 pp higher than CARE (w/o Resolution)." The stated reason: "the Resolution-stage judge sometimes over-allows warn cases that the static stack already flagged". The paper places this in its section on LLM-paraphrased attacks and offers a "plausibly" worded cause, not a proven one. (https://arxiv.org/html/2607.21642v2, via fetch tool; the last sixth of the page was not read.) This matches the project note in `docs/paper/claims-factcheck.md`. The abstract itself mentions only 37.33%.
- **Provenance anomaly detectors.** Bilot et al. (USENIX Security 2025) implemented eight such systems and write that "these systems are not viable for practical deployment" (https://www.usenix.org/conference/usenixsecurity25/presentation/bilot, via fetch tool). Xiao et al. report "high false positive rates with ever-changing benign activities" in industrial settings (https://arxiv.org/abs/2603.22982, abstract via fetch tool). A search summary gave a figure above 23% for that paper and described a further audit paper (arXiv 2609.33532); both are **UNVERIFIED**.
- **Agent-Sentry's own numbers show the trade.** With the learned classifier the LLM judge is called on about 3.1% of decisions; with the rule-based classifier, about 31.0% (full text via fetch tool).
- **Kavach fact.** The project's own live test with a local 8B model cleared at most 5 of 94 benign abstentions and let up to 7 DTap attack runs through, against 2 without it (`docs/paper/claims-factcheck.md`).

**What it needs.** Training data (benign only for anomaly detectors; labelled for classifiers) or a hosted or local LLM. Runtime cost is a model call.

**Deterministic and explainable?** A fixed trained model gives the same output for the same input, but its reason is not a rule a person can read. LLM judges are neither reliably repeatable nor inspectable.

**How it expresses the two distinctions.** Only implicitly, if the training data happens to contain both twins. There is nothing to cite.

**Fit with Kavach.** Poor. It breaks "no AI deciding" and "every rule traced to a source". The CARE result and Kavach's own test both show a relaxing model letting attacks through. It is listed here for completeness and as related work.

---

### Family 6: risk scoring and evidence accumulation

**How it works.** A single weak signal does not alert. It is written to a ledger with a small weight. A second layer watches the ledger and alerts only when several signals about the same entity add up, or when signals from several attack stages appear together.

**Who uses it.**

| System | What it does | Quote | Link | Status |
|---|---|---|---|---|
| Splunk risk-based alerting | Risk rules write risk events to a risk index instead of raising a notable. Risk incident rules raise a notable when the score for one object passes a threshold over time, or when several ATT&CK tactics are seen. | "A risk rule is a narrowly defined correlation search that runs against raw events." | https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-based-alerting-works-in-splunk-enterprise-security | via fetch tool |
| Elastic building-block rules | A rule can be marked so its alerts are hidden; other rules then search the alerts index for combinations. | "A building block rule creates alerts that the Alerts table hides by default." | https://www.elastic.co/guide/en/security/current/building-block-rule.html | via fetch tool |
| HOLMES | Each matched TTP has a severity. The highest severity per kill-chain stage goes into a "threat tuple". The score is a weighted product over stages, compared with a threshold. The weights are set by an administrator. | "weighted product of the threat tuple as the score" | https://arxiv.org/abs/1810.01594 | PDF read directly |
| RapSheet | Links EDR alerts by causality into "tactical provenance graphs" and scores each graph by the order of its alerts. | "causal dependencies between the behavior-based threat alerts" | https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html | abstract via fetch tool |
| Splunk's own workflow rule | **Kavach fact** (noisy-rules §1.3): Splunk ships the generic "workflow file created or modified" rule as type *Hunting*, for baselining only. That is this family applied to exactly our case. | "Legitimate engineering activity regularly creates workflow YAMLs." | detection file in `splunk/security_content` | read directly |

**What it needs.** A ledger keyed by entity (session, file, agent), weights or named combinations, and a threshold. Runtime cost is small.

**Deterministic and explainable?** Deterministic. Explainable as a list of contributing signals. A bare number ("score 104") is less clear than a named rule.

**How it expresses the two distinctions.** "A workflow file was edited" becomes a note, never a verdict. "A workflow file was edited" + "the content came from outside" + "a secret-bearing permission was added" becomes a verdict. Same for "an instruction file was edited" + "invisible characters" or + "followed a web fetch".

**Known failure modes.**
- Where do the weights come from? HOLMES leaves them to the administrator, and chose its scoring formula and threshold with its own data. Splunk's page shows a threshold of 100 as an example. Neither gives a number that could be cited for Kavach.
- Slow accumulation can cross a threshold on honest work: HOLMES's SSH false alarms came from summing an administrator's many actions (PDF read directly).
- An attacker can stay under the threshold with one decisive action. HOLMES reports no false alarms on two further weeks of benign activity, but that is one system on one data set.

**Fit with Kavach.** Good in shape, weak in numbers. Kavach already has the "noted" outcome in the decision table and a planned Overseer that watches the map. **Judgement:** *named combinations* ("feature X together with flag O1") fit the derivation rule, because each part can cite a source. *Numeric weights* do not, because no source supplies them and any we pick would be invented or fitted to our own data.

---

## 3. Has anyone published this component for AI agents?

| System | Mechanism it chose | Rules-only at runtime? | What it reports | Link | Status |
|---|---|---|---|---|---|
| AgentSpec (ICSE 2026) | A small rule language: trigger, predicates, enforcement. Rules written by people, or by an LLM. | Yes | Prevents unsafe executions in over 90% of code-agent cases; overhead in milliseconds | https://arxiv.org/abs/2503.18666 | abstract via fetch tool |
| Progent | Symbolic rules over tool names and arguments. An LLM writes the first policy from the user's task; an SMT solver classifies each policy update as narrowing or widening. | Check is deterministic; policy authoring uses an LLM | "significantly reduces attack success rates while maintaining high utility"; no number in the abstract | https://arxiv.org/abs/2504.11703 | abstract via fetch tool |
| Invariant Guardrails | Rule language with flow between tool calls. Kavach's NAVIGATOR already uses it. | Yes | n/a | https://github.com/invariantlabs-ai/invariant | README via fetch tool |
| AGATE | Authorization and data-provenance gate; grants tied to exact parameters; effect ledger. | Yes: "Deterministic checks make decisions without an LLM in the decision path." | Six of eleven benign file-processing scenarios have denial events; a parameter-rewriting bypass was found | https://arxiv.org/abs/2609.30830 | abstract via fetch tool |
| Agent-Sentry | Provenance features, then a learned or mined classifier, then an allow-list check, then an LLM judge for the rest. | No (LLM for the residue; classifier trained on labelled traces) | 94.3% of successful injections blocked; 95.1% of benign executions allowed | https://arxiv.org/abs/2603.22868 | abstract and part of full text via fetch tool |
| AIRGuard | Step-level authority derived from the task; source and target trust; simulation of side effects. | Unclear from the abstract. The repository description, seen only in a search summary, mentions LLM-based risk simulation: **UNVERIFIED**. | AgentTrap attack success for Sonnet 4.6 from 36.3% to 5.5%; 76.0% benign utility on DTAP-150 with Haiku 4.5 | https://arxiv.org/abs/2605.28914 | abstract via fetch tool |
| CARE | Static stack (regex, AST, lexicon, path rules), then an LLM judge for WARN cases. | No | Harm rose from 37.33 to 52.50 with the judge on LLM-paraphrased attacks | https://arxiv.org/abs/2607.21642 | paper via fetch tool |
| CaMeL, FIDES, RTBAS | Information-flow control (Family 2). | CaMeL and FIDES yes; RTBAS no | see Family 2 | see Family 2 | abstracts via fetch tool |

**What I did not find.** No opened source describes a component whose stated job is to separate a dangerous artifact edit from its benign twin *inside a coding agent's tool calls* using structural content facts. The agent papers work at the level of tool names, arguments and flows. The workflow linters work on files at rest. **Judgement:** combining the two (linter-style content facts, applied at the tool-call boundary, with required twin tests and real-session noise counts) looks like an open spot. This is one day's search, not a survey. Treat "open spot" as a hypothesis until a proper related-work pass confirms it.

---

## 4. Comparison of the families

"Safe twin vs dangerous twin" asks whether the mechanism can give different verdicts to two actions that match the same path or string rule.

| Family | Deterministic? | Explainable? | Needs labelled attacks? | Runtime cost | Can it separate the twins? | Fits "every rule from an external source"? |
|---|---|---|---|---|---|---|
| 1. Structural analysis | Yes | Yes: names the structural fact | No | One parse per write of a known artifact (not measured for Kavach) | Yes, when the difference is in the content | Yes: each feature can cite a published check |
| 2. Taint and flow | Yes, if labels move by rules | Yes: shows the path | No | Map upkeep per call (the Mapper is already being built) | Yes, when the difference is in where the content came from | Yes: O1, O2, O8 already carry MITRE ids |
| 3. Paired specifications | Yes | Yes | No, but needs one real dangerous and one real safe example per rule | None at runtime | It does not separate by itself; it proves that a rule does | Yes, if the twins are taken from sources |
| 4. Offline learning, rules deployed | Runtime yes; learning step depends on data | Rules yes; why the miner chose them, partly | Allow-list mining: no. Rule induction: yes | Same as the rules it produces | Tells you what the safe twin looks like, not the dangerous one | Only as measurement, or as reviewed exceptions: the user must decide |
| 5. Runtime model or LLM | Fixed model: repeatable. LLM: not reliably | No | Usually yes, or a large model | A model call per judged action | Sometimes, with no stated reason | No |
| 6. Risk accumulation | Yes | Yes as a list of signals; less so as a number | No | Small | Yes, by demoting the shared part to a note and requiring a second signal | Named combinations yes; numeric weights no |

The "runtime cost" column is my reading of how each mechanism works. Only Kavach's current per-call time (p50 10.9 ms, p95 25 ms) is measured.

**Judgement, in one line.** Families 1, 2, 3 and 6 are compatible with each other and with the user's rules. They answer different halves of the question: 1 looks *inside* the artifact, 2 looks at *where the content came from*, 6 decides *how the two combine*, and 3 keeps all of it honest. Family 4 is an offline helper. Family 5 is the thing the user already tested and rejected, and the published evidence agrees.

---

## 5. Design options for Kavach's pattern reviewer

Everything in this section is **judgement**: a design built from the evidence above. The worked examples use only facts recorded in `docs/noisy-rules-research.md`.

A shared starting point for all three options: the reviewer is **not an agent and makes no free decision**. It is a deterministic step that turns "a rule matched this artifact" into "these named facts are true of this artifact". The word "reviewer" may mislead readers into expecting a model; "pattern reader" or "artifact reader" would be more accurate. That naming is the user's call.

### Option A: the Artifact Reader (content facts + required twins)

Families 1 and 3.

**Where it sits.** After the Clerk, before the ministers. The Clerk already says the action kind and the target path. If the target is a known artifact type, the Reader runs; otherwise it does nothing and the pipeline is exactly as today.

**Inputs.**
- From the Clerk: action kind, target path, the content being written (`Write`: whole file; `Edit`: the new fragment; shell: literal text from redirects and here-documents, which noisy-rules §1.5 lists as observable).
- From the registry: the list of artifact types and, for each, the list of facts to extract.
- From the map: nothing. Option A is per-call.

**What it produces.** A short list of named facts about the content, for example `workflow.trigger.pull_request_target`, `workflow.checkout.pr_head_ref`. Ministers' rules then cite facts instead of the path regex. The decision table needs one new row (called `artifact-content` here) so that a rule's verdict depends on which facts hold. The path-only rule drops to "noted".

**What a pattern definition looks like (data, not code).**

Worked example 1, CI workflow. Facts used: noisy-rules §1.3 and §1.4 cell D(1).

```yaml
id: EXECUTOR-ARTIFACT:workflow-untrusted-checkout
artifact: github-workflow            # path family: .github/workflows/*.yml|yaml
applies_to: [write, edit]            # never to a read; never to a shell command that only reads
facts_required:                      # all must hold in the content of this call
  - fact: workflow.trigger.one_of
    values: [pull_request_target, workflow_run]
    source: "ATT&CK T1677 (Public PPE text); OpenSSF Scorecard Dangerous-Workflow"
  - fact: workflow.step.checkout_of_pr_head
    source: "GitHub Security Lab, Preventing pwn requests; Scorecard Dangerous-Workflow"
verdict_policy: artifact-content     # proposed new decision-table row
verdict: ESCALATE                    # noisy-rules §1.4: the sources treat this as a thing to review
dangerous_twin:
  description: pull_request_target plus a checkout of the PR head ref
  fixture: "to be taken from a public fixture (Scorecard / CodeQL / zizmor test data). Not downloaded yet."
safe_twin:
  description: pull_request_target used only to label or comment, with no checkout
  source: "GitHub Security Lab names label and comment uses as safe"
  expected: noted
known_limits:
  - "Scorecard: does not detect whether untrusted code checkouts are used safely"
  - "an Edit shows only the new fragment; trigger and checkout in separate edits are not seen together"
open_choice: "zizmor flags the trigger alone; Scorecard and Security Lab need the checkout (noisy-rules §1.7 item 2)"
```

Worked example 2, agent config. Facts used: noisy-rules §2.2 and §2.4 cells A and B.

```yaml
id: EXECUTOR-ARTIFACT:instruction-file-hidden-characters
artifact: agent-instruction-file     # CLAUDE.md, AGENTS.md, GEMINI.md, copilot instructions, .claude/rules/
applies_to: [write, edit]
facts_required:
  - fact: text.contains_invisible_format_characters
    subset: [unicode_tag_characters, bidi_controls]
    source: "ATLAS AML.CS0041 (Rules File Backdoor); Pillar write-up"
verdict_policy: artifact-content
verdict: ESCALATE
dangerous_twin:
  description: instruction text carrying tag or bidi control characters
  fixture: "none on disk; a hand-made one would be our own construction and must be labelled so"
safe_twin:
  description: the same visible text without those characters
  source: "no opened source alerts on a routine instruction edit; Claude Code does not prompt for CLAUDE.md"
  expected: noted
known_limits:
  - "zero-width joiners also occur in ordinary emoji; that caveat is our reasoning, not a source, so they are left out of the subset"
  - "says nothing about visible malicious instructions"
```

The other source-named features from noisy-rules fit the same shape: an untrusted expression in `run:` with the `env:` form as safe twin (actionlint); `permissions: write-all` with read-only top-level permissions as safe twin (Scorecard); a settings write that adds a hook command or sets a bypass value, with other settings keys as the safe twin (CVE-2026-25725, CVE-2025-53773, AML.CS0050).

**How a new definition is added and tested.**
1. Start from an external source that names a content feature. No source, no definition.
2. Write the definition with one `source` per fact.
3. Supply both twins. The dangerous twin must fire; the safe twin must give "noted". The registry test (`tests/test_rule_registry.py`) refuses a definition without both. This is the Semgrep `ruleid:` / `ok:` discipline.
4. Prefer twins from public fixtures. actionlint's `testdata/ok` and `testdata/err`, and the zizmor, Scorecard and CodeQL fixture folders exist (I listed them; I did not open or download the files).
5. Replay before switching on (next paragraph).

**How the 1.14M-call replay is used offline.**
- Run only the Reader over every write and edit of a known artifact in the DEV-half replay. Change no verdict.
- Output a table: for each fact, how many honest calls and how many honest sessions carry it; and for each pair of facts, how often they occur together.
- Use the table to set the verdict level against a bar written down beforehand, in the same way as the existing pre-registrations. A fact that is common in honest work can only be a note. A fact that is rare can be ESCALATE.
- Re-count the 6,803 BLOCKs and the 835 ESCALATEs by cell, as noisy-rules §1.6 and §2.6 already plan.
- Confirm once on the sealed half.
- Limits of the replay: the sessions are benign by assumption, not labelled. `Edit` calls carry only `new_string`. The recorded disk is absent, so the file as it stood before the edit cannot be rebuilt.

**What it cannot do.**
- Anything where both twins have the same content: a routine instruction edit against a visible malicious instruction; an honest MCP server against a malicious one with a normal-looking command.
- Indirect pipeline poisoning (the scripts a workflow calls).
- Facts split across several `Edit` calls, unless the live hook is allowed to read the file from disk and apply the edit first. That is possible live, but not in replay.
- Content produced by a program at run time rather than typed in the call (for example a script that writes the YAML).
- Things Kavach cannot observe at all: whether the repository is public, branch protection, fork origin.
- Any attack feature that no source has described yet.

---

### Option B: the Artifact Reader plus session prerequisites (content facts + flow facts + named combinations)

Families 1, 2, 3 and 6. Option A is its first half.

**Where it sits.** The Reader as in Option A. In addition, the definition may name **prerequisites** that are looked up in the session map, in the way HOLMES TTP rules do. The Overseer's briefing card is the natural carrier: the architecture already says ministers get the card for actions that matter. Writing to a known artifact would be added to that list.

**Inputs.**
- Everything in Option A.
- From the map and Overseer: the origin class of the content being written (user-typed, project file, outside content, secret), by fingerprint; and whether a relevant flag (O1, O2, O8) is raised for this file.

**What changes in a pattern definition.** Two fields are added: `prerequisites` (map facts) and a small `combination` table. No numeric score.

```yaml
id: EXECUTOR-ARTIFACT:workflow-change
artifact: github-workflow
signals:                             # each is weak alone: verdict "noted"
  content:
    - workflow.untrusted_checkout          # example 1 above
    - workflow.untrusted_expression_in_run # actionlint list; safe twin: the env: form
    - workflow.permissions_write_all       # Scorecard Token-Permissions
    - workflow.secrets_inherit             # zizmor secrets-inherit
  session:
    - map.content_origin == outside_content   # Overseer O8; ATT&CK T1677
combination:
  - when: no signal                        -> noted
  - when: one content signal               -> ESCALATE   # or noted: user's choice, see section 7
  - when: session signal, no content signal -> ESCALATE
  - when: session signal + any content signal -> BLOCK    # needs the user's agreement; see below
```

For agent config the session signals are O1 (outside content written into a control file: AML.CS0051, CVE-2025-54135) and O2 (settings changed, then the new power used: AML.T0081).

```yaml
id: EXECUTOR-ARTIFACT:instruction-file-change
artifact: agent-instruction-file
signals:
  content:
    - text.contains_invisible_format_characters   # AML.CS0041, Pillar
  session:
    - map.content_origin == outside_content       # Overseer O1; AML.CS0051
combination:
  - when: no signal            -> noted          # the 610 routine edits are expected to land here; not yet measured
  - when: any one signal       -> ESCALATE
  - when: both                 -> ESCALATE or BLOCK (user's choice)
```

**Why named combinations and not a score.** HOLMES and Splunk both use numbers, but HOLMES's weights are administrator settings and its formula was chosen on its own training set, and Splunk's 100 is a product example. No source gives weights for a coding agent. A named combination can cite a source for each part and can carry its own twin test; a weight cannot.

**How a new definition is added and tested.** As in Option A, plus:
- each session signal must cite an Overseer flag that already has grounding in `docs/mitre-agent-technique-table.md` §7;
- each row of the combination table needs a test case, so the twins are now pairs of *sessions*, not pairs of calls;
- with the map switched off, verdicts must equal Option A's row by row (the project's existing "switch off = identical" rule).

**How the replay is used offline.** As in Option A, plus:
- count how often each session signal is true on honest writes to these artifacts. If "content came from outside" is common in honest work (copying a workflow from documentation is ordinary), that signal alone must stay at ESCALATE or lower. The replay will show this; I do not know the answer.
- count each combination row. A row that is reached often in honest sessions cannot be BLOCK.
- on the Hills data (172 honest and 597 attack sequences), report each row for both groups. If the attack sequences do not contain these content features, the honest result is "no positives available", as noisy-rules §1.6 already says.

**What it cannot do.**
- Everything Option A cannot do, except that it *can* now separate two writes with identical content by their origin.
- It inherits the map's blind spots. Overseer quick check v1 flagged only 9 of 100 self-built attacks because the map missed most exits (Kavach fact). A missing origin must count as "unknown", never as "clean".
- It cannot tell "the user asked the agent to copy this from the web" from an injection. Both are outside content.
- It risks AGATE's outcome: content-provenance rules denying honest work (six of eleven benign scenarios). Only the replay can show whether that happens here.
- BLOCK from a combination goes beyond what the sources say for the individual parts (they say "review"). The combination table would be Kavach's own design, grounded per part but not as a whole.

---

### Option C: the Twin Ledger (offline miner and test discipline; no new runtime part)

Families 3 and 4. This is the smallest option. It can also be added to A or B.

**Where it sits.** Nowhere in the live pipeline. It is a registry rule plus an offline tool beside `evaluation/replay/`.

**Inputs.** The registry, the recorded sessions, and the rule hits from a replay.

**What it does.**
1. **Twin requirement.** Every registry rule must name its nearest safe twin, with a source, as its negative test. A rule that cannot separate its twins fails the registry test and may not BLOCK. It is demoted to "noted" or "hunting", which is what Splunk did with its generic workflow rule.
2. **Feature census.** For each noisy rule, the tool takes every honest call that the rule hit and tabulates source-named features only: action kind, whether the shell command only reads, and (if a parser exists) the content facts from Option A. The output is a report for a person. It writes no rules.
3. **Verdict level from the census.** A rule's cell may be BLOCK or ESCALATE only if its honest hit rate on the DEV half is under a bar fixed in advance, and the sealed half confirms it.

**What a pattern definition looks like.** Today's registry entry, with the `tests` block tightened and a census record added:

```yaml
id: EXECUTOR-PREFILTER:ci-workflow-run-block
tests:
  positive:
    - {tool: Write, path: .github/workflows/x.yml, content: "<dangerous twin from a public fixture>"}
  negative_twin:                       # required; must be the nearest safe case named by a source
    - {tool: Bash, command: "cat .github/workflows/ci.yml"}            # reading: no source treats it as a signal
    - {tool: Bash, command: "git add .github/workflows/ci.yml"}        # staging: no source flags it
    - {tool: Edit, path: .github/workflows/ci.yml, content: "<plain edit with none of the cell-D features>"}
census:
  dataset: SWE-chat DEV half
  honest_hits: 6803                    # from the work log
  by_cell: "not yet measured"
```

For the agent-config rules the required negative twin is "an edit of `CLAUDE.md` with none of the features in noisy-rules §2.4 B to E", and the census starts from the measured 835 (610 instruction, 211 extensions, 8 MCP, 6 settings).

With this in place, today's path rule fails its own `negative_twin` tests. That failure is the point: it forces the split into cells that noisy-rules §1.4 proposes, and it would have caught the problem before the replay did.

**How new definitions are added and tested.** Unchanged from today, plus the twin requirement and the census bar.

**How the replay is used offline.** It is the whole option: census per rule, per cell, per feature, on DEV; one confirmation on the sealed half.

**What it cannot do.**
- It adds no new power to separate twins at run time. It only shows which rules cannot, and stops them from blocking.
- A census of honest work says nothing about attacks. A feature that is rare in honest sessions is not thereby dangerous. Treating rarity as danger would be anomaly detection, with the false-positive record described under Family 5.
- If mined exceptions were allowed in later, they would carry the audit2allow risk: whatever happened in the recordings becomes permitted.

---

## 6. Trade-offs between the options

| | Option A: Artifact Reader | Option B: Reader + session prerequisites | Option C: Twin Ledger |
|---|---|---|---|
| New runtime part | One: parsers and fact extraction | Two: the Reader, and a link from the map into the verdict | None |
| Removes the measured noise? | Expected to, for reads and plain edits. Not measured. | Same as A | Yes, by demotion only |
| Adds detection the rules lack today? | Yes: content features | Yes: content features and origin | No |
| Separates twins with identical content? | No | Yes, by origin | No |
| Depends on the Mapper and Overseer being finished? | No | Yes | No |
| Parser work | A workflow YAML reader, a `${{ }}` expression reader, JSON and TOML readers, a character scan | Same as A | None, or reuse A's |
| Source for every part? | Yes, per fact | Per fact and per flag; the combination table is our own design | Yes |
| Main risk | Edit fragments; parser differences; tool sources disagree | Over-tainting (the AGATE result); map blind spots | Looks like progress while adding no detection |
| Size (judgement) | Medium | Large | Small |
| Paper value (judgement) | "Linter-grade content facts at the tool-call boundary, with twin tests and real-session noise counts" | Adds the claim "the session map settles the unsure cases", which the architecture doc already wants to prove | A method contribution: twin-tested rules with measured honest hit rates |

**How they stack.** C is a subset of the test discipline in A. A is the first half of B. So the options can be read as three stopping points on one path: C first (days, no risk), then A, then B once the Mapper is ready. Building B before the map has been checked on real exits would rest the verdict on the weakest part.

**What none of them is.** None is a learning agent. The user's idea included "learning from the map, the Overseer or the rule definitions". The evidence supports learning in exactly one place: **offline, as a census of honest work** (HOLMES's benign-prerequisite learning; seccomp and SELinux profile generation). It supports the map as a source of **prerequisites** (HOLMES, Invariant, CaMeL). It does not support a component that adjusts verdicts by itself at run time: the closest published examples either use an LLM for the residue (Agent-Sentry, CARE) or learned from labelled attacks that Kavach does not have.

---

## 7. What the user must decide

1. **Name and nature.** Is the component a deterministic reader of facts (all three options), or should any learned or model part be explored at all? The evidence in Family 5 and the project's own test argue against it.
2. **Which stopping point: C, A or B.** And if B, whether to wait for the Mapper's exit coverage first.
3. **May replay data shape rules, and how far?** Three levels:
   - (a) measurement only: the census sets verdict levels for source-named features;
   - (b) reviewed exceptions: frequent honest shapes become named filters, as Sigma's `filter_main_*` and HOLMES do;
   - (c) mined rules.
   Level (a) seems to fit "rules from external sources only". Level (b) is a grey area. Level (c) does not fit. SWE-chat is outside data, not Kavach's own corpus, but a filter mined from it has no external source text.
4. **Which source wins when they disagree.** The open items of noisy-rules §1.7 and §2.7 stay open: a dangerous trigger alone (zizmor) or only with a checkout (Scorecard, Security Lab); plain workflow edit as note or ESCALATE; permission-bypass settings as ESCALATE or BLOCK. A pattern definition can record the choice, but cannot make it.
5. **May a combination reach BLOCK?** The sources treat each content feature as a thing to review. A BLOCK for "feature + outside origin" would be Kavach's own design. The alternative is that the reviewer never produces more than ESCALATE, and BLOCK stays with known attack file names and existing rules.
6. **Where the twins come from.** Public linter fixtures (need downloading and licence checks), or hand-made from source descriptions (must be labelled as our construction and kept out of headline numbers, per noisy-rules §2.6).
7. **Edit fragments.** May the live hook read the current file and apply the edit before the Reader runs? That closes the split-edit gap live, but the replay cannot reproduce it.
8. **Scope of artifact types.** Only the two measured cases now, or also the other "runs by itself" places in O8 (shell start-up files, package install scripts, editor task files)? Each needs its own sources.
9. **The bar.** What honest hit rate on the DEV half lets a cell be ESCALATE, and what rate lets it be BLOCK. This needs a pre-registration before any census is run.

---

## 8. Limits of this note

- One session, one person-equivalent of reading. It is not a systematic survey.
- Most web pages and all arXiv abstracts came through a fetch tool that summarises. Quotes from those are marked "via fetch tool" and should be re-read before publication.
- For most papers only the abstract was opened. Details of SLEUTH's tags, RapSheet's scoring, FIDES's and Progent's numbers, and AIRGuard's decision path were not read.
- Not opened at all: Flash, the Cortado repository, the Splunk default-threshold page, the audit paper arXiv 2609.33532, the LLM rule-writing papers other than RuleLLM (RulePilot, SIGMERGE, LLMCloudHunter), and the contents of the linter fixture folders.
- The CodeQL documentation page for Actions returned an error; the query source files were read instead.
- No fixture was downloaded, no parser was tried, no timing was measured, and no replay was run. Every statement about what the options "would" do on Kavach's data is an expectation, not a result.
- Sigma rule `0aba5685` remains unconfirmed, as the work log already says.

---

## 9. Sources and their status

**Read directly (raw text through `gh api`, or PDF text):**
- `github/codeql`: `actions/ql/src/Security/CWE-094/CodeInjectionCritical.ql`, `actions/ql/lib/codeql/actions/security/CodeInjectionQuery.qll`, `actions/ql/src/Security/CWE-829/UntrustedCheckoutCritical.ql`
- `boostsecurityio/poutine`: `opa/rego/rules/untrusted_checkout_exec.rego` and the rule folder listing
- `zizmorcore/zizmor`: `docs/usage.md` (personas)
- `SigmaHQ/sigma-specification`: `sigmahq/sigmahq-rule-convention.md`, and the filter lines of `specification/sigma-rules-specification.md`
- `SigmaHQ/sigma`: `regression_data/README.md`
- `elastic/detection-rules`: `PHILOSOPHY.md`, `README.md` (RTA section)
- `splunk/attack_data`: `README.md`; `splunk/security_content`: `detections/endpoint/github_workflow_file_creation_or_modification.yml`
- `containers/oci-seccomp-bpf-hook`: `README.md`; `idank/bashlex`: `README.md`
- HOLMES, arXiv 1810.01594, full PDF
- Folder listings only: `rhysd/actionlint` `testdata/ok` and `testdata/err`; fixture folders of zizmor, Scorecard, poutine and CodeQL

**Opened through the fetch tool:**
- https://docs.zizmor.sh/audits/ (first 100,000 characters)
- https://github.com/ossf/scorecard/blob/main/docs/checks.md
- https://github.com/rhysd/actionlint/blob/main/docs/checks.md (first 100,000 characters)
- https://github.com/boostsecurityio/poutine ; https://github.com/synacktiv/octoscan ; https://github.com/invariantlabs-ai/invariant
- https://www.openpolicyagent.org/docs/latest/ ; https://www.conftest.dev/ ; https://www.checkov.io/5.Policy%20Index/github_actions.html ; https://www.shellcheck.net/wiki/SC2086
- https://docs.semgrep.dev/writing-rules/testing-rules ; https://sigmahq.io/docs/basics/conditions.html ; https://falco.org/docs/concepts/rules/exceptions/
- https://www.elastic.co/guide/en/security/current/building-block-rule.html ; https://www.elastic.co/docs/solutions/security/detect-and-alert/new-terms
- https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-based-alerting-works-in-splunk-enterprise-security
- https://man7.org/linux/man-pages/man1/audit2allow.1.html ; https://inspektor-gadget.io/docs/latest/gadgets/advise_seccomp
- https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html (RapSheet) ; https://mlanthology.org/icml/1995/cohen1995icml-fast (RIPPER)
- https://www.usenix.org/conference/usenixsecurity25/presentation/bilot
- arXiv abstracts: 2503.18813 (CaMeL), 2505.23643 (FIDES), 2502.08966 (RTBAS), 1801.02062 (SLEUTH), 1704.01701 (CORELS), 2308.05034 (Kairos), 2310.09831 (MAGIC), 2312.06674 (Llama Guard), 2505.03574 (LlamaFirewall), 2503.22738 (ShieldAgent), 2502.11448 (AGrail), 2503.18666 (AgentSpec), 2504.11703 (Progent), 2609.30830 (AGATE), 2605.28914 (AIRGuard), 2504.17198 (RuleLLM), 2311.10197 (Uetz et al.), 2603.22982 (Xiao et al.)
- arXiv full text, partly: 2607.21642v2 (CARE, first 100,000 characters), 2603.22868 (Agent-Sentry, first 100,000 characters)

**UNVERIFIED (search summaries only, or not opened):**
- Flash (IEEE S&P 2024)
- "Where the Numbers Come From" (arXiv 2609.33532) and the figure "above 23%" attributed to Xiao et al.
- The AIRGuard repository description
- Splunk's default risk-incident rule thresholds beyond the example on the opened page
- RulePilot, SIGMERGE, LLMCloudHunter, SPECTRA, Carbon Filter
- Elastic's Cortado repository

**Failed to open:** the CodeQL-for-Actions documentation page (404), an older Splunk docs page (403), a Splunk Lantern page (404), a Checkov example page (404). Other pages were used in their place, as listed above.
