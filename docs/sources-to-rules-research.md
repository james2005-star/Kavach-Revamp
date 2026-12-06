# From sources to rules: how others turn threat knowledge into detection rules

Date of checks: 2026-12-06. Branch: `sources-to-rules-research`, cut from `kavach-joined` at `6ea2f92`.
Nothing in Kavach's code was changed. This file is a report only.

**The question (the owner's words).** "ok wt abt the ther datasets hwo will we convert them to rules?" and "no research exisits abt how to convert them into rules?"

**How to read this file.**
- "Opened" means I opened the page, file or repository on 2026-12-06 and read the point from it.
- "Not verified" means I could not open the primary source (the site refused automated access). Treat it as a lead only.
- "Counted" means I counted it myself with a small script in the pinned local copy of the data (the `standards` folder in `kavach-data`, outside this repo). The SigmaHQ copy is at commit `ddf1d4f8`.
- Paper references were checked on their arXiv or conference page. Six were also checked with the OpenAlex/arXiv reference-lookup tool (all six came back "verified"; listed in §3).
- At most one short quote per source. Licence notes are a plain reading, not legal advice.

---

## 0. The short answer

1. **Yes, there is published method, but it is a method for people, not a converter.** MITRE, Palantir, SigmaHQ and the detection-engineering field all describe the same steps: write down the goal, the data you need, the logic, the blind spots, the false alarms, a test that proves it fires, and the response. Then a person reviews it. (§1)
2. **No one publishes a tool that turns ATT&CK, ATLAS or CWE prose into correct rules automatically.** Recent research uses language models to draft Sigma rules from threat reports. The papers show drafts often compile but are too broad, miss things, or have untested false-alarm rates. None of it is about AI-agent tool calls. (§3)
3. **For ATLAS and AI-agent tool calls, almost nothing exists.** ATLAS has no detection strategies or analytics at all; its agent mitigations are a few lines of prose (for example "require human approval"). Agent-guard papers (CaMeL, Progent, AgentSpec, Tether) write their own policies by hand or with a model, per task, and do not derive them from ATLAS. (§4)
4. **For CWE, the accepted place is code scanning, not a runtime guard.** CodeQL, Semgrep and Bandit tag their rules with CWE IDs. I found no source that treats a tool-call guard as a place to apply CWE. (§5)
5. **So Kavach should do what the field does:** run the two machine rule sets as written, and for prose sources hand-write each rule using one fixed template (§6.1). Say plainly in the paper that this is human derivation. (§6.3)

---

## 1. Published methods for turning a technique description into a rule

### 1.1 MITRE ATT&CK detection strategies and analytics (ATT&CK v18 and later)

- **What it is (opened).** Since v18 (October 2025), ATT&CK replaced each technique's free-text "detection" note with **detection strategies**. A detection strategy groups **analytics**, one per platform. Each analytic names **log sources** (a data component plus a sensor name and "channel") and **mutable elements**. Source: https://attack.mitre.org/resources/updates/updates-october-2025/ and an example strategy page https://attack.mitre.org/detectionstrategies/DET0039/ .
- **Counts in our copy (counted, ATT&CK Enterprise v20.1).** 706 live detection strategies, 1,773 analytics, 106 data components. Analytics by platform: Linux 359, macOS 353, Windows 476.
- **Analytics are prose, not queries (opened).** Example: analytic AN0110 (Linux, technique T1568) says, in words, to watch audit and DNS logs for repeated failed lookups or high-entropy domains. There is no query, no threshold value and no false-positive section on the page.
- **Mutable elements are tuning knobs left to the user (opened).** ATT&CK's own data model describes them as "Environment-specific tuning knobs like TimeWindow, UserContext, or PortRange" (`src/schemas/sdo/analytic.schema.ts` in https://github.com/mitre-attack/attack-data-model , Apache-2.0). AN0110's knobs are `DomainReputationFeed` and `ProcessWhitelist`, with no default values.
- **Steps it prescribes.** Pick the technique, pick the analytic for your platform, check you collect the named log source, then write the query in your own tool and set the knobs for your environment. MITRE does not say what evidence a rule needs before use.
- **Severity or response.** None given.
- **Use for Kavach.** Analytics are good *design input* (which event, which behaviour), not rules. Many need data Kavach does not see (DNS logs, kernel audit events, other hosts).

### 1.2 MITRE's older detection guidance

- **"Detections and Analytics" getting-started page (opened).** https://attack.mitre.org/resources/get-started/detections-and-analytics/ . It points to the items below and to CAR. It gives no step list itself.
- **"Getting Started with ATT&CK: Detection and Analytics" (blog, June 2019).** Not verified (Medium refused automated access). The MITRE page above describes it as starting detection at "three different levels of sophistication".
- **"Finding Cyber Threats with ATT&CK-Based Analytics" (technical paper, 2017).** Not verified (mitre.org refused automated access). The MITRE page above says it is a method to build, test and refine behaviour-based analytics.
- **"TTP-Based Hunting" (MITRE technical report MTR180158, Daszczyszak, Ellis, Luke, Whitley, March 2019, public release 19-3892).** Not verified: both the mitre.org PDF and the DTIC copy refused automated access. Title, authors and report number come from a search result only. Its method (a "V" from characterising behaviour to hypotheses, data requirements, analytics, tests) should be read before it is cited.

### 1.3 MITRE CAR (Cyber Analytics Repository)

- **What each analytic holds (opened).** https://car.mitre.org/ : a hypothesis, an information domain, ATT&CK references, pseudocode, and **a unit test to trigger the analytic**. Some have Splunk or EQL versions.
- **Size and platforms (counted from the repository).** 102 analytic files in https://github.com/mitre-attack/car (Apache-2.0). Platform tags: Windows 99, Linux 15, macOS 14. Last push 2025-05-16; not archived.
- **Data model.** The repository says CAR now uses the OSSEM common data model (opened). The CAR site does not describe the objects or fields.
- **Evidence and severity.** Each analytic carries a unit test (an attack action that must trigger it). No severity scheme was found.

### 1.4 MITRE Center for Threat-Informed Defense (CTID) projects

| Project | What it gives (opened) | Licence, last push | Use for Kavach |
|---|---|---|---|
| Summiting the Pyramid, v4.0.0 https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/ | A score for how hard an analytic is to evade. Five levels: 1 Ephemeral, 2 Implementation / Attacker-Controlled, 3 System-Constrained Interaction, 4 Low-Variance Behaviors, 5 Invariant Behaviors. Event columns: Application, User-Mode, Kernel-Mode (plus payload and header visibility for network). 2026 update adds "implementation coverage" and a coverage calculator. | Apache-2.0, 2026-12-04 | A way to *grade* each Kavach rule's robustness to evasion. Matching a program name and argument text is the attacker-controlled end of the scale. I did not open the scoring pages, so the exact scoring steps are not described here |
| Sensor Mappings to ATT&CK https://ctid.mitre.org/projects/sensor-mappings-to-attack/ | Maps sensor events to ATT&CK data sources. The repository has mapping files for Sysmon, auditd and osquery (file names opened). Built on ATT&CK v13.1 data sources (`enterprise-attack-v13.1-datasources.csv`). | Apache-2.0, 2025-06-21 | Shows which ATT&CK techniques an auditd-like or osquery-like sensor can see. Older ATT&CK version |
| Security Stack Mappings | Repository archived; moved to Mappings Explorer https://github.com/center-for-threat-informed-defense/mappings-explorer | Apache-2.0 | Maps cloud and security products to ATT&CK. Not about a developer machine. Leave out |

### 1.5 Palantir Alerting and Detection Strategy (ADS) framework

Source (opened): https://github.com/palantir/alerting-detection-strategy-framework , files `README.md` and `ADS-Framework.md`. MIT licence, 2017.

- **Required sections, all filled before production:** Goal; Categorization (ATT&CK tactic and technique); Strategy Abstract (what it looks for, which data, enrichment, false-positive steps); Technical Context (enough for a responder to judge an alert); Blind Spots and Assumptions (how it may fail to fire or be defeated); False Positives (known benign triggers); Validation; Priority; Response; Additional Resources.
- **Evidence before acceptance.** A true-positive test is mandatory: "Each alert / detection strategy must have true positive validation." The steps are: build a scenario, document it, trigger it from a test device, confirm the alert fired. It names Atomic Red Team as a way to do this. If you cannot trigger it, or cannot get false positives low, the alert must be split, reworked or dropped. Then a peer review.
- **Severity and response.** Each ADS states its own criteria for High / Medium / Low, and gives general triage steps. It does not give a global severity formula.

### 1.6 Detection engineering practice (detection-as-code and the life cycle)

- **Detection development life cycle (Snowflake).** Original Medium article not verified (Medium refused access). A detection-as-code series by NVISO (opened: https://blog.nviso.eu/2025/07/08/detection-engineering-practicing-detection-as-code-introduction-part-1/ , Stamatios Chatzimangou, 2025-07-08, updated 2026-06-10) cites it and lists six phases: requirement gathering, design, development, testing and deployment, monitoring, continuous testing.
- **Detection-as-code practices (same NVISO page).** Rules in version control, peer review through pull requests, a fixed schema, syntax checks and tests in CI, automatic deployment after merge.
- **Elastic Detection Engineering Behavior Maturity Model (DEBMM)** (opened: https://www.elastic.co/security-labs/elastic-releases-debmm , Ayenson, DeJesus, Bousseaden, 2024-09-06). Five tiers. Rules need descriptions, references, investigation steps, false-positive guidance and response actions. Rules are tested before release, first as "beta" rules, using emulation. Higher tiers add false-negative triage and outside validation. Suggested measures: share of rules tested before deployment, false-positive rate trend.
- **Detection Engineering Maturity Matrix (Kyle Bailey).** Seen in search results only (https://github.com/k-bailey/detection-engineering-maturity-matrix). Not verified.

### 1.7 Sigma: specification and SigmaHQ conventions

- **Specification v2.1.0 (opened):** https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md . The specification is public domain. Required: `title`, `logsource`, `detection` with a `condition`. Optional: `id`, `status`, `description`, `references`, `author`, `date`, `tags`, `falsepositives`, `level`, and others.
- **Status values (spec):** `stable` (reliable for production), `test` (mostly stable, may need small tuning), `experimental` (may be noisy), `deprecated`, `unsupported`.
- **Level values (spec):** `informational` (enrichment; should not raise alerts), `low` (rarely an incident; review in bulk), `medium` (review often), `high` (raise an internal alert, review promptly), `critical` (an incident; only when near certain). The spec does not prescribe responses beyond this.
- **SigmaHQ repository conventions (opened):** `sigmahq/sigmahq-rule-convention.md`. In SigmaHQ these fields are required: `title`, `id`, `status`, `description`, `references`, `author`, `date`, `tags`, `logsource`, `detection`, `falsepositives`, `level`. "All newly created rules must start with a status of `experimental`." The description should start with "Detects". Filters are named `filter_main_*` (always needed) or `filter_optional_*` (for non-default software). `falsepositives` must be concrete; "Unknown" if none known, "Unlikely" if none expected; "None" or "Pentest" are not accepted.
- **Testing in SigmaHQ (counted / read in the pinned clone).**
  - `CONTRIBUTING.md`: schema and structure checks (`test_logsource.py`, `test_rules.py`, `sigma check`). A baseline false-positive check exists but is **Windows rules only**. Regression tests on recorded events are optional.
  - `regression_data/` has folders for Windows and Cisco only. 448 rules have a `regression_tests_path`; **0 of the Linux and macOS rules do**.
  - `tests/promote_rules_status.py` moves a rule from `experimental` to `test` after **300 days without modification**. So `test` mostly means "old and unchanged", not "measured".
- **What this means for Kavach.** Sigma's Linux and macOS rules arrive with no false-positive baseline and no recorded true-positive events in SigmaHQ. Kavach has to measure both itself.

---

## 2. Ready-made rule sets that could be run as written

"Run as written" means Kavach evaluates the published rule unchanged with a faithful engine. "Re-express" means a person rewrites the logic for Kavach's events, keeping the source ID. Licences and last push dates were read from GitHub on 2026-12-06 (opened).

| Rule set | Input it needs | Can Kavach's readers supply it? | Licence | Run as written or re-express |
|---|---|---|---|---|
| **SigmaHQ Linux and macOS** (already picked) | Process start (program `Image`, `CommandLine`, sometimes `ParentImage`, `User`); file event (`TargetFilename`); auditd records; network connections | Partly. See counts below | Detection Rule License 1.1 (keep author and ID) | Run as written, for rules whose fields Kavach has |
| **gitleaks default rules** (already picked) | Text | Yes | MIT | Run as written |
| **OpenSSF malicious-packages** (already picked) | Package name, version, ecosystem from an install command | Yes (the install command) | Apache-2.0; listed as an OSV source | Run as written as a lookup |
| **OSV / GitHub advisories** | Package and version | Yes for install commands | Per source; GitHub advisory database CC-BY-4.0; OSV says each source has its own terms (https://google.github.io/osv.dev/data/) | Lookup is possible, but "known-vulnerable version" is dependency auditing, a different job. Best used as evidence for derived rules |
| **MITRE CAR** | Its own data model; Splunk/EQL/pseudocode | Partly | Apache-2.0 | Re-express. Small: 15 Linux, 14 macOS analytics |
| **Elastic detection-rules** | ECS events queried with EQL / ES\|QL / KQL; fields include `severity`, `risk_score`, `note` | Partly | Elastic License 2.0 | Re-express only; cite rule IDs. Its GenAI rules are the closest agent-specific set (listed in `docs/minister-sources-research.md` §C.3 on branch `multiagent-groundwork`) |
| **Splunk security_content** | Splunk data models queried with SPL | Partly | Apache-2.0 | Re-express (SPL needs Splunk). Each detection has `known_false_positives`, `how_to_implement`, and a `tests:` block with a true-positive data file (seen in `linux_auditd_preload_hijack_via_preload_file.yml`). 211 detection files in `detections/endpoint` start with `linux` or `macos` (17 macOS) |
| **Falco rules** | Kernel system-call events: `proc.name`, `proc.cmdline`, `proc.pname` (parent), `proc.aname` (ancestors), `proc.tty`, `user.*`, `fd.name` (most-used fields in `falco_rules.yaml`, counted) | Partly: program, command line and file path yes; ancestry, tty, user no | Apache-2.0 | Falco language, not Sigma. Re-express, or run only if the reader adds process ancestry |
| **osquery packs** (`osx-attacks.conf`, `linux-ssh-investigation.conf` …) | Scheduled SQL over the machine's state | No: not per tool call | Apache-2.0 or GPL-2.0, user's choice | Leave out: wrong shape for a per-call guard |
| **CodeQL queries** | A database built from a whole codebase | No: not per file write | MIT | Leave out of the per-call path |
| **Semgrep rules** | Source files | Yes (file writes carry content) | Semgrep Rules License v1.0: internal business use only, no redistribution (https://semgrep.dev/legal/rules-license) | Leave out: cannot be shipped in an open tool |
| **Bandit** | One Python file | Yes for `.py` writes | Apache-2.0 | Could run as written on written Python files; it judges code quality, not agent actions (§5) |
| **YARA signature-base** | File bytes | Yes for writes | Detection Rule License 1.1 | Malware signatures; low fit for a coding agent's writes |
| **GuardDog** (https://github.com/DataDog/guarddog) | The package's source archive and registry metadata; downloads remote packages | No: Kavach does not fetch packages | Apache-2.0 | Leave out of the per-call path |
| **OpenSSF Package Analysis** | Runs packages in a sandbox and records behaviour | No | Apache-2.0 | Its output feeds the malicious-packages list, which Kavach already uses |

**Sigma rules in our pinned clone (counted).**
- `rules/linux` + `rules/macos`: 280 files. Status: test 244, experimental 24, stable 12. Level: medium 114, high 81, low 69, informational 13, critical 3. 279 of 280 have a `falsepositives` field.
- By log source: Linux process_creation 123, macOS process_creation 67, Linux auditd 53, Linux file_event 8, macOS file_event 2, Linux network_connection 5, other Linux services 22.
- process_creation (190 rules): stable 5, test 168, experimental 17; high 49, medium 89, low 41, informational 11, critical 0.
- file_event (10 rules): stable 1, test 7, experimental 2; high 3, medium 4, low 3.
- **Fields.** Of the 200 process_creation and file_event rules, 174 use only `Image`, `CommandLine`, `TargetFilename` or `CurrentDirectory`. 26 also need `ParentImage`, `ParentCommandLine`, `User`, `LogonId` or `OriginalFileName`. (Simple pattern count over the `detection:` blocks; treat as approximate.)
- Other folders, Linux and macOS only: `rules-emerging-threats` has 22 process_creation and 10 file_event rules (named campaigns, for example Shai-Hulud and TanStack). `rules-threat-hunting` has 5 process_creation and 6 file_event rules. Hunting rules are meant to be broad by design.
- Agent-specific Sigma: one Windows rule, `afa71271-6a97-4e47-810f-83120fb1a4ce` "New Agent Skills Installation Attempt Via Node.EXE" (level medium). Its own false-positive note expects a high false-positive rate where agent tooling is allowed. No Linux or macOS agent rule.

**Agent-specific rule sets.** No public rule set was found that is written for AI-agent tool calls and can be run as written. The closest are vendor SIEM rules for agent processes (Elastic GenAI rules, Elastic License 2.0; Splunk MCP detections, Apache-2.0) and scanners that inspect agent configs at rest (Snyk agent-scan, Cisco mcp-scanner, both Apache-2.0). These were checked in `docs/minister-sources-research.md` §C.3 and §C.5 (branch `multiagent-groundwork`). Search results mentioned other projects (for example "VibeShield", "Gen Digital Sage"); I did not open them, so they are not verified.

---

## 3. Research on generating or deriving rules, and on rule quality

All papers below were opened on their arXiv or conference page on 2026-12-06. "Ref-tool verified" means the OpenAlex/arXiv lookup tool also matched title, first author and year.

### 3.1 Generating rules with language models

| Paper | What it did | What it found about rule quality |
|---|---|---|
| Schwartz, Benshimol, Mimran, Elovici, Shabtai. *LLMCloudHunter: Harnessing LLMs for Automated Extraction of Detection Rules from Cloud-Based CTI.* arXiv 2407.05194, 2024. Ref-tool verified | Sigma rules from cloud threat reports | 99.18% of drafts compiled and converted to Splunk queries; extraction precision 92% / recall 98% for API calls, on 12 annotated reports. Abstract gives no false-alarm test on real logs |
| Cai, Qiu, Li, Cheng, Chen. *From Texts to Rules: Generating Sigma Rules with Large Language Models from Cyber Threat Reports.* USENIX Security 2026, pp. 2365–2384 (https://www.usenix.org/conference/usenixsecurity26/presentation/cai) | SIGMERGE: extract, describe, generate Sigma | 23 metrics, 16 baselines, 13 models, 10 case studies; 4 generated rules were accepted into SigmaHQ. Abstract does not give false-alarm rates |
| Xu, Wang, Liu, Li, Yu, Han, Lim, Dong, Zhang. *ThreatPilot: Attack-Driven Threat Intelligence Extraction.* arXiv 2412.10872, 2024 (v2 2025) | Sigma rules plus attack commands from threat reports | Tested on 64,185 honeypot logs; "better than several existing rule sets", no numbers on the abstract page |
| Wang, Xu, Guo, Han, Lim, Dong. *RulePilot: An LLM-Powered Agent for Security Rule Generation.* arXiv 2511.12224; accepted at ICSE 2026. Ref-tool verified | Splunk rules from plain-language descriptions, refined with Splunk's syntax checker and execution feedback | Up to 107.4% better text similarity to reference rules; better detection accuracy in execution tests |
| Ghaffarzadegan, Nour, Pourzandi, Debbabi, Assi. *From Threat Intelligence to Detection: Knowledge-driven Enrichment and Template-based Rule Grounding for Automated Sigma Rule Generation.* arXiv 2608.19011, 2026, under review | AUTOSIGMA: knowledge-base enrichment, match against existing Sigma rules, model-as-judge loop | Better validity, relevance, ATT&CK coverage than other methods; abstract does not say how measured |
| Same authors. *Automated Rule Mutation for Emerging Attack Variants using Infrastructure-Aware Technique Proximity.* arXiv 2610.24162, 2026, under review | Variant Sigma rules, grounded in Atomic Red Team commands | Nearly all compiled; about 92% detect the original behaviour under variation |
| Davaslioglu, Kompella. *Sigma-Hunter: A Domain-Specific Language Model for Threat Hunting and Detection Engineering.* arXiv 2610.09007, 2026 | Fine-tuned small model on 3,635 Sigma rules | General models often produce invalid YAML, wrong log sources, unsupported fields or overly broad logic. **Valid syntax is a poor sign of a good rule** |
| Chakraborty, Ho, Cook, Meléndez. *CTI-REALM: Benchmark to Evaluate Agent Performance on Security Detection Rule Generation Capabilities.* arXiv 2603.13517, 2026 | Benchmark: agents read threat reports, query emulated Linux/cloud telemetry, write rules | Best overall reward 0.637 (of 1). A relative score, not proof of production quality |
| Meng, Le, Li, Wang, Ren, Jiang, Liu. *Studying Detection Rule Generation as a Unified Task.* arXiv 2604.11078, 2026 | UniRule: one protocol across rule languages | Method and protocol reported effective; no per-language quality on the abstract page |
| Mitra et al. *FALCON: Transforming Cyber Threat Intelligence into Deployable IDS Rules with Self-Reflection.* arXiv 2508.18684, 2025 (v2 2026) | Snort and YARA rules from threat reports | Mean relevance about 0.72; 84% analyst agreement. Validator is ground-truth-free |
| Hadi, Yasmin, Shoker. *GenTI: Benchmarking LLMs for Autonomous IDPS Rule Generation for Unseen Attacks.* arXiv 2606.05844, 2026 | Snort/Suricata rules, executed live | Unseen-attack detection 45% → 87.4%; false-positive rate 8.5% → 2.3% with their pipeline |
| Zhang, Chen, He, Niu, Li. *Automatically Generating Rules of Malicious Software Packages via Large Language Model.* arXiv 2504.17198; DSN 2025. Ref-tool verified | RuleLLM: YARA and Semgrep rules for malicious packages | 763 rules on 1,633 malicious packages; precision 85.2%, recall 91.8% |
| Wang, Poskitt, Sun. *AgentSpec: Customizable Runtime Enforcement for Safe and Reliable LLM Agents.* arXiv 2503.18666; ICSE 2026 | Rules for agents generated by a model (o1) | Embodied-agent rules: precision 95.56%, recall 70.96%; code: 87.26% of risky code identified. No false-positive rate for code agents on the abstract page |
| Bertiger, Filar, Luthra, Meschiari, Mitchell, Scholten, Sharath. *Evaluating LLM Generated Detection Rules in Cybersecurity.* arXiv 2509.16749; CAMLIS 2025. Ref-tool verified | A benchmark comparing model-written email-detection rules with human rules | Three measures: detection accuracy (precision plus unique hits), cost to reach valid syntax, robustness (brittle vs robust indicators). Model rules had fewer false positives on some rules but **far fewer unique true positives** (4 vs 793 on one rule). Authors say robustness is a heuristic, not an adversarial test |

### 3.2 Measuring the quality of existing rules

| Paper | What it found |
|---|---|
| Uetz, Herzog, Hackländer, Schwarz, Henze. *You Cannot Escape Me: Detecting Evasions of SIEM Rules in Enterprise Networks.* USENIX Security 2024; arXiv 2311.10197. Ref-tool verified | Attackers can easily evade almost half of a set of widely used SIEM (Sigma) rules (abstract). Exact counts (292 rules, 44%) appear in search snippets only, not verified |
| Virkud, Wang, Bates. *Credible Threat Detection? Measuring Contribution Dynamics and Quality Control in a Crowdsourced Threat Detection Ecosystem.* USENIX Security 2026 (https://sts.cs.illinois.edu/papers/paper/CredibleThreatDetect20260812.html) | SigmaHQ keeps revising rules, mostly to tune false positives from user feedback; review is informal; they call for more systematic, automated quality control |
| Long, Evans. *Evolution of Log-Based Detection Rules in Public Repositories.* arXiv 2605.05383, 2026. Ref-tool verified | 6,859 rule histories (Sigma and Splunk). About 56% revised; a quarter to a third swing between widening coverage and cutting false positives; rules do not converge |
| Dhananjeyan, U. *The Exclusion Ratchet: False-Positive Suppression Accumulates and Persists in Detection Rule Repositories.* arXiv 2608.31062, 2026, submitted to Computers & Security | In SigmaHQ, exclusions were added 1,642 times and removed 304 times; 86.7% remain after three years; 64.1% of path-based exclusions can be met by an unprivileged process choosing a matching file name |
| Wudali et al. *Rule-ATT&CK Mapper (RAM): Mapping SIEM Rules to TTPs Using LLMs.* arXiv 2502.02337, 2025 | Mapping existing rules to ATT&CK with a model; external context helps; no accuracy figure on the abstract page |

### 3.3 What the research adds up to

- Every generation paper starts from **threat reports** and targets **SIEM logs** (Sigma, Splunk, Snort, YARA). None targets AI-agent tool calls.
- The common quality checks are: does it compile, does it look like a reference rule, does it fire on one test case. False-alarm rates on normal activity are rarely measured; GenTI is an exception.
- Independent studies of human-written rules show two lasting problems: **evasion** (Uetz et al.) and **false-positive tuning that keeps narrowing rules** (Virkud et al.; Long and Evans; Dhananjeyan and U). Kavach's rules will have the same problems, and the paper should say so.

---

## 4. ATLAS and AI-agent tool calls: is there a method to make runtime checks?

**Plainly: very little exists.**

- **ATLAS has no detection content (counted).** Our copy, `ATLAS.yaml`, says "version: 5.6.0" and its header marks it deprecated. The current release, `dist/v6/ATLAS-2026.11.yaml` in https://github.com/mitre-atlas/atlas-data (read on 2026-12-06, not kept), has techniques, mitigations, case studies and relationships, but **no detection strategy or analytic objects**. The word "detection" appears only inside prose descriptions.
- **ATLAS agent mitigations are short prose (read in `ATLAS.yaml`).**
  - `AML.M0029` Human In-the-Loop for AI Agent Actions: require a person to approve agent actions, scaled to the consequence.
  - `AML.M0030` Restrict AI Agent Tool Invocation on Untrusted Data: limit or confirm tool calls once untrusted data enters the context; for high-consequence actions, always confirm.
  - `AML.M0026`–`M0028` agent permission configuration, `AML.M0031` memory hardening, `AML.M0032` segmentation, `AML.M0033` input and output validation.
  - These say *what kind* of control to have. They name no commands, paths, arguments or thresholds.
- **OWASP AI Agent Security Cheat Sheet (opened, CC BY-SA 4.0):** https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html . Mostly prose, with illustrative code: a tool allow-list, a risk-to-approval map that treats unknown tools as high risk, blocked file patterns such as `*.env` and `*.key`, rate limits, and git flags such as `-c core.fsmonitor=false`. No machine-readable rule format; some snippets are incomplete.
- **OWASP Top 10 lists for LLM, agentic and MCP applications:** risk categories in prose (checked in `docs/minister-sources-research.md` §C.1).
- **NIST.** AI 600-1, *Generative AI Profile* (July 2024; opened as PDF via https://doi.org/10.6028/NIST.AI.600-1): risks and organisational actions under the AI RMF functions; no runtime tool-call rules. The COSAiS overlays project page (https://csrc.nist.gov/projects/cosais , opened) lists single-agent and multi-agent use cases as planned, with no public draft for them.
- **Agent-guard papers write their own policies.**
  - CaMeL (Debenedetti et al., *Defeating Prompt Injections by Design*, arXiv 2503.18813): policies enforced at tool-call time. Its code (https://github.com/google-research/camel-prompt-injection , Apache-2.0) has one policy file per AgentDojo suite (`banking.py`, `slack.py`, `travel.py`, `workspace.py`): hand-written per application.
  - Progent (Shi et al., *Progent: Securing AI Agents with Privilege Control*, arXiv 2504.11703): symbolic rules over tool names and arguments; a model writes the first policy from the user's task.
  - AgentSpec (§3.1): trigger / predicate / enforcement rules written by users or generated by a model.
  - Tether (Sistla, Solko-Breslin, Jha, Kanade, Dvijotham, *Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents*, arXiv 2611.25599): policies in a Lean 4 language, for example "no network access after a sensitive file was read"; one shared policy blocked all in-scope attacks with under 5% benign false positives on coding-agent benchmarks. The abstract does not say where the policies come from.
  - ToolGuard (Zwerdling et al., *Towards Enforcing Company Policy Adherence in Agentic Workflows*, EMNLP 2025 industry track, arXiv 2507.16459): compiles company policy documents into guard code. This is the closest published "prose to guard code" method, but for business policy, not security frameworks, with only preliminary results.
  - None of these derive their rules from ATLAS or ATT&CK.
- **Claude Code auto mode (opened):** https://code.claude.com/docs/en/permission-modes . The default block list is published as **plain-language categories judged by a classifier model** (for example "Mass deletion on cloud storage", reverse shells, requesting credentials from `169.254.169.254`). Separate deterministic checks exist (deny rules, protected paths). It is a public example of agent-action policy, but in prose, not machine rules.

**Conclusion for ATLAS.** ATLAS is useful as the ID spine and as evidence that an agent risk is real (its case studies). There is no published method or rule set that turns ATLAS techniques or mitigations into tool-call checks. Kavach's ATLAS-tagged rules are original design work and must be described as such.

---

## 5. CWE: where it is normally applied

- **Established practice: static analysis tags rules with CWE (opened).**
  - CodeQL: `python/ql/src/Security/CWE-078/CommandInjection.ql` carries `@tags external/cwe/cwe-078`, `@precision high`, `@security-severity 9.8` (https://github.com/github/codeql , MIT).
  - Semgrep: `python/lang/security/audit/dangerous-subprocess-use-audit.yaml` has a `cwe:` metadata entry for CWE-78.
  - Bandit: `bandit/core/issue.py` has a `Cwe` class that links each finding to its CWE page (https://github.com/PyCQA/bandit , Apache-2.0).
- **CWE's own view of how to find weaknesses (counted in CWE 5.0, dated 2026-10-28).** The "Detection Methods" entries across 984 weaknesses are mostly code and test methods: Automated Static Analysis 509, Automated Dynamic Analysis 68, Architecture or Design Review 65, Fuzzing 38, and so on. None is a runtime guard on an agent's actions.
- **CWE is for root causes in software (opened).** CWE Root Cause Mapping Guidance v1.1 (https://cwe.mitre.org/documents/cwe_usage/guidance.html): map a vulnerability to the weakness that caused it, prefer Base or Variant entries, and "never map a vulnerability to a CWE Category". Each entry carries a mapping usage value; in our copy: Allowed 755, Allowed-with-Review 100, Discouraged 44, Prohibited 578.
- **Is a tool-call guard an accepted place to apply CWE?** I found **no source that says so**. Two honest uses remain:
  1. Advisories against coding agents carry CWE IDs for the *agent tool's own bugs* (for example path traversal, symlink following, OS command injection). Kavach can cite those advisories and CWE IDs as *evidence* for a rule such as "a write that leaves the project through a symlink".
  2. Judging code the agent writes for weaknesses is a static-analysis job (Bandit, CodeQL). It is a different job from deciding ALLOW / ask / BLOCK on an action.

---

## 6. Recommendations (advice for the owner; scope is locked)

### 6.1 The method for a prose source: one template per rule

Every hand-written rule fills all of these fields before it is accepted. The origin of each field is shown.

| # | Field | What to write | Origin |
|---|---|---|---|
| 1 | Source and passage | Exact ID (for example `T1070.003`, `AML.T0081`, `CWE-59`, `GHSA-…`) and the sentence that motivates the rule | ADS "Categorization"; SigmaHQ `references` and `tags` |
| 2 | Goal | One sentence starting "Detects …" | ADS "Goal"; SigmaHQ description convention |
| 3 | Data needed | Which Kavach reader field: program, command line, write path, written content, MCP tool name or argument. If Kavach does not see it, stop: it is not a rule (see §6.4) | Sigma `logsource`; ATT&CK analytic log sources; ADS "Technical Context" |
| 4 | Logic | Exact conditions; exclusions named `filter_main_*` (always needed) or `filter_optional_*` (for non-default software) | Sigma `detection`; SigmaHQ conventions |
| 5 | Tuning knobs | Each value a user may change, with the default chosen and why | ATT&CK mutable elements |
| 6 | Blind spots and evasion | How it can miss or be dodged (renamed program, different flag, another tool); optionally a Summiting the Pyramid level | ADS "Blind Spots"; Summiting the Pyramid; Uetz et al. |
| 7 | False positives | Concrete benign cases; "Unknown" or "Unlikely" if none | ADS "False Positives"; SigmaHQ conventions |
| 8 | Validation, positive | At least one real example that must trigger it: an Atomic Red Team test GUID, an advisory proof of concept, or an ATLAS case study step | ADS "Validation"; CAR unit test; Splunk `tests:` |
| 9 | Validation, negative | Measured false-alarm count on honest developer sessions, with a fixed baseline, before it can BLOCK | ADS (test and refine before production); DEBMM (test before release) |
| 10 | Status | Starts `experimental`; moves up only on measured evidence, not on age | SigmaHQ conventions (the 300-day promotion in SigmaHQ is a time rule, so do not copy it) |
| 11 | Level and verdict | Use Sigma's level meanings, then map to Kavach: `critical` to BLOCK, `high` to ask, `medium`/`low`/`informational` to record only. **This mapping is Kavach's own design choice**; Sigma defines levels for analysts, not for a tool-call guard | Sigma level definitions; ADS "Priority" |
| 12 | Response | What the user sees and what they should check | ADS "Response" |
| 13 | Review | Peer review recorded in version control | ADS; detection-as-code (NVISO); DEBMM |

The same fields should be recorded for Sigma rules run as written (12 of them already exist in each Sigma file), so both kinds of rule can be audited the same way.

### 6.2 Other ready-made rule sets (advice only)

- **Worth considering, as written:** the Linux and macOS rules in SigmaHQ's `rules-emerging-threats` (32 process_creation and file_event rules) through the same Sigma evaluator, since they are named supply-chain campaigns. Keep `rules-threat-hunting` out or record-only: hunting rules are broad by design.
- **For the 26 core Sigma rules that need parent process or user fields:** either add those fields to the reader or skip the rules and list them as skipped. Do not drop the conditions silently: that would change the rule.
- **Re-express only, if anything:** Splunk security_content (Apache-2.0; has true-positive test data per detection) and Elastic's GenAI rules (Elastic License 2.0; cite IDs only). Use them as derivation evidence through the §6.1 template.
- **Leave out:** Semgrep rules (licence forbids redistribution); CodeQL (needs a whole-codebase database); osquery packs (scheduled host queries); GuardDog and OpenSSF Package Analysis (need package download or sandbox; their output already reaches Kavach through the malicious-packages list); YARA signature-base (malware files, low fit); CAR (small, mostly Windows, pseudocode); Security Stack Mappings (cloud products). Bandit is technically runnable on written Python files but answers a code-quality question (§5).

### 6.3 How the paper should describe the derivation

Suggested wording, each part tied to a source:
- "Two rule sets are executed unmodified: the gitleaks default configuration and the SigmaHQ Linux and macOS rules whose fields our event readers supply. Rules needing fields we do not observe are listed as not evaluated."
- "All other rules were written by the authors. Each follows a fixed template adapted from Palantir's ADS framework and the Sigma rule specification. Each records its source ID and passage, data needed, logic, blind spots, known false positives, a positive test case, and measured false alarms."
- "No published method translates ATT&CK, ATLAS or CWE prose into tool-call rules (§1, §4, §5 of our research notes). Our derivation is human judgement, made checkable by recording the source passage and tests for every rule."
- "SigmaHQ provides no false-positive baseline or recorded test events for Linux and macOS rules, so we measured both ourselves." (§1.7)
- "Rules that match program names and argument text can be evaded (Uetz et al., USENIX Security 2024) and tend to collect exclusions (Dhananjeyan and U, 2026)." State this as a limit.
- If a language model helped draft any rule, say so, and say each was checked by a person. Sigma-Hunter (2026) and Bertiger et al. (2025) show model-written rules can be valid but weak.

### 6.4 What cannot be turned into a rule (state it as such)

- **Techniques with nothing to observe in Kavach's events.** For example ATLAS model and training-data attacks, model evasion and model theft; ATT&CK techniques that need kernel, network, DNS or other-host telemetry (as many analytics do, for example AN0110).
- **Organisational mitigations.** For example ATLAS `AML.M0018` User Training and `AML.M0000` Limit Public Release of Information; most of NIST AI 600-1.
- **Analytics that need a baseline of "normal".** "Unusual process", "high entropy", "new domain" need learned thresholds (ATT&CK mutable elements with no default; Elastic `new_terms` rules). A fixed rule can only approximate them, and should say so.
- **Judgements about meaning.** Whether text in a tool description or web page is a prompt injection is classification, not a rule. ATLAS `AML.M0030` can be approximated only by a state rule ("untrusted data has entered the context, so ask before high-consequence actions").
- **Code weaknesses (CWE) in what the agent writes.** That is static analysis. A tool-call guard can use CWE only as cited evidence for an action rule (§5).
- **Vulnerable-but-not-malicious dependencies.** That is dependency auditing (OSV), a separate job from ALLOW / ask / BLOCK on an action.

---

## 7. Sources I could not open (not verified)

- MITRE, "Getting Started with ATT&CK: Detection and Analytics" (Medium, 2019): Medium refused access.
- MITRE, "Finding Cyber Threats with ATT&CK-Based Analytics" (2017): mitre.org refused access.
- MITRE, "TTP-Based Hunting" (MTR180158, 2019): mitre.org and DTIC refused access; metadata from a search result only.
- Snowflake, "Detection Development Lifecycle" (Medium): refused access; phases taken from the NVISO page that cites it.
- Kyle Bailey, Detection Engineering Maturity Matrix: search result only.
- Exact counts in Uetz et al. (292 rules, 44%): search snippets only; the abstract says "almost half".
- "VibeShield", "Gen Digital Sage" and other agent-security products named in search results: not opened.
