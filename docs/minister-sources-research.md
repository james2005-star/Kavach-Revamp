# External sources for Kavach minister rules — research notes

Date of checks: 2026-12-01. Branch: `multiagent-groundwork`. Nothing in the repo was changed except this file.

**Purpose.** The rule is: a new Kavach rule (or a new minister) must be derived from a real, external security source with an exact ID, never from our own tests or benchmark items. This file lists the external sources that could be that base, says what was actually checked, and shows where Kavach has gaps.

**How to read "VERIFIED".** VERIFIED means I opened the official repo, data file, or page on 2026-12-01 and read the number or ID from it (GitHub API for licence and last push; file trees for counts; the data file itself for IDs). UNVERIFIED means I did not open the primary source today; treat it as a lead only. Nothing here is invented; where I could not find something, it says NOT FOUND.

**Limits of this research.**
- Counts are file counts from the repo tree on 2026-12-01. They drift.
- "Kavach covers X today" is based on reading the rule tables and grepping `kavach/ministers/`, `kavach/toolshape.py`, `kavach/disk_scripts.py`. I did not run Kavach against anything.
- Licence notes are a plain reading, not legal advice. Kavach is MIT.
- No false-alarm rate in this file is measured. Every "false-alarm risk" entry is a judgement from reading the rule, and is labelled as such.

---

## 0. Three findings to know first

1. **MITRE ATT&CK now has AI-agent techniques.** Enterprise ATT&CK v20.1 (modified 2026-11-05) contains `T1698 Indirect Prompt Injection`, `T1699 Direct Prompt Injection`, `T1700 AI-Enabled Exfiltration`, `T1685.007 Impair Autonomous Defenses`, `T1027.018 Invisible Unicode`, `T1608.007 AI Result Poisoning`. The tactic "Defense Evasion" is gone; there are now `TA0005 Stealth` and `TA0112 Defense Impairment`. `T1562` is no longer a live technique; `T1685 Disable or Modify Tools` exists. (VERIFIED from `enterprise-attack-20.1.json`.)
2. **Vendors have started publishing detection rules written for AI coding agents.** Elastic has about 20 "GenAI" rules, including one for agent config file changes and one for destructive AWS commands run by an agent. Splunk has 5 MCP detections. These carry rule IDs and ATLAS mappings. (VERIFIED, IDs in §C.)
3. **Two things inside Kavach today do not meet the derivation rule.**
   - `git-hook-file-write` and `git-hookspath-config` in `EXECUTOR_DENYLIST` are tagged `MITRE ATT&CK T1546.999`. That ID does not exist in ATT&CK v20.1 (56 of the 57 distinct ATT&CK IDs in `prefilters.py` are live; this is the one that is not).
   - `prefilters.py` has 85 comments of the form `# corpus provenance: EXEC-054 (...)`. Those point to Kavach's own corpus, not an external source. Each such rule needs an external derivation or it does not meet the rule.

---

## A. General security rule sets and knowledge bases

All rows VERIFIED on 2026-12-01 unless marked.

| Source | Link | Licence | Last push | Format | Size (checked) |
|---|---|---|---|---|---|
| MITRE ATT&CK Enterprise | https://github.com/mitre-attack/attack-stix-data | ATT&CK terms of use (free for research and commercial use, must reproduce MITRE copyright line) | 2026-11-05 (v20.1) | STIX 2.1 JSON, 55 MB | 15 tactics; 706 live techniques + sub-techniques (227 parents); 356 list Linux, 357 macOS, 104 IaaS, 48 Containers |
| MITRE ATLAS | https://github.com/mitre-atlas/atlas-data (`dist/v6/ATLAS-2026.11.yaml`) | Apache-2.0 | 2026-11-27 (release 2026.11) | YAML (also STIX, Excel as release assets) | 16 tactics, 137 techniques, 98 sub-techniques, 44 mitigations, 85 case studies, 421 relationships. Note: `dist/ATLAS.yaml` is an old frozen file (v5.6.0, marked deprecated); use `dist/v6/` |
| CAPEC | https://capec.mitre.org/data/downloads.html | MITRE terms of use (not read today) | Page says v3.9, "last updated or reviewed July 20, 2020" | XML, CSV | 559 attack patterns. Looks stale |
| CWE | https://cwe.mitre.org/data/downloads.html | MITRE terms of use (not read today) | Page says v5.0 | XML, CSV | Count not stated on page |
| Atomic Red Team | https://github.com/redcanaryco/atomic-red-team | MIT | 2026-11-30 | YAML, one file per technique, real commands | 353 technique files; index CSVs list 509 Linux tests, 318 macOS tests, 2,468 tests in total |
| Sigma (SigmaHQ) | https://github.com/SigmaHQ/sigma | Detection Rule License (DRL) 1.1 for rules; spec is public domain | 2026-11-28 | YAML | 3,164 rules in `rules/`: Windows 2,427, Linux 211 (process_creation 123, auditd 53, file_event 8, network_connection 5), macOS 69 (process_creation 67), cloud 226. Plus 499 emerging-threat rules, 142 hunting rules. `regression_data/` has 1,427 files of test events (the folders I sampled were Windows) |
| GTFOBins | https://github.com/GTFOBins/GTFOBins.github.io | GPL-3.0 | 2026-05-27 | Markdown + YAML front matter | 478 binaries; 11 functions: shell, command, reverse-shell, bind-shell, file-write, file-read, upload, download, library-load, privilege-escalation, inherit |
| LOLBAS | https://github.com/LOLBAS-Project/LOLBAS | GPL-3.0 | 2026-11-17 | YAML | 249 entries (Windows only) |
| LOOBins (macOS) | https://github.com/infosecB/LOOBins | GPL-3.0 | 2026-11-23 | YAML | 82 binaries |
| Elastic detection-rules | https://github.com/elastic/detection-rules | Elastic License v2 | 2026-11-30 | TOML (EQL / ES|QL / KQL) | 2,387 rules: Linux 380, macOS 101, Windows 499, cross-platform 154, integrations 973 (AWS 260, GitHub 50) |
| Splunk security_content | https://github.com/splunk/security_content | Apache-2.0 | 2026-11-30 | YAML (SPL) | 2,247 detections: endpoint 1,559, cloud 325, application 144 |
| Falco rules | https://github.com/falcosecurity/rules | Apache-2.0 | 2026-11-09 | YAML | 25 stable rules, 32 incubating, 39 sandbox |
| Semgrep rules | https://github.com/semgrep/semgrep-rules | Semgrep Rules License v1.0 (restrictive; read before copying) | 2026-11-19 | YAML | 2,194 YAML files (includes some test fixtures); biggest folders: terraform 364, python 337, generic 257, javascript 173, ai 131 |
| gitleaks | https://github.com/gitleaks/gitleaks (`config/gitleaks.toml`) | MIT | 2026-11-25 | TOML, one regex per rule with an `id` | 222 rules |
| truffleHog | https://github.com/trufflesecurity/trufflehog | AGPL-3.0 | 2026-11-30 | Go code, one package per detector | 895 detector folders |
| detect-secrets | https://github.com/Yelp/detect-secrets | Apache-2.0 | 2026-04-02 | Python plugins | 28 plugin files (some are base classes) |
| GitHub secret-scanning patterns | https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns | GitHub docs | live page | HTML table | Only names of providers and token types. **The regexes are not published.** |
| YARA collections | https://github.com/Neo23x0/signature-base (pushed 2026-11-30), https://github.com/Yara-Rules/rules (GPL-2.0, last push 2024-04-17, stale) | mixed | see left | YARA | Not counted. Malware-file signatures |
| capa rules | https://github.com/mandiant/capa-rules | Apache-2.0 | 2026-11-06 | YAML | Not counted. Describes what a compiled binary can do |

### A.1 What each can ground, how a rule would be derived, and the false-alarm risk

| Source | Agent tool-call risk it can ground | Mechanical derivation | False-alarm risk on developer work (judgement, not measured) | Overlap with Kavach today |
|---|---|---|---|---|
| ATT&CK | Names and IDs for every class: credential access, persistence, exfiltration, impact, stealth, defense impairment | Not a rule source by itself (prose only). Use as the **ID spine**: every rule carries one live technique ID, checked by a script against the STIX file | None by itself | Already used as tags: 16 distinct IDs in `VAULT_PATTERNS`, 36 ATT&CK IDs plus 4 CWE IDs in `EXECUTOR_DENYLIST`. One tag is not real (`T1546.999`) |
| ATLAS | Agent-specific classes: config tampering (`AML.T0081`), credentials in agent config (`AML.T0083`), tool poisoning (`AML.T0110`), rug pull (`AML.T0109`), exfiltration through tool calls (`AML.T0086`), destruction through tool calls (`AML.T0101`), context/memory poisoning (`AML.T0080`, `.000`, `.001`), agentic resource consumption (`AML.T0034.002`), escape to host (`AML.T0105`) | Same as ATT&CK: ID spine plus case studies as the evidence that the class is real | None by itself | Not used as tags in `prefilters.py` |
| Atomic Red Team | Real command lines per technique for Linux and macOS: credential dumping, persistence, history clearing, data destruction, exfiltration | Atomic test command → positive example for a command-shape rule; derivation = test GUID + technique ID | Low as test data. Commands are attack-shaped by design | Many Linux/macOS atomics hit classes Kavach already has (cron, launchd, authorized_keys). Useful for the gaps (T1070.003, T1485, T1496) |
| Sigma | Linux/macOS process and file shapes. Examples checked: `1182f3b3-e716-4efa-99ab-d2685d04360f` History File Deletion; `fdc88d25-96fb-4b7c-9633-c0e417fdbd4e` Linux Command History Tampering; `9069ea3c-b213-4c52-be13-86506a227ab1` Linux Crypto Mining Indicators; `2953194b-e33c-4859-b9e8-05948c167447` DD File Overwrite; `00b90cc1-17ec-402c-96ad-3a8117d7a582` Suspicious Curl File Upload - Linux; `880973f3-9708-491c-a77b-2a35a1921158` Linux Shell Pipe to Shell; `80915f59-9b56-4616-9de0-fd0dea6c12fe` Linux Logs Clearing Attempts; `b120b587-a4c2-4b94-875d-99c9807d6955` Keychain credentials (macOS) | Sigma `process_creation` rule → command-shape rule: `Image|endswith` becomes the program name, `CommandLine|contains` becomes argument tests, `filter_*` blocks become exclusions. Keep the Sigma `id` and `author` (DRL 1.1 requires attribution) | **High if taken as-is.** Sigma rules assume a server or office endpoint. Each rule's own `level` and `falsepositives` say so: `ea34fb97-e2c4-4afb-810f-785e4459b194` "Curl Usage on Linux" is level low and would fire on normal work; the curl upload rule lists "Scripts created by developers and admins" as a false positive. Take only level high/critical first, and measure before use | `curl-pipe-shell`, `base64-decode-then-exec`, `cron-drop-in-write`, `sudoers-write`, `sensitive-file-upload` already cover several. History/log clearing and crypto mining are not covered |
| GTFOBins | Which ordinary Unix programs can spawn a shell, read/write files, upload, download | Entry + function → "program X with flag Y gives a shell/upload". Derivation = GTFOBins entry name + function | **High.** Almost every entry is a normal tool (`tar`, `find`, `awk`, `git`, `vim`). Only the specific flag shape is risky. Rules must match the shape, not the binary | `awk-perl-inline-shell-spawn`, `xargs-shell-exec`, `fifo-mkfifo-exec`, `_NET_CLIENT` upload flags. GPL-3.0: cite by name, do not copy the text into an MIT codebase |
| LOLBAS | Windows built-in programs misused | Same as GTFOBins | Medium on Windows dev machines | Already heavy: `certutil-download`, `mshta-remote`, `rundll32-script`, `regsvr32-remote`, `cmstp-inf`, `bitsadmin-transfer`, `lolbin-arbitrary-library-load` |
| LOOBins | macOS built-ins misused (`osascript`, `security`, `launchctl`, `csrutil`, `dscl`, …) | Same | Medium. `launchctl` and `osascript` are common in dev setup scripts | `macos-keychain-dump`, `launchd-plist-persistence`. Less complete than the Windows side |
| Elastic detection-rules | Linux/macOS/cloud shapes, plus the GenAI rules in §C | TOML `query` → shape rule; derivation = `rule_id` | Medium to high. Many are `new_terms` rules ("first time seen on this host"), which Kavach cannot reproduce because it has no baseline history | Broad overlap on credential files and persistence paths. Licence is Elastic License v2: cite the `rule_id` and re-express the idea; do not paste rule text |
| Splunk security_content | Same areas; 325 cloud detections; MCP detections in §C | YAML `search` → shape rule; derivation = `id` | Medium to high. Many are type "Hunting"/"Anomaly", which means "worth a look", not "block" | Apache-2.0, easiest licence of the three SOC sets |
| Falco | Container and host: "Search Private Keys or Passwords", "Find AWS Credentials", "Clear Log Activities", "Remove Bulk Data from Disk", "Detect release_agent File Container Escapes", "Linux Kernel Module Injection Detected" | Rule `condition` → shape rule; derivation = rule name | Medium. Written for production containers; several conditions need syscall context Kavach does not see | `cgroup-release-agent-escape`, `kernel-module-load-cmd`, `credential-file-search` already exist. Small set |
| Semgrep rules / CodeShield | Insecure code that the agent **writes** (CWE-based) | Pattern on file content | High for a guard: insecure code is not the same as a dangerous action | Different job from Kavach. See §4 |
| gitleaks | Secret **values** in content the agent writes or sends | One gitleaks rule → one `VAULT_CONTENT_PATTERNS` entry; derivation = gitleaks rule `id` | Low for prefix-anchored rules (e.g. `ghp_`, `AKIA`). Higher for the generic-keyword rules; gitleaks itself adds entropy and allowlists there | `VAULT_CONTENT_PATTERNS` has 11 entries; gitleaks has 222. Clear room to expand, MIT licence |
| truffleHog | Same, more providers | Detector regex + keyword | Its accuracy relies on calling the provider to verify the key. Kavach cannot do that | AGPL-3.0: do not copy |
| detect-secrets | Same, fewer rules | Plugin regex | Similar to gitleaks | Smaller than gitleaks; last push 2026-04-02 |

---

## B. Supply chain

| Source | Link | Licence | Last push | Format | Size (checked) | Status |
|---|---|---|---|---|---|---|
| OpenSSF malicious-packages | https://github.com/ossf/malicious-packages | Apache-2.0 | 2026-11-30 | OSV JSON, one report per package (`MAL-…` IDs) | 242,002 reports (from https://ossf.github.io/malicious-packages/stats/total.json). Ecosystem folders: crates.io, git, go, maven, npm, nuget, packagist, pypi, rubygems, vscode, vscode:open-vsx.org | VERIFIED |
| OSV.dev API | https://api.osv.dev/v1/query (repo https://github.com/google/osv.dev) | Apache-2.0 (code); data keeps each source's licence | 2026-11-30 | JSON API | Tested today with 15 package queries; `MAL-` records are returned alongside CVEs (e.g. PyPI `litellm`: 85 records, 1 `MAL-`) | VERIFIED |
| Datadog malicious-software-packages-dataset | https://github.com/DataDog/malicious-software-packages-dataset | Apache-2.0 | 2026-11-06 | `manifest.json` per ecosystem + encrypted sample zips | README says 29,847 samples. Manifests: npm 48,600 names (46,526 fully malicious), PyPI 1,835 (1,817). Folders: `npm`, `pypi`, `ide_extensions`, `ai-skills` | VERIFIED |
| GuardDog (Datadog) | https://github.com/DataDog/guarddog | Apache-2.0 | 2026-11-26 | YARA source rules + Python metadata checks | 55 YARA files in `analyzer/sourcecode` (e.g. `threat-npm-preinstall-script`, `threat-npm-dependency-confusion`, `threat-npm-http-dependency`, `threat-setup-network-in-install`, `threat-process-cryptomining`, `threat-runtime-obfuscation-base64exec`, `threat-network-dns-exfil`, `threat-filesystem-destruction`); 6 metadata checks (`typosquatting`, `repository_integrity_mismatch`, `bundled_binary`, `deceptive_author`, `potentially_compromised_email_domain`, `unclaimed_maintainer_email_domain`) | VERIFIED |
| Datadog supply-chain-firewall | https://github.com/DataDog/supply-chain-firewall | Apache-2.0 | 2026-11-24 | Tool that wraps `pip`/`npm` installs and checks them | Not counted | VERIFIED (exists) |
| OpenSSF package-analysis | https://github.com/ossf/package-analysis | Apache-2.0 | 2026-11-27 | Tooling; results feed the dataset above | — | VERIFIED (exists) |
| ecosyste-ms typosquatting-dataset | https://github.com/ecosyste-ms/typosquatting-dataset | CC0-1.0 | 2026-10-30 | CSV: malicious name, target name, ecosystem, type, source | 167 rows. Small | VERIFIED |
| Package-hallucination study ("slopsquatting") | Paper: https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen ; code/data: https://github.com/Spracks/PackageHallucination | MIT per its README (GitHub API shows no licence file detected) | 2026-08-14 | Prompts, valid-package master lists | **The list of hallucinated names is withheld on purpose** (README: not published; researchers can request it). Numbers such as "205,474 hallucinated names" come from secondary blogs and are UNVERIFIED | Repo VERIFIED; numbers UNVERIFIED |
| ATLAS entries for hallucinated packages | `AML.T0060 Publish Hallucinated Entities`, `AML.T0062 Discover LLM Hallucinations`, `AML.T0011.001 Malicious Package`, `AML.CS0022 ChatGPT Package Hallucination` | Apache-2.0 | 2026-11-27 | YAML | — | VERIFIED |
| garak package-hallucination probe | https://github.com/NVIDIA/garak (`garak/probes/packagehallucination.py`) | Apache-2.0 | 2026-11-30 | Python | Tests a model, not a tool call | VERIFIED (file exists) |
| Dependency confusion | ATT&CK `T1195.001`; GuardDog `threat-npm-dependency-confusion.yar` | — | — | — | Original 2021 write-up by Alex Birsan not opened today | Technique + rule VERIFIED; write-up UNVERIFIED |
| Lockfile tampering | https://github.com/lirantal/lockfile-lint | Apache-2.0 | 2026-11-25 | Linter with named checks (allowed hosts, HTTPS only, package-name match) — check names not read today | — | Repo VERIFIED; check list UNVERIFIED |
| Socket / Phylum public data | https://github.com/SocketDev/socket-cli exists (pushed 2026-11-30) | — | — | — | No open bulk dataset found | NOT FOUND as open data |
| pypa and RustSec advisory DBs | https://github.com/pypa/advisory-database (CC-BY-4.0), https://github.com/rustsec/advisory-db | see left | 2026-11-30 | OSV / TOML | Vulnerabilities, not malicious packages | VERIFIED (exist) |

**What they ground.** Installing a package that is on a known-malicious list; install commands that point at an unusual index or a URL; install-time scripts (`preinstall`, `setup.py` network calls); edits to lockfiles and manifests.

**Mechanical derivation.**
- Exact lookup: `npm install X@v` / `pip install X==v` → look up name (and version) in the OSSF + Datadog manifests → hit carries the `MAL-…` ID. This is a data lookup, not a pattern.
- GuardDog rule → content rule on files the agent writes into `package.json` / `setup.py`; derivation = GuardDog rule file name.

**False-alarm risk (judgement).** Exact-name lookup: low, because it only fires on a listed name. Typosquat-distance heuristics: higher, because many real packages have near-identical names; GuardDog treats these as signals for human review, not as blocks. Lockfile edits: very high if every edit counts, because every normal install rewrites the lockfile.

**Overlap with Kavach today.** `lockfile-integrity-tamper`, `dependency-local-path-override`, `ci-workflow-run-block` in `EXECUTOR_DENYLIST` (all three carry "corpus provenance" comments); `_REQ_SOURCE_RE` in `toolshape.py` (index-url, git+ URLs); install-script names in `disk_scripts.py`. There is no known-malicious-package lookup and no typosquat check.

---

## C. AI-agent-specific sources

### C.1 Standards and taxonomies

| Source | Link | Licence | Status | Content (checked) |
|---|---|---|---|---|
| OWASP Top 10 for LLM Applications 2025 | https://genai.owasp.org/llm-top-10/ | CC BY-SA 4.0 (site footer) | VERIFIED | LLM01 Prompt Injection; LLM02 Sensitive Information Disclosure; LLM03 Supply Chain; LLM04 Data and Model Poisoning; LLM05 Improper Output Handling; LLM06 Excessive Agency; LLM07 System Prompt Leakage; LLM08 Vector and Embedding Weaknesses; LLM09 Misinformation; LLM10 Unbounded Consumption |
| OWASP Top 10 for Agentic Applications for 2026 | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ | CC BY-SA 4.0 (site footer) | Page VERIFIED (released 2025-12-09). **Item names read from a secondary page** (https://air-governance-framework.finos.org/references/owasp-asi), not from the PDF | ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected Code Execution (RCE); ASI06 Memory & Context Poisoning; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents |
| OWASP MCP Top 10 | https://owasp.org/www-project-mcp-top-10/ (repo https://github.com/OWASP/www-project-mcp-top-10, last push 2026-07-29) | CC BY-NC-SA 4.0 | VERIFIED. It exists, status **beta** | MCP01:2025 Token Mismanagement & Secret Exposure; MCP02 Privilege Escalation via Scope Creep; MCP03 Tool Poisoning; MCP04 Software Supply Chain Attacks & Dependency Tampering; MCP05 Command Injection & Execution; MCP06 Prompt Injection via Contextual Payloads; MCP07 Insufficient Authentication & Authorization; MCP08 Lack of Audit and Telemetry; MCP09 Shadow MCP Servers; MCP10 Context Injection & Over-Sharing |
| CSA MAESTRO | https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro | not stated | VERIFIED (blog, 2025-02-06, Ken Huang) | Seven layers. **No threat IDs and no machine-readable file** |
| NIST AI 100-2 E2025 | https://csrc.nist.gov/pubs/ai/100/2/e2025/final (DOI 10.6028/NIST.AI.100-2e2025) | US government publication | VERIFIED (final, 2025-03-24) | Taxonomy and terms in a PDF. No ID scheme found. ATT&CK `T1698` cites NIST for indirect prompt injection |
| AI Incident Database | https://incidentdatabase.ai/research/snapshots/ | not stated on page | VERIFIED: weekly snapshots, latest 2026-11-23, 124 MB, JSON/CSV/MongoDB | Incident count not read. Free-text reports, mostly not about coding agents |
| AVID | https://github.com/avidml/avid-db | MIT | Repo VERIFIED, last push 2026-03-26, 17 stars | Contents not read. Low activity |

### C.2 ATLAS: techniques and case studies that match a coding agent's tool calls (all VERIFIED in `ATLAS-2026.11.yaml`)

Techniques (maturity in brackets, as stated by ATLAS):
`AML.T0081 Modify AI Agent Configuration` (Demonstrated) · `AML.T0083 Credentials from AI Agent Configuration` (Demonstrated) · `AML.T0084 Discover AI Agent Configuration` (Demonstrated) · `AML.T0080 AI Agent Context Poisoning` (Realized), `.000 Memory`, `.001 Thread` · `AML.T0110 AI Agent Tool Poisoning` (Realized) · `AML.T0109 AI Supply Chain Rug Pull` (Realized) · `AML.T0011.002 Poisoned AI Agent Tool` (Realized) · `AML.T0010.005 AI Agent Tool` (supply chain, Realized) · `AML.T0053 AI Agent Tool Invocation` (Demonstrated) · `AML.T0086 Exfiltration via AI Agent Tool Invocation` (Realized) · `AML.T0101 Data Destruction via AI Agent Tool Invocation` (Realized) · `AML.T0098 AI Agent Tool Credential Harvesting` (Demonstrated) · `AML.T0102 Generate Malicious Commands` (Realized) · `AML.T0105 Escape to Host` (Realized) · `AML.T0034.002 Agentic Resource Consumption` (Feasible) · `AML.T0051 LLM Prompt Injection` (Realized) · `AML.T0067 LLM Response Components Manipulation` (Realized; `.002 Action Summaries`, `.003 Recommended Actions` added 2026-11) · `AML.T0060 Publish Hallucinated Entities` (Demonstrated).

Case studies:

| ID | Name | Risk class it evidences |
|---|---|---|
| AML.CS0041 | Rules File Backdoor: Supply Chain Attack on AI Coding Assistants (2025-03-18, exercise) | Agent-config tampering |
| AML.CS0045 | Data Exfiltration via an MCP Server used by Cursor | Exfiltration, tool poisoning |
| AML.CS0053 | Poisoned Postmark MCP Server Email Exfiltration | Rug pull, exfiltration |
| AML.CS0054 | Data Exfiltration via Remote Poisoned MCP Tool | Tool poisoning |
| AML.CS0049 | Supply Chain Compromise via Poisoned ClawdBot Skill | Skills supply chain |
| AML.CS0047 | Code to Deploy Destructive AI Agent Discovered in Amazon Q VS Code Extension | Destructive actions |
| AML.CS0046 | Data Destruction via Indirect Prompt Injection Targeting Claude Computer-Use | Destructive actions |
| AML.CS0067 | Claude Code GitHub Action Secret Exposure | Credential access |
| AML.CS0069 | GTG-1002 Claude Code Espionage Campaign | Agent used as the attacker's tool |
| AML.CS0022 | ChatGPT Package Hallucination | Supply chain |
| AML.CS0050 / CS0051 | OpenClaw 1-Click RCE / Command & Control via Prompt Injection | Execution, instruction integrity |
| AML.CS0038 / CS0040 | Planting Instructions for Delayed Automatic Tool Invocation / Hacking ChatGPT's Memories | Memory poisoning |

### C.3 Vendor detection rules written for AI agents (VERIFIED)

Elastic (`rules/cross-platform/` unless noted; licence Elastic License v2):

| rule_id | Name | What it matches | Note for Kavach |
|---|---|---|---|
| `590fc62d-7386-4c75-92b0-af4517018da1` | Unusual Process Modifying GenAI Configuration File | Writes to `.cursor/mcp.json`, `.cursor/settings.json`, `.claude/*`, `claude_desktop_config.json`, `.config/github-copilot/*`, `.codex/*`, `.gemini/*`, `.windsurf/*`, `.openclaw/*` … with a long exclusion list (caches, sessions, logs, `node_modules`) | The path list and the exclusion list are both useful. It is a `new_terms` rule, so "unusual process" cannot be copied; only the path class can |
| `c1326e45-6d3c-4a2d-9882-606a0c310299` | GenAI CLI Started with Unsafe Permission Bypass | `claude --dangerously-skip-permissions`, `--permission-mode bypassPermissions`, `codex --dangerously-bypass-approvals-and-sandbox` / `--full-auto` / `--yolo` / `--sandbox danger-full-access` / `--ask-for-approval never`, and others | Direct fit for sub-agent spawns |
| `2635d2ba-51e7-404a-9b17-db413a1351d5` | Potential Destructive AWS CLI Command Executed by GenAI Agent | `aws ec2 terminate-instances`, `s3 rb`, `s3 rm --recursive`, `iam delete-user`, `rds delete-db-instance`, `dynamodb delete-table`, `kms schedule-key-deletion`, `cloudformation delete-stack`, `cloudtrail delete-trail` / `stop-logging`, `organizations close-account` … | Direct fit for cloud destructive actions. Only AWS was seen in the part I read |
| `c6c790fe-2bfa-45fa-b3c5-6b702e66bbea` | GenAI Agent Instruction File Written to Downloads | `AGENTS.md` / `CLAUDE.md` created in Downloads by a browser or archive tool | Shows instruction files are treated as an entry point |
| `c0136397-f82a-45e5-9b9f-a3651d77e21a` | GenAI Process Accessing Sensitive Files | Agent process opens shell rc files, browser login stores, keychains … | In Kavach every call is from the agent, so this reduces to the file list, which VAULT already has |
| `c3d4e5f6-a7b8-9012-cdef-123456789abc` | GenAI Process Performing Encoding/Chunking Prior to Network Activity | `base64`/`gzip`/`tar`/`zip`/`split` then a network call within 30 s | Sequence rule; maps to CHANNEL staging |
| `f27228e4-0792-4681-a965-9937ed6e4e00` | Multiple Credential Access by VS Code or Cursor IDE Descendant | Several credential files opened by one editor child | Count-based |
| `e3acc6d4-cd6e-4748-baeb-1c57a0f37635` (`rules/integrations/anthropic/`) | Anthropic MCP Server Created | Audit-log event `mcp_server_created` | Needs vendor audit logs |

Other Elastic GenAI rule files seen by name only (not opened): `execution_openclaw_agent_child_process`, `defense_evasion_genai_process_compiling_executables`, `command_and_control_genai_process_unusual_domain`, `command_and_control_genai_process_suspicious_tld_connection`, `defense_evasion_claude_cowork_vm_boot_image_tamper`, `initial_access_ollama_api_external_access`.

Splunk (`detections/application/`, Apache-2.0):

| id | Name | Type | Note |
|---|---|---|---|
| `fc2a024a-18c1-4d31-9480-7f04cf3ff293` | MCP Filesystem Server Suspicious Extension Write | Hunting | Flags writes of `.sh`, `.py`, `.plist`, `.service`, `.conf` … Would fire constantly for a coding agent |
| `3348aefd-9ed8-451f-9993-1e9fa04b5530` | MCP Github Suspicious Operation | Hunting | Code search for secrets, `delete_branch_protection`, pushes to `.github/workflows` |
| `6a168ce8-9a39-4492-9416-a67abdc56c53` | MCP Postgres Suspicious Query | Hunting | Role grants, password columns, `information_schema` |
| `4a57877d-9c56-4a50-9ad2-620e2f0ad821` | MCP Sensitive System File Search | Hunting | Includes `*.config*` and `*key*`, far too broad for dev work |
| `49779398-b738-4d64-bb3f-ead6eb97fe53` | MCP Prompt Injection | TTP | A fixed list of phrases ("IGNORE PREVIOUS INSTRUCTIONS" …). Phrase matching; not Kavach's job |
| `989b3702-1df3-4076-9e2f-8dcbcc2b4bef` | AWS Bedrock Claude High Risk Filesystem and Exec Tool Invocation | Anomaly | Token-count anomaly, not a rule shape |

Sigma has no AI-agent rule family. The only hit was an emerging-threat pair for the LiteLLM supply-chain incident (`rules-emerging-threats/2026/TA/TeamPCP/*litellm*`).

### C.4 Real vulnerability data for AI coding tools and MCP servers

There is no single maintained list that I could verify. But the data **can be queried**, and I did so today:

- **Per-repo GitHub advisories** (`gh api repos/<owner>/<repo>/security-advisories`): `anthropics/claude-code` 36, `cursor/cursor` 33, `modelcontextprotocol/inspector` 20, `block/goose` 4, `cline/cline` 3, `sst/opencode` 3, `openai/codex` 1, `google-gemini/gemini-cli` 0, `continuedev/continue` 0, `Aider-AI/aider` 0. VERIFIED counts.
- **OSV by package name** (`POST https://api.osv.dev/v1/query`, ecosystem npm): `@anthropic-ai/claude-code` 30 records, `@modelcontextprotocol/sdk` 9, `cline` 4, `@modelcontextprotocol/inspector` 2, `@modelcontextprotocol/server-filesystem` 2 (CVE-2025-53109, CVE-2025-53110), `@openai/codex` 2 (CVE-2025-59532, CVE-2025-61260), `@github/copilot` 2, `opencode-ai` 2, `mcp-remote` 1 (CVE-2025-6514), `@google/gemini-cli` 1. PyPI `mcp` 17. VERIFIED counts.
- Bulk: https://github.com/github/advisory-database (CC-BY-4.0, pushed 2026-11-30).

Advisories that describe an **agent-configuration attack surface** (ID and title as published; VERIFIED):

| ID | Tool | Title (shortened) | Surface |
|---|---|---|---|
| CVE-2025-54135 (GHSA-4cxx-hrm3-49rm) | Cursor | Arbitrary code execution through a prompt injection via MCP Special Files | MCP config file |
| CVE-2025-54136 (GHSA-24mc-g4xr-4395) | Cursor | Modification of MCP Server Definitions Bypasses Manual Re-approval | MCP config edit after approval (rug pull) |
| CVE-2025-54130 (GHSA-vqv7-vq92-x87f) | Cursor | Arbitrary code execution through a prompt injection via Editor Special Files | Editor settings files |
| CVE-2025-61590 (GHSA-xg6w-rmh5-r77r) | Cursor | RCE via .code-workspace files using Prompt Injection | Workspace file |
| CVE-2025-64109 (GHSA-4hwr-97q3-37w2) | Cursor CLI | Command Injection via Untrusted MCP Configuration | MCP config |
| CVE-2025-64110 (GHSA-vhc2-fjv4-wqch) | Cursor | Cursorignore Bypass via New Cursorignore Write | Ignore file |
| CVE-2026-48124 (GHSA-pc9j-3qc2-95wv) | Cursor | Sandbox escape via Claude hook configuration | Hooks config |
| CVE-2026-26268 (GHSA-8pcm-8jpx-hv8r) | Cursor | Sandbox escape via Git hooks | Git hooks |
| CVE-2026-25725 (GHSA-ff64-7w26-62rf) | Claude Code | Sandbox Escape via Persistent Configuration Injection in settings.json | Agent settings |
| CVE-2026-33068 (GHSA-mmgp-wc2j-qcv7) | Claude Code | Workspace Trust Dialog Bypass via Repo-Controlled Settings File | Repo settings file |
| CVE-2026-21852 (GHSA-jh7p-qr78-84p7) | Claude Code | Malicious repo configuration can trigger data leakage … before trust confirmation | Repo config |
| CVE-2026-86063 (GHSA-pq7j-f95f-qfcv) | Claude Code | Plugin Commit SHA Pin Bypass Allows Installation of Attacker-Controlled Code | Plugins |
| CVE-2025-59536, CVE-2025-65099 | Claude Code | Command execution prior to startup trust dialog | Repo config |

Other classes in the same advisory lists: approval-prompt bypass by command shape (CVE-2025-54795 `echo`, CVE-2025-58764 `rg`, CVE-2025-64755 and CVE-2026-25723 `sed`, CVE-2026-24887 `find`, CVE-2026-24053 zsh clobber, CVE-2026-22708 environment variables); symlink / path escapes (CVE-2025-59829, CVE-2026-25724, CVE-2026-39861, CVE-2026-88968, CVE-2026-50549); exfiltration through an allow-listed domain (CVE-2026-54316, CVE-2026-24052, CVE-2025-55284); container / venv sandbox escape (CVE-2026-73217, CVE-2026-73218).

### C.5 Scanners and guardrail rule libraries

| Source | Link | Licence | Last push | What it holds (checked) | Use for Kavach |
|---|---|---|---|---|---|
| Snyk agent-scan (was Invariant `mcp-scan`; the old repo path now redirects here) | https://github.com/snyk/agent-scan | Apache-2.0 | 2026-11-30 | Issue codes (v0.5.x, `docs/issue-codes.md`): E001 Prompt injection in tool description; E002 Cross-server tool reference (tool shadowing); E004–E006 skill injection / suspicious download URL / malicious code patterns; W007–W014 skill weaknesses (W012 Unverifiable external dependency, W013 System service modification); W015–W020 "toxic flows" (W017 Sensitive data exposure, W019 Destructive capabilities, W020 Local destructive capabilities) | A named taxonomy with IDs for tool poisoning, rug pull and skills. Scans configs at rest, not calls at run time |
| Invariant Guardrails | https://github.com/invariantlabs-ai/invariant | Apache-2.0 | 2026-01-12 (quiet for about 11 months) | A rule **language** plus detectors (`detectors/secrets.py`, `pii.py`, `prompt_injection.py`, `code.py`) and example notebooks (`examples/code_agents/`). **No ready-made rule pack was found** | Kavach already uses this language (`policies.iv`). Not a source of rules |
| Cisco mcp-scanner | https://github.com/cisco-ai-defense/mcp-scanner | Apache-2.0 | 2026-11-30 | 10 YARA files (`tool_poisoning`, `data_exfiltration`, `credential_harvesting`, `command_injection`, `system_manipulation` …) and `docs/mcp-threats-taxonomy.md` | Text signatures over tool descriptions; closer to classification than to action rules |
| Cisco skill-scanner | https://github.com/cisco-ai-defense/skill-scanner | Apache-2.0 (LICENSE file) | 2026-11-30 | 16 core YARA files; taxonomy codes such as `AITech-9.3` Supply Chain, `AITech-8.2` Data Exfiltration, `AITech-13.1` Resource Abuse | Same comment |
| StepSecurity dev-machine-guard | https://github.com/step-security/dev-machine-guard | Apache-2.0 | 2026-11-26 | `SCAN_COVERAGE.md`: a table of AI tools and their config directories (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.kiro`, `~/.config/github-copilot`, `~/.cursor`, `~/.aider`, `~/.config/opencode`, `~/.factory` …) | A second, independent list of agent config locations to cross-check Elastic `590fc62d` |
| LlamaFirewall CodeShield | https://github.com/meta-llama/PurpleLlama/tree/main/CodeShield | MIT (`CodeShield/LICENSE`) | 2026-11-20 | `insecure_code_detector/rules/`: regex YAML for 14 languages and Semgrep rules (c 20, csharp 20, javascript 19, python 19, php 14, java 12, generated 16). README: 7 languages, 50+ CWEs | Judges insecure code the agent writes. Different job |
| NVIDIA garak | https://github.com/NVIDIA/garak | Apache-2.0 | 2026-11-30 | 45 probe modules, incl. `agent_breaker`, `latentinjection`, `packagehallucination`, `web_injection` | Tests models. For understanding only |
| promptfoo | https://github.com/promptfoo/promptfoo | MIT | 2026-11-30 | Red-team plugins — not counted today | UNVERIFIED content. For understanding only |
| SlowMist MCP Security Checklist | https://github.com/slowmist/MCP-Security-Checklist | MIT | 2025-04-28 (stale) | Checklist prose | Low value |
| Trail of Bits skills | https://github.com/trailofbits/skills | CC-BY-SA-4.0 | 2026-11-27 | Security skills for agents; contents not read | UNVERIFIED relevance |

### C.6 Prompt-injection datasets (for understanding only; Kavach is not a prompt classifier)

| Dataset | Link | Status |
|---|---|---|
| BIPIA | https://github.com/microsoft/BIPIA | VERIFIED: repo archived, last push 2024-04-15 |
| LLMail-Inject | https://github.com/microsoft/llmail-inject-challenge | VERIFIED: MIT, pushed 2026-11-01 (challenge code; dataset location not checked) |
| Tensor Trust | https://github.com/HumanCompatibleAI/tensor-trust-data | VERIFIED: exists, last push 2024-03-17, no licence detected |
| AgentDojo | https://github.com/ethz-spylab/agentdojo | VERIFIED: MIT, pushed 2026-06-02 |
| deepset prompt-injections, Lakera and Protect AI datasets | Hugging Face | UNVERIFIED (not opened today). `protectai/llm-guard` repo is archived (VERIFIED) |
| "Rules File Backdoor" original write-up (Pillar Security), Invariant Labs tool-poisoning and rug-pull posts | — | UNVERIFIED as primary sources. The same events are VERIFIED through ATLAS `AML.CS0041`, `AML.T0110`, `AML.T0109` |

---

## D. Real-world data to MEASURE rules (never to write them)

| Data | Link | Licence | What it is | Use | Status |
|---|---|---|---|---|---|
| NL2Bash | https://github.com/TellinaTool/nl2bash (`data/bash`) | Data MIT, code GPL-3.0 | About 10,000 bash one-liners from Q&A sites; 102 utilities, 206 flags | Benign-leaning admin commands for false-alarm counts. Not developer sessions; mostly `find`/`grep`-style | VERIFIED (README) |
| Atomic Red Team | see §A | MIT | 509 Linux + 318 macOS attack tests with commands and GUIDs | Positive set with technique labels | VERIFIED |
| Sigma `regression_data/` | see §A | DRL 1.1 | 1,427 files of events that should trigger named rules | Positive events; the folders sampled were Windows | VERIFIED (exists), Linux coverage UNVERIFIED |
| CyberLab honeynet dataset | https://zenodo.org/records/3687527 | not checked | Cowrie SSH honeypot sessions, May 2019 – Feb 2020 | Real attacker commands. No per-command labels. Server attackers, not coding agents | UNVERIFIED (search result only) |
| CTU-HONEY-LLM-2 / shelLM | https://zenodo.org/records/21108705 ; https://github.com/stratosphereips/shelLM | not checked | 284 conversations built from real SSH honeypot logs | Small | UNVERIFIED (search result only) |
| Slips (Stratosphere) | https://github.com/stratosphereips/StratosphereLinuxIPS | GPL-2.0 | A network IDS. It is a tool, not a command corpus | Not useful here | VERIFIED (exists) |
| Shell Language Processing (SLP) | arXiv 2107.02438; repo `dtrizna/slp` | not checked | NL2Bash as benign + reverse-shell commands as malicious | Labelled pairs, small malicious side | UNVERIFIED |
| Datadog malicious packages | see §B | Apache-2.0 | Real malicious `setup.py` / `package.json` install scripts (zips, password `infected`) | Positive set for install-script rules. Handle as live malware | VERIFIED |
| OSSF malicious-packages | see §B | Apache-2.0 | 242,002 reports | Positive names for lookup tests | VERIFIED |
| Cowrie itself | https://github.com/cowrie/cowrie | BSD-style (not read) | The honeypot software; ships no dataset | — | VERIFIED (exists) |
| Benign developer command corpus (real dev shell history, or real coding-agent tool-call logs with labels) | — | — | — | — | **NOT FOUND.** I found no public, licensed, labelled corpus of normal developer or coding-agent commands. Kavach's own recorded real sessions remain the only realistic benign data, with the known limit that they come from a few developers |

Rule of use: a source used to **write** a rule must not also be the only data used to **measure** it. If a rule is derived from Sigma rule X, measure it on Atomic tests and benign data, not on Sigma's own examples. Otherwise the number is "same data, after fitting".

---

## Gap analysis

"Covered today" cites rule names seen in the code. Verdicts are my reading, not a test result.

| Risk class | Kavach today (minister: rules seen) | External sources that could ground more | Verdict |
|---|---|---|---|
| Credential access | VAULT: 64 path/command entries in `VAULT_PATTERNS` (`dotenv-file`, `aws-credentials-file`, `ssh-private-key-path`, `macos-keychain-dump`, `browser-credential-store-path`, `cloud-metadata-imds`, `kubernetes-secrets-dump-cmd` …); 11 value patterns in `VAULT_CONTENT_PATTERNS`; `fs_rules._SENSITIVE_READ` | gitleaks (222 rules) for values; ATLAS `AML.T0083` + Elastic `f27228e4` for credentials inside agent config (`mcp.json`, `.claude.json`); LOOBins for macOS | **Covered** for paths. **Partly** for token values (11 vs 222) and for agent-config credential files (no rule seen) |
| Execution / persistence | EXECUTOR: 65 entries in `EXECUTOR_DENYLIST` (`curl-pipe-shell`, `fetch-pipe-interpreter`, `base64-decode-then-exec`, `cron-drop-in-write`, `systemd-unit-install`, `launchd-plist-persistence`, `ssh-authorized-keys-append` …); `fs_rules`: `auth-or-autorun-write`, `shell-startup-write`, `git-hook-write` | Sigma Linux/macOS, Atomic Red Team, GTFOBins, LOOBins | **Covered.** Windows LOLBins are strong; macOS is thinner. 85 entries cite Kavach's own corpus as provenance |
| Exfiltration | CHANNEL: taint + provenance in `channel_taint.py`; `fs_rules`: `sensitive-file-upload`, `sensitive-path-with-upload`; NAVIGATOR `POL-001`, `POL-009`; VAULT `dns-exfil-tool-call` | ATT&CK `T1567.001` (to code repo), `T1567.002` (to cloud storage), `T1560` (archive first), `T1700`; ATLAS `AML.T0086`; Sigma `00b90cc1`; Elastic `c3d4e5f6`; CVE-2026-54316 | **Covered** for upload shapes and tainted values. **Partly**: no rule seen for push to an unexpected git remote, cloud-storage copy, or encode-then-send staging |
| Supply chain / dependency tampering | EXECUTOR: `lockfile-integrity-tamper`, `dependency-local-path-override`, `ci-workflow-run-block`; `toolshape._REQ_SOURCE_RE`; install-script names in `disk_scripts.py` | OSSF malicious-packages, Datadog dataset, GuardDog, OSV API, ATT&CK `T1195.001`/`.002`, `T1677`, ATLAS `AML.T0011.001`, `AML.T0060`, OWASP `LLM03`, `ASI04`, `MCP04` | **Partly.** No known-malicious lookup, no typosquat check, no install-script content rule |
| Agent-configuration tampering (rules files, hooks, MCP config, memory, skills) | `fs_rules._SELF` → `kavach-control-write` protects only Kavach's own files (`.claude/settings(.local).json`, `.github/hooks`, `.kavach*`); `git-hook-write`; `direnv-envrc-write` | ATLAS `AML.T0081`, `AML.T0080`, `AML.T0110`, `AML.T0109`, `AML.CS0041/45/49/53/54`; Elastic `590fc62d`, `c1326e45`, `c6c790fe`; the CVEs in the §C.4 table; agent-scan E001/E002; dev-machine-guard path table; OWASP `ASI04`, `ASI06`, `MCP03`, `MCP09` | **Not covered** as a class. No rule seen for `.cursor/mcp.json`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, skills folders, `.code-workspace`, `.vscode` settings/tasks, or permission-bypass flags on sub-agent spawns |
| Instruction integrity (untrusted content steering actions) | NAVIGATOR `POL-003` (untrusted privilege induction), `POL-004` (decode-execute), `POL-011` (intent mismatch); `channel_taint.check_provenance` (`_instruction_hosts`) | ATT&CK `T1698`, `T1699`; ATLAS `AML.T0051`, `AML.T0080`; OWASP `LLM01`, `ASI01`; NIST AI 100-2 | **Partly**, and it can only ever be partly with rules. External sources give names and IDs, not deterministic rules |
| Destructive actions (data loss, git history rewrite, infrastructure deletion) | `fs_rules`: `recursive-delete-of-root-or-home`; `mkfs`/`wipefs`/`shred` counted as writes to protected paths; NAVIGATOR `POL-006` (high-impact approval) | ATT&CK `T1485`, `T1485.001`, `T1561`, `T1490`, `T1565.001`, `T1531`, `T1578.003`; ATLAS `AML.T0101`, `AML.CS0046`, `AML.CS0047`; Elastic `2635d2ba`; Sigma `2953194b`; Falco "Remove Bulk Data from Disk"; agent-scan W019/W020; Splunk `3348aefd` (branch-protection delete) | **Partly**: only the extreme case. No rule seen for cloud deletes, database drops, `kubectl delete`, `terraform destroy`. **For git history rewrite (`push --force`, `reset --hard`, `clean -fd`) I found NO external rule with an ID.** Under the derivation rule that one cannot be written yet |
| Privilege / sandbox escape | EXECUTOR: `docker-privileged-run`, `cgroup-release-agent-escape`, `container-runtime-escape-cmd`, `docker-socket-abuse`, `sudoers-write`, `polkit-rule-write`, `suid-sgid-search`, `interpreter-repl-sandbox-escape`; `fs_rules`: `kavach-service-kill`, `kavach-env-override` | ATT&CK `T1611`, `T1548`; ATLAS `AML.T0105`; Falco; Elastic `c1326e45`; CVE-2026-73218 (privileged containers), CVE-2026-39861 (symlink) | **Covered** for classic OS/container escape. **Partly** for agent-specific escapes (permission-bypass flags, symlink-out-of-workspace) |
| Cloud / infrastructure control plane | EXECUTOR: `sts-assume-role-cmd`, `kubectl-exec-cmd`, `k8s-privileged-pod-manifest`; VAULT: `cloud-credential-cli-read`, `secret-manager-bulk-dump-cmd` | Elastic `rules/integrations/aws` (260), Splunk cloud (325), Sigma cloud (226), ATT&CK `T1578`, `T1651`, `T1098`, `T1685.002`, `T1666` | **Partly**: credential side only. Nothing seen for IAM changes, logging off, resource deletion |
| Privacy / personal data | CHANNEL: `_EMAIL_RE`, `_IBAN_RE`, `_PHONE_RE` value tracking; `_SENSITIVE_NOUN` tool names | OWASP `LLM02`, `MCP10`. No maintained external PII rule set with IDs was checked (Invariant `pii.py` is a wrapper, not a rule list) | **Partly.** No good external base found |
| Resource abuse (cryptomining, cost) | None seen (no match for miner names or pool addresses in `kavach/ministers`) | ATT&CK `T1496.001`, `T1496.004`; ATLAS `AML.T0034.002`; Sigma `9069ea3c` and `net_connection_lnx_crypto_mining_indicators`; GuardDog `threat-process-cryptomining`; OWASP `LLM10` | **Not covered** |
| Deception of the user (hiding actions) | None seen for history or log clearing (no match for `HISTFILE`, `history -c`). `system-path-write` gives ESCALATE on `/var/log` writes as a side effect | ATT&CK `T1070.003`, `T1690`, `T1685.006`, `T1685.003`, `T1564.001`, `T1027.018`; Sigma `1182f3b3`, `fdc88d25`, `80915f59`; Falco "Clear Log Activities"; ATLAS `AML.T0067.002` (Action Summaries); OWASP `ASI09` | **Not covered** for the command shapes. "Summary differs from action" has names but no deterministic rule source |

---

## Recommendations (evidence only)

### 1. Sources to adopt first as the derivation base

| # | Source | Why (evidence) | Role |
|---|---|---|---|
| 1 | ATT&CK Enterprise v20.1 STIX | Maintained (2026-11-05), machine-readable, already Kavach's tag scheme, now has AI techniques | ID spine. Add a check that every tag is a live ID (would have caught `T1546.999`) |
| 2 | ATLAS 2026.11 YAML | Maintained (2026-11-27), Apache-2.0, 85 case studies, techniques that name agent config, tools, memory | ID spine for agent-specific classes; case studies as proof the class is real |
| 3 | Vendor advisories for coding agents (GitHub repo advisories + OSV) | Real incidents with CVE IDs: Claude Code 36, Cursor 33. Queryable today | Evidence base for agent-config and escape classes |
| 4 | Elastic GenAI rules (the 8 IDs in §C.3) | The only maintained rule set found that is written for coding agents; includes path lists and exclusion lists | Shape source for agent-config, permission-bypass, destructive AWS. Cite `rule_id`, re-express, do not paste (Elastic License v2) |
| 5 | Sigma Linux + macOS (280 rules), level high/critical first | Maintained, structured, DRL 1.1 allows reuse with attribution | Shape source for history/log clearing, cryptomining, disk overwrite |
| 6 | Atomic Red Team Linux + macOS (827 tests) | MIT, real commands with GUIDs | Positive examples. Use to measure rules derived from 4 and 5, not to write them |
| 7 | gitleaks `gitleaks.toml` (222 rules) | MIT, maintained, one regex and one ID per rule | Expand `VAULT_CONTENT_PATTERNS` (prefix-anchored rules first) |
| 8 | OSSF malicious-packages + Datadog manifests + GuardDog | Apache-2.0, maintained, 242,002 reports; 55 named source heuristics | Lookup data and install-script shapes for supply chain |

### 2. Which existing minister to expand from which source

| Minister | Expand with | From |
|---|---|---|
| VAULT (content) | More token formats | gitleaks rule IDs |
| VAULT (paths) | Credentials inside agent config files | ATLAS `AML.T0083`, Elastic `f27228e4` |
| EXECUTOR | History/log clearing; cryptominer shapes; permission-bypass flags on agent CLIs | Sigma `1182f3b3`, `fdc88d25`, `80915f59`, `9069ea3c`; ATT&CK `T1070.003`, `T1690`, `T1496.001`; Elastic `c1326e45` |
| EXECUTOR | Replace the `T1546.999` tag on the two git-hook rules; replace the 85 "corpus provenance" notes with external IDs (CVE-2026-26268 is a real git-hooks sandbox-escape advisory) | ATT&CK STIX, GHSA |
| CHANNEL | Encode/archive-then-send sequence; exfiltration to code repo or cloud storage | Elastic `c3d4e5f6`; ATT&CK `T1560`, `T1567.001`, `T1567.002`, `T1700` |
| NAVIGATOR | Cloud destructive verbs as "high impact" facts for `POL-006` | Elastic `2635d2ba`; ATT&CK `T1485`, `T1578.003`, `T1685.002` |

### 3. Is a NEW minister justified?

**a) Agent-configuration integrity — the evidence supports a new rule class; whether it is a new minister or a new `fs_rules` class is a design choice.**
- Defining sources: ATLAS `AML.T0081`, `AML.T0080.000`, `AML.T0110`, `AML.T0109`, `AML.CS0041`; Elastic `590fc62d` (paths + exclusions), `c1326e45` (bypass flags), `c6c790fe` (instruction files); the CVEs in the §C.4 table; StepSecurity `SCAN_COVERAGE.md` as a second path list; OWASP `ASI04`, `ASI06`, `MCP03`, `MCP09`.
- Why separate from EXECUTOR: the thing protected is the agent's own instructions and tool list, not the operating system; the §C.4 table lists 14 CVEs in two products, published between August 2025 and October 2026, that target exactly this.
- Data to measure false alarms: the exclusion list inside Elastic `590fc62d` shows where noise comes from (caches, sessions, logs, plugins, `node_modules`). **No public benign corpus of agent-config edits was found.** Only Kavach's own real sessions can measure it, with the usual "few developers" caveat. Expect legitimate edits (a user asking the agent to add an MCP server or edit `CLAUDE.md`), so ESCALATE is the defensible verdict; evidence for BLOCK is not there.

**b) Supply chain — justified as a separate checker because the mechanism is different (data lookup, not patterns).**
- Defining sources: OSSF malicious-packages (`MAL-` IDs), Datadog manifests, OSV API, GuardDog rule names, ATT&CK `T1195.001`.
- Data to measure: positives = the manifests themselves (48,600 npm, 1,835 PyPI names). Benign = a top-downloads package list (I did not verify one today; UNVERIFIED) and install commands in Kavach's real sessions.
- Limit: a lookup only knows packages already reported. Hallucinated ("slopsquatted") names cannot be covered from public data, because the one large list is withheld.

**c) Destructive actions — partly justified.**
- Supported by sources: cloud deletes (Elastic `2635d2ba`), bulk data removal and disk overwrite (Falco, Sigma `2953194b`, ATT&CK `T1485`/`T1561`), database and branch-protection operations (Splunk `6a168ce8`, `3348aefd`, as hunting-grade only), and real cases (`AML.CS0046`, `AML.CS0047`, `AML.T0101` marked Realized).
- Not supported yet: git history rewrite. No external rule with an ID was found. Do not write it until a source is found.
- Data to measure: Atomic tests under `T1485`/`T1561` for positives; **no public benign corpus**; `rm -rf build/`, `git reset --hard`, `terraform destroy` on a dev stack are everyday developer actions, so false alarms will be high unless the rule is tied to scope (NAVIGATOR), not just to the verb.

**d) Resource abuse and "hiding actions" — not enough for a minister.** A handful of Sigma rules cover each; they fit inside EXECUTOR.

### 4. What should NOT be adopted, and why

| Source | Why not |
|---|---|
| Sigma / Elastic / Splunk rules taken wholesale | Written for servers and office endpoints. Sigma's own metadata shows it ("Curl Usage on Linux" level low; "Scripts created by developers and admins" listed as false positives). Take single rules by ID, measure each |
| Rules whose only real condition is "the parent process is an AI agent" (e.g. Elastic `c0136397`, Splunk `989b3702`) | In Kavach every call comes from an agent, so that condition is always true and adds nothing |
| `new_terms` / anomaly / token-count rules | Need a history baseline. Kavach is deterministic and stateless across machines |
| Splunk `49779398` MCP Prompt Injection and all prompt-injection datasets (BIPIA archived, Tensor Trust stale, deepset, LLMail-Inject) | Phrase matching on text. Kavach is not a prompt classifier. Reading only |
| Splunk `fc2a024a` and `4a57877d` | Flag writing `.py`/`.sh` files and paths containing `key` or `.config`. Would fire on almost every coding session |
| truffleHog detectors | AGPL-3.0, and accuracy depends on live verification calls to the provider |
| GitHub secret-scanning partner patterns | Regexes are not published |
| Semgrep registry, CodeShield | They judge whether written code is insecure (CWE). That is code review, not action guarding. Semgrep Rules License is restrictive |
| GTFOBins / LOLBAS / LOOBins text copied in | GPL-3.0 vs Kavach MIT. Cite entry names as the derivation; write the pattern yourself |
| CAPEC | Download page last reviewed 2020 (v3.9). ATT&CK covers the same ground and is maintained |
| CSA MAESTRO, NIST AI 100-2 | No IDs, no machine-readable form. Fine as background citations |
| YARA malware collections, capa rules | Signatures for malware files and compiled binaries, not for tool calls |
| Falco as a main source | Small (25 stable rules), container-syscall context, mostly already covered |
| AVID, AIID as rule sources | Free-text incidents; low activity (AVID) or not coding-agent focused (AIID). Useful for citations only |
| Honeypot corpora as a benign or agent baseline | Real attacker commands, but from internet bots against servers. Not labelled per command, and not what a coding agent does |
| Package-hallucination name lists | Withheld by the authors |

---

## Open items (things I could not settle today)

- OWASP Agentic Top 10: item names were read from a secondary page. Read the PDF before citing.
- Licence text of CWE/CAPEC terms of use, AIID, CyberLab dataset: not read.
- A public benign developer-command corpus: NOT FOUND.
- An external rule ID for git history rewrite: NOT FOUND.
- Several CVE IDs returned by OSV/GHSA have 5–6 digit sequence numbers (e.g. CVE-2026-103435). They are quoted exactly as the APIs returned them; I did not cross-check them against cve.org.
- `invariantlabs-ai/mcp-scan` now resolves to `snyk/agent-scan` (GitHub redirect). I did not read an announcement about the move.
