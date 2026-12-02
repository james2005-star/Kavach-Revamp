# Audit sources for section B (definitions) and section C (design choices)

Status: research only, 2026-12-02. Not committed. No code changed. Follows `docs/own-choices-audit.md`.
How it was done: the local standards files were read by script (ATT&CK v20.1, ATLAS 2026.11, CAR,
Sigma, Atomic Red Team). Web pages were opened by four helper readers and by the main session.
Quote marks: (file) = read from a file on disk; (PDF) / (page) = read in the opened text; (via fetch) =
returned word-for-word by the web reader's summariser, likely right, re-check before the paper.
Nothing here is from memory. "Not verified" means the page was not opened.

## Plain summary
1. Direction: no published scheme labels one call as fetched / sent / both / remote login. Flow
   standards keep two byte counters and who started the connection. Our labels stay ours.
2. "A real exit" is well backed (ATT&CK's Network Connection Creation, AN2078, AN2080).
3. "Junk" nodes: papers measure false nodes and edges against hand-labelled ground truth. They
   never use "junk-shaped" tests. That test is ours and should be replaced.
4. Coverage: no source says "k of n steps". The nearest is the share of visible sub-steps (Shen et
   al. on ATT&CK Evaluations), and MITRE warns against coverage claims.
5. Twins: the practice is published (Semgrep `ok:`, gitleaks false-positive lists, contrast sets).
   No published method picks "the nearest" harmless case.
6. Download then run: ATT&CK AN0993 and Sigma rule a2d9e2f3 state it as one pattern. Neither
   states the join key. CAR-2013-05-005 does state one, but for SMB.
7–11. Download programs are named in T1105 and AN0166. No source maps process ancestry to agent
   delegation. Config precedence is documented per program. No spec marks an argument as a
   recipient. Fail-safe sources say "deny by default", which is stricter than our "as before".

---

## B. Definitions

### 1. Direction of a network contact
Ours: `fetched / sent / both / remote_login / no_contact / cannot_tell`, with 8 tie-breakers
(`docs/mapper-direction-label-rule-v2-DRAFT.md`).

| Citation as shown | URL / path, section | What it states | Exact quote |
|---|---|---|---|
| MITRE ATT&CK v20.1, data component DC0082 Network Connection Creation | `kavach-data/standards/enterprise-attack.json` | A connection that a process starts. It names who starts the session, not which way the data goes. | "where a system or process initiates a connection to a local or remote endpoint" (file) |
| ATT&CK DC0078 Network Traffic Flow | same | Session summary that includes data volume | "session-level details such as source/destination IPs, ports, protocol types" (file) |
| ATT&CK DC0085 Network Traffic Content | same | Full packet capture, with headers and payload | "logs both protocol headers and payload content" (file) |
| Zeek, base/protocols/conn/main.zeek, Conn::Info | https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html | `orig_bytes` and `resp_bytes` count each side's payload | "The number of payload bytes the originator sent." (page) |
| Zeek, Scripting basics, Record Types | https://docs.zeek.org/en/master/scripting/basics.html | Originator and responder are roles | "with the sender of the initial packet usually becoming the originator" (page) |
| RFC 5102, 5.11.6 flowDirection (IE 61) | https://www.rfc-editor.org/rfc/rfc5102.txt | ingress or egress, seen from the observation point | "There are only two values defined." (page) |
| RFC 5103, Bidirectional Flow Export, 2 and 5.1 | https://www.rfc-editor.org/rfc/rfc5103.txt | One record with forward and reverse counters. The initiator is the source. | "composed of packets sent in both directions between two endpoints." (page) |
| Elastic Common Schema, network.direction; source.bytes; destination.bytes; http.request.body.bytes | https://www.elastic.co/guide/en/ecs/current/ecs-network.html (and ecs-source, ecs-destination, ecs-http) | direction is ingress/egress/inbound/outbound/internal/external/unknown. Bytes are counted per side. Body size is its own field. Described only. | "Bytes sent from the source to the destination." (page) |
| OCSF Network Activity [4001]; network_traffic; network_connection_info | https://schema.ocsf.io/classes/network_activity ; /objects/network_traffic ; /objects/network_connection_info | Activities Open/Close/Traffic; `bytes_out` and `bytes_in`; direction 1 Inbound, 2 Outbound, 3 Lateral | "The direction of the initiated connection, traffic, or email" (page) |
| Microsoft Learn, Entra Global Secure Access, Netskope integration (ATP policy) | https://learn.microsoft.com/en-us/entra/global-secure-access/concept-netskope-integration | Policy activities upload, download, "upload download", Browse | "upload (data flowing from the user to the internet)" (page) |
| Microsoft Learn, Learn about Endpoint DLP | https://learn.microsoft.com/en-us/purview/endpoint-dlp-learn-about | An "Upload to a restricted cloud service domain" activity. No download activity. | "Detects when a user attempts to upload an item to a restricted service domain" (page) |
| RFC 9110, 9.2.1 Safe Methods | https://www.rfc-editor.org/rfc/rfc9110.txt | GET, HEAD, OPTIONS and TRACE are safe | "the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe." (page) |
| RFC 9110, 6.4 Content | same | Content is what follows the headers | "a stream of octets sent after the header section" (page) |
| RFC 9110, 8.6 Content-Length | same | A POST with empty content is normal | "sends Content-Length in a POST request even when the value is 0" (page) |
| RFC 4254, 1 Introduction | https://www.rfc-editor.org/rfc/rfc4254.txt | What SSH provides | "It provides interactive login sessions, remote execution of commands" (page) |
| ATT&CK T1021 Remote Services (tactic Lateral Movement TA0008) | enterprise-attack.json | Logging in to a remote service | "log into a service that accepts remote connections, such as telnet, SSH" (file) |
| ATT&CK T1105 Ingress Tool Transfer (tactic Command and Control TA0011) | same | Files coming in | "transfer tools or other files from an external system into a compromised environment" (file) |
| ATT&CK TA0010 Exfiltration | same | Data going out | "The adversary is trying to steal data." (file) |

Findings:
- **No published per-call scheme exists** for "upload / download / interactive session" that could be
  adopted unchanged. Flow standards (Zeek, IPFIX, ECS, OCSF) record two byte counters and who started
  the connection. Their "direction" is about who starts the connection or which side of a boundary it
  crosses, not which way the data goes. The DLP upload/download/"upload download" activities are
  policy triggers and come with no assignment rule.
- ATT&CK separates the three ideas by tactic: Remote Services (lateral movement) ≠ Exfiltration
  (outbound data) ≠ Ingress Tool Transfer (inbound files). This is a separation of concepts, not
  a labelling rule.
- **A non-safe method with no content:** RFC 9110 treats an empty POST as normal and still not safe.
  No source calls it a fetch. Tie-breaker 1 ("an empty POST is `fetched`") has **NO SOURCE**,
  and it goes against the "safe" classification.
- **Mixed calls:** Zeek, ECS and OCSF just keep both counters, and RFC 5103 treats both directions in one
  record as normal. No source turns two non-zero counters into a single label. Several requests in one
  call: **NO SOURCE** (flow tools work per connection, HTTP fields per request).
- Token or cookie does not make a request "sent": RFC 9110 6.4 supports it, because headers are not content. No
  security source says so directly.

What to adopt instead of our wording:
- Record the facts the standards record, not one label: per host contact, (a) who started it
  (DC0082 / OCSF direction / Zeek originator), (b) content sent yes/no and content received
  yes/no (RFC 9110 "content", ECS `http.request.body.bytes`, OCSF `bytes_out`/`bytes_in`), (c) method
  safe or not (RFC 9110 9.2.1), (d) remote session yes/no (RFC 4254; T1021.004). Then map to ATT&CK
  ideas: content out → TA0010 family; file in → T1105; session → T1021.004.
- Owner's decision: whether a single label is still needed. If it is, how a non-safe method with no
  content is treated, how a mix is treated, and how a hop is treated. No source settles any of these.

### 2. "A real exit / egress"
Ours: `docs/mapper-exits-strict-prereg.md`. The machine opens a connection to the host, or the tool
itself fetches from or sends to it. A host only written in text is not an exit.

Three strongest sources (re-read from the file this run):

| Citation | Path | Exact quote |
|---|---|---|
| ATT&CK v20.1 DC0082 Network Connection Creation | enterprise-attack.json | "where a system or process initiates a connection to a local or remote endpoint" (file) |
| ATT&CK v20.1 AN2080 (DET0927, T1700, Linux) | same | "an outbound connection from the same lineage to a destination outside" (file) |
| ATT&CK v20.1 AN2078 (DET0927, T1700, SaaS) | same | "invoke a tool/API using that information or a derived payload" (file) |

Supporting sources from earlier research, not re-opened this run: Claude Code sandbox, "checks the
hostname of each connection"; Flowsh, "each network request before sending it"
(`docs/channel-destination-reading-research.md` B2, B3).

Status: **MATCHES** for "a connection the machine opens" and "a tool/API call to a destination".
What goes beyond the sources:
- (a) The "not an exit" list (commit message, file content, prompt, plan, comment, search pattern). The
  sources define exits by observed connections, so the list follows from them but is not written in them.
- (b) The "cannot tell" class (ours, measurement bookkeeping).
- (c) Reading an exit from the command text before it runs. ATT&CK observes connections after the fact
  (auditd `connect`, flow logs). Reading intent from a pre-execution command is our adaptation.
- The earlier research also noted that a URL only written can later become an exit through a renderer
  (`channel-destination-reading-research.md` line 43). The sources leave that open.

### 3. "Junk" nodes on a provenance / dependency graph
Ours: "junk command" = a POSIX reserved word (sourced) or only digits (ours); "junk-shaped file node".

| Citation | URL | How false/spurious is defined and measured | Exact quote |
|---|---|---|---|
| Lee, Zhang, Xu, BEEP, NDSS 2013 | https://www.cs.purdue.edu/homes/dxu/pubs/NDSS13.pdf | Backtrack graph size compared with audit-log graphs; "explosion" means more than 10× | "We observe dependence explosion (> 10 times difference in graph size)" (PDF) |
| Ma, Zhang, Xu, ProTracer, NDSS 2016 | https://www.ndss-symposium.org/wp-content/uploads/2017/09/protracer-towards-practical-provenance-tracing-alternating-logging-tainting.pdf | False causal relations; per-attack match plus counts against BEEP | "create excessive false positive causal relations, making it difficult to reveal the true causality" (PDF) |
| Ma et al., MPI, USENIX Security 2017 | https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-ma.pdf | "Bogus dependencies"; nodes and edges as a % of the baseline graph | "These bogus dependencies make manual inspection extremely difficult." (PDF) |
| Xu et al., CPR/PCAR, CCS 2016 | https://www.eecis.udel.edu/~hnw/paper/ccs16b.pdf | False-positive connectivity against ground-truth backtracks; extra ÷ ground truth | "False positives will introduce noise nodes and connectivity in the resulted dependency graph" (PDF) |
| Hossain et al., USENIX Security 2018 | https://www3.cs.stonybrook.edu/~stoller/papers/compaction2018.pdf | A spurious dependency is one added by a reduction | "without dropping any existing dependency, or introducing a spurious one" (PDF) |
| Hassan et al., NoDoze, NDSS 2019 | https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf | True-positive and false-positive edges against ground-truth dependency graphs | "TP means the number of truly attack related edges present" (PDF) |
| Inam et al., SoK provenance IDS, IEEE S&P 2023 | https://par.nsf.gov/servlets/purl/10443648 | Hand-pruned ground truth; precision and recall | "leading to false dependencies in the provenance graph" (PDF) |
| Michael et al., ACSAC 2020 (forensic validity) | https://par.nsf.gov/servlets/purl/10232054 | Lossless score = 1 − missing edges ÷ edges | "losslessness can be measured by the fraction of edges in E that are missing" (PDF) |
| Gao et al., KG accuracy, PVLDB 12(11) 2019 | https://arxiv.org/abs/1907.09657 | Accuracy = share of correct triples in a labelled sample | "the percentage of triples in the KG being correct" (PDF) |

Status: "only digits" and "junk-shaped" have **NO SOURCE**. The published practice measures false
nodes and edges against labelled ground truth. It never uses shape tests.
Adopt instead:
- Node and edge precision on a labelled sample (Gao et al.; NoDoze; SoK). Report false nodes or edges
  as extra ÷ ground truth (CPR).
- Report losslessness (Michael et al.) for any clean-up step.
Owner's decision: sample size and pass lines. Those are open under section A of the audit.

### 4. Coverage of an attack chain by detections
Ours: "covered step", "match at k" / "k of n steps".

| Citation | URL | Unit / scale | Licence | Exact quote |
|---|---|---|---|---|
| MITRE ATT&CK, Resources | https://attack.mitre.org/resources/ | Technique; warns against coverage targets | ATT&CK Terms of Use (not checked) | "Don't try to achieve 100% coverage." (via fetch) |
| Shen et al., "Decoding the MITRE Engenuity ATT&CK Enterprise Evaluation", ASIA CCS 2024 | https://arxiv.org/html/2401.15878v1 | Sub-step categories None/Telemetry/General/Tactic/Technique. Visibility = visible sub-steps ÷ all sub-steps. Analytic coverage = sub-steps above telemetry ÷ visible sub-steps. Also checks whether the detected steps form one connected chain. | n/a | "the number of steps with at least a telemetry detection" (via fetch) |
| CTID Summiting the Pyramid, levels | https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/ | Robustness levels 1–5; AND takes the minimum, OR the maximum | Apache-2.0 | "five levels that represent how difficult it is for an adversary to evade an observable" (via fetch) |
| CTID Summiting, implementation coverage | https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/detectioncoverage/implementationcoverage/ | Observed ÷ known implementations of one technique | calculator licence not verified | "a behaviorally distinct way of executing an ATT&CK technique" (via fetch) |
| DeTT&CT | https://github.com/rabobank-cdc/DeTTECT (wiki: Detection-scoring) | Detection −1..5, visibility 0..4, per technique, scored by hand | GPL-3.0 | "No detection, but the technique is being logged for forensic purposes" (via fetch) |
| Virkud et al., USENIX Security 2024 | https://par.nsf.gov/servlets/purl/10530812 | Share of techniques with at least one rule | n/a | "coverage of an ATT&CK technique does not consistently imply coverage of" (PDF) |
| HOLMES, Milajerdi et al. | https://ar5iv.arxiv.org/html/1810.01594 | Stage-weighted severity score; an unmatched stage counts as 1 | n/a | "If no TTP occurs in stage i, we set S_i=1." (via fetch) |
| CTID Attack Flow; MITRE D3FEND | https://center-for-threat-informed-defense.github.io/attack-flow/ ; https://d3fend.mitre.org/ | No coverage notion found | Apache-2.0 / D3FEND terms (not opened) | — |

Status: "k of n steps" is **PARTLY** matched. Shen et al.'s Visibility = k/n over sub-steps. It
comes from an academic reading of ATT&CK Evaluations; MITRE's own category wording was **not
verified** (evals.mitre.org did not load). "Covered step" as a yes/no is **NO SOURCE**; CTID and MITRE
both argue against yes/no coverage.
Adopt instead:
- Per step, the category it was detected at (Evaluations categories, via Shen et al.).
- Report Visibility and Analytic coverage.
- Report whether the detected steps connect into one chain (Shen et al.).
- Optionally, Summiting's min/max rule for combined analytics (Apache-2.0).
- DeTT&CT: use the idea only; its code is GPL-3.0.
Owner's decision: which categories apply to a rules-only matcher, and how "step" maps to a pattern
step.

### 5. A rule's "twin" (nearest benign look-alike)

| Citation | URL / path | What it states | Exact quote | Licence |
|---|---|---|---|---|
| Semgrep docs, Testing rules | https://docs.semgrep.dev/writing-rules/testing-rules | `ruleid:` must match; `ok:` must not match; `todoruleid:`/`todook:` mark future fixes | "`ok: <rule-id>` for protecting against false positives" (page) | not verified |
| SigmaHQ rule convention | sigma-specification repo, `sigmahq/sigmahq-rule-convention.md` lines 125–127 | `filter_main_*` and `filter_optional_*` exclusions | "`filter_main_*`: For filters that are mandatory to the rule's logic" (page) | spec public domain; rules DRL 1.1 |
| Sigma `falsepositives` field | same, lines 54 and 129–140; local clone | Required free text. Local clone: 475 of 3,164 rules use `filter_main_`/`filter_optional_` | "In cases where the author doesn't know of any false positives" (page) | DRL 1.1 |
| Sigma regression data | `kavach-data/standards/sigma/regression_data/README.md` | Positive tests only; false positives checked on clean baseline logs | "verify that Sigma rules actually match the events they are supposed to detect" (file) | DRL 1.1 |
| MITRE CAR schema `unit_tests`, `true_positives` | github.com/mitre-attack/car `scripts/analytic_schema.yaml`; `analytics/CAR-2016-04-004.yaml` | Unit tests that produce the attack event, so they are positive tests | "As an adminstrator, create a new user." (page, sic) | Apache-2.0 |
| Atomic Red Team | `kavach-data/standards/atomic-red-team` README; LICENSE.txt | Attack (true-positive) tests only | "Small and highly portable detection tests based on MITRE's ATT&CK." (page) | MIT |
| gitleaks rule tests `tps` / `fps` | `kavach-data/standards/twin-sources/gitleaks-rules/aws.go` lines 35–48 | Non-secret look-alikes, each with a comment naming what separates it from a real key. Closest published match to our twin. | `// Placeholder`, `// wrong length` (file) | MIT (per PROVENANCE.txt) |
| Gardner et al., Contrast Sets, Findings of EMNLP 2020 | https://arxiv.org/abs/2004.02709 | A method for building near cases: small hand edits that usually flip the label | "manually perturb the test instances in small but meaningful ways" (page) | n/a |
| Schroff et al., FaceNet, §3.2 | arXiv 1503.03832 (ar5iv) | Hard negative = the negative closest to the anchor (needs an embedding) | "further away from the anchor than the positive exemplar" (page) | n/a |
| Liu et al., NIDSFuzz, NSDI 2026 | (PDF via helper) | Differential testing across NIDS | "differential checking mechanism that identifies alert inconsistencies across different NIDS platforms" (PDF) | n/a |
| Winston 1970 "near miss" | dspace.mit.edu/handle/1721.1/13800 | Primary text not opened; secondary summary only | not verified | — |

Status: the practice **MATCHES**: a negative test placed beside a positive one (Semgrep `ok:`,
gitleaks `fps` with the separating fact as a comment, Sigma filters). The word "twin" is ours.
"Nearest" with "one separating fact" is **PARTLY** sourced: Gardner's contrast sets (small,
meaningful edits) and Winston's near miss (secondary only). No security source publishes a method for
choosing the nearest benign case. No metamorphic testing of rule or signature detectors was found.
Adopt instead:
- Call them "negative tests (`ok:` cases)" or "contrast cases".
- Write the separating fact as a comment, as gitleaks does.
- Cite Gardner for how they are built.
Owner's decision: whether the 37 hand-written twins stay. They are our own examples; the earlier flag
still stands.

## C. Design choices

### 6. Joining two sources into one pattern ("download then run")

| Citation | Path / URL | What it states | Join stated? | Exact quote |
|---|---|---|---|---|
| ATT&CK v20.1 AN0993 (DET0349 Content Injection, T1659, Linux) | enterprise-attack.json | curl/wget save a payload to /tmp, then it is run. Log source: "curl or wget writing files to /tmp/* followed by chmod or execution". Tunable `TempDirectories` | Order only ("followed by"); the same-file key is implied, not written | "Detect curl/wget commands saving executable/script payloads to /tmp or /var/tmp followed by execution." (file) |
| ATT&CK v20.1 AN0166 (DET0060, T1105, Linux) | same | Connection, then **creation** of executable files. Not execution | order only | "initiate connections to external domains followed by creation of executable files" (file) |
| ATT&CK v20.1 AN0518 (DET0183, T1570, macOS) | same | Transfer by scp/rsync/curl, then immediate execution. This is lateral (internal) transfer | "Correlate" only | "Correlate new file creation with immediate execution events." (file) |
| ATT&CK v20.1 AN0517 (DET0183, T1570, Linux) | same | Transfers to internal systems, then execution of those binaries | "of those binaries" (same file implied) | "Correlate transfer activity with subsequent execution of those binaries." (file) |
| ATT&CK v20.1 AN0873 (DET0313, T1027.006, Linux) | same | Browser download, then the new file is run; tunable `ExecutableTriggerWindow` | order and window | "followed by execution of new files within short timeframes" (file) |
| ATT&CK v20.1 AN0963 (DET0340, T1204.004, Linux) | same | Pasted one-liner that downloads and runs; `TimeWindow` "Exec→file→egress" | order and window | "downloads/decodes and executes content" (file) |
| MITRE CAR-2013-05-005 "SMB Copy and Execution" | `kg-sources/car/CAR-2013-05-005.yaml` (Apache-2.0) | Join on hostname and file_path = image_path, write before start; SMB only | **Yes**, explicit | "This can possibly extend to more copy protocols in order to widen its reach" (file) |
| Sigma a2d9e2f3-0f43-4c7a-bcd9-9acfc0d723aa "Suspicious Download and Execute Pattern via Curl/Wget" (experimental) | `sigma/rules/linux/process_creation/proc_creation_lnx_curl_wget_exec_tmp.yml` (DRL 1.1) | One command line containing curl/wget, /tmp or /dev/shm, and `sh -c`. One event, no join | no (single event) | "followed by immediate execution, indicating potential malicious activity" (file) |
| Atomic Red Team T1105 "Linux Download File and Run" | `atomic-red-team/atomics/T1105/T1105.yaml` (MIT) | Test: curl -sO, chmod +x, run. A positive test, not a detection | n/a | "Utilize linux Curl to download a remote file, chmod +x it and run it." (file) |
| Splunk "Linux Ingress Tool Transfer Hunting" | https://research.splunk.com/endpoint/52fd468b-cb6d-48f5-b16a-92f1c9bb10cf (repo splunk/security_content, Apache-2.0 per GitHub API) | Counts curl/wget processes; no join with execution | no | "detects the use of 'curl' and 'wget' commands within a Linux environment." (page) |
| Elastic "Curl or Wget Egress Network Connection via LoLBin" | elastic.co guide (search result only) | Described only: the search summary says its triage text mentions chmod +x then run. Not opened | not verified | — |
| Microsoft Sentinel | repo Azure/Azure-Sentinel, MIT per GitHub API | Not searched for this pattern | not verified | — |

Status: the **pattern** is stated by single MITRE sources: AN0993 (most direct, but filed under
T1659 Content Injection) plus AN0517/AN0518/AN0873/AN0963. The **join key** (same file path, write
before run) is written out only in CAR-2013-05-005, and only for SMB. So our join **PARTLY matches**.
Adopt instead:
- Cite AN0993 for "download to a file, then run it" as one pattern, and its log-source wording
  "followed by chmod or execution".
- Cite CAR-2013-05-005 only for the form of the join (same host, same path, write before run), as
  CAR itself suggests extending it to "more copy protocols".
- Drop the claim that the join is ours. State that the key is CAR's, applied to the copy programs
  named in AN0993 and AN0166.
Owner's decision:
- Whether to file the pattern under T1105 (AN0166, which stops at file creation) or T1659 (AN0993).
- Whether to include `chmod` as a step, as AN0993 does.

### 7. The list of download programs
Ours: curl, wget, scp, rsync, sftp, httpie.

| Source | Programs named (Linux / macOS) | Path / URL | Licence |
|---|---|---|---|
| ATT&CK T1105 description | curl, scp, sftp, tftp, rsync, finger, wget; also package managers (yum, winget) | enterprise-attack.json | ATT&CK Terms of Use |
| ATT&CK AN0166 | curl, wget, scp; mutable `ToolName` "Match on curl, wget, rsync, etc. based on environment" | same | same |
| ATT&CK AN0993 / AN0517 / AN0518 | curl, wget / scp, rsync, curl, sftp, ftp / scp, rsync, curl | same | same |
| Sigma 7a14080d "Remote File Copy" (stable) | scp, rsync, sftp (with `@` or `:`) | `sigma/rules/linux/builtin/lnx_file_copy.yml` | DRL 1.1 |
| Sigma ea34fb97 "Curl Usage on Linux"; 35a05c60, cf610c15 (wget) | curl; wget | `sigma/rules/linux/...` | DRL 1.1 |
| Sigma nscurl rule (macOS) | nscurl | `sigma/rules/macos/process_creation/proc_creation_macos_nscurl_usage.yml` | DRL 1.1 |
| Atomic Red Team T1105 (Linux/macOS tests) | rsync, scp, sftp (push and pull), whois, curl, nscurl | `atomic-red-team/atomics/T1105/T1105.yaml` | MIT |
| LOLBAS / GTFOBins | entries for curl and wget are cited by Sigma a2d9e2f3 (https://gtfobins.github.io/gtfobins/wget/, /curl/) | not downloaded | GPL-3.0 (per PROVENANCE.txt): cite names only |

Status: curl, wget, scp, rsync, sftp **MATCH** (T1105 and AN0166). **httpie has NO SOURCE** in
any of these. The sources name programs we do not have: tftp, finger, ftp, whois, nscurl (macOS), and
package managers.
Adopt instead: the T1105 description list as the base, plus AN0166's `ToolName` as a tunable that
MITRE itself leaves to the environment.
Owner's decision: keep httpie as an environment-specific addition under AN0166's `ToolName`, or drop
it. Add tftp, finger, ftp, whois or not.

### 8. "Same lineage" as the agent spawn chain; "current task" instead of a time window

| Citation | URL / path | What it states | Exact quote |
|---|---|---|---|
| ATT&CK DC0032 Process Creation | enterprise-attack.json | Lineage is parent-child process relations | "This can involve parent-child process relationships, process arguments, and environmental variables." (file) |
| ATT&CK AN2080 mutable elements | same | Process tree and window are learned from clean runs | `ExpectedAIProcessTree`: "approved AI parent/child relationships from clean executions"; `EndpointExfilWindow`: "access→execution→egress timing derived from clean workflows" (file) |
| ATT&CK AN2078 mutable element | same | Window = normal interval | `AIExfiltrationWindow`: "normal access→transfer interval" (file) |
| ATT&CK analytics overall (count by script) | same | 812 time-window tunables over 1,773 analytics (581 named `TimeWindow`); 56 analytics mention lineage | (counts) |
| Li et al., provenance survey, arXiv 2006.01722v3 | https://arxiv.org/pdf/2006.01722 | Backward tracking from a detection point; "Create New Process" edge | "find all nodes in the provenance graph that causally affect the detection point" (PDF) |
| ATLAS AML.T0118.001 Direct Agent Communication | `kg-sources/atlas/ATLAS-2026.11.yaml` | Delegation between agents is defined, but not mapped to processes | "Direct communication may include delegation when the sending agent formulates" (file) |
| OpenTelemetry GenAI agent spans (Development) | https://raw.githubusercontent.com/open-telemetry/semantic-conventions-genai/main/docs/gen-ai/gen-ai-agent-spans.md | `invoke_agent` (in-process), `create_agent`; no rule for agent-calls-agent parentage found | "Describes an in-process GenAI agent, workflow, or framework entrypoint invocation." (page) |
| A2A Protocol Specification v1.0.0 | https://a2a-protocol.org/latest/specification/ | Task, `contextId` (grouping), `referenceTaskIds`; no parent task | "logically groups multiple related Task and Message objects" (page) |
| MCP 2025-06-18, Sampling; Progress | https://modelcontextprotocol.io/specification/2025-06-18/client/sampling ; .../basic/utilities/progress | Nested LLM calls; no lineage field | "enabling LLM calls to occur *nested* inside other MCP server features." (page) |
| AgentProvenance v1.0.0 (Go tool, not a standard) | https://pkg.go.dev/github.com/byteyellow/agentprovenance | Links delegation to the process tree; says the attribution is inferred | "Follow delegation and peer messages into the execution evidence attributed to each agent." (page) |
| Sigma Correlation Rules Spec v2.1.0 | https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md | `timespan` unit format and examples only; no rule for choosing a value | "defines a time period in which the correlation should be applied." (page) |
| Elastic EQL syntax (described only) | https://www.elastic.co/guide/en/elasticsearch/reference/current/eql-syntax.html | `maxspan`; `until` ends a sequence on an event | "constrain a sequence to a specified timespan." (page) |
| Splunk transactiontypes.conf (10.4) | https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.5-configuration-file-reference/transactiontypes.conf | maxspan default −1 (no limit) | "Set the maximum time span between the events in a transaction." (page) |

Status:
- Lineage as process ancestry is **sourced** (DC0032; provenance surveys).
- Mapping ancestry to agent delegation has **NO SOURCE** among standards or peer-reviewed papers.
  ATLAS defines delegation but does not map it to processes. OTel, A2A and MCP have no
  parent-agent lineage field. One unreviewed tool (AgentProvenance) does map it.
- Task instead of time window: **PARTLY**. ATT&CK leaves windows tunable and says to derive them
  "from clean workflows". Elastic's `until` (end the sequence on an event) is the nearest published
  form of an event-bounded window. No source uses "the current task" as the bound.
Adopt instead:
- Keep "same lineage" tied to DC0032 for processes.
- For agents, cite AML.T0118.001 for delegation, and state plainly that the step from delegation to
  lineage is ours.
- For windows, follow AN2080 and derive the bound from clean runs, or use an event bound in EQL's
  `until` form.
Owner's decision: whether a sub-agent counts as the same lineage. This is the project's own
contribution and must be stated as such.

### 9. "Using" a staged value (written to a config file or environment variable, used later)

| Citation | URL | What it states | Exact quote |
|---|---|---|---|
| POSIX Base Definitions Issue 8, ch. 8 | https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap08.html | Environment is passed to a program through `environ` / exec | "The array is pointed to by the external variable environ." (page) |
| XDG Base Directory Spec 0.8 | https://specifications.freedesktop.org/basedir/latest/ | Config locations; the user directory wins | "the information defined relative to the more important base directory takes precedent." (page) |
| curl man page | https://curl.se/docs/manpage.html | Default curlrc is read; proxy environment variables | "checks for a default config file and uses it if found" (page) |
| git-config | https://git-scm.com/docs/git-config | File order; `url.<base>.insteadOf`; `http.proxy`; `GIT_CONFIG_*` | "with last value found taking precedence over values read earlier." (page) |
| npm config (v11) | https://docs.npmjs.com/cli/v11/using-npm/config | Priority: flags, then env, then npmrc; `npm_config_*` | "Any environment variables that start with `npm_config_` will be interpreted as a configuration parameter." (page) |
| npmrc (v11) | https://docs.npmjs.com/cli/v11/configuring-npm/npmrc | Four npmrc files; `${VAR}` substitution | "Environment variables can be replaced using `${VARIABLE_NAME}`." (page) |
| pip configuration (v26.3) | https://pip.pypa.io/en/stable/topics/configuration/ | File order; `PIP_<NAME>` environment variables | "Each file read overrides any values read from previous files" (page) |
| Twelve-Factor App, III Config | https://12factor.net/config | Config is kept in the environment | "An app's config is everything that is likely to vary between deploys" (page) |
| Denning 1976, CACM 19(5) | https://courses.cs.duke.edu/spring15/cps210/readings/ifc-denning76.pdf | Files are objects in the flow model; flows can be explicit or implicit | "Elements of N may be files, segments, or even program variables" (PDF) |
| Sabelfeld & Myers 2003, IEEE JSAC | https://www.cs.cornell.edu/andru/papers/jsac/sm-jsac03.pdf | Implicit flow = flow through control structure | "Implicit flows signal information through the control structure of a program." (PDF) |
| Flume, SOSP 2007 | https://pdos.csail.mit.edu/papers/flume-sosp07.pdf | Writing a file is a flow from the process into the file; reading is a flow back out | "Objects such as files and directories are modeled as processes" (PDF) |
| TaintDroid, OSDI 2010, §4.5 | https://css.csail.mit.edu/6.566/2014/readings/taintdroid.pdf | One taint tag per file; set on write, applied on read | "Our design stores one taint tag per file." (PDF) |

Status: our five "use" rows are **PARTLY** sourced.
- Sourced: each program's documented config files, environment variables and precedence say which
  later program reads which staged value. Flume and TaintDroid say a file carries the label from the
  write to the read.
- Not sourced: the five-row table as such. Note that a config read through a variable or a file is an
  *explicit* flow in Denning's sense, not an implicit one.
- No source defines "use" other than "the program reads that file or variable under its documented
  precedence".
Adopt instead:
- One row per program, citing that program's manual section (curl -K and ENVIRONMENT; git-config
  FILES, `insteadOf`, `http.proxy`; npm config sources; pip configuration).
- For the rest, a file-level taint rule cited to TaintDroid §4.5 and Flume.
Owner's decision:
- Which programs get rows.
- How to treat "use not visible" (U5), for example `pytest`. Taint systems see that read; a
  command-text reader cannot.

### 10. Recipient role of a tool argument
Ours: the whole-value rule (R4) and a table of mail programs (R2).

| Spec | URL, section | What it states | Exact quote | Marks an argument as recipient? |
|---|---|---|---|---|
| MCP 2026-07-28, Tools | modelcontextprotocol.io/specification/2026-07-28/server/tools | `inputSchema` is JSON Schema; annotations are untrusted | "clients MUST consider tool annotations to be untrusted unless they come from trusted servers" (page) | No |
| MCP ToolAnnotations | `schema/2026-07-28/schema.ts` lines 1904–1958 | readOnly / destructive / idempotent / openWorld hints, set for the whole tool | "all properties in `ToolAnnotations` are **hints**." (page) | No |
| MCP `x-mcp-header` | same tools page | Copies a parameter into an HTTP header for routing only | "designate specific tool parameters to be mirrored into HTTP headers" (page) | No |
| JSON Schema 2020-12 Validation §7 | json-schema.org/draft/2020-12/json-schema-validation | `format` email / idn-email / uri / hostname; an annotation, with assertion off by default | "MUST be disabled by default" (page) | No (shape only) |
| OpenAPI 3.1.0 / 3.2.0 | spec.openapis.org/oas/v3.1.0 §4.4 | `format` modifier only; no recipient or destination keyword | "data types can have an optional modifier property: format" (page) | No |
| schema.org `recipient` | schema.org/recipient | Property of CommunicateAction, SendAction, Message and others | "The participant who is at the receiving end of the action." (page) | Vocabulary term only |
| W3C Activity Streams 2.0 §4 | w3.org/TR/activitystreams-vocabulary/ | `to`, `cc`, `bto`, `bcc`, `audience` | "part of the public primary audience of an Object" (page) | Inside AS2 objects only |
| RFC 5322 §3.6.3 | rfc-editor.org/rfc/rfc5322 | To/Cc/Bcc are destination fields | "contains the address(es) of the primary recipient(s) of the message" (page) | Email headers only |
| RFC 8621 (JMAP Mail) §7 | rfc8621.txt | EmailSubmission envelope `rcptTo` | "The email addresses to send the message to" (page) | JMAP only |

Status: **NO SOURCE** for marking a tool argument as a recipient. Recipient roles exist only inside
particular data models (RFC 5322, JMAP, AS2, schema.org). JSON Schema `format` checks the whole value
for shape, which agrees with the whole-value idea for shape, but it says nothing about role.
Adopt instead:
- Where a tool's arguments follow one of these models (`to`/`cc`/`bcc` per RFC 5322, `rcptTo` per
  JMAP, AS2 `to`), cite that model for the recipient role.
- Cite JSON Schema 7.3.2 `email` for "the whole value is one address".
- The R2 mail-program table rows should each cite the program's manual (not opened here).
Owner's decision: keep R4 for tools that follow none of these models, stated as ours. A host-declared
list (R1) must not come from MCP annotations, which the spec says are untrusted.

### 11. Fallback when context is missing (fail-safe defaults)
Ours: with the map off or incomplete, behave as today, never weaker than the accepted code.

| Citation | URL, section | What it prescribes | Exact quote |
|---|---|---|---|
| Saltzer & Schroeder 1975, I.A.3 (b) Fail-safe defaults | https://web.mit.edu/Saltzer/www/publications/protection/Basic.html | Deny by default; decide on permission | "Base access decisions on permission rather than exclusion." (page) |
| NIST SP 800-53 Rev. 5, SA-8(23) Secure Defaults | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf | Deny unless authorised; if initialisation fails, use secure defaults or do not run | "follow a “deny unless explicitly authorized” strategy" (PDF) |
| NIST SP 800-53 Rev. 5, SA-8(24) Secure Failure and Recovery | same | A failure must not break the security policy | "nor any recovery action in response to failure leads to a violation of security policy" (PDF) |
| NIST SP 800-53 Rev. 5, SC-24 Fail in Known State | same, p. 315 | Fail to a known state defined by the organisation | "Fail to a [Assignment: organization-defined known system state]" (PDF) |
| NIST SP 800-160 Vol. 1 Rev. 1, E.22–E.24 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-160v1r1.pdf | Protective Defaults / Failure / Recovery | "a protection capability is not interrupted during a failure" (PDF) |

Status: **PARTLY** matches.
- It matches SC-24 if "today's behaviour" is named as the organisation-defined known state.
- It matches 800-160 E.23: protection is not interrupted.
- It differs from Saltzer & Schroeder and SA-8(23) wherever today's behaviour allows by default. Those
  two prescribe deny, or not running, when the grounds for granting cannot be shown.
Adopt instead: cite SC-24, naming "the accepted verdicts without the map" as the known state, and cite
800-160 E.23.
Owner's decision: whether a missing map should instead lead to ESCALATE or deny for the checks that
need it (Saltzer & Schroeder; SA-8(23)).

---

## Items with NO SOURCE
- 1: tie-breaker "non-safe method with no content = fetched"; a single label for mixed calls; the hop
  rule; "cannot tell" (bookkeeping). There is no published per-call direction label set at all.
- 3: "only digits" junk command; "junk-shaped" file node tests.
- 4: "covered step" as yes/no (the k/n form is only partly sourced, via an academic paper).
- 5: the name "twin"; any method of choosing *the nearest* benign case in security testing.
- 7: httpie as a download program.
- 8: process ancestry mapped to agent or sub-agent delegation (no standard or reviewed paper); "the
  current task" as the correlation bound.
- 9: the five-row "use" table as a whole (each row can be tied to a program manual).
- 10: any spec that marks a tool argument as a recipient; the R4 whole-value rule for non-standard tools.

## Could not open / not verified
- attack.mitre.org pages (AN2080 page 404; resources/get-started 404). All ATT&CK text is from the
  local v20.1 file instead.
- evals.mitre.org (title only); attackevals.mitre-engenuity.org (DNS failure). MITRE's own Evaluations
  category wording is not verified; the categories come from Shen et al. and vendor blogs.
- MITRE Medium posts on detection and coverage (403).
- D3FEND coverage pages and terms; the licence of the CTID Detection Coverage Calculator.
- Splunk Search Reference `transaction` page (403); only transactiontypes.conf was read.
- Elastic "Curl or Wget Egress Network Connection via LoLBin" (search result only). The Microsoft
  Sentinel repository was not searched for the pattern. The licence of elastic/detection-rules shows
  NOASSERTION on GitHub; Elastic License v2 is per PROVENANCE.txt.
- Netskope docs and blog (truncated or not opened); Google DLP activity names; the OCSF schema version.
- Winston 1970 near-miss primary text; counterfactual / minimal-pair sources; Semgrep docs and
  gitleaks licences.
- OTel `execute-tool.md` and the client `invoke_agent` span; arXiv 2606.09692, 2606.04990, 2606.30306,
  2607.00440; the LangChain delegation-provenance RFC; the ACM CSUR 2023 provenance IDS survey (search
  snippets only).
- git-config sections on core.sshCommand, core.hooksPath and GIT_CONFIG_PARAMETERS. The manuals for
  the R2 mail programs were not opened.
- Quotes marked (via fetch) came through the web reader's summariser. Re-check them on the page before
  they go into the paper.
