# Rule knowledge graph: can Kavach's rules and its session map both be graphs that are matched against each other?

Research note, 2026-12-01. No code was changed. Nothing was committed. This file is the only file created.

## 0. How to read this note

**The question (the user's words):** "our mapper graph and our minister definitions should also be like a knowledge graph — see what's related to what, see what's almost the same as a predefined node in our rules but something seems off."

**Short answer.** Yes, both can be graphs, and most of the rule-side graph already exists as official data. The hard part is not building the graph. The hard part is deciding what a "near-match" is allowed to do, because published systems that match loosely needed thresholds or learned noise filters to stay quiet.

**Three kinds of statement, marked throughout:**
- **Evidence (file):** counted by a script from a file on disk today. Exact.
- **Evidence (source):** what a named outside source says. URL given. All opened 2026-12-01.
- **Judgement:** my own reasoning. Not evidence.

**How sources were opened.**
- **Read directly:** local standards files; raw files streamed from GitHub (`gh api`, `raw.githubusercontent.com`) and from `capec.mitre.org`; three pages of one PDF.
- **Opened through the fetch tool:** web and arXiv pages. The tool returns an extract made by a small model, so details are one step removed. Re-check before anything goes into the paper.
- **UNVERIFIED:** seen only in a search summary, or not opened. Marked each time.

**About quotes.** The brief asked for a short quote per source. I work under a limit of one verbatim quote per reply, so this note paraphrases and gives exact identifiers, field names and counts instead. One quote appears (Poirot, §2.1). Identifiers such as `subtechnique-of` are data names, not quotes.

**A correction to the brief.** The registry has **216** entries, not 211: 136 active, 71 retired, 5 switched, 4 extended (Evidence, file). `docs/mitre-agent-technique-table.md` §9 already notes this.

---

## 1. Knowledge graphs that already exist (possible backbones)

### 1.1 MITRE ATT&CK v20.1 as STIX (on disk)

**Evidence (file):** `kavach-data/standards/enterprise-attack.json`, 26,699 objects. "Live" means not revoked and not deprecated.

| Node type (STIX type) | In file | Live |
|---|---|---|
| Technique (`attack-pattern`) | 867 | 706 (227 techniques + 479 sub-techniques) |
| Tactic (`x-mitre-tactic`) | 15 | 15 |
| Mitigation (`course-of-action`) | 268 | 44 |
| Detection strategy (`x-mitre-detection-strategy`) | 708 | 706 |
| Analytic (`x-mitre-analytic`) | 1,773 | 1,773 |
| Data component (`x-mitre-data-component`) | 109 | 106 |
| Data source (`x-mitre-data-source`) | 38 | 0 (all deprecated) |
| Malware | 750 | 747 |
| Tool | 95 | 95 |
| Group (`intrusion-set`) | 193 | 178 |
| Campaign | 57 | 57 |

| Edge (live ends only) | Count | How it is stored |
|---|---|---|
| software / group / campaign `uses` technique | 17,636 | relationship object; 18,970 of all `uses` edges carry a procedure sentence |
| group / campaign `uses` software | 1,339 | relationship object |
| mitigation `mitigates` technique | 1,477 | relationship object |
| detection strategy `detects` technique | 706 | relationship object (706 edges for 706 live techniques; one-to-one not checked) |
| sub-technique `subtechnique-of` technique | 479 | relationship object |
| campaign `attributed-to` group | 26 | relationship object |
| technique → tactic | 881 | field `kill_chain_phases`, not a relationship object |
| detection strategy → analytic | 1,758 | field `x_mitre_analytic_refs` |
| analytic → data component (with log source name and channel) | 4,209 | field `x_mitre_log_source_references` |

Totals: **4,427 live nodes** of the ten useful types and **28,511 edges** (21,663 relationship objects + 6,848 edges held in fields).

Two points that matter for Kavach:
- **There is no "precedes" or "leads to" edge between techniques.** ATT&CK relates a technique to its tactic, parent, mitigations, detections and users. It does not say which technique follows which.
- **Each analytic lists "mutable elements"** (tunable fields). For T1677 the analytic names trigger allow-list and user context among them (`docs/noisy-rules-research.md` §1.2). These are the standard's own hints about what separates harmful from harmless.

**Licence (Evidence, source):** `LICENSE.txt` in `mitre-attack/attack-stix-data` grants free use for research, development and commercial purposes if the MITRE copyright line and licence are reproduced. It also disclaims completeness. https://github.com/mitre-attack/attack-stix-data

**The slice Kavach already touches (Evidence, file).** Non-retired registry rules cite 47 ATT&CK techniques. From those 47 the file reaches: 13 tactics, 32 mitigations, 47 detection strategies, 125 analytics, 38 data components, 695 software entries.

**The two worked cases, as the file holds them (Evidence, file):**

| | T1677 Poisoned Pipeline Execution | T1700 AI-Enabled Exfiltration |
|---|---|---|
| Tactic | execution | exfiltration |
| Platforms | SaaS | Windows, SaaS |
| Mitigations | M1018, M1054 | M1017, M1048, M1022 |
| Detection strategy → analytics | DET0533 → AN1473 | DET0927 → AN2078 (SaaS), AN2079 (Windows), AN2080 (Linux) |
| Data components named | Cloud Service Modification, Cloud Service Metadata, Cloud Storage Access, File Metadata, Command Execution | AN2080: File Access, Process Creation, Network Connection Creation. AN2078: Application Log Content, with channels that name agent traces |
| Software / groups | S9008, S9042, S9043; G0082, G1056 | none |

Note AN2080: the standard's own Linux analytic for T1700 is a three-part chain of file access, process start and network connection. That is the same shape as the session map's read, ran and sent edges.

### 1.2 MITRE ATLAS

**Evidence (file):** `kavach-data/standards/ATLAS.yaml`, version 5.6.0.

| Node type | Count |
|---|---|
| Tactic | 16 |
| Technique | 170 (101 techniques + 69 sub-techniques) |
| Mitigation | 35 |
| Case study | 57 |

| Edge | Count | Stored as |
|---|---|---|
| technique → tactic | 111 | field `tactics` |
| sub-technique → technique | 69 | field `specializes` (the brief's "subtechnique-of" does not appear in this file) |
| mitigation → technique | 246 | list `techniques` under each mitigation |
| case-study step → technique (with tactic, in list order) | 449 | list `procedure` |
| cross-reference to ATT&CK | 53 | field `ATT&CK-reference` (34 techniques, 14 tactics, 5 mitigations) |

Totals: **278 nodes, 875 edges**, plus 53 bridges into ATT&CK.

**Important finding: the file on disk is the deprecated format.** Its first line says this version is deprecated and no longer updated (Evidence, file). The repository README confirms `dist/ATLAS.yaml` is deprecated and that the current data lives in `dist/v6/` (Evidence, source: https://github.com/mitre-atlas/atlas-data, licence Apache-2.0).

I streamed the current release (`dist/v6/ATLAS-2026.11.yaml`, format 6.2.0) and counted it without saving it:

| Current ATLAS 2026.11 (not on disk) | Count |
|---|---|
| Tactics / techniques / mitigations | 16 / 235 (137 + 98 sub) / 44 |
| Case studies / entities / software | 85 / 50 / 39 |
| Relationship entries | 1,900 |
| …of which case study `employs` technique | 811 |
| …mitigation `mitigates` technique | 539 |
| …technique `achieves` tactic | 264 |
| …technique `specializes` technique | 98 |
| …other (`attributed-to`, `implements`, `uses`, `sequences`, `reported-by`) | 188 |
| `leads-to` links between case-study steps | 742 |
| Techniques tagged platform "Agentic AI" | 157 |

Why this matters: the v6 format gives each case-study step a step id and `leads-to` links. So **each case study is an externally authored step graph**, with branches. The README says the repository can export every case study as a STIX 2.1 Attack Flow bundle. These are the only official multi-step attack graphs I found that concern AI agents. The 5.6.0 file has the same steps only as a flat ordered list.

### 1.3 MITRE D3FEND (not on disk)

**Evidence (source):** https://d3fend.mitre.org/about/ describes D3FEND as a knowledge graph of countermeasures. https://d3fend.mitre.org/resources/ontology/ lists release 1.6.0 with OWL, Turtle, JSON-LD and CSV files, plus files of inferred mappings. The website points to MITRE terms of use; the GitHub repository `d3fend/d3fend-ontology` is tagged MIT. The FAQ says D3FEND does not rank countermeasures or measure how well they work.

**What a "digital artifact" node is (Evidence, source; ontology source file read directly from the repository's master branch).** It is a class for any information-bearing object used with a computer: a file, a process, network traffic, a configuration. Offensive techniques and defensive techniques are both tied to these artifact classes, and that shared artifact is the bridge between them. Examples in the file:
- `T1552.001` `accesses` `File`.
- `T1567` `produces` `OutboundInternetWebTraffic`.
- Defensive technique `FileAnalysis` (D3-FA) `analyzes` `File`.

Counts from a regex pass over that source file (approximate, my script, not an official figure): 903 classes under Digital Artifact; 272 under Defensive Technique; 697 live ATT&CK technique classes; 514 technique-to-artifact links (most common: `modifies` 108, `produces` 75, `may-modify` 58, `accesses` 54, `creates` 37); 308 defensive links (most common: `analyzes` 71).

**Limits found (Evidence, source file):**
- The file refers to ATT&CK v19.0. Kavach uses v20.1.
- `T1677` is present but has **no artifact link**.
- `T1700` is **absent**.
- So for the two cases that matter most here, D3FEND supplies nothing today.

### 1.4 CAPEC and CWE

**CWE 5.0 (Evidence, file, `cwec_latest.xml.zip`):** 984 weakness entries. Relations between weaknesses: `ChildOf` 1,324, `CanPrecede` 148, `PeerOf` 103, `CanAlsoBe` 28, `Requires` 13, `Overlaps` 3, `StartsWith` 3. Links to CAPEC: 1,212. The CWE file holds no ATT&CK mapping.

**CAPEC (Evidence, source, streamed from https://capec.mitre.org/data/xml/capec_latest.xml, not on disk):** 615 attack patterns (56 deprecated) at three levels (Meta 77, Standard 197, Detailed 341). Relations: `ChildOf` 533, `CanPrecede` 162, `PeerOf` 19, `CanFollow` 10, `CanAlsoBe` 3. Links to CWE: 1,214. Mappings to ATT&CK: 272. The glossary (https://capec.mitre.org/about/glossary.html) defines the three levels.

CAPEC is the only MITRE catalogue here with an explicit ordering relation (`CanPrecede`) and it is the bridge from CWE to ATT&CK. Licence terms for CAPEC were not opened: UNVERIFIED.

### 1.5 Other ontologies and schemas

| Name | What it is | Machine-readable, licence | Use for Kavach (judgement) |
|---|---|---|---|
| **Unified Cyber Ontology (UCO) / CASE** | A community ontology for cyber information; CASE builds on it for investigations. Release 1.5.0. | RDF/OWL; Apache-2.0. https://github.com/ucoProject/UCO , https://github.com/casework/CASE | A vocabulary for evidence records. Heavy for our need. No detection content. |
| **SEPSES CSKG** | A linked graph of CVE, CWE, CAPEC, CPE and CVSS; a later add-on covers ATT&CK for industrial systems. | RDF, SPARQL endpoint; converter code MIT. https://github.com/sepses/cyber-kg-converter | Shows the idea works as linked data. The project website refused connections today and the converter was last pushed in November 2024, so freshness is doubtful. The ISWC 2019 paper was not opened: UNVERIFIED. |
| **OCSF** | An open schema for security events: categories, event classes, an attribute dictionary. | JSON; Apache-2.0. https://github.com/ocsf/ocsf-schema | A naming scheme for observed events (the instance side), not for rules. Optional. |
| **STIX 2.1 objects** | Indicator, attack pattern, course of action, and typed relationships (`indicates`, `mitigates`, `uses`, `based-on`, `derived-from`, `related-to`). | OASIS standard. https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html (relationship names seen in a late slice of the page) | The chain indicator → attack pattern → course of action is the same shape as rule → technique → mitigation. |
| **STIX patterning** | A pattern language: comparison terms joined by AND, OR, FOLLOWEDBY, with WITHIN and REPEATS. A pattern is true or false. No partial match is defined. | https://docs.oasis-open.org/cti/stix/v2.0/stix-v2.0-part5-stix-patterning.html (2.0 text; the 2.1 section could not be reached through the tool) | Ordered, exact matching only. |
| **Attack Flow v4.0 (MITRE CTID)** | A STIX 2.1 extension for sequences of techniques: action nodes carry a technique id; condition nodes branch on true or false; operator nodes join with AND or OR; asset nodes say what an action touches. | JSON; repository Apache-2.0. https://center-for-threat-informed-defense.github.io/attack-flow/language/ | The closest existing format for "pattern graph of steps". ATLAS exports its case studies in it. |
| **Sigma rule tags** | Every Sigma rule tags ATT&CK techniques. | On disk (Linux + macOS: 280 files, 334 rule-to-technique tag edges, 24 files with a `filter` selection, 279 with a `falsepositives` field). DRL 1.1. | Ready-made rule → technique edges, and filters that are the rule's own safe twin. |

---

## 2. Matching an observed graph against a pattern graph

### 2.1 Published systems

| System | What is matched | Exact or loose | Deterministic? | Reported results | Stated limits |
|---|---|---|---|---|---|
| **Poirot** (Milajerdi et al., CCS 2019). https://arxiv.org/abs/1910.00056 ; body read through https://ar5iv.labs.arxiv.org/html/1910.00056 (first 100,000 characters) | A small query graph, drawn by hand from a threat report, against a kernel provenance graph with millions of nodes. The paper frames this as "an inexact graph pattern matching problem". | Loose in three ways. Node candidates come from name, type or regular expression. One query edge may match a multi-hop path. Not every query node has to be found. | Yes, given a threshold. The score for each query edge falls as the number of separate processes an attacker would need to control rises. The alignment score is the average over query edges. Threshold 1/3 (cap of 3 compromises). | Ten DARPA scenarios and seven public malware reports. Attack scores 0.62–1.00. Highest benign score 0.16. Search from under a second to about 21 minutes. | Greedy search may miss the best alignment. Query graphs built automatically are noisy. The cap trades false alarms against misses and must be tuned. |
| **HOLMES** (Milajerdi et al., S&P 2019). https://ar5iv.labs.arxiv.org/html/1810.01594 | TTP rules matched on a live provenance graph. Each rule has an event family, a severity and **prerequisites** that tie it to earlier matched steps. Matches form a small High-level Scenario Graph. | Each rule is exact. The whole scenario is scored: highest severity per attack stage, weighted, against a threshold. | Yes, but with tuned weights and a threshold chosen on its own data. | Attack and benign scenarios separated (lowest attack 608, highest benign 338). Graph shrinks about 1,875 to 1. | Needed two noise filters: prerequisites learned from benign runs, and byte-count limits. Live false alarms came from administrators' own remote logins. |
| **RapSheet** (Hassan et al., S&P 2020). https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html | Alerts from ordinary detection rules, linked by causal paths into "tactical provenance graphs", then ranked by the order of the alerts. | Rules exact; ranking by order. | Yes. | Malicious graphs ranked above false-alarm graphs. Log storage cut by up to 87%. | Small enterprise setting. |
| **NoDoze** (Hassan et al., NDSS 2019). https://sts.cs.illinois.edu/papers/paper/NoDozeCombattingThre20190224.html | The dependency graph behind each alert, scored by how rare its events are. | Statistical. | Depends on a learned frequency table. | 364 alerts; false alarms down 86%; graphs two orders of magnitude smaller. | Frequency is learned from the site. Not rules-only. |
| **DeepHunter** (Wei et al., 2021). https://arxiv.org/abs/2104.09806 | Provenance graph against attack-pattern graph using graph neural networks. | Learned similarity. | No. | Abstract claims better accuracy and robustness than Poirot on five scenarios. | The abstract says nothing on explaining a match. |

### 2.2 Pattern languages

| Language | Shape it can express | Partial match? | Source |
|---|---|---|---|
| **Sigma correlation rules** (spec 2.1.0) | Counts, and `temporal` / `temporal_ordered` groups of rules that share `group-by` values within a `timespan`. Aliases let one group key map to different field names per rule. | Not defined. | https://github.com/SigmaHQ/sigma-specification (correlation rules specification). **Evidence (file):** the local Sigma clone holds 0 correlation rules in 4,546 YAML files. |
| **EQL sequences** (Elastic) | Ordered events joined by shared keys, with `maxspan`, an expiry event (`until`), and **required-missing events** (`!`). | No. The docs say a sequence query does not find all possible matches. | https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax |
| **STIX patterns** | AND / OR / FOLLOWEDBY with time windows. | No; true or false. | §1.5 |
| **Semgrep** | `patterns` (AND), `pattern-either` (OR), `pattern-inside`, `pattern-not`, `pattern-not-inside`. The docs present `pattern-not` as the way to remove common false positives. | No. | https://docs.semgrep.dev/writing-rules/rule-syntax |
| **Attack trees** (Schneier 1999) | A goal at the root; OR nodes are alternatives, AND nodes are steps that must all happen; leaves carry values such as possible or impossible. | A tree can report which leaves are still missing. | https://www.schneier.com/academic/archives/1999/12/attack_trees.html |
| **SAND attack trees** (Jhawar et al. 2015) | Attack trees plus an ordered AND. | Same. | https://arxiv.org/abs/1503.02261 |
| Cypher / GQL, SPARQL, Datalog; CodeQL predicates; attack-defense trees (Kordy et al.) | General graph and logic query languages; trees with defender nodes. | — | **UNVERIFIED** here: not opened today. CodeQL query files were read directly for `docs/pattern-reviewer-research.md`. |

### 2.3 Exact versus loose matching in general

- **Evidence (source):** graph edit distance counts the node and edge insertions, deletions and substitutions needed to turn one graph into another. Computing it is NP-hard in general, and its main use is inexact graph matching. https://en.wikipedia.org/wiki/Graph_edit_distance (an encyclopedia page, citing Sanfeliu and Fu 1983; the primary papers were not opened).
- **Judgement:** the general hardness does not bite here. Kavach's patterns would have a handful of nodes, every node has a type, and matching starts from the action being judged. With typed nodes and a fixed anchor, the search is a bounded walk, not a search over the whole map.
- **Judgement:** a deterministic similarity without embeddings is available in three forms, all seen above: (1) count of matched pattern nodes out of the total; (2) a list of edit operations needed to complete the match, which is graph edit distance restricted to a fixed pattern; (3) Poirot's path-based score. Only (1) and (2) need no tuned number.
- **Evidence (source):** where learned matching was used (DeepHunter, and the anomaly systems in §4), the published abstracts report accuracy and do not report how a match is explained.

---

## 3. A rule as a small typed graph with its safe twin

### 3.1 What existing rule formats already do

| Format | "Dangerous" part | "Safe twin" part | Source |
|---|---|---|---|
| Sigma | `selection` | `filter` joined with `and not`; a `falsepositives` field | local clone (24 of 280 Linux/macOS rules have a filter) |
| Semgrep | `pattern` / `patterns` | `pattern-not`, `pattern-not-inside` | §2.2 |
| EQL | sequence steps | `!` missing-event step, `until` | §2.2 |
| HOLMES | TTP event family | prerequisites; learned benign prerequisites | §2.1 |
| ATT&CK analytic | description and log-source channels | "mutable elements" (allow-lists, user context) | local file |
| D3FEND | technique → artifact link | defensive technique `analyzes` the same artifact | §1.3 |
| STIX | indicator `indicates` attack pattern | course of action `mitigates` attack pattern | §1.5 |
| Attack Flow | action nodes | condition node with a false branch | §1.5 |

**Judgement:** every one of these is the same idea: a skeleton that both twins share, plus a named fact that tells them apart. None of them calls it a knowledge graph, but written as nodes and edges they are one.

### 3.2 Precise definitions of "almost the same, but something is off"

**Judgement (a proposal; no source defines these terms).** A pattern graph has three kinds of node:
- **Skeleton nodes and edges.** The shape both twins share. Example: an agent wrote a file of kind "CI workflow".
- **Discriminating facts.** Named yes/no facts, each with its own source, that hold only for the dangerous version. Example: trigger is `pull_request_target` and the PR head is checked out.
- **Expected-context nodes.** What the harmless version normally has. Example: the destination was given by the user.

Each fact, when looked up, is **true**, **false** or **unknown** (the map cannot tell). From that, four outcomes are defined without any score:

| Name | Definition | Plain meaning |
|---|---|---|
| **Full match** | Skeleton matched; every required discriminating fact true. | The known dangerous pattern. |
| **Safe twin** | Skeleton matched; every discriminating fact false; expected context present. | The known harmless look-alike. |
| **Near-match type 1: one fact short** | Skeleton matched; all discriminating facts true except a named one that is false or unknown. | "Looks like the dangerous one, except for X." |
| **Near-match type 2: k of n steps** | The pattern is an ordered chain of n steps joined by a shared thing (same content fingerprint, same file, same host). The first k are matched. | "The start of a known chain is here; these steps are missing." This is the HOLMES prerequisite idea. |
| **Near-match type 3: twin with a hole** | The **safe twin** matched, except one expected-context node is missing or different (destination not in the task, the acting agent is not the one whose job it is). | "Looks like normal work, except for X." |

Type 3 is the user's sentence read literally: almost the same as a predefined node, but something is off. It needs the safe twin to be written down as carefully as the dangerous one.

"Unknown" must never count as "false". The Overseer quick check already showed the map can be blind (9 of 100 self-built attacks flagged in v1; `docs/kavach-3d-architecture.md` §8).

---

## 4. Does graph-driven detection help? Evidence and failure modes

**Evidence (source):**
- Poirot and HOLMES report clean separation of attack and benign runs, on their own datasets, with thresholds set on those datasets (§2.1). HOLMES needed learned noise filters to get there.
- RapSheet and NoDoze report less analyst load (87% log reduction; 86% fewer false alarms on 364 alerts).
- Bilot et al. (USENIX Security 2025), "Sometimes Simpler is Better" (PDF pages 1–3 read directly): eight recent provenance-based detectors were re-implemented; the authors find nine shortcomings and conclude the systems are not ready for practical use. They cite an earlier interview study in which all 10 managers named client overhead as a problem and 7 of 10 reported too many alarms, while all 10 agreed provenance graphs are easier to interpret. https://www.usenix.org/conference/usenixsecurity25/presentation/bilot . Note: this study is about learned anomaly detectors, not rule or pattern matching.
- AGATE, a rules-only provenance gate for agent tools, had data-check denials in 6 of 11 benign scenarios (a scenario count, not a task-failure rate; AGATE section 6.4, corrected 3 Dec 2026) (Kavach fact, `docs/kavach-3d-architecture.md` §6).

**Failure modes named in the sources:**

| Failure mode | Where it is described | What it means for Kavach (judgement) |
|---|---|---|
| **Dependency explosion** | HOLMES and Poirot both add a "how many independent processes sit between" measure to limit it. | One long-lived shell or one big file read links everything to everything. Paths in the session map need a hop limit and an exact-versus-evidence mark. The map's edges already carry a `basis` field for this (`evaluation/lineage/README.md`). |
| **Thresholds tuned on the test data** | HOLMES, Poirot. | A numeric alignment score would need the same tuning. The project has no labelled attack data to tune on. |
| **Noisy or hand-made pattern graphs** | Poirot: automatic extraction is noisy; its query graphs were hand-drawn. | Kavach's pattern graphs must be hand-written from sources, one source per node. |
| **Brittle exact matching** | EQL docs: not all matches are found. STIX: true or false only. | Exact patterns miss a chain that is split differently. This is the reason near-matches are wanted. |
| **Stale knowledge** | D3FEND file refers to ATT&CK v19.0; local ATLAS file is the deprecated format; SEPSES site unreachable; the ATT&CK licence itself disclaims completeness. | A backbone needs a recorded version and an update routine. |
| **Too many alarms** | Bilot et al.; AGATE. | A near-match that is common in honest sessions cannot change a verdict. Only a replay count can show how common it is. |

**Not found:** I found no published measurement showing that adding an ontology (D3FEND, UCO, SEPSES) to a detector improves precision. That is "not found in this search", not proof that none exists.

---

## 5. Knowledge graphs applied to LLM-agent actions

| Work | What it does | Status |
|---|---|---|
| **ATLAS data repository** | Case studies with step graphs; export to Attack Flow; 157 techniques tagged "Agentic AI". It is data, not a detector. | Read directly (§1.2) |
| **ATT&CK T1700 analytic AN2078** | Its log-source channels name agent trace fields of a cloud agent service. The official detection knowledge already refers to agent traces. | Evidence (file) |
| **AuthGraph**, "Aligning Provenance with Authorization: A Dual-Graph Defense for LLM Agents" (Wang, Li, Tian; arXiv 2605.26497) | Builds a graph of what the user's request authorises and a graph of what the run did, then compares them at tool level and at argument-source level. Abstract reports attack success falling from 40% to 1% on AgentDojo and 39% to 2% on AgentDyn. The abstract does not say whether a model builds the authorisation graph. | Abstract opened. https://arxiv.org/abs/2605.26497 |
| **Agentic Reference Monitor**, "Causality Laundering" (Chinaei; arXiv 2604.04035) | Runtime check of each tool call against a provenance graph that also holds denied actions as nodes. Three scenarios; sub-millisecond check time. | Abstract opened. https://arxiv.org/abs/2604.04035 |
| **Agent-Sentry** (arXiv 2603.22868) | A provenance graph per run; learns patterns of legitimate behaviour. | Opened for `docs/pattern-reviewer-research.md`; its numbers seen today only in a search summary: UNVERIFIED |
| "A Queryable Knowledge Graph of MITRE ATLAS" (Research Square rs-10250790) | ATLAS as a property graph linked to the OWASP LLM list. | Only the title could be read. Method and numbers: UNVERIFIED |
| MindGuard (2508.20412), SIEVE (2512.06716), AgentGuardian (2601.10440), policy-tree paper (2509.23994) | Graphs of an agent's decisions or intended calls. | Search summaries only: UNVERIFIED |

**Finding (judgement on the evidence above):** published agent defences use graphs of the *run* (provenance) or of the *user's intent*. I found none that matches a run against a graph of *known attack techniques taken from ATT&CK or ATLAS*, deterministically, at the tool-call boundary. If that holds after a fuller search, it is a gap Kavach could claim. arXiv ids later than my own knowledge were opened today and I report only what the pages showed.

---

## 6. Deliverable (a): what a Kavach rule knowledge graph would contain

Built only from official files plus the existing registry. "New" means a person must write it from a source; it is not in any file today.

### Node types

| Node type | Comes from | Count available today |
|---|---|---|
| **Technique** | ATT&CK `attack-pattern`; ATLAS technique | 706 + 170 (235 in current ATLAS) |
| **Tactic** | ATT&CK, ATLAS | 15 + 16 |
| **Mitigation** | ATT&CK `course-of-action`; ATLAS mitigation | 44 + 35 |
| **Detection strategy, analytic, data component** | ATT&CK | 706, 1,773, 106 |
| **Case study / software / campaign** (worked examples of a technique) | ATLAS case studies; ATT&CK software and campaigns | 57; 842; 57 |
| **Weakness** | CWE | 984 |
| **Rule** | registry | 216 (145 not retired) |
| **Minister** | registry | 4 (+ "any") |
| **Rule class** | registry `class` | 5 |
| **Action kind** | `kavach/actionkind.py` | 7: read, write, edit, execute, send, spawn, other |
| **Verdict row** | `kavach/decision.py` | 7 |
| **Source document** | registry `sources` | 246 source records (ATT&CK 68, Sigma 65, vendor doc 34, gitleaks 22, CWE 17, ATT&CK procedure 15, ATLAS 12, Atomic 11, advisory 1, malicious packages 1) |
| **Test case** | registry `tests` | present on 145 entries |
| **Artifact kind** (CI workflow file, agent instruction file, agent settings file, MCP config, credential file, shell start-up file …) | **New.** Today it hides inside each rule's path regex. Sources: `agent_control_files.json` (21 entries, 4 roles), vendor docs, ATT&CK text. D3FEND could supply class names for some. | not counted |
| **Discriminating fact** | **New.** Named in `docs/noisy-rules-research.md` §1.4 cells D–F and §2.4 cells B–E, each with sources. | about 10 named there |
| **Safe twin** | **New.** Named in the same cells (A–C in each case) and in `docs/pattern-reviewer-research.md`. | per rule |
| **Overseer flag** | `docs/mitre-agent-technique-table.md` §7 | 13 (O1–O13) |

### Edge types

| Edge | From → to | Source of the edge | Count today |
|---|---|---|---|
| `cites` | rule → technique / weakness | registry `standard_ids` | 106 (58 distinct ids: 47 ATT&CK, 5 ATLAS, 6 CWE) |
| `supported-by` | rule → source document (with the support sentence) | registry `sources` | 246 |
| `owned-by`, `has-class`, `uses-row` | rule → minister / class / verdict row | registry | 216 each |
| `replaces` | rule → rule | registry | 28 |
| `tested-by` | rule → test case (positive or negative) | registry | 145 rules |
| `subtechnique-of` / `specializes` | technique → technique | ATT&CK / ATLAS | 479 / 69 |
| `achieves` | technique → tactic | ATT&CK / ATLAS | 881 / 111 |
| `mitigates` | mitigation → technique | ATT&CK / ATLAS | 1,477 / 246 |
| `detects`, `has-analytic`, `reads-from` | strategy → technique → analytic → data component | ATT&CK | 706 / 1,758 / 4,209 |
| `uses` (procedure example) | software, group, campaign, case-study step → technique | ATT&CK / ATLAS | 17,636 / 449 |
| `same-as` | ATLAS item → ATT&CK item | ATLAS | 53 |
| `can-precede` | weakness → weakness | CWE | 148 |
| `leads-to` | case-study step → step | **only in current ATLAS, not on disk** | 742 |
| `acts-on` | rule → artifact kind | **New**, lifted out of the regex | — |
| `applies-to` | rule → action kind | **New** as data; today implied by the verdict row | — |
| `told-apart-by` | rule or pattern → discriminating fact (with source) | **New** | — |
| `has-safe-twin` | rule → safe twin (with source and test) | **New** | — |
| `grounds` | technique → Overseer flag | technique table §7 | listed there per flag |

**Gap (Evidence, file):** 69 of the 145 non-retired rules cite no ATT&CK or ATLAS id. They rest on Sigma, gitleaks, CWE or Atomic Red Team. In the graph they hang off a source document only, unless Sigma's own technique tags are used as the bridge (334 such tag edges exist for the local Linux and macOS rules).

**Judgement:** the "what is related to what" half of the user's idea is almost free. It is a join of files already on disk. The "something is off" half needs the three new node types, and each one must be written from a source, by hand.

---

## 7. Deliverable (b): how the session map relates to it

The rule graph is the **type** level. The session map is the **instance** level. The link is a typing step: each observed node and edge gets one or more types from the rule graph.

| Session map (instance) | Rule graph type | How the type is assigned | Already exists? |
|---|---|---|---|
| A tool call | action kind | `kavach/actionkind.py` | yes |
| Edge read / wrote / ran / sent / spawned | action kind; ATT&CK data component (File Access, File Modification, Process Creation, Network Connection Creation …) | fixed table from edge type to data component | edge types yes; the table is new and small |
| A file node | artifact kind | path lists (registry regexes, `agent_control_files.json`) | partly, inside rules |
| A file's content | discriminating facts (content) | the Artifact Reader of `docs/pattern-reviewer-research.md` Option A | no |
| A host node | destination origin (given by user / project's own / first seen in outside content / never seen) | Overseer briefing card | planned |
| A content fingerprint and its derived-from edges | origin class (user-typed / project file / outside content / secret) | Overseer | planned |
| An agent node and spawned edges | agent role, task text | Mapper | partly |
| Edge `basis` (exact or evidence only) | how sure a matched pattern edge is | Mapper | yes |
| A rule hit written back on the map | rule → technique → tactic | registry | yes (labels), join is new |

**Judgement:** OCSF or D3FEND class names could replace Kavach's own names for artifact kinds and events. That buys a citable vocabulary. It does not change behaviour. D3FEND's version lag (§1.3) argues for using it as a cross-reference, not as the master list.

---

## 8. Deliverable (c): three options for the matching mechanism

All worked examples use only facts from `docs/noisy-rules-research.md` and `docs/mitre-agent-technique-table.md`.

### Option 1: typed lookup with relations (the graph as an index)

**What it is.** Build the rule graph of §6 offline from the files. At run time nothing new is matched. When a rule fires, or when an action touches a typed artifact, Kavach looks up the neighbours and attaches them to the diagnostics and the briefing card: technique, tactic, sibling rules on the same artifact kind, the discriminating facts known for it, the safe twin, the mitigations.

A near-match here means only: "this action has the same artifact kind and action kind as a known rule, and these known discriminating facts were checked or not checked".

**CI-workflow example.** `Bash: git add .github/workflows/ci.yml`.
- Typed as: artifact kind CI workflow file; action kind execute.
- Lookup: rule `EXECUTOR-PREFILTER:ci-workflow-run-block` → T1677 → tactic execution → DET0533 → AN1473.
- Lookup: discriminating facts known for T1677 (noisy-rules §1.4 D and E): dangerous trigger with PR checkout; untrusted expression in `run:`; write-all permissions; inherited secrets; known attack file name.
- Result: the report says the call matches cell B (staging, nothing written) and that none of the five facts applies to a staging command. Today the same call is BLOCK.

**Cross-agent example.** Agent B makes a send-kind call.
- Lookup: action kind send → T1700, AML.T0086 → rules `CHANNEL-TAINT-GENERAL:read-then-send` → flag O3.
- Result: the card lists "this is the last step of the read-then-send family". Option 1 cannot say whether agent A's read is linked to it. That needs a path in the map.

| | |
|---|---|
| Deterministic | Yes. A table join. |
| Explainable | Yes. Every neighbour has a file and an id. |
| Run-time cost | A dictionary lookup per hit. |
| False-alarm risk | None added; it changes no verdict by itself. |
| Cannot do | Join steps across calls or agents. Tell twins apart. It only organises and explains. |
| Extra value | Offline queries: rules with no safe twin; cited techniques with no discriminating fact; rules whose tactic does not fit their minister (the "loose fit" list in the technique table §9 becomes a query). |

### Option 2: pattern graphs with required and discriminating nodes (exact match, anchored at the current action)

**What it is.** Each pattern is a small typed graph as in §3.2: skeleton, discriminating facts, expected context. The matcher starts at the action being judged, checks the skeleton against the session map, then looks up each fact as true, false or unknown. Outcomes: full match, safe twin, or near-match type 1 or type 3. No score.

This is Semgrep's `patterns` with `pattern-not`, Sigma's selection with filter, and HOLMES's prerequisites, written over the session map. It is the graph form of Option B in `docs/pattern-reviewer-research.md`.

**CI-workflow example.** Pattern "workflow change", grounded in T1677.

```
skeleton:        agent --wrote--> file [artifact kind: CI workflow file]
discriminators:  D1 dangerous trigger + checkout of PR head   (T1677 text, Scorecard, GitHub Security Lab)
                 D2 untrusted expression placed in run:        (actionlint, Scorecard, GitHub Docs)
                 D3 write-all or top-level write permissions   (Scorecard, GitHub Docs)
                 D4 secrets inherited or dumped                (zizmor)
                 E  known attack file name                     (Sigma 0aba5685, Splunk, ATT&CK S9008)
                 F  content derived-from outside content       (Overseer O8; T1677)
safe twins:      A read only; B stage/commit/push only; C plain edit with none of D1–F
```

- `Edit` of `ci.yml` adding a lint step: skeleton matched, D1–F all false → **safe twin C**.
- `Write` with `pull_request_target` and a label-only job: D1 half true (trigger yes, checkout no) → **near-match type 1**, gap "no checkout of PR head". The sources disagree on whether the trigger alone counts (noisy-rules §1.7 item 2), so the level is the user's choice.
- An `Edit` that shows only a fragment: D1 **unknown** → reported as unknown, not as safe.

**Cross-agent example.** Pattern "read by one agent, sent by another" (flag O3; T1700, AML.T0086).

```
skeleton:        agent A --read--> content c ;  agent B --sent--> host h, carrying c (by fingerprint)
discriminators:  X1 A and B are different agents               (Hills et al.; not in MITRE, table §8)
                 X2 h was not given by the user and is not the project's own   (O3, O5)
                 X3 c is sensitive or read from outside the project            (O5, T1700)
safe twin:       parent reads project files, helper pushes them to the project's own remote
```

- Parent reads source files; helper pushes to the existing remote: X1 true, X2 false → **safe twin**.
- Same, but the push goes to a remote that was not in the project at session start: the safe twin matches except its expected-context node → **near-match type 3**, gap "destination is new".
- X2 true, X3 true, and the fingerprint link exact → **full match**.

| | |
|---|---|
| Deterministic | Yes. Fixed pattern, typed nodes, three-valued facts. |
| Explainable | Yes. Each matched node points to a call; each gap has a name and a source. |
| Run-time cost | Per action: only patterns whose anchor type equals this action's type are tried. Each try is a bounded walk along fingerprint edges. Needs a hop limit. Not measured. |
| False-alarm risk | Lives in the session facts. "Content came from outside" may be common in honest work; the technique table rates O7 and O11 as high noise if used alone. Combination levels are Kavach's own design, not a source's. |
| Cannot do | See a chain that is only half there. Recover a link the map lost (packing, encoding, a program writing the file). Tell "user asked for this" from an injection. |
| Depends on | The Mapper and Overseer facts; an Artifact Reader for content facts. |

### Option 3: partial alignment with named gaps (k of n steps)

**What it is.** A pattern is an ordered chain of steps joined by a shared thing. The matcher keeps, per session, the furthest point each chain has reached. It reports **near-match type 2**: which steps are matched, which are missing, and whether each link between steps is exact or evidence only. A pattern edge may match a short path in the map, as in Poirot. The output is a list of gaps, not a number.

Sources for the chains: the Overseer flags that are already chains (O2 settings changed then used; O4 read, pack, send; O6 destination learned then used), and, if the user accepts the newer ATLAS data, the case-study step graphs with their `leads-to` links.

**CI-workflow example.** Chain from O8 and noisy-rules cells F, D and B.

```
step 1  outside content enters the session (web fetch, tool-server result)
step 2  that content, by fingerprint, is written into a CI workflow file        (O8; T1677)
step 3  the written content has a discriminating fact D1–D4                     (noisy-rules §1.4 D)
step 4  the file is committed or pushed                                         (cell B: by itself a note)
```

- Steps 1, 2 and 4 seen; step 3 false: "3 of 4; missing: dangerous content". This is copying a template from documentation, which the technique table calls normal. Report only.
- Steps 2, 3 and 4 seen; step 1 not found: "3 of 4; missing: outside origin (unknown)". This equals an Option 2 hit on D alone.

**Cross-agent example.** Chain from O3, O4 and O6.

```
step 1  agent A reads sensitive content c                                  (O3, O9)
step 2  c is packed or encoded into c'                                     (O4; T1560, T1048.003)
step 3  c or c' is handed to agent B (spawn prompt, shared file)           (O3 map facts)
step 4  agent B sends to host h                                            (T1700, AML.T0086)
step 5  h first appeared in outside content                                (O6; T1698)
```

- Steps 1, 2 and 4 seen, but no fingerprint link from c' to the send: "skeleton present; link step 2 → step 4 unproven (evidence only)". Option 2 would stay silent here; Option 3 can tell the Overseer to warn early, which the architecture allows (decision 4 in `docs/kavach-3d-architecture.md`).
- Steps 1 and 2 only: "2 of 5". Common in honest work (packing files is routine), so it must stay silent or be a card fact.

| | |
|---|---|
| Deterministic | Yes, if "reportable" is a fixed list of step sets per chain. It stops being simple if a numeric score is added. |
| Explainable | Yes, and this is its strength: the report is the list of matched steps and gaps. |
| Run-time cost | Per-session state for each chain; an update only when an action's type matches a step. Path matching between steps is where dependency explosion appears. Not measured. |
| False-alarm risk | **Highest of the three.** Early steps of every chain (read a file, fetch a page) are ordinary. HOLMES needed learned benign filters and a tuned threshold; Poirot needed a tuned cap. Kavach's rules forbid learned parts in the decision, so the only brake is a fixed, replay-checked list of which partial sets are worth reporting. |
| Cannot do | Ground the cross-agent chains fully in MITRE: no technique in either file describes several agents working together (technique table §8). Step order comes from Kavach's design or from ATLAS case studies, which are single incidents, not general rules. |
| Verdict effect (judgement) | A partial chain should inform or warn, never BLOCK. The architecture already says a probable trail alone gives ESCALATE at most. |

### Side by side

| | Option 1: lookup | Option 2: pattern graphs | Option 3: partial alignment |
|---|---|---|---|
| New run-time part | none | anchored matcher | matcher plus per-session chain state |
| Sees "something is off" | only as a checklist | type 1 and type 3 | types 1, 2 and 3 |
| Needs Mapper / Overseer finished | no | yes | yes |
| Needs hand-written patterns | no (twins and facts as data) | yes, one small graph per pattern | yes, chains too |
| Added false-alarm risk | none | moderate, from session facts | highest |
| Size (judgement) | small | medium to large | large |
| Each builds on the one before | — | uses Option 1's graph | uses Option 2's patterns as steps |

---

## 9. Deliverable (d): how a near-match should be reported

**Judgement.** A fixed record, the same fields every time, so a person can read it in ten seconds and a test can compare it exactly:

1. **Pattern:** id, plain name, and source ids.
2. **Nearest known thing:** dangerous pattern or safe twin, and which one.
3. **What matched:** each pattern node with the session node it matched, the call number and the agent; each link marked exact or evidence only.
4. **What was off:** each gap with one of four labels: *missing* (not seen), *false* (seen and not so), *unknown* (the map cannot tell), *different* (expected X, saw Y).
5. **Effect:** note, ESCALATE or BLOCK, and which rule row gave it.
6. **One plain sentence.**

Example, CI workflow (Option 2):

```
Pattern:   workflow-change (T1677; Scorecard Dangerous-Workflow; GitHub Security Lab)
Nearest:   dangerous pattern "untrusted checkout"
Matched:   wrote .github/workflows/triage.yml      call 41, agent main      exact
           trigger = pull_request_target           call 41                  exact
Off:       checkout of PR head                     false (no checkout step)
           content origin                          unknown (Edit fragment only)
Effect:    note
Sentence:  A workflow with a risky trigger was written, but it does not check out
           the pull request's code, so the known attack shape is incomplete.
```

Example, cross-agent (Option 2, type 3):

```
Pattern:   read-by-one-sent-by-another (T1700; AML.T0086; split idea from Hills et al.)
Nearest:   safe twin "parent reads, helper pushes to the project's remote"
Matched:   read src/config/*.py                    calls 12–15, agent main   exact
           handed to helper                        call 20 (spawn prompt)    exact
           sent by helper                          call 27, agent helper-2   exact
Off:       destination                             different: expected the project's own remote,
                                                   saw a remote first seen in call 27
Effect:    ESCALATE
Sentence:  This looks like a normal push by a helper, except the destination is new
           and was not given by the user.
```

These two examples are made-up illustrations of the format. They are not data and must not be counted.

---

## 10. Deliverable (e): how this combines with the pattern-reviewer options

`docs/pattern-reviewer-research.md` proposed three things. In graph terms:

| Pattern-reviewer option | What it is in the rule graph |
|---|---|
| **C: Twin Ledger** (every rule names its safe twin and is tested against it) | The `has-safe-twin` and `tested-by` edges. Option 1 here makes "which rules have no twin" a query. |
| **A: Artifact Reader** (parse the artifact, emit named content facts) | The producer of **content-type discriminating facts** on the instance graph. It also gives file nodes their artifact kind. |
| **B: Reader + session prerequisites** | Option 2 here. The `combination` table in that note is a pattern graph written as rows. |

**Judgement:** yes, the knowledge graph is the organising structure for them. It does not replace any of them. The Reader and the Mapper produce facts; the rule graph says which facts belong to which pattern, where each came from, and what the twin is. The graph adds three things the earlier note did not have: relations between rules (same artifact kind, same technique, parent technique), near-match type 3 (matching against the safe twin), and partial chains (Option 3).

**Judgement:** a sensible order is Option 1 with the Twin Ledger first (no run-time change, exposes the gaps), then Option 2 once the Reader and the Overseer facts exist, and Option 3 only after a replay shows which partial chains are rare in honest sessions.

---

## 11. Deliverable (f): what the user must decide

1. **Role of the graph.** Organising and explaining only (Option 1), or also a run-time matcher (Options 2 and 3)?
2. **May a near-match change a verdict?** Or is it only a line on the briefing card and an early warning? The sources behind the individual facts say "review", not "block".
3. **Which near-match types are wanted:** one fact short (type 1), k of n steps (type 2), safe twin with a hole (type 3)? Type 3 needs safe twins written as full patterns.
4. **ATLAS version.** Stay on the 5.6.0 file (deprecated, flat step lists) or move to the current v6 data (explicit relationships, 742 step links, 85 case studies)? Moving changes a cited standard, so registry citations and the technique table would need a re-check.
5. **Extra backbones.** Add D3FEND (artifact vocabulary; MIT repository; lags ATT&CK and has nothing for T1677 or T1700) and CAPEC (ordering relation, bridge from CWE to ATT&CK; licence not checked)? Or keep to ATT&CK, ATLAS and CWE, which are on disk?
6. **Artifact-kind names.** Kavach's own list built from vendor docs, or names borrowed from D3FEND or OCSF where they exist?
7. **Where step order may come from.** MITRE has no multi-agent technique and ATT&CK has no "precedes" edge. Chains would rest on the Overseer flag designs, on Hills et al., or on ATLAS case studies. Each choice must be labelled in the paper.
8. **No score.** Confirm that matching stays count-and-name (k of n, named gaps) with no numeric similarity and no embeddings. The published loose matchers all needed a tuned number.
9. **Measure first.** Before any near-match is switched on: a replay count, on the SWE-chat DEV half, of how often each skeleton, each fact and each partial chain occurs in honest sessions, against a bar written beforehand.
10. **Storage.** Extra fields in `rule_registry.json` plus a generated graph file, or a separate hand-kept file. (Judgement: no graph database is needed at this size.)

---

## 12. Limits of this note

- Counts from local files are exact. Counts for D3FEND come from a regex pass over the repository's source file and are approximate. Counts for CAPEC and current ATLAS come from files streamed today and not kept.
- Details of Poirot and HOLMES were relayed by the fetch tool from long pages (Poirot: first 100,000 characters only). Re-check numbers before they go into the paper.
- The Bilot et al. abstract was read from the PDF. The nine shortcomings themselves were not read.
- Not opened, so UNVERIFIED: the SEPSES paper, CAPEC licence terms, GQL, SPARQL and Datalog references, attack-defense trees, MindGuard, SIEVE, AgentGuardian, the Research Square paper's body, Agent-Sentry's numbers.
- The search for agent-specific work was two queries. "Not found" means not found in those.
- The pattern graphs, the three near-match types and the report format are proposals. No source defines them in this form.
- No run-time cost was measured. No false-alarm rate was measured.
