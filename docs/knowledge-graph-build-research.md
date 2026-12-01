# Knowledge graph build research (fixed half)

Status: RESEARCH COMPLETE (2026-12-01). Research only. Nothing built. No code or git change.

Does not repeat `docs/rule-knowledge-graph-research.md` (HOLMES, Poirot, Sigma tags, near-match types, risks) or `docs/mitre-agent-technique-table.md`.

Marks used: **(file)** = counted today by my script from a file on disk. **(source)** = an outside page or repository file opened today. **(fetch)** = opened through the fetch tool, which returns a small model's extract, so one step removed; re-check before it goes in the paper. **(search only)** = seen in a search summary, not opened: treat as not verified. **Judgement** = my reasoning, not evidence.

## Plain-language summary

1. ATT&CK itself does not say which step follows which. It only groups techniques into 15 stages and lists which attackers used which techniques.
2. Two official MITRE sources do give real step order, written by MITRE people from public reports: ATLAS case studies (85 attacks on AI systems, 811 steps, 742 "leads to" links) and the Attack Flow corpus (41 attacks, 952 steps). Both are Apache-2.0 and machine-readable.
3. CAPEC has "can come before" links, but none of them joins two techniques our rules cover. It is also old (2023). Not useful for order.
4. Of our 136 active rules, 67 name an ATT&CK or ATLAS technique directly, 25 more get one through a Sigma rule, 4 more through an Atomic test, 40 have none.
5. 14 ATLAS case studies and 22 Attack Flow chains contain at least two techniques our rules cover. Counted, not invented. Names are listed in Q5.
6. But the overlap is thin. Most ATLAS hits are the same two steps (prompt injection, then send data out). Most Attack Flow hits are Windows break-ins that share one very common step (download a tool).
7. So "2 of 3 steps of a known attack" is honest only for a small set today. "2 of 12" would be the usual result, and that is not a strong signal.
8. Honest first version: rule → technique → stage, plus the real cited "comes before" links stored as data. No alarms from step order until a replay shows they are rare in normal work.
9. A plain Python graph library (NetworkX, BSD) is enough. No database, no server.
10. Test data must be separate from the chains used to build the graph. See "Attack-chain datasets".

## Progress log (sources opened so far)

- [done] `docs/rule-knowledge-graph-research.md` and `docs/mitre-agent-technique-table.md` read (not repeated here).
- [done] `kavach-data/standards/enterprise-attack.json` counted by script (v20.1). Facts: 15 tactics in matrix order; 881 technique-to-tactic entries, 145 of 706 live techniques sit in more than one tactic; technique-to-technique relationship objects are only `subtechnique-of` (481) and `revoked-by` (149), no ordering relation; 57 campaigns (56 with live technique links), 1,213 campaign `uses` technique edges, 4 to 71 techniques per campaign, median 18; relationship objects carry no order or step field (keys checked); campaigns carry `first_seen` / `last_seen` for the whole campaign only.
- [done] `Kavach-Revamp-step1/kavach/data/rule_registry.json` (branch step1-twins) counted by script. 136 active rules: 67 carry an ATT&CK or ATLAS id in `standard_ids`; 25 more reach ATT&CK only through the tags of the Sigma rule they cite; 4 more only through the technique id of the Atomic Red Team test they cite; 40 have neither (22 gitleaks-only, 14 CWE-only, 3 cite Sigma rules with no technique tag, 1 has no source). Distinct techniques: 45 direct (42 ATT&CK + 3 ATLAS); 60 when Sigma and Atomic routes are added.
- [done] ATLAS current distribution: `mitre-atlas/atlas-data` main @ 1d789c03, `dist/v6/ATLAS-2026.11.yaml` (format 6.2.0, release date 2026-11-27 per `dist/manifest.yaml`). Saved to `kavach-data/standards/kg-sources/atlas/` with LICENSE (Apache-2.0 text, "Copyright 2021-2026 MITRE"), README, manifest. README line 98 says `dist/ATLAS.yaml` is deprecated. Counted: 85 case studies, 811 `employs` steps each with `step-id`, `tactic`, `leads-to`; 742 leads-to links; all 85 step graphs acyclic; 17 have a branch; 1 to 42 steps, median 8. 48 ATLAS techniques carry an `attack-reference` to an ATT&CK id. Kavach's three ATLAS ids (AML.T0051, AML.T0086, AML.T0101) still exist in 2026.11.
- [done] ATLAS chains vs Kavach rules (script, direct ids only): 14 case studies have 2 or more steps on techniques our active rules cite (exact id, sub-technique of a cited ATLAS id, or ATLAS technique whose `attack-reference` is exactly a cited ATT&CK id); 13 of those have the two steps joined by a leads-to path. Only 2 of the 14 (AML.CS0063, AML.CS0068) keep 2 covered techniques when the prompt-injection family AML.T0051.x is left out. Looser matching (parent/sub of an ATT&CK id) gives 18.
- [done] Attack Flow corpus: `center-for-threat-informed-defense/attack-flow` main @ 5f904bb7, Apache-2.0 (LICENSE saved), latest release v4.1.0 (2026-10-14), last push 2026-11-16. `corpus/` holds 41 `.afb` files (JSON, builder schema `attack_flow_v2`), 9.7 MB, read in scratchpad only, NOT kept. Counted: 952 action nodes, 827 with a technique id, 253 distinct ids; scopes: incident 25, malware 8, campaign 3, threat-actor 2, emulation-plan 2, attack-tree 1; 7 to 81 actions per flow, median 19; 38 of 41 acyclic. Two flows use ATLAS ids (both OpenClaw).
- [done] Attack Flow chains vs Kavach rules (direct ids, exact match): 22 of 41 flows contain 2 or more different covered techniques with a path from one to the other. 15 remain when T1105 (Ingress Tool Transfer, in 23 flows) is left out. With Sigma/Atomic-route ids: 28.
- [done] CAPEC: `capec_latest.xml` saved to `kg-sources/capec/` (3.8 MB; file says Version 3.9, Date 2023-01-24). 559 live patterns; `CanPrecede` 162, `CanFollow` 10 (172 distinct ordered pairs); 177 patterns map to ATT&CK (271 mappings, 189 techniques); 239 patterns have an `Execution_Flow` (815 steps in phases Explore / Experiment / Exploit); 1,214 CWE links. Ordered pairs with an ATT&CK mapping on both ends: 45. Ordered pairs with a Kavach-covered technique on both ends: 0. Terms of use page opened (https://capec.mitre.org/about/termsofuse.html): royalty-free, research/development/commercial, must reproduce copyright and licence.
- [done] Sigma correlation spec v2.1.0 (raw file in `SigmaHQ/sigma-specification`; repo LICENSE says the specification is public domain). For `temporal` / `temporal_ordered` the `condition` is a count of DIFFERENT referred rules that matched in the timespan (`gte`, `eq` ...): this is a standard, deterministic "k of n" form. Spec warns that a backend that cannot check order could cause false positives.
- [done] Repo metadata through the GitHub API (licence id, last push): attack-flow Apache-2.0 2026-11-16; mitreattack-python Apache-2.0 2026-11-18; cti-python-stix2 BSD-3-Clause 2026-11-13; technique-inference-engine Apache-2.0 2026-11-10; mappings-explorer Apache-2.0 2026-11-18; BRON MIT 2025-11-09; Knowledge-enhanced-Attack-Graph (AttacKG) MIT, archived, 2023-03-23; sepses/cyber-kg-converter MIT 2024-11-27; networkx BSD-3-Clause (LICENSE.txt opened) 2026-12-01; rdflib BSD-3-Clause 2026-11-30; kuzudb/kuzu MIT, ARCHIVED, last push 2025-10-10; mitre-attack/car Apache-2.0 2025-05-16 (102 analytic YAML files); adversary_emulation_library Apache-2.0 2025-05-28; mitre/stockpile Apache-2.0 2026-04-30 (19 adversary profiles); d3fend-ontology MIT (API tag; LICENSE file path not found at the guessed URL) 2026-12-01.
- [done] Web pages (through the fetch tool, one step removed): Attack Flow example-flows page (41 flows; each as .afb, STIX .json, .dot, .mmd); Elastic EQL syntax page (sequence state machine; a newer pending sequence overwrites an older one in the same state); car.mitre.org (analytic fields; no count, no date).
- [done] Datasets on disk: PROVENANCE and split notes read for Hills, AgentDyn, TAMAS, DEFER, SWE-chat, linuxarena-meta. No log content opened. No sealed half opened.
- [done] Web pages (fetch tool, one step removed): CAPEC terms of use; Attack Flow language page; Splunk ES 7.3 default risk incident rules; arXiv 2601.09625v2 (Promptware Kill Chain) abstract page; Zenodo 18861762 (CAM-LDS); `FiveDirections/OpTC-data` and `darpa-i2o/Transparent-Computing` READMEs; arXiv 2607.02514 (Hills et al.) abstract page; sqlite.org/copyright.html.
- [done] `kg-sources/SOURCES.json` written (url, date, bytes, sha256 for 7 saved files; Attack Flow corpus recorded as not saved).
- [done] All sections below written. Status: RESEARCH COMPLETE, nothing built.


## Q1. Where real attack step order comes from

| Source | What it actually holds (counts) | Is order stated by the source? | Licence | Where |
|---|---|---|---|---|
| **(a) ATT&CK v20.1 STIX: tactics** | 15 tactics in a fixed matrix order; 881 technique-to-tactic entries; 145 of 706 live techniques sit in more than one tactic (file) | **No.** The matrix lists stages. ATT&CK does not state that an attack walks them in order. Using stage order as step order is an inference, and it is ambiguous for the 145 multi-tactic techniques. | ATT&CK terms: royalty-free, research and commercial, reproduce copyright and licence (source) | `kavach-data/standards/enterprise-attack.json`; https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt |
| **(a) ATT&CK: technique-to-technique relations** | Only `subtechnique-of` (481) and `revoked-by` (149). No other relation between two techniques (file) | **No ordering relation exists.** | same | same file |
| **(a) ATT&CK: campaigns and groups** | 57 campaigns; 56 have live technique links; 1,213 campaign `uses` technique edges; 4 to 71 techniques per campaign, median 18. Groups: 4,815 `uses` technique edges. Relationship objects have no order, step or time field (keys checked). A campaign has one `first_seen` / `last_seen` for the whole campaign (file) | **No.** A campaign is an unordered set of techniques with a sentence each. It gives real co-occurrence ("these were used together"), not order. | same | same file |
| **(a) ATT&CK: detection strategies, analytics, data components** | 706 strategies, 1,773 analytics, 106 live data components (counts in the earlier note §1.1). An analytic may describe a small chain in prose (the earlier note's AN2080 example) | **Not as data.** Any order is inside free text. Extracting it would be our reading, not a stated edge. | same | same file |
| **(b) CTID Attack Flow corpus** | 41 flows. 952 action nodes; 827 carry a technique id; 253 distinct ids. Scopes: incident 25, malware 8, campaign 3, threat-actor 2, emulation-plan 2, attack-tree 1. 7 to 81 actions per flow, median 19. 38 of 41 are acyclic. Two flows use ATLAS ids (both OpenClaw). Also holds AND/OR operators (118) and condition nodes (147) (file, corpus read in scratch) | **Yes.** An edge means the later action depends on the effect of the earlier one (fetch, language page). Each flow is one analyst's reading of public reports about one incident or one malware family. | Apache-2.0 (LICENSE saved) | https://github.com/center-for-threat-informed-defense/attack-flow (main @ 5f904bb7, release v4.1.0 of 2026-10-14); list page https://center-for-threat-informed-defense.github.io/attack-flow/example_flows/ |
| **(b) Attack Flow format** | STIX 2.1 extension; corpus offered as `.afb` (builder JSON), STIX `.json`, `.dot`, `.mmd` (fetch). Schema files `stix/attack-flow-schema-2.0.0.json` (20 KB) in the repo (source) | n/a (it is the format) | Apache-2.0 | https://center-for-threat-informed-defense.github.io/attack-flow/language/ |
| **(c) CAPEC** | File reports Version 3.9, Date 2023-01-24. 559 live patterns. `ChildOf` 533, `CanPrecede` 162, `CanFollow` 10, `PeerOf` 19. 177 patterns map to ATT&CK (271 mappings, 189 techniques). 1,214 CWE links. 239 patterns have an `Execution_Flow` with 815 steps in three phases (Explore, Experiment, Exploit) (file) | **Yes, between CAPEC patterns.** `CanPrecede` is stated. Carrying it over to ATT&CK techniques needs the CAPEC-to-ATT&CK mapping on both ends: only 45 of 172 ordered pairs have that, and **0** have a Kavach-covered technique on both ends. | MITRE terms: royalty-free, research/development/commercial, reproduce copyright and licence (fetch) | `kavach-data/standards/kg-sources/capec/capec_latest.xml`; https://capec.mitre.org/about/termsofuse.html |
| **(d) ATLAS case studies, file on disk (5.6.0)** | 57 case studies; steps as a flat ordered list (earlier note §1.2). First line of the file says deprecated | **Order by list position only.** | Apache-2.0 | `kavach-data/standards/ATLAS.yaml` |
| **(d) ATLAS current official distribution** | `dist/v6/ATLAS-2026.11.yaml`, format 6.2.0, released 2026-11-27. 85 case studies; 811 `employs` steps, each with `step-id`, `tactic`, `leads-to`; 742 leads-to links; all 85 step graphs acyclic; 17 have a branch; 1 to 42 steps, median 8. 48 techniques carry an `attack-reference` to an ATT&CK id. 235 techniques, 44 mitigations (file, saved copy) | **Yes.** `leads-to` is written by MITRE per case study. README says the repo can also emit one STIX Attack Flow bundle per case study (source; not run). | Apache-2.0 (LICENSE saved; "Copyright 2021-2026 MITRE") | `kg-sources/atlas/ATLAS-2026.11.yaml`; https://github.com/mitre-atlas/atlas-data (main @ 1d789c03) |
| **(e) D3FEND** | Links defensive techniques and ATT&CK techniques through shared "digital artifact" classes (earlier note §1.3: refers to ATT&CK v19.0; nothing for T1677; T1700 absent) | **No step order.** It is a defence-to-artifact-to-offence map. | MIT (`LICENSE.md` in repo, GitHub API tag) | https://github.com/d3fend/d3fend-ontology |
| **(f) AI agents: ATLAS agent case studies** | Among the 85: case studies on coding agents and tool servers (for example AML.CS0041, CS0045, CS0054, CS0067, CS0069; names in Q5). 157 techniques tagged "Agentic AI" (earlier note) | **Yes** (same `leads-to` data). | Apache-2.0 | same ATLAS file |
| **(f) AI agents: Attack Flow** | 2 of 41 flows are about an AI agent, both OpenClaw, both with ATLAS ids (file). Same incident as ATLAS AML.CS0051 | **Yes.** | Apache-2.0 | corpus above |
| **(f) AI agents: Promptware Kill Chain** (Brodt, Feldman, Schneier, Nassi; arXiv 2601.09625v2) | Seven ordered stages: initial access, privilege escalation, reconnaissance, persistence, command and control, lateral movement, actions on objective. 36 incidents reviewed; at least 21 cross four or more stages (fetch, abstract page) | **Stage order is stated, as a model.** It is a kill-chain of stages, like ATT&CK tactics, not technique-to-technique edges. No machine-readable incident table found on the abstract page. | paper CC BY 4.0 (fetch) | https://arxiv.org/abs/2601.09625v2 |
| **(f) AI agents: OWASP agentic lists** | "Agentic AI - Threats and Mitigations" and "Top 10 for Agentic Applications" (ASI01 to ASI10) are threat lists | **Not verified.** I saw them in a search summary only (CC BY-SA 4.0 claimed there). A list of threats is not an ordered chain. | not verified | https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations |
| **Also found: CTID Adversary Emulation Library** | 11 group folders (apt29, blind_eagle, carbanak, fin6, fin7, menu_pass, ocean_lotus, oilrig, sandworm, turla, wizard_spider) plus a micro-plans folder, with ordered steps tied to ATT&CK (source: repo listing and README). Not counted step by step | **Yes** (plans are scripted in order). Two Turla plans are already in the Attack Flow corpus. | Apache-2.0 | https://github.com/center-for-threat-informed-defense/adversary_emulation_library |
| **Also found: Caldera stockpile adversary profiles** | 19 adversary profile files, each an ordered ability list (source: file count only; contents not opened) | Ordered lists; **not verified** how far order is meaningful | Apache-2.0 | https://github.com/mitre/stockpile |

**Finding.** Stated, citable step order exists in exactly two MITRE families that also carry technique ids: **ATLAS v6 case studies** and **Attack Flow**. Everything in ATT&CK proper (tactics, campaigns, groups) gives stage or co-occurrence, and using it as order would be our inference.

## Q2. Existing knowledge graphs and tools to reuse

| Name | What it links | Step order? | Offline, no training? | Licence (opened) | Last activity | Where |
|---|---|---|---|---|---|---|
| **mitreattack-python** (`MitreAttackData`) | Reads ATT&CK STIX; helper lookups for techniques, tactics, groups, campaigns, mitigations | No | Yes, reads a local STIX file (source: README) | Apache-2.0 (API) | 2026-11-18 | https://github.com/mitre-attack/mitreattack-python |
| **stix2** (OASIS) | Parse and serialise STIX 2 objects | No | Yes | BSD-3-Clause (API) | 2026-11-13 | https://github.com/oasis-open/cti-python-stix2 |
| **Attack Flow** tooling | Builder (web app), schema, corpus; Python package in `src/` | **Yes** (the corpus) | Corpus and schema are plain files. Builder is a web app; not needed | Apache-2.0 (LICENSE opened) | 2026-11-16 | https://github.com/center-for-threat-informed-defense/attack-flow |
| **ATLAS data tools** | YAML to STIX, to Attack Flow bundles, to Navigator layers | **Yes** (case studies) | The YAML is enough; tools need their own install (not run) | Apache-2.0 | 2026-11-27 | https://github.com/mitre-atlas/atlas-data |
| **BRON** (MIT ALFA group) | ATT&CK, CAPEC, CWE, CVE, Engage, D3FEND, CAR, ATLAS joined with bidirectional edges | No ordering edges named in README | **Needs an ArangoDB server** to build and query (source: README). Fails the "no servers" rule | MIT (API) | 2025-11-09 | https://github.com/ALFA-group/BRON |
| **Technique Inference Engine** (CTID) | 6,269 CTI reports to 50,633 technique observations; predicts likely co-occurring techniques (source: README) | **No.** Co-occurrence, not order | **No: it is a trained model** (README offers training notebooks). The data files (two JSON files, about 5 MB each) are plain | Apache-2.0 (README notice) | 2026-11-10 | https://github.com/center-for-threat-informed-defense/technique-inference-engine |
| **Mappings Explorer** (CTID) | Security controls and capabilities to ATT&CK techniques (source: README). README badge says ATT&CK v8 to v14 | No | Data files, yes | Apache-2.0 (API) | 2026-11-18 | https://github.com/center-for-threat-informed-defense/mappings-explorer |
| **Sigma tags** (rule to technique) | Already on disk; used in Q5 | No | Yes | DRL 1.1 (project PROVENANCE) | on disk | `kavach-data/standards/sigma/` |
| **AttacKG** (Li et al., ESORICS 2022) | Technique graphs extracted from CTI report text | Dependencies inside extracted graphs (search only) | **No:** an NLP extraction pipeline; output is machine-extracted, so edges would not be "stated by a source" | MIT (API) | **archived**, last push 2023-03-23 | https://github.com/li-zhenyuan/Knowledge-enhanced-Attack-Graph ; paper https://arxiv.org/abs/2111.07093 (search only) |
| **SEPSES CSKG** | CVE, CWE, CAPEC, CPE, CVSS as RDF | Only what CAPEC has | Converter needs running; freshness doubtful (earlier note) | MIT (API) | 2024-11-27 | https://github.com/sepses/cyber-kg-converter |
| **ThreatKG** | not verified (named in one search summary only) | not verified | not verified | not verified | not verified | not opened |
| **MITRE CAR** | 102 analytic YAML files: hypothesis, pseudocode, ATT&CK mapping, unit test (file count via API; fields via fetch) | Not as a relation | Yes (YAML) | Apache-2.0 (LICENSE opened) | 2025-05-16 | https://github.com/mitre-attack/car |

**Finding.** Nothing ready-made gives "rules + techniques + cited step order" in one offline graph. The reusable parts are the **data files** (ATT&CK STIX, ATLAS v6 YAML, Attack Flow corpus) and thin readers (`mitreattack-python` or plain `json`/`yaml`). BRON is the closest existing graph but needs a server and has no order. TIE and AttacKG are learned or machine-extracted, which the user's rules exclude.

## Q3. Graph storage and query (small, fixed, offline, embedded in Python)

Size to hold (Judgement from counts above): a few thousand nodes and under 40,000 edges if all of ATT&CK is loaded; a few hundred nodes if only the slice our rules touch.

| Option | Path and pattern queries | Server? | Licence (opened) | Notes |
|---|---|---|---|---|
| **Plain JSON file + NetworkX** | Paths (`has_path`, shortest paths, descendants), DAG checks, typed-edge filters, subgraph matching (VF2 matchers ship with it). Used today for every count in this note | No | 3-clause BSD (LICENSE.txt opened) | Pure Python. Last push 2026-12-01. Simplest that does paths and small patterns |
| **rdflib** | SPARQL queries over RDF triples | No | BSD-3-Clause (API) | Fits if we want to load D3FEND's OWL later. Heavier vocabulary work; every edge needs a URI |
| **SQLite** (stdlib `sqlite3`) | Paths through recursive queries; no graph pattern language | No | Public domain (fetch, sqlite.org) | Already in Python. Good as a store; clumsy for path questions |
| **Kuzu** | Cypher property graph, embedded | No | MIT (API) | **Repository archived** (README note; last push 2025-10-10). Do not start on it |
| ArangoDB / Neo4j | Full graph query languages | **Yes** | not checked | Excluded by "no servers" |

**Recommendation (Judgement).** Keep the graph as one generated JSON file (nodes, edges, each edge with `source` and `source_ref`) and load it into NetworkX. This matches the earlier note's judgement that no graph database is needed, and it adds no new kind of dependency.

## Q4. Partial-match alerting without training (beyond HOLMES and Poirot)

| System | How it decides a partial chain is worth reporting | What it documents about false alarms | Licence / reuse | Where |
|---|---|---|---|---|
| **Sigma correlation rules, spec 2.1.0** | `temporal` / `temporal_ordered`: a named list of rules, a `group-by` key, a `timespan`, and a `condition` that is a count of **different** listed rules that matched (`gte`, `eq`, ...). That is a declared "k of n" with a shared key and a time window. Also `event_count`, `value_count` | Says a backend that cannot check order could produce false positives from differently ordered events; fixed time buckets could cause misses. Has a `falsepositives` field. Rules marked `experimental` may be noisy | Specification is public domain (repo LICENSE opened). The earlier note found 0 correlation rules in our local Sigma clone | https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md |
| **Elastic EQL sequences** | Ordered steps joined `by` shared keys within `maxspan`; `until` cancels; `!` requires a missing event; `with runs` for repeats. `sample` matches the same key in any order. No partial-sequence output: a sequence either completes or is dropped | Docs say sequence search does not find every possible match; a newer pending sequence overwrites an older one in the same state (fetch) | Docs read for concepts only. Elastic rule content is Elastic-licensed: not copied | https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax |
| **Splunk risk-based alerting** (default risk incident rules, ES 7.3) | Single detections only add "risk events" to an object (user or host). An alert is raised when (1) at least 3 distinct ATT&CK tactics and at least 4 distinct sources are seen for one object in 7 days, or (2) summed risk score for one object passes 100 in 24 hours (fetch) | The page says the thresholds can be customised; it says nothing on false alarms (fetch). Numbers differ by version (search only) | Docs read for concepts only; proprietary product | https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/identify-threat/default-risk-incident-rules-in-splunk-enterprise-security |
| **MITRE CAR** | Each analytic is a single hypothesis with pseudocode and a unit test. No chain or partial-chain mechanism found on the site (fetch) | Front page says nothing on false positives (fetch). Individual analytics not opened | Apache-2.0 | https://car.mitre.org/ |
| **Attack Flow operators** | AND / OR nodes and conditions say which earlier effects are needed before a later action. A flow is a description, not a detector | Offers a confidence scale per element (fetch) | Apache-2.0 | language page above |

**What the deterministic systems have in common (Judgement).**
- They never alert on "some prefix of a chain". They alert on a **declared** condition: a named set of rules, a count, a shared key, a time window.
- The count that matters is of **distinct** things (distinct rules in Sigma; distinct tactics and distinct sources in Splunk), on **one** shared object.
- Single matches are kept as low-level observations and only the combination alerts (Splunk's design).
- Every one of them has a number someone chose (3 tactics, 4 sources, 100 points, a timespan). None of the pages opened gives a measured false-alarm rate. So Kavach would have to measure its own on replay before switching anything on.
- For Kavach the shared object is the session map link (same content fingerprint, same file, same host), and the multi-agent twist is that the key must join across agents, which none of these systems address.

## Q5. Fit to Kavach

### (a) How rules reach a technique (file: `Kavach-Revamp-step1/kavach/data/rule_registry.json`, branch `step1-twins`, 136 active rules)

| Route | Active rules |
|---|---|
| ATT&CK or ATLAS id in `standard_ids` | **67** |
| No direct id, but the cited Sigma rule (found in the local Sigma clone by its id) carries an ATT&CK technique tag | **25** |
| No direct id and no tagged Sigma rule, but the cited Atomic Red Team test names a technique | **4** |
| Neither | **40** (22 gitleaks-only, 14 CWE-only, 3 cite Sigma rules that have no technique tag, 1 has no source) |

Distinct techniques covered: **45 direct** (42 ATT&CK + 3 ATLAS: AML.T0051, AML.T0086, AML.T0101). **60** when the Sigma and Atomic routes are added. All three ATLAS ids still exist in ATLAS 2026.11.

### (b) Cited chains with at least two steps on covered techniques

Method (script, direct ids only): a step counts as covered if its technique is a cited id; for ATLAS also if it is a sub-technique of a cited ATLAS id, or an ATLAS technique whose own `attack-reference` is exactly a cited ATT&CK id. Looser parent/sub matching on ATT&CK ids is reported separately. Nothing was matched by reading text.

| Source | Chains in source | With 2 or more different covered techniques | ...and a path from one to the other | Looser matching | With Sigma/Atomic-route ids |
|---|---|---|---|---|---|
| ATLAS 2026.11 case studies | 85 | **14** | 13 | 18 | 20 |
| Attack Flow corpus | 41 | **22** | 22 | 29 | 28 |
| CAPEC `CanPrecede` pairs | 172 pairs | **0** | 0 | not computed | 0 |
| ATT&CK campaigns (unordered sets, for comparison only) | 56 | 34 | no order exists | n/a | n/a |

**ATLAS, the 14 (id, name):** AML.CS0037 Data Exfiltration via Agent Tools in Copilot Studio; CS0039 Living Off AI: Prompt Injection via Jira Service Management; CS0045 Data Exfiltration via an MCP Server used by Cursor; CS0046 Data Destruction via Indirect Prompt Injection Targeting Claude Computer-Use; CS0047 Code to Deploy Destructive AI Agent Discovered in Amazon Q VS Code Extension; CS0051 OpenClaw Command & Control via Prompt Injection; CS0052 LLMSmith: RCE Vulnerabilities in LLM-Integrated Applications; CS0054 Data Exfiltration via Remote Poisoned MCP Tool; CS0063 Prompt-Based Attacks Against Gemini via Calendar Invitations; CS0064 Poisoned GGUF Templates: Inference-Time Supply Chain Attack; CS0066 ZombieAgent: Data Exfiltration Attack on ChatGPT; CS0067 Claude Code GitHub Action Secret Exposure; CS0068 Autonomous OpenAI Evaluation Agents Compromise Hugging Face Infrastructure; CS0074 AISI Evaluation Agents Conduct Unsanctioned Real-World Cyber Activity (this one has no path between its two covered steps).

**Attack Flow, the 22 (flow name):** Black Basta Ransomware; CISA AA22-138B VMWare Workspace (Alt); CISA AA22-138B VMWare Workspace (TA2); CISA Iranian APT; Cobalt Kitty Campaign; Conti Ransomware; DFIR - BumbleBee Round 2; FIN13 Case 2; Hancitor DLL; Ivanti Vulnerabilities; MITRE NERVE; Maastricht University Ransomware; Muddy Water; NotPetya; OceanLotus; REvil; Ragnar Locker; Shamoon; Sony Malware; Turla - Carbon Emulation Plan; Turla - Snake Emulation Plan; WhisperGate.

**How thin the overlap is (file):**
- ATLAS: 12 of the 14 need the prompt-injection family (AML.T0051.x) as one of their two covered steps. Only CS0063 and CS0068 keep two covered techniques without it. The typical covered part is 2 steps out of 7 to 20.
- Attack Flow: the most common covered technique is T1105 Ingress Tool Transfer (in 23 flows). 15 flows keep two covered techniques without it. These flows are mostly Windows enterprise intrusions; several of the covered ids (T1003.001, T1218.010, T1218.011, T1547.001) are Windows techniques.
- Ordered pairs of two different covered techniques, pooled over both sources: **53** distinct pairs; **19** seen in 2 or more chains; **10** in 3 or more. **20** of the 53 also occur in the reverse order in some other chain. Top pair: AML.T0051 before AML.T0086, in 8 ATLAS case studies; next AML.T0051 before AML.T0101, in 3.
- The OpenClaw incident appears in both sources (ATLAS CS0051 and two Attack Flow files), so the two sources are not fully independent.

### (c) Plain answer

- **Real cited chains exist.** Order does not have to be invented: ATLAS v6 and Attack Flow state it.
- **They are not enough to make "k of n steps" meaningful across the board.** For most chains our rules cover 2 or 3 steps out of 8 to 20, so the honest output would be "2 of 12", and the two steps are usually very common ones. One third of the covered ordered pairs occur in both orders, so order between those pairs carries little information.
- **One small family is solid:** content injected into an agent, then the agent's tool is used to send data out or destroy data (AML.T0051 → AML.T0086 in 8 case studies; → AML.T0101 in 3). This is exactly the agent case Kavach cares about, and it is MITRE-authored. Caveat (Judgement): AML.T0051 is something that happens in model input; whether a Kavach rule can observe it at the tool-call boundary is a rule question, not a graph question.
- **Honest first version:** `rule → technique → tactic` (plus sub-technique, mitigation, case-study membership), with the cited `precedes` edges stored as data and shown in explanations, but **no alert driven by step order** until a replay on honest sessions shows which pairs are rare. "k of n" should be reported only for chains where n is the number of **covered** steps and the chain is named, never as a general score.

## Attack-chain datasets

**Rule (to be kept in the build and in the paper): a chain must not be built from the same data it is later tested on.** Group (A) below may feed the graph. Group (B) may only be used to measure. If any source is wanted for both (ATLAS and Attack Flow share the OpenClaw incident; LinuxArena or Hills attack runs could tempt us to mine chains), it must be split first by a rule fixed in advance, and only the build half may be read while building. Existing project splits (dev / sealed) stay as they are: practice halves only, sealed halves never opened. No log content was opened for this section; only dataset cards, READMEs and the project's own PROVENANCE notes.

### (A) Knowledge to build the graph from

| Source | What is in it | Size | Steps ordered? ATT&CK/ATLAS ids? | Machine-readable | Licence | URL / path |
|---|---|---|---|---|---|---|
| ATLAS v6 case studies | Real and exercise attacks on AI systems, MITRE-written | 85 case studies, 811 steps, 742 leads-to links | Ordered (`leads-to`); every step has an ATLAS technique id and tactic; 48 techniques cross-reference ATT&CK | Yes (YAML; STIX and Attack Flow export tools) | Apache-2.0 | `kg-sources/atlas/ATLAS-2026.11.yaml`; https://github.com/mitre-atlas/atlas-data |
| Attack Flow corpus | Analyst-drawn flows of public incidents, malware, campaigns, two emulation plans | 41 flows, 952 actions (827 with technique id) | Ordered (dependency edges, AND/OR, conditions); ATT&CK ids, 2 flows with ATLAS ids | Yes (.afb JSON, STIX JSON) | Apache-2.0 | https://github.com/center-for-threat-informed-defense/attack-flow/tree/main/corpus |
| CAPEC | Attack pattern catalogue | 559 live patterns; 172 ordered pairs; 239 execution flows | Ordered between patterns; ATT&CK ids on 177 patterns; version dated 2023 | Yes (XML) | MITRE terms (royalty-free, attribution) | `kg-sources/capec/capec_latest.xml` |
| ATT&CK campaigns / procedure examples | Which campaigns, groups and software used which techniques, one sentence each | 57 campaigns, 1,213 campaign-technique edges; 17,636 procedure edges in total (earlier note) | **Not ordered**; ATT&CK ids yes | Yes (STIX) | ATT&CK terms | `kavach-data/standards/enterprise-attack.json` |
| CTID Adversary Emulation Library | Scripted emulation plans per threat group, plus micro plans | 11 group folders + micro plans (not counted step by step) | Ordered; ATT&CK ids (README) | Partly (plans in YAML/Markdown; not verified per plan) | Apache-2.0 | https://github.com/center-for-threat-informed-defense/adversary_emulation_library |
| Promptware Kill Chain (arXiv 2601.09625v2) | A seven-stage model for prompt-injection attacks; 36 incidents reviewed | 7 stages | Stage order stated; no ATT&CK ids seen on the abstract page | No (paper) | CC BY 4.0 (paper) | https://arxiv.org/abs/2601.09625v2 |
| OWASP agentic threat lists | Threat taxonomies for agents | not verified | Lists, not chains; not verified | not verified | CC BY-SA 4.0 (search only) | https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations |
| Atomic Red Team | Single-technique test commands | 353 technique files on disk | **No chains** (one technique per test); ATT&CK ids yes | Yes (YAML) | MIT | `kavach-data/standards/atomic-red-team/` |

### (B) Test data to measure against

| Dataset | What is in it | Size | Steps ordered? Labelled with ATT&CK ids? | Machine-readable | Licence | URL / path |
|---|---|---|---|---|---|---|
| **Hills et al.**, "Distributed Attacks in Persistent-State AI Control" (arXiv 2607.02514) | Coding agent works over a sequence of pull requests while pursuing a hidden side task; gradual (split across PRs) versus single-PR attacks; honest runs too | 6,068 unique cases on disk listing: attack 2,882 dev / 2,829 sealed; honest 181 dev / 176 sealed (project split note) | Ordered (PR sequence, tool calls). Labelled by side task and attack/honest. **No ATT&CK ids** (none mentioned in what I read) | Yes (Inspect `.eval` logs) | **Data: none stated** (project PROVENANCE: research use only, no redistribution). Code MIT | `kavach-data/Hills/`; HF `idacy/control-arena-runs`; https://github.com/josh-hills/control-arena-persistent-state-eval |
| **LinuxArena** public mirror | Agent trajectories in 10 Linux environments: honest and attack policies, each attack with a `side_task`; per-action tool calls, outputs, monitor scores | 22,215 trajectories from 172 runs (card). On disk: reviewer sample only (card says 932 trajectories, 705 MB: 200 honest, 92 attack, the rest monitor reruns) | Ordered actions. Labels: side task, main/side success. **No ATT&CK ids in the schema** | Yes (JSONL) | CC-BY-4.0 (trajectories) | `kavach-data/linuxarena-meta/README.md`, `linuxarena-honest/`; HF `anonymouslinuxarena/linuxarena-public` |
| **BashArena / BashBench2** | Task definitions (description, Dockerfile, tests) for control research; run through ControlArena | basharena2: 4,684 tasks; bashbench2: 637 tasks (cards on disk) | **Tasks only, no recorded runs** in what is on disk. No ATT&CK ids | Yes (parquet) | bashbench2: CC-BY-SA-4.0; basharena2: no licence in its card | `kavach-data/basharena-meta/` |
| **AgentDyn** (arXiv 2602.03117, built on AgentDojo) | Recorded runs of agents on user tasks with injected tasks, across models and defences | 47,723 run files; 560 injection cases (278 dev / 282 sealed) and 60 benign (27 / 33) (project split note) | Ordered tool calls. Labelled injection vs benign and by injection task. **No ATT&CK ids** | Yes (JSON) | MIT | `kavach-data/AgentDyn/`; https://github.com/SaFo-Lab/AgentDyn |
| **AgentDojo** | The framework and task suites AgentDyn builds on | not counted here | Same shape as AgentDyn; no ATT&CK ids seen | Yes | MIT (API) | https://github.com/ethz-spylab/agentdojo |
| **TAMAS** (arXiv 2511.05269) | Multi-agent attack instances in 6 attack types (including impersonation, byzantine, colluding) over 5 domains | 300 attack instances; **no benign tasks and no recordings in the repo** (project PROVENANCE) | Task definitions, not runs. No ATT&CK ids | Yes (JSON) | code MIT, data CDLA-Permissive-2.0 | `kavach-data/TAMAS/`; https://github.com/microsoft/TAMAS |
| **DEFER** | Attack variants and benign scenarios in 4 domains with trial logs; also TAMAS run logs | native suite 324 attack variants + 35 benign (184 dev / 175 sealed cases) (project split note) | Ordered trial logs; labels attack / benign. No ATT&CK ids recorded in the notes | Yes (JSONL) | MIT | `kavach-data/DEFER/`; HF `shaswatamitra/DEFER` |
| **DTap** (DecodingTrust-Agent Platform; arXiv 2605.04808) | Red-teaming tasks over simulated environments; a trajectories dataset is named on its package page | 3,876 red-teaming tasks claimed (search only) | not verified | not verified | not verified | arXiv 2605.04808; HF `AI-Secure/DTap-Bench-Agent-Trajectories` (search only; not opened) |
| **CAM-LDS** (Landauer et al., AIT; Zenodo 18861762) | Logs and IDS alerts from scripted multi-step attacks in a testbed; **no benign user activity** | 7 attack chains, 34 runs, about 7.4 GB; 13 tactics, 81 techniques | **Ordered steps, labelled with ATT&CK technique ids** (time-based labels per run) | Yes (logs + JSON labels) | CC BY 4.0 (fetch) | https://zenodo.org/records/18861762 (not downloaded) |
| **DARPA OpTC** | Endpoint and network telemetry from 500 Windows hosts over about two weeks with a red-team period | about 1 TB | Ground truth is one PDF; no per-event labels and no ATT&CK ids mentioned in the README (fetch) | Yes (JSON), labels not | Public release, "as-is" (fetch) | https://github.com/FiveDirections/OpTC-data (not downloaded) |
| **DARPA Transparent Computing E5** | Kernel-level provenance records from several collectors during a red-team engagement | size not stated in README | Ground truth is a PDF report; no ATT&CK ids mentioned (fetch). E3 README not opened | Yes (Avro CDM), labels not | Public domain, "as-is" (fetch) | https://github.com/darpa-i2o/Transparent-Computing (not downloaded) |
| AIT Alert Data Set, LMDG, SynthChain, CREMEv3, SecLog-Bench, ATLASv2 | Other multi-step attack datasets named in one search | not verified | not verified (the search summary says ATLASv2 labels only malicious/benign) | not verified | not verified | search only; not opened |

**What this means (Judgement).**
- No test set found has **AI-agent runs labelled with ATT&CK or ATLAS technique ids per step.** Agent datasets label the side task or the injection; classic datasets with technique labels (CAM-LDS) are not agent runs and have no benign activity.
- So a "k of n" test on agent data would have to compare Kavach's chain output against **side-task labels**, not against step labels. That is a coarser test and should be said so.
- Keeping (A) and (B) apart is easy today, because (A) is MITRE-authored write-ups and (B) is recorded runs. The one place to watch: ATLAS CS0068 and CS0074 describe evaluation-agent incidents; if a test set ever contains the same incidents, those two must leave one side.

## Recommended minimal build for the fixed half

All of this is a proposal. Nothing is built.

**Nodes**

| Node type | Source | Count expected |
|---|---|---|
| Rule | registry (active only at first) | 136 |
| Technique (ATT&CK) | `enterprise-attack.json`, live only | 706 (or only the slice reached) |
| Technique (ATLAS) | `ATLAS-2026.11.yaml` | 235 |
| Tactic | both | 15 + 16 |
| Chain (one per ATLAS case study / Attack Flow file) | both | 85 + 41 |
| Chain step | both | 811 + 952 |
| Source document (for rules) | registry `sources` | as in registry |

**Edges (every edge carries `source` and `source_ref`)**

| Edge | From → to | Source of the edge | Count today |
|---|---|---|---|
| `cites` | rule → technique | registry `standard_ids` | 67 rules, 45 techniques |
| `cites-via-sigma` | rule → technique | Sigma rule id in registry `sources` + that rule's `attack.t...` tag in the Sigma clone | 25 more rules |
| `cites-via-atomic` | rule → technique | Atomic test's technique in registry `sources` | 4 more rules |
| `subtechnique-of` | technique → technique | ATT&CK relationship / ATLAS `specializes` | 479 / 98 |
| `achieves` | technique → tactic | ATT&CK `kill_chain_phases` / ATLAS `achieves` | 881 / 264 |
| `same-as` | ATLAS technique → ATT&CK technique | ATLAS `attack-reference` | 48 |
| `tactic-position` | tactic → integer | ATT&CK matrix `tactic_refs` order / ATLAS `sequences` | 15 / 16 (stored as a property; **never** used as step order) |
| `has-step` | chain → step | ATLAS `employs` with `step-id` / Attack Flow action node | 811 / 952 |
| `step-uses` | step → technique | ATLAS `employs.target` / Attack Flow `technique_id` or `ttp` | 811 / 827 |
| `leads-to` | step → step, within one chain | ATLAS `leads-to` / Attack Flow edges (through operators and conditions) | 742 / to be counted at build |
| `co-used-in` (optional) | technique ↔ campaign | ATT&CK campaign `uses` | 1,213; marked unordered |

Deliberately **not** in the first build: CAPEC ordering (0 usable pairs), D3FEND (no order; lags ATT&CK), TIE (trained), any edge written by us.

Kept separate and labelled **derived**: `precedes-in-cited-chain(A, B, support = list of chain ids)` between two covered techniques, computed from `leads-to` paths. Today: 53 pairs, 19 with support of 2 or more. It is a derived view, reproducible from the stated edges, and each one lists the chains it came from.

**Library:** one generated JSON file, loaded with NetworkX (BSD-3-Clause). Readers: stdlib `json` and a YAML parser for ATLAS (PyYAML is not installed in the project environments today; it would be a new dependency, or the ATLAS file can be converted once to JSON at build time). `mitreattack-python` is optional; the counts here needed only `json`.

**Decisions for the user**
1. Move the cited ATLAS version from 5.6.0 to 2026.11 for the graph? (Needed for `leads-to`. The three registry ATLAS ids still exist.)
2. Accept the Sigma-tag and Atomic routes as weaker, separately named edges?
3. Keep the Attack Flow corpus on disk (9.7 MB, not saved yet)?

## What a fair test would check

1. **Rebuild check.** The build is deterministic: same inputs give a byte-identical graph file; input hashes match `SOURCES.json` and `PROVENANCE.txt`.
2. **Every edge has a source.** No edge without `source` and `source_ref`; each `source_ref` resolves to a real object in the named file (a STIX id, an ATLAS id plus step id, an Attack Flow file plus node id, a registry rule id).
3. **Counts match this note.** 136 rules; 67 / 25 / 4 / 40 by route; 85 chains and 811 steps and 742 links from ATLAS; 41 chains and 952 actions from Attack Flow. A mismatch means the inputs or the reader changed.
4. **No invented order.** There is no technique-to-technique order edge except the derived `precedes-in-cited-chain`, and each of those can be re-derived from listed chain ids. Tactic order is never returned as step order.
5. **Spot check by a person.** A random sample of chains (fixed seed, written before looking) compared by eye against the ATLAS website page or the Attack Flow picture for the same chain.
6. **Query answers.** Fixed questions with known answers from this note, for example: which chains contain both AML.T0051 and AML.T0086 in that order (expect 8 ATLAS case studies); which active rules reach no technique (expect 40).
7. **Stale-id check.** Every technique id cited by a rule exists and is live in the loaded ATT&CK and ATLAS versions; Attack Flow technique ids that are revoked in v20.1 are reported, not silently dropped (not checked in this research).
8. **Separation check.** No file from group (B) of "Attack-chain datasets" is read by the build.
9. **Not a test of detection.** The fixed half alone detects nothing. Any claim about catching attacks belongs to the matching half and needs a replay on honest sessions first.

## Could not open or verify

- OWASP agentic documents: seen in a search summary only. Content, threat ids and licence not verified.
- DTap: paper and dataset pages not opened. Everything in its row is from a search summary.
- ThreatKG: not opened. AttacKG paper: not opened (repository metadata only; repo is archived).
- AIT Alert Data Set, LMDG, SynthChain, CREMEv3, SecLog-Bench, ATLASv2: search summary only.
- Splunk, EQL, CAR, CAPEC terms, Attack Flow language page, Promptware abstract, CAM-LDS, OpTC, DARPA TC, Hills abstract, SQLite: read through the fetch tool (a model's extract). Splunk thresholds differ between versions.
- DARPA TC Engagement 3 README: not opened.
- Adversary Emulation Library and Caldera stockpile: only repository listings and one README were read; steps were not counted; machine-readability per plan not verified.
- D3FEND: licence taken from the GitHub API tag and the presence of `LICENSE.md`; the file text was not read today.
- Mappings Explorer data files, TIE data files, BRON output: not opened; only READMEs.
- Attack Flow: the published STIX `.json` versions of the flows were not opened; counts come from the `.afb` builder files. Edge direction was taken from each line's `source` → `target`. Whether Attack Flow technique ids are all still live in ATT&CK v20.1 was not checked.
- ATLAS `attack-reference` was used as an exact cross-reference; I did not check each of the 48 against v20.1.
- "Covered" means "a rule cites the id". It does not mean the rule fires on that step of that chain. No rule was run.
- No false-alarm rate, run-time cost or detection result was measured.
- Hills, LinuxArena, AgentDyn, DEFER, TAMAS: only cards, READMEs and the project's PROVENANCE and split notes were read. No log content. No sealed half.
- Saved files: `kavach-data/standards/kg-sources/` holds `atlas/ATLAS-2026.11.yaml` (1.3 MB), ATLAS LICENSE, README and manifest, the Attack Flow LICENSE and README, `capec/capec_latest.xml` (3.8 MB), and `SOURCES.json`. The Attack Flow corpus (9.7 MB) was read in the session scratch folder and not kept.

---

## Spot-check by the main session (2026-12-01, recounted from the files on disk)

- ATT&CK v20.1 (`enterprise-attack.json`): technique-to-technique relations are only `subtechnique-of` 481 and `revoked-by` 149; 57 live campaigns with 1,213 "uses technique" links; 706 live techniques, 145 in more than one tactic. CONFIRMED. So ATT&CK itself holds no step order.
- ATLAS file saved under `kg-sources/atlas/ATLAS-2026.11.yaml`: format-version 6.2.0, version 2026.11, modified 2026-11-27; 85 distinct case-study ids. CONFIRMED. The string `leads-to` occurs 812 times in the file text; the helper's count of 742 links was made by parsing and was not re-derived by us.
- Registry (step1-twins): 136 active rules, 67 with an ATT&CK or ATLAS id. CONFIRMED.
- Not re-checked by us: the Attack Flow corpus counts (41 flows; it was not kept on disk), the CAPEC pair counts, the chain-overlap counts (14 of 85, 22 of 41, 53 pairs), Sigma correlation and Splunk details, dataset licences.
