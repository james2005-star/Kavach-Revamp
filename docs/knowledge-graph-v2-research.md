# Knowledge graph v2 research: how to make the graph fuller

Status: RESEARCH COMPLETE (2026-12-01). Research only. No code or graph change.

Problem: v1 is thin (67 of 136 active rules have a direct technique link; typical chain coverage 2 of 7 to
2 of 13 steps) and knows technique names but not what a technique looks like in recorded actions.

Marks: **(file)** counted today by script from a file on disk or the v1 graph. **(fetch)** read through
the fetch tool, one step removed. **(search only)** not verified. **Judgement** is my reasoning.
"Covered" always means "an active rule cites the technique"; no rule was run on anything.
No test dataset (Hills, LinuxArena, DTap, AgentDyn and the like) was read.

## Plain-language summary

1. MITRE's ATT&CK file already says what each technique looks like in logs: 1,773 "analytics", each a
   short description plus a list of what to watch (file access, process start, network connection ...).
2. About one third of them (610) use only things our Mapper already records. This is the best way to
   teach the graph "what a technique looks like". The step from MITRE's names to our names is a small
   table that we would write, and it must be labelled as ours.
3. The thin coverage is mostly a rules gap, not a graph gap: 191 of the 197 techniques used in ATLAS
   attack write-ups have no Kavach rule. No mapping table can fix that. The graph can list the gaps.
4. One official link is free and safe: ATLAS itself says which of its techniques equal an ATT&CK
   technique (48 of them). Adding it lifts chains with two covered steps from 39 to 42 (to 46 with a
   looser reading).
5. The CWE to CAPEC to ATT&CK route links only 6 of the 40 unlinked rules, and loosely (one weakness
   fans out to 11 techniques). Not recommended as a rule link.
6. No published table links gitleaks secret formats to a technique. 22 rules stay unlinked unless we
   judge, which the rules forbid.
7. More real ordered chains exist: 10 MITRE emulation plans (349 ordered steps). Mostly Windows.
8. D3FEND adds a defence vocabulary, not coverage. It has nothing for our two newest AI techniques.
9. ATLAS states mitigations per technique (539 links) but no detections.
10. Recommended v2: add analytics and data components, the ATLAS cross-reference, ATLAS mitigations and a
    gap list. Keep alerts off.

## Progress log

- [done] ATT&CK v20.1 STIX counted by script: 706 live detection strategies (one per live technique), 1,773 analytics (1 to 9 per technique), 106 live data components, 4,209 log-source references (data component + log name + channel). Analytic = prose description + log-source list + mutable elements (1,672 have them). 470 of 1,773 descriptions contain an order word; order is prose, not data. v1 chain ATT&CK techniques: 233, of which 222 have an analytic (11 are revoked/deprecated ids). Name table to Mapper terms (our inference): 610 analytics fully expressible, 756 partly, 357 not, 50 with no log source.
- [done] Routes for the 40 unlinked rules, by script: CWE to CAPEC to ATT&CK (cwec_v5.0.xml + capec 3.9) would link 6 of the 14 CWE-only rules (CWE-95 to 3 techniques; CWE-285 to 11 techniques); CWE-636 and CWE-502 reach no ATT&CK technique. CWE file itself has no ATT&CK mapping. gitleaks.toml has no technique or tag field (22 rules stay unlinked by any file on disk). 3 Sigma-cited rules have no technique tag; 1 rule has no source.
- [done] ATLAS 2026.11 gaps by script (v1 graph + slim file): 811 case-study steps, 49 covered by direct links; 197 distinct techniques used, 191 uncovered (125 at parent level). Chains with at least 2 / 3 / 4 covered steps now: 11 / 2 / 1. Top gaps: AML.T0048 External Harms (48 steps, 40 chains), AML.T0065 LLM Prompt Crafting (30, 28), AML.T0017 Develop Capabilities (29, 24), AML.T0053 AI Agent Tool Invocation (21, 18). ATLAS has 44 mitigations, 539 mitigates links, 177 of 235 techniques with a mitigation; no detection field or object in the file (key search for 'detect': none).
- [done] CTID Adversary Emulation Library @ 4467a6ee (Apache-2.0): 10 machine-readable plan YAML files streamed to scratch (408 KB, not kept): 349 abilities, each with technique.attack_id and a procedure_step number; plans written against ATT&CK 7.2 to 13; 9 of 10 plans have at least 2 steps on directly covered techniques; two (Turla Carbon, Turla Snake) are already in the Attack Flow corpus.
- [done] D3FEND 1.6.0 turtle (3.9 MB, release date 2026-08-31, dcterms:license MIT; streamed to scratch, not kept; sha256 4909a5bb...): 1,557 offensive technique entries, 466 defensive technique entries, 763 offensive-to-artifact links on 472 entries, 308 defensive-to-artifact links on 243 entries. Of Kavach's 42 directly cited ATT&CK techniques: 40 present (T1698, T1700 absent), 25 with an artifact link, 12 sharing an exact artifact class with a defensive technique.
- [done] ATLAS cross-references by script: 48 ATLAS techniques carry an `attack-reference`; all 48 referenced ids exist in the v20.1 file. None of AML.T0051, AML.T0086, AML.T0101, AML.T0053, AML.T0065 has one, and no ATLAS technique references T1700, T1698 or T1677.
- [done] gitleaks: `gitleaks.toml` has no technique, tag or reference field (keys: description, id, regex, keywords, entropy, path). ATT&CK v20.1 text never mentions gitleaks. One web search found no mapping published by gitleaks or MITRE (search only).
- [done] Web pages through the fetch tool (one step removed): CAPEC "comparison with ATT&CK" page (last reviewed 2019-10-16; no claim of completeness); CWE schema page (a related attack pattern "may be applicable"); OWASP "Agentic AI - Threats and Mitigations" landing page (2025-02-17; a threat-model reference; no ordered chains shown; nothing machine-readable named).
- [done] All sections written. Status: RESEARCH COMPLETE. Nothing built.


## 1. ATT&CK detection knowledge

Source for every row: `kavach-data/standards/enterprise-attack.json` (ATT&CK v20.1) (file).

### What exists and how it links

| Item | Count | How it links |
|---|---|---|
| Detection strategy (`x-mitre-detection-strategy`) | 708 (706 live) | `detects` relationship to a technique. Exactly one strategy per live technique (706 of 706) |
| Analytic (`x-mitre-analytic`) | 1,773 | listed in the strategy's `x_mitre_analytic_refs`. 1 to 9 per technique (319 techniques have 1; 147 have 3) |
| Data component (`x-mitre-data-component`) | 109 (106 live) | named in each analytic's `x_mitre_log_source_references` |
| Log-source reference | 4,209 | one entry = data component + log name + channel (for example `auditd:SYSCALL`, `connect`) |
| Analytics with no log source | 50 | |
| Analytics with "mutable elements" (tunable fields) | 1,672 (4,428 fields) | field name + description |
| Analytics by platform | Windows 476, Linux 359, macOS 353, ESXi 107, PRE 97, IaaS 86, Network Devices 86, SaaS 68, Office Suite 57, Identity Provider 46, Containers 38 | `x_mitre_platforms` |

### What an analytic actually states

Three things: (1) one or two sentences of prose; (2) a list of log sources, each tied to a data
component; (3) the tunable fields. Example, T1700 AI-Enabled Exfiltration, analytic AN2080 (Linux):
- Prose (paraphrased): an AI-associated process reads data outside its allowed scope, then within a time
  window runs something able to transfer, then connects out to a destination outside the allowed list,
  all in one process lineage.
- Log sources: File Access (`auditd:SYSCALL`, open/read); Process Creation (`auditd:SYSCALL`, EXECVE);
  Network Connection Creation (`auditd:SYSCALL`, connect).
- Tunable fields: AuthorizedAIDataScope, ExpectedAIProcessTree, AuthorizedAIEndpoints, EndpointExfilWindow.

**What is stated and what is not.** The set of data components per analytic is data. The **order**
("followed by") is only in the prose: 470 of 1,773 descriptions contain an order word (followed by, then,
after ...); there is no order field. Reading order out of the prose would be our inference.

### Coverage of v1's techniques

| Set | Techniques | With at least one analytic |
|---|---|---|
| ATT&CK techniques used by v1 chain steps | 233 | 222 (the other 11 are revoked or deprecated ids kept in old flows) |
| Chain steps on ATT&CK techniques | 787 steps | 761 on a technique with an analytic |
| ATT&CK techniques our rules cite directly | 42 | 42 |
| ATLAS techniques (197 used in chains) | 197 | **0**: ATLAS has no analytics, and none of AML.T0051, T0086, T0101 has a cross-reference to ATT&CK |

### Can an analytic be put in the Mapper's terms?

The Mapper records: file **read**, file **wrote**, program **ran**, host **sent** / **fetched**, agent
**spawned** (`docs/agent-map-method.md`). The table below is **our inference**: MITRE defines the data
components; nobody published a mapping from them to Kavach's edge kinds.

| ATT&CK data component (source's name) | Mapper record (our reading) | Log-source references |
|---|---|---|
| File Access | read | 168 |
| File Creation, File Modification | wrote | 433 |
| Process Creation, Command Execution, Script Execution | ran | 1,241 |
| Network Connection Creation, Network Traffic Content, Network Traffic Flow | sent / fetched | 676 |
| everything else (Application Log Content 220, Module Load 130, User Account Authentication 112, Logon Session Creation 97, File Metadata 96, Process Access 93, registry, cloud, ...) | not recorded by the Mapper | 1,691 |
| (none) | **spawned**: no ATT&CK data component corresponds to an agent starting another agent | 0 |

| Analytics | All | Linux or macOS |
|---|---|---|
| Every data component is one the Mapper records | **610** | 359 |
| Some are, some are not | 756 | 307 |
| None is | 357 | 46 |
| No log source | 50 | 0 |
| Total | 1,773 | 712 |

- 397 of the 610 name two or more different Mapper kinds (for example read + ran + sent), so they are
  small multi-part shapes like the T1700 example.
- Of our 42 directly cited ATT&CK techniques: 23 have an analytic fully in Mapper terms (18 a Linux or
  macOS one); 40 at least partly.
- Of the 233 chain techniques: 107 fully (96 Linux or macOS); 203 at least partly.

**Where it would be inference, plainly.** (a) The data-component-to-Mapper table. (b) Sent versus fetched:
ATT&CK's network components do not say direction. (c) Any order between the parts. (d) Dropping the
"channel" detail (an analytic that needs "open/read of secret mount paths" is more specific than "read").
(e) The tunable fields are named by MITRE but their values are ours to supply.

## 2. Official mapping tables for the 40 unlinked rules

The 40 (file, v1 graph): 22 cite only gitleaks; 14 cite only CWE; 3 cite Sigma rules that carry no
technique tag; 1 has no source.

| Route | What the publisher says about it | Rules linked (of 40) | Notes (file) |
|---|---|---|---|
| CWE to ATT&CK directly | not offered: the CWE 5.0 file has taxonomy mappings to many lists (Software Fault Patterns 304, PLOVER 291, CERT C 227 ...) but none to ATT&CK | 0 | `cwec_v5.0.xml`, dated 2026-10-28 |
| CWE to CAPEC to ATT&CK | CWE schema: a related attack pattern "may be applicable" if the weakness exists (fetch). CAPEC's ATT&CK page: cross-referenced where appropriate; no claim of completeness; page last reviewed 2019-10-16 (fetch). CAPEC file is version 3.9, dated 2023-01-24 | **6** of the 14 CWE rules | CWE-95 (2 rules) reaches 1 CAPEC and 3 techniques (T1027.006, T1027.009, T1564.009). CWE-285 (4 rules) reaches 17 CAPECs and 11 live techniques (T1005, T1012, T1083, T1134.001, T1550.004, T1552.002, T1565.002, T1574.005 ...). CWE-636 (6 rules) and CWE-502 (2 rules) reach none |
| gitleaks rule to technique | **no published mapping found.** `gitleaks.toml` has no technique, tag or reference field; ATT&CK's text never mentions gitleaks; one search found none from gitleaks or MITRE (search only) | 0 of 22 | ATT&CK does list a different secret scanner, TruffleHog (S9009), with 16 technique links including T1552.001. Using that for gitleaks formats would be our judgement |
| Sigma tactic tags (the 3 reverse-shell rules) | the cited Sigma rules have no `attack.t...` tag | 0 of 3 | nothing to copy |

**Reliability, plainly.** The CWE-CAPEC-ATT&CK route is two "may be relevant" hops through a catalogue
last versioned in 2023. It turns "improper authorization" into eleven unrelated techniques (registry
query, token impersonation, file discovery ...). As a rule link it would make four policy rules look as
if they cover T1083 and T1005. Judgement: do not use it for rule links. It could be stored as a separate
`weakness-related-to` layer if the user wants CWE in the graph at all.

## 3. ATLAS 2026.11: coverage gaps, mitigations, detections

Source: v1 graph and `kavach_kg/data/atlas-2026.11.slim.json` (file).

- 85 case studies, 811 steps, 197 distinct techniques used. **49 steps are covered** by a direct rule
  link. **191 of the 197 techniques have no rule** (125 when sub-techniques are folded into parents).
- Chains with at least 2 / 3 / 4 covered steps today: **11 / 2 / 1**.

Top gaps (parent level). "Unlocks" = chains that would newly reach two covered steps if a rule cited it.

| Technique | Name | Steps | Chains | Unlocks (to 2) | Tagged Agentic AI | ATT&CK cross-reference |
|---|---|---|---|---|---|---|
| AML.T0048 | External Harms | 48 | 40 | 19 | yes | none |
| AML.T0065 | LLM Prompt Crafting | 30 | 28 | 16 | yes | none |
| AML.T0017 | Develop Capabilities | 29 | 24 | 10 | yes | T1587 |
| AML.T0053 | AI Agent Tool Invocation | 21 | 18 | 9 | yes | none |
| AML.T0012 | Valid Accounts | 21 | 17 | 7 | no | T1078 |
| AML.T0010 | Supply Chain Compromise | 20 | 20 | 4 | yes | T1195 |
| AML.T0016 | Obtain Capabilities | 20 | 12 | 6 | yes | T1588 |
| AML.T0015 | Evade AI Model | 19 | 19 | 1 | no | none |
| AML.T0079 | Stage Capabilities | 18 | 14 | 6 | no | none |
| AML.T0008 | Acquire Infrastructure | 17 | 17 | 6 | no | T1583 |
| AML.T0025 | Exfiltration via Cyber Means | 17 | 17 | 5 | no | none |
| AML.T0002 | Acquire Public AI Artifacts | 17 | 14 | 3 | yes | none |
| AML.T0055 | Unsecured Credentials | 17 | 11 | 5 | no | T1552 |
| AML.T0093 | Prompt Infiltration via Public-Facing Application | 16 | 15 | 9 | yes | none |
| AML.T0050 | Command and Scripting Interpreter | 12 | 9 | 6 | no | T1059 |
| AML.T0085 | Data from AI Services | 10 | 8 | 3 | yes | none |
| AML.T0084 | Discover AI Agent Configuration | 8 | 4 | 1 | yes | none |
| AML.T0080 | AI Agent Context Poisoning | 7 | 6 | 2 | yes | none |

(The full list has 125 rows; the script prints all of them.) 36 of the 125 gap techniques carry an ATT&CK
cross-reference.

What-if, counted (hypothetical; it assumes a real, sourced rule existed for each):

| If rules cited the top N gap techniques | Chains with at least 2 / 3 / 4 covered (of 85) | Median share of a chain covered |
|---|---|---|
| today | 11 / 2 / 1 | not computed |
| top 5 | 47 / 39 / 22 | 0.20 |
| top 10 | 70 / 52 / 39 | 0.33 |
| top 20 | 83 / 73 / 64 | 0.58 |

Inside the 10 chains of the prompt-injection family, the most common uncovered techniques are
AML.T0065 LLM Prompt Crafting (9 chains), AML.T0053 AI Agent Tool Invocation (8), AML.T0093 Prompt
Infiltration via Public-Facing Application (6), AML.T0085 Data from AI Services (5), AML.T0048 External
Harms (4), AML.T0054 LLM Jailbreak (4).

**Judgement.** Many top gaps happen outside what Kavach can see (External Harms, Develop Capabilities,
Acquire Infrastructure, Prompt Crafting are done by the attacker elsewhere). The gaps a tool-call guard
could plausibly observe are fewer: AML.T0053, T0055, T0050, T0084, T0085, T0080, T0025, T0010. Which are
observable is a rules question for the ministers, with their own sourcing rules.

**Mitigations and detections in ATLAS.** 44 mitigations; 539 `mitigates` links; 177 of 235 techniques
have at least one (AML.T0051: 8, AML.T0086: 9, AML.T0101: 6). Mitigation categories: Technical - AI 24,
Technical - Cyber 15, Policy 10. 5 mitigations cross-reference an ATT&CK mitigation. **No detection
object or field exists** in the file (no key containing "detect").

## 4. More stated-order chain sources

| Source | Machine-readable | Licence | Chains | Order stated by the source? | Notes |
|---|---|---|---|---|---|
| **CTID Adversary Emulation Library** (@ 4467a6ee) | Yes: 10 plan YAML files (APT29, Carbanak, FIN6, FIN7, menuPass, OilRig, Sandworm, Turla Carbon, Turla Snake, Wizard Spider), 408 KB | Apache-2.0 (LICENSE opened) | 10 plans, 349 abilities | **Yes, as numbering**: each ability has a `procedure_step` ("2.1") and a `technique.attack_id`. A numbered script, not explicit links between steps | Written against ATT&CK 7.2 to 13; every id still exists in the v20.1 file. 9 of 10 plans have at least 2 steps on directly covered techniques, 8 at least 3, 7 at least 4. Turla Carbon and Snake are already in the Attack Flow corpus. Platform fields are mostly Windows; Sandworm, OilRig, Carbanak, Wizard Spider and Turla have Linux steps (regex count, approximate). blind_eagle and ocean_lotus have no plan YAML |
| **ATT&CK campaigns / procedure examples** | Yes (STIX) | ATT&CK terms | 57 campaigns | **No.** Unordered technique sets; no step or time field on any relationship (checked in the first research note) | co-occurrence only |
| **Promptware Kill Chain** (arXiv 2601.09625v2) | No | CC BY 4.0 (fetch) | a 7-stage model; 36 incidents discussed | Stage order stated as a model; no per-incident step data found | a stage list, comparable to tactics; not chains |
| **OWASP "Agentic AI - Threats and Mitigations"** | No (a document download) | site footer: CC BY-SA 4.0 unless otherwise specified; the document's own licence not confirmed (fetch) | 0 chains seen | The page describes a threat-model reference; no ordered chains shown (fetch). The document body was not opened | a threat list |
| **Caldera stockpile adversary profiles** | Yes (YAML) | Apache-2.0 (API) | 19 files | ordered ability lists; contents not opened: not verified | generic profiles, not incidents |
| **ATLAS and Attack Flow** (already in v1) | Yes | Apache-2.0 | 85 + 41 | Yes | new ATLAS releases arrive monthly; re-building picks them up |

## 5. D3FEND

Source: `https://d3fend.mitre.org/ontologies/d3fend.ttl`, version 1.6.0, release date 2026-08-31,
3,862,115 bytes, `dcterms:license "MIT"` inside the file; read as text in scratch, not kept (file).
The JSON-LD form is 4.8 MB.

| Fact | Count |
|---|---|
| Offensive technique entries (ATT&CK ids) | 1,557 (1,326 not marked revoked or deprecated) |
| Defensive technique entries | 466 |
| Offensive technique to artifact links | 763, on 472 techniques (modifies 153, produces 116, may-modify 108, accesses 63 ...) |
| Defensive technique to artifact links | 308, on 243 techniques (analyzes 71, enables 31, monitors 18 ...) |
| Our 42 directly cited ATT&CK techniques | 40 present (T1698 and T1700 absent); 25 with an artifact link; 12 share an exact artifact class with a defensive technique |
| The 233 chain techniques | 233 present; 154 with an artifact link; 97 share an exact artifact with a defensive technique |

Counts are from a regex pass over the turtle text and match exact artifact classes only; D3FEND's own
inference also walks the class tree, so its published mappings are larger. The file's comments refer to
ATT&CK v19.0.

**What it would add.** A named artifact per technique (`T1552.001 accesses File`,
`T1105 produces OutboundInternetNetworkTraffic`) and the defensive techniques that watch that artifact.
That is a citable vocabulary for "which defence relates to which technique". It adds no rule link, no
chain and no order. It has nothing for T1677 (no artifact link), T1698 or T1700.

## 6. Expected gain, cost, risk; ranked recommendation; fair test

### Gain on v1's own numbers (file; chains = 126; family = the 10 prompt-injection chains)

| Variant | Rules with a link (of 136) | Chains with at least 2 / 3 / 4 covered steps | Covered steps | Family k per chain |
|---|---|---|---|---|
| v1, direct links | 67 | 39 / 24 / 15 (ATLAS 11 / 2 / 1; Attack Flow 28 / 22 / 14) | 188 | eight at 2, one 3, one 4 |
| v1, with Sigma and Atomic links | 96 | 45 / 31 / 27 | 267 | same |
| + ATLAS cross-reference, exact (rule cites the referenced ATT&CK id or its parent) | 67 | 42 / 25 / 15 (ATLAS 14 / 3 / 1) | 194 | same |
| + ATLAS cross-reference, loose (rule cites a sub-technique of the referenced id) | 67 | 46 / 29 / 17 (ATLAS 18 / 7 / 3) | 217 | six at 2, three at 3, one 4 |
| weaker links + cross-reference exact | 96 | 54 / 36 / 29 | 292 | same as v1 |
| weaker links + cross-reference loose | 96 | 60 / 44 / 30 | 324 | five at 2, four at 3, one 4 |
| + CWE to CAPEC to ATT&CK | 73 | 41 / 24 / 17 | 202 | same as v1 |
| + 10 emulation plans (more chains, same rules) | 67 | +9 / +8 / +7 chains (of 10 new) | not summed | not in the family |
| + analytics and data components | 67 | unchanged | unchanged | unchanged (ATLAS has no analytics) |
| + D3FEND | 67 | unchanged | unchanged | unchanged |
| gitleaks rules linked to T1552 (**hypothetical, no source**) | 89 | 40 / 25 / 15 | not computed | same as v1 |

Cross-reference hits: exact AML.T0105 = T1611 and AML.T0123 = T1027; loose AML.T0055 (T1552),
AML.T0036 (T1213), AML.T0090 (T1003), AML.T0142 (T1546), where our rules cite a sub-technique of the
referenced id.

**The plain finding.** No linking trick moves the family: its chains stay at 2 to 4 covered steps
because the missing steps are techniques with no Kavach rule and no ATT&CK counterpart. The only thing
that changes those numbers much is new sourced rules (section 3's what-if), which is the ministers' work.

### Ranked recommendation for v2

| Rank | Add | Gain | Cost | Risk |
|---|---|---|---|---|
| 1 | **ATT&CK detection layer**: technique -> detection strategy -> analytic -> data component, copied as stated, plus the tunable-field names. Separately, and labelled `ours`, the 9-row table from data component to Mapper record kind | The graph learns what 706 techniques look like; 610 analytics become shapes in Mapper terms; this is the bridge the matching half will need | Small: all in the file already on disk; about 2,600 nodes and 6,700 edges | The Mapper table is our inference; order between parts is not stated; most analytics need allow-list values we do not have. Must stay information only |
| 2 | **ATLAS cross-reference** (`same-as`, 48 edges, from `attack-reference`), with exact and loose matching reported apart | +3 chains at two covered steps (exact), +7 (loose); also lets ATLAS steps reach ATT&CK analytics for 48 techniques | Tiny | "Loose" (rule on a sub-technique counts for the parent) overstates; keep it a separate, named match kind |
| 3 | **Coverage-gap report** as a query (which chain techniques have no rule; what each would unlock) and **ATLAS mitigations** (44 nodes, 539 edges) | Tells the ministers work which sourced rules would matter most; mitigations give each agent technique a stated countermeasure | Tiny | The gap list invites writing rules to fit the chains; rules must still come from external sources under the existing rule-sourcing memory rules |
| 4 | **Adversary Emulation Library plans** as 10 more chains | +10 ordered chains (8 new incidents); 9 with two covered steps | Small: regex or one-time YAML conversion; order is step numbering, to be stored as `next-step-by-number`, a different edge type from `leads-to` | Windows-heavy enterprise intrusions; old ATT&CK versions; inflates "chains covered" without helping the agent case |
| 5 | **D3FEND** artifact and defence links | vocabulary only | Medium: 3.9 MB ontology, class-tree walking for full mappings | Lags ATT&CK; empty for the AI techniques; no effect on coverage |
| not recommended | CWE to CAPEC to ATT&CK as rule links; any gitleaks-to-technique link | 6 rules; 0 sourced | | Loose fan-out would misstate what four policy rules cover; a gitleaks link would be our judgement |

Judgement: build 1, 2 and 3 as v2. Hold 4 and 5 until there is a use for them.

### What a fair test of v2 would check

1. **Copied, not inferred.** Strategy, analytic, data-component and mitigation nodes and edges equal a
   separate parse of the ATT&CK and ATLAS files: none added, none dropped. `same-as` edges equal the 48
   `attack-reference` fields.
2. **Our table is fenced.** The data-component-to-Mapper table lives in one small file, every edge made
   from it carries `src.file = "ours"` (or an equally plain mark), and a test fails if any other edge
   carries that mark or if a table row names a data component that is not in the ATT&CK file.
3. **No order from prose.** No edge of any kind is created from an analytic's description text.
4. **v1 unchanged.** Every v1 node and edge is still present with the same source; v1's tests still pass;
   v1 query answers are identical when the new link kinds are switched off.
5. **Match kinds reported apart.** Coverage answers say how each step was matched (exact, official
   parent, cross-reference exact, cross-reference loose, weaker link), and the report gives counts per
   kind; the numbers in section 6 are reproduced.
6. **Gap query checked against a separate parse** (expect 191 uncovered technique ids, 125 at parent
   level, 49 covered steps with direct links).
7. **Still information only, still deterministic and offline, decisions untouched** (v1 marks K4, K5, K7
   again), with no new run-time dependency.
8. **Versions pinned.** ATT&CK 20.1 and ATLAS 2026.11 hashes recorded; a technique id that is revoked or
   deprecated is flagged, not dropped.

## Could not open or verify

- OWASP agentic document: only its landing page was read through the fetch tool. Threat ids, any
  scenarios inside the PDF, and the document's own licence are not verified.
- gitleaks: "no published mapping" rests on the config file, the ATT&CK file and one web search. A
  mapping could exist somewhere I did not look.
- CAPEC and CWE reliability statements were read through the fetch tool (a model's extract).
- D3FEND counts are from a regex pass over the turtle file, exact artifact classes only; D3FEND's
  published inferred mappings were not opened (two guessed URLs returned 404). Its ATT&CK version is
  taken from a comment in the file.
- Emulation plans: counted by regex without a YAML parser; platform counts are approximate; whether
  `procedure_step` numbering always reflects execution order was not checked against the plan documents.
  Micro emulation plans were not examined.
- Caldera stockpile profiles: not opened.
- Promptware Kill Chain: abstract page only (first research note).
- The Mapper's record kinds were taken from `docs/agent-map-method.md`, not from the Mapper helper's
  current code.
- The "observable by a tool-call guard" remark in section 3 is judgement, not measured.
- Files streamed to the session scratch folder and not kept: D3FEND turtle (3.9 MB), ten emulation plan
  YAML files (408 KB). Nothing new was saved under `kavach-data`.

---

## Spot-check by the main session (2026-12-02, recounted from the files on disk)

- ATT&CK v20.1: 706 live detection strategies, 1,773 live analytics, 106 live data components, 706 live techniques. CONFIRMED.
- ATLAS 2026.11: 44 distinct mitigation ids and 235 distinct technique ids in the file. CONFIRMED.
- Not re-derived by us: the 191-of-197 gap count, the per-variant chain-coverage table, the Mapper-fit counts for analytics (610 / 756 / 357 / 50), the CWE-CAPEC route counts, D3FEND and emulation-library counts.
