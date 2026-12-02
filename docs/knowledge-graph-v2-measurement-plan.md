# Knowledge graph v2: measurement plan

Written 2026-12-03, before any v2 count was made. Committed on branch `kg-v2`; its sha256 is recorded
in the v2 report. Owner decision of 2 Dec 2026: no pass or fail lines. Every result below is a plain
count. Nothing here is a target.

## What v2 is

The v1 graph (ATT&CK v20.1, ATLAS 2026.11, CTID Attack Flow corpus, the active rules of
`kavach/data/rule_registry.json`, the Sigma and Atomic files those rules cite) plus published link sets
copied as stated. Every new node and edge records the file and the field it came from. Nothing is
weighted, scored, thresholded or mapped by us.

## Files read (all under `~/Desktop/kavach-data/standards`, read as data, never executed)

| Layer | File | Fields used |
|---|---|---|
| ATT&CK detection | `enterprise-attack.json` (v20.1) | `x-mitre-detection-strategy` (`x_mitre_analytic_refs`), `relationship` of type `detects`, `x-mitre-analytic` (`x_mitre_platforms`, `x_mitre_log_source_references`), `x-mitre-data-component` |
| ATLAS cross-reference | `kavach_kg/data/atlas-2026.11.slim.json` (from `kg-sources/atlas/ATLAS-2026.11.yaml`) | `techniques/*/attack-reference/id` |
| ATLAS mitigations | same | `mitigations/*`, `relationships/*/mitigates` |
| CAPEC | `kg-sources/capec/capec_latest.xml` (3.9) | `Attack_Pattern` (ID, Name, Status), `Related_Weakness/@CWE_ID`, `Taxonomy_Mapping[@Taxonomy_Name="ATTACK"]/Entry_ID` |
| CWE | `cwec_latest.xml.zip` (`cwec_v5.0.xml`) | `Weakness` (ID, Name, Status), `Related_Attack_Pattern/@CAPEC_ID` |
| CAR | `kg-sources/car/CAR-2013-05-005.yaml` (the only CAR file on disk) | `id`, `title`, `coverage/*/technique`, `coverage/*/subtechniques`, `coverage/*/coverage` |
| Sigma | `sigma/` clone @ ddf1d4f8 | per rule file: `id`, `title`, `status`, `level`, `author`, tags of the form `attack.tNNNN[.NNN]` |
| Atomic Red Team | `atomic-red-team/` clone @ a0e3f9bc | per technique file: `attack_technique`; per test: `name`, `auto_generated_guid`, `supported_platforms` |
| Rules | `kavach/data/rule_registry.json` | active rules: `standard_ids` (technique and CWE ids), `sources` of type sigma and atomic |

## What is counted

1. Nodes and edges of the v2 graph, by kind or type and by source file.
2. Per chain (126 chains: 85 ATLAS case studies, 41 Attack Flow flows):
   - n = steps that state a technique;
   - k = of those, steps whose stated technique id is cited, exactly, in the `standard_ids` of at
     least one active Kavach rule (edge type `direct`).
   - Reported as k and n. Never as a yes/no "covered chain" or "covered step" verdict.
   - Distribution over the 126 chains: min, median, max of k and of n.
   - Separate columns, never mixed into k: k counting also the rule's cited Sigma rule tags and
     Atomic tests (`via-sigma-tag`, `via-atomic-test`); k counting a step whose ATLAS technique has an
     `attack-reference` that a rule cites exactly.
   - The v1 "stated parent" reading (a step on a sub-technique counted when a rule cites the parent)
     is not used for k: no source states it. It is reported in one separate column only so the v1
     numbers can be compared.
3. Techniques used in chain steps that no active rule cites exactly (list, with step and chain
   counts).
4. Per new layer: licence, version, nodes and edges added; ids stated by a source but not present in
   the file they point to (listed as unresolved, not dropped silently, not invented).

## Checks (kept from v1)

- Every node and edge has `src.file` from the known source list and a non-empty `src.ref`.
- Every official id (technique, tactic, case study, flow, detection strategy, analytic, data
  component, ATLAS mitigation, CAPEC, CWE, CAR, Sigma id, Atomic GUID) is in its source file.
- Two builds give byte-identical output, with different hash seeds, without network.
- v1 graph file and v1 tests unchanged.

## What was already known before measuring (from v1 files and research notes, not re-derived here)

- v1: 3,423 nodes and 5,767 edges; 126 chains; 136 active rules; 1,638 steps state a technique.
- v1 gap view (`docs/knowledge-graph-gaps.md`): 430 techniques in chain steps (ATLAS 197, ATT&CK
  233); 26 "covered" under v1's reading (direct 19, direct on the parent 7); 188 steps "covered" under
  that reading.
- Research (`docs/knowledge-graph-v2-research.md`, not re-derived): 706 live detection strategies,
  1,773 analytics, 106 live data components; 48 ATLAS techniques with an `attack-reference`; 44 ATLAS
  mitigations with 539 `mitigates` links; CAPEC 3.9 dated 2023-01-24; CWE 5.0 dated 2026-10-28.
- Expectation stated in that research: the new link sets add knowledge but barely change k, because
  the missing steps are techniques no rule cites.

## Left out on purpose

- The research's data-component-to-Mapper table: written by us, so excluded by the owner's rule.
- Any order read from analytic prose; any CWE-to-technique rule link through CAPEC (stored as its own
  layer, never counted in k); any gitleaks-to-technique link.
