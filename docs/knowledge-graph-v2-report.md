# Knowledge graph v2: report

Date: 2026-12-03. Branch `kg-v2` (from `kg-trial`). Not pushed.
Owner's rule: built only from published data; every node and edge records the file and field it came
from; nothing weighted, scored, thresholded or mapped by us. Owner decision of 2 Dec: no pass or fail
lines; counts only.

Measurement plan: `docs/knowledge-graph-v2-measurement-plan.md`, committed in `3dffa3c` before any v2
count, sha256 `e5cbd39a46f64f49cd09fb7351dbc833f07d651c2b99e5952526df934344eafa`.

Graph: `kavach_kg/data/kg_v2.json`, sha256 `1ed39523a680c5d5776dbf08af463ed9f285312b8be8e9d6f8c0b3be63d3e038`,
10.4 MB. Build: `python -I kavach_kg/build_v2.py`. The v1 file `kg_v1.json` and v1 code are unchanged.

## 1. What was added

| Layer | Source file and version | Licence | Nodes added | Edges added |
|---|---|---|---|---|
| ATT&CK detection | `enterprise-attack.json`, ATT&CK 20.1 | ATT&CK terms of use | 708 detection strategies (2 deprecated), 1,773 analytics, 109 data components (3 deprecated) = 2,590 | 706 `detects`, 1,771 `has-analytic`, 4,190 `log-source` = 6,667 |
| ATLAS cross-reference | ATLAS 2026.11 (`attack-reference`) | Apache-2.0 | 0 | 48 `attack-reference` |
| ATLAS mitigations | ATLAS 2026.11 | Apache-2.0 | 44 | 539 `mitigates` |
| CAPEC | `capec_latest.xml`, 3.9, 2023-01-24 | CAPEC terms of use (read 2026-12-03) | 615 attack patterns | 1,212 `related-weakness`, 270 `attack-taxonomy-mapping` |
| CWE | `cwec_v5.0.xml`, 5.0, 2026-10-28 | CWE terms of use (read 2026-12-03) | 984 weaknesses | 1,212 `related-attack-pattern` |
| CAR | `CAR-2013-05-005.yaml` (the only CAR file on disk) | Apache-2.0 | 1 | 6 `car-coverage` (level "Moderate", as stated) |
| Sigma | SigmaHQ clone @ ddf1d4f8, all rule folders | DRL 1.1 (author kept for attribution) | 4,057 rules | 4,894 `sigma-tag` |
| Atomic Red Team | clone @ a0e3f9bc, 353 technique files | MIT | 1,950 tests | 1,950 `atomic-technique` |
| Rule citations | `kavach/data/rule_registry.json` (active rules) | ours (the registry) | 0 | 17 `cites-cwe`, 61 `cites-sigma-rule`, 11 `cites-atomic-test` |

Totals: v1 3,423 nodes and 5,767 edges; v2 **13,664 nodes and 22,654 edges**.

Nodes by source: attack 3,472; atlas 1,191; attack-flow 1,258; registry 136; capec 615; cwe 984;
car 1; sigma 4,057; atomic 1,950.
Edges by source: attack 8,247; atlas 2,502; attack-flow 2,115; registry 167; capec 1,482; cwe 1,212;
car 6; sigma 4,962; atomic 1,961.

Notes on the counts:
- 1,773 analytics but 1,771 `has-analytic` edges: 2 analytics are listed by no detection strategy.
- 4,209 log-source references give 4,190 edges: an analytic that names the same data component twice
  (different log names) has one edge; every reference is kept in the edge's `also` list.
- CAPEC states 272 ATT&CK mappings: 270 edges, 1 duplicate, 1 id not in ATT&CK 20.1 (`1513` on
  CAPEC-648; listed under `unresolved`). CAPEC writes ids without the `T`; the T is the ATT&CK prefix,
  and the stated text is kept on each edge.
- Revoked and deprecated objects are kept and flagged, not dropped.

## 2. k of n per chain

Table: `docs/knowledge-graph-v2-k-of-n.md` (data: `kavach_kg/data/kg_v2_k_of_n.json`).
n = steps of a chain that state a technique. k = of those, steps whose technique id at least one active
Kavach rule cites exactly in `standard_ids`. No yes/no "covered" anywhere.

| Chains | count | k min / median / max | n min / median / max |
|---|---|---|---|
| all | 126 | 0 / 0 / 15 | 0 / 10 / 79 |
| ATLAS | 85 | 0 / 0 / 2 | 1 / 8 / 42 |
| Attack Flow | 41 | 0 / 3 / 15 | 0 / 18 / 79 |

Chains by k: k=0: 81; 1: 18; 2: 5; 3: 9; 4: 6; 5: 1; 6: 1; 8: 3; 9: 1; 15: 1.
Steps: 1,638 state a technique; 138 are in k. Other readings, kept apart: 199 with Sigma or Atomic
links; 144 with the ATLAS cross-reference; 188 under v1's parent reading (no source states that one).

Techniques in chain steps: 430 (ATLAS 197). Cited exactly by a rule: 19. **With no rule: 411** (ATLAS
194). Of the 411: 206 have an ATT&CK detection strategy, 142 an ATLAS mitigation, 46 an ATLAS
`attack-reference`. Largest by chains: AML.T0065 (30 chains), AML.T0051.001 (21), AML.T0053 (20),
AML.T0015 (19), AML.T0012, AML.T0048.003, AML.T0025 (17 each).

v1 said "26 of 430 techniques covered". That used the parent reading (7 of the 26). Exact citation
gives 19.

### Citation for the form of the measure

Shen, Li, Burleigh, Wang, Chen, "Decoding the MITRE Engenuity ATT&CK Enterprise Evaluation: An
Analysis of EDR Performance in Real-World Environments", ASIA CCS 2024, arXiv 2401.15878v2. Opened on
2026-12-03 through the fetch tool (a model's extract of https://arxiv.org/html/2401.15878v2; the PDF was
not read by a person). Section 2.1, describing MITRE's metric:
"Visibility is the number of steps with at least a telemetry detection."
Section 3.4.1 gives the ratio V(x) = Sv(x) / St(x), visible sub-steps over all sub-steps.

Status: **PARTLY VERIFIED** (quote seen through the fetch tool only). It supports the *form* "steps with
at least one X, out of all steps". It is not the same measure: Shen et al. count steps an EDR product
actually detected in a run; our k counts steps whose technique a rule cites. No rule was run. Say
"counted in the same form as" and never "Visibility".

## 3. Checks

`tests/test_knowledge_graph_v2.py` (19 tests, all pass; all knowledge-graph tests: 82 pass, 2 skipped):
every node and edge has a known source and ref; every official id is in its source file (separate
regex parse of each file); made-up ids are rejected; each layer equals a separate parse; v1 items are
in v2 unchanged; no new `leads-to` edge; the build is byte-identical to the committed file, needs no
network, and gives the same bytes under two hash seeds; k and n equal a separate count from the
registry.

One earlier test was narrowed: `tests/test_knowledge_graph_trial.py::test_t3...` compared
`kavach_kg/data` with branch `kg-gaps` and failed on the new v2 files. It now ignores files named
`kg_v2*`; v1 files are still checked. `git diff kg-trial` on v1 code and v1 data files is empty.

## 4. Picture input

`kavach_kg/data/kg_v2_slice.json`: ATLAS case study AML.CS0037 "Data Exfiltration via Agent Tools in
Copilot Studio", 14 steps, 15 stated `leads-to` lines, 3 rules (CHANNEL-TAINT-GENERAL:read-then-send,
CHANNEL-TAINT-GENERAL:sensitive-then-send cite AML.T0086; POL-003 cites AML.T0051); k = 2 of n = 14.
Chosen by a stated rule in the script: highest k among ATLAS case studies, then fewest steps.
`kavach_kg/tools/export_slice.py` writes it; `kavach_kg/tools/draw_slice_svg.py` draws
`docs/figures/kg-v2-slice.svg` from that file only.

## 5. Left out, and why

- The data-component-to-Mapper table from the research: written by us.
- Any order read from analytic prose; any rule link through CWE to CAPEC to ATT&CK (the layer is
  stored, never counted in k); any gitleaks link (no published mapping).
- Full MITRE CAR: only one CAR file is on disk; fetching the rest needs a download.
- ATT&CK mitigations, D3FEND, Adversary Emulation Library plans: not in this brief's list (D3FEND and
  emulation plans are not on disk).
- Unresolved, listed in `graph.unresolved`: 1 CAPEC mapping (`1513`); 8 Attack Flow steps whose
  stated technique is not an id in the files (from v1).

## 6. Questions for the owner

1. CAPEC and CWE terms say a copy must reproduce MITRE's copyright and "this license". The terms were
   read through the fetch tool, not saved. Save a dated copy of both terms pages next to the files?
2. Sigma: all rule folders are in, including `deprecated` and `unsupported` (each node records its
   folder and status). Keep them, or keep only some folders?
3. k uses exact citation only. Should any of the other readings (Sigma/Atomic links, ATLAS
   cross-reference) ever be added to k, or stay separate columns?
4. Download the full CAR analytics repository (Apache-2.0) so the CAR layer is complete?
5. The Shen et al. quote was seen only through the fetch tool. Should a person open the PDF and
   confirm section 2.1 before the paper cites it?
