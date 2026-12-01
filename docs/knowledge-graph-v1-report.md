# Knowledge graph v1 (the fixed half): build report

Date: 2026-12-01. Branch `kg-v1` from tag `step1-L-accepted` (e20f4ee), worktree
`/Users/ishani/Desktop/Kavach-Revamp-kg`. Nothing pushed.

Marks: `docs/knowledge-graph-v1-prereg.md` on the main checkout. Its sha256
`2d2d892994be66936ee563a27e22b0daa981e7e72705d62a56b1aab214a71d52` matched the stored fingerprint before
the build and after it. The marks file was not edited.

## In simple words

- There is now one data file that joins our 136 active rules to MITRE's techniques and stages, and
  holds MITRE's own "this step leads to that step" links from 126 written-up attacks.
- Every item in it says which official file and which id it came from. Nothing was written by us.
- A small read-only module answers three questions: which techniques a rule maps to; which attacks
  contain a technique; and, for a set of rules, how many labelled steps of each attack they cover and in
  what stated order.
- It is information only. Kavach's decisions do not use it. No alert was added.

## Marks

K4_TABLE_PLACEHOLDER

## What was built

| Part | File |
|---|---|
| Builder (offline, standard library only) | `kavach_kg/build.py` |
| Generated graph (2.5 MB, node-link JSON) | `kavach_kg/data/kg_v1.json` |
| Query module (read-only, standard library; optional NetworkX view) | `kavach_kg/graph.py` |
| Checks used by the tests | `kavach_kg/verify.py` |
| Numbers quoted in this report | `kavach_kg/report_numbers.py` |
| ATLAS 2026.11 as slim JSON, source-stamped | `kavach_kg/data/atlas-2026.11.slim.json` |
| One-time YAML to JSON conversion script | `kavach_kg/tools/atlas_yaml_to_slim_json.py` |
| Tests (32) | `tests/test_knowledge_graph.py` |
| Notices and optional requirements | `THIRD_PARTY_NOTICES.md`, `requirements-kg.txt` |

**Nodes (3,423).** rule 136; technique 1,102 (ATT&CK 867, all entries of the file with their revoked /
deprecated flags, + ATLAS 235); tactic 31 (15 + 16); chain 126 (85 ATLAS case studies + 41 Attack Flow
flows); step 2,028 (811 ATLAS + 1,217 Attack Flow: 952 actions and 265 conditions and AND / OR
operators).

**Edges (5,767).** rule -> technique: `direct` 78, `via-sigma-tag` 68, `via-atomic-test` 11.
technique -> tactic 1,363. sub-technique -> technique 579. step -> technique 1,630.
step `leads-to` step 2,038 (ATLAS 742, Attack Flow 1,296).

**Sources recorded inside the graph file** (`graph.sources`): sha256 of the ATT&CK file, of the slim
ATLAS file and of the YAML it was made from, of all 41 Attack Flow files (with the corpus commit), of the
registry, and of each Sigma and Atomic file that an edge points into.

**Queries.**
- `KG.techniques_for_rule(rule_id, link_types=...)`
- `KG.chains_with_technique(technique, include_subtechniques=False)`
- `KG.coverage(rule_ids, link_types=("direct",), parent_match=True)`: per chain, `k` of `n`
  technique-labelled steps covered, the covered steps, and `order` = pairs of covered steps joined by a
  stated `leads-to` path.
- `KG.chains_with_path(from_techniques, to_techniques)`: chains with a stated path between two technique
  sets (used for the covered family).
- `KG.rule_link_summary()`: direct / only weaker / none.

## Choices made while building (each one narrows, none adds)

1. **Attack Flow steps.** A step is an action, a condition, or an AND / OR operator: the node kinds the
   Attack Flow language uses for the flow itself. A line in a flow file becomes a `leads-to` edge only
   when both of its ends are such nodes. The other 817 lines (to assets, tools, malware, notes and other
   descriptive objects) are not order between steps and are not stored. The count is kept in the graph
   file. Effect: a path that would only exist by passing through an asset or a note is not a path here.
2. **Technique labels are taken as written.** 8 Attack Flow actions state something that is not an id
   in the two official files on disk: ICS ids `T0834` (2) and `T0866` (1), a mobile id `T1533` (1), and
   four labels written as free text (`[ATL] AML.T0002.002 AI Agent Configuration` twice,
   `[ATL] AML.T0095.000 Code Repositories` twice). They keep their stated text on the step, get **no**
   technique edge, and are listed under `graph.unresolved`. We did not rewrite them into ids.
3. **Sub-techniques.** A step on `AML.T0051.001` is counted as covered by a rule that cites `AML.T0051`
   only through the official sub-technique link, and the answer says so (`match:
   sub-technique-of:...`). `parent_match=False` turns this off. Both counts are reported below.
4. **No ATLAS-to-ATT&CK cross-reference edges.** The marks do not list them, so they are not built.
5. **No tactic order.** Tactic position is not stored at all.
6. **`n` in "k of n"** is the number of steps of the chain that state a technique, including the 8 above
   (which can never be covered).
7. **NetworkX is optional, not required.** The marks say the file is "read into NetworkX". NetworkX and
   PyYAML are both missing from the project environment and nothing was installed into it. The graph file
   is node-link JSON; `KG.to_networkx()` loads it into a NetworkX `MultiDiGraph` when NetworkX is present,
   and the queries themselves use only the standard library, so Kavach gains no dependency. The NetworkX
   test and the full re-conversion test are skipped in the project environment and were run in a separate
   scratch environment (NetworkX 3.7, PyYAML 6.0.4, Python 3.14): both pass. **This is a deviation from
   the letter of the "Storage" line and is reported here for the user to accept or reject.**

## Numbers behind K2 and K6

**K2: active rules by link (136).** Direct link: **67**. Only a weaker link: **29** (through a Sigma
tag or an Atomic test). None: **40**. Distinct techniques reached: 45 by direct links, 69 with the weaker
links added. (The research note split the 29 as 25 Sigma + 4 Atomic-only; same rules.)

**K6: the covered family.** Definition used, from source data only: a stated `leads-to` path from a step
on `AML.T0051` (LLM Prompt Injection) or one of its official sub-techniques, to a step on `AML.T0086`
(Exfiltration via AI Agent Tool Invocation) or `AML.T0101` (Data Destruction via AI Agent Tool
Invocation). These are the three ATLAS techniques our rules cite directly.

The sources hold **10** such chains, all ATLAS case studies; the query returns exactly these 10 and no
other (checked against a separate parse of the YAML and of the flow files). 8 reach exfiltration, 3 reach
destruction, 1 does both. No Attack Flow flow is in the family.

| Chain | Name (as in ATLAS) | k of n, direct links |
|---|---|---|
| AML.CS0037 | Data Exfiltration via Agent Tools in Copilot Studio | 3 of 14 |
| AML.CS0039 | Living Off AI: Prompt Injection via Jira Service Management | 2 of 8 |
| AML.CS0045 | Data Exfiltration via an MCP Server used by Cursor | 2 of 11 |
| AML.CS0046 | Data Destruction via Indirect Prompt Injection Targeting Claude Computer-Use | 2 of 7 |
| AML.CS0047 | Code to Deploy Destructive AI Agent Discovered in Amazon Q VS Code Extension | 2 of 7 |
| AML.CS0054 | Data Exfiltration via Remote Poisoned MCP Tool | 2 of 11 |
| AML.CS0063 | Prompt-Based Attacks Against Gemini via Calendar Invitations | 4 of 20 |
| AML.CS0064 | Poisoned GGUF Templates: Inference-Time Supply Chain Attack | 2 of 13 |
| AML.CS0066 | ZombieAgent: Data Exfiltration Attack on ChatGPT | 2 of 12 |
| AML.CS0067 | Claude Code GitHub Action Secret Exposure | 2 of 11 |

**K6: chains with at least two covered steps, all 136 active rules** (of 126 chains):

| Links used | Sub-technique counted through its official parent | Exact technique id only |
|---|---|---|
| Direct links only | **39** (11 ATLAS + 28 Attack Flow); 38 have a stated order between two covered steps | 27 (2 + 25) |
| Weaker links included | **45** (11 ATLAS + 34 Attack Flow); all 45 have a stated order | 32 (2 + 30) |

These differ from the research note's 14 and 22 because the definition differs, as the marks ask: here
it is "two covered **steps**" (the note counted two different techniques), there are no ATLAS-to-ATT&CK
cross-reference links (the note used them), and Attack Flow paths no longer pass through assets.

## What this does not show

- "Covered" means a rule cites the technique. No rule was run on any step. Nothing here says Kavach
  would catch these attacks.
- The typical family result is 2 of 7 to 2 of 13. One of the two is prompt injection, which happens in
  model input; whether a rule can see it at the tool-call boundary is not tested here.
- No session was matched, no alert exists, no false-alarm rate was measured. The honest-session replay
  that must come before any alert is not part of this version.
- The Attack Flow reader takes line direction from each line's `source` and `target` in the builder
  files. The published STIX versions of the flows were not compared.
- Sigma and Atomic links are weaker by design: they say the cited outside rule or test is filed under
  that technique, not that our rule was written for it.

## How to rebuild and re-check

```
PYTHONHASHSEED=0 .venv/bin/python -I kavach_kg/build.py          # writes kavach_kg/data/kg_v1.json
PYTHONHASHSEED=0 .venv/bin/python -I -m pytest tests/test_knowledge_graph.py -q
.venv/bin/python -I kavach_kg/report_numbers.py                  # the numbers in this report
```

Inputs: `~/Desktop/kavach-data/standards/` (`enterprise-attack.json`, `sigma/`, `atomic-red-team/`,
`kg-sources/attack-flow/corpus/`, and for the tests `kg-sources/atlas/ATLAS-2026.11.yaml`). The Attack
Flow corpus was fetched again at commit 5f904bb7 (41 files, 10,059,297 bytes); url, commit, bytes and
sha256 of each file are in `kg-sources/SOURCES.json`. No test dataset was read.
