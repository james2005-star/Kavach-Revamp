# Knowledge graph gap view: build report

> **Rebuilt 4 Dec 2026, twice** (owner decisions "Rebuild" and "Rebuild after joining"; the second rebuild changed no number quoted here): the graph files were rebuilt with the unchanged build scripts from the current rule registry (branch `kavach-joined`, which adds the rule `EXECUTOR-WRITTEN:download-run-temp-dir`, cited to T1059.004 among others). Every number below that the rebuild changed is updated in place; the old values are listed in `docs/joined-report.md` section 7. PASS/FAIL words are the original measurement's.

Date: 2026-12-02. Branch `kg-gaps` from `kg-v1` (a199ef7), worktree
`/Users/ishani/Desktop/Kavach-Revamp-kg`. Nothing pushed.

Marks: `docs/knowledge-graph-gaps-prereg.md` on the main checkout. Its sha256
`086f8269cc380cc96ea5261fea2cc585576d7c40b35771d94fff628a8d5521de` matched the stored fingerprint before
the build and after it. The marks file was not edited.

## In simple words

- The gap view lists every technique that appears in the steps of 126 written-up attacks, and says
  whether an active Kavach rule cites it.
- 430 techniques are used. 27 are covered. 403 are not.
- For each uncovered technique it counts how many attacks would gain a covered step if a rule existed
  for it. That is arithmetic, not a promise that such a rule can be written.
- It copies what MITRE already says about each uncovered technique: the ATLAS mitigations, and, where
  ATLAS points to an ATT&CK technique, how many ATT&CK analytics that technique has.
- It does not say whether Kavach could ever see a technique. That would be our judgement, so there is
  no such column. No rule, link or alert was added. Version 1 is unchanged.

The readable table is `docs/knowledge-graph-gaps.md`.

## Marks

| Mark | Result | Exact numbers |
|---|---|---|
| **G1** the counts are right | **PASS** | 0 differences against separate parses written in the tests: 430 technique rows (steps, chains, link sets by type, cover kind); 126 chains and 2,028 steps (step set, stated technique, `leads-to`, covered mark, k, k with weaker links, n); the "if a rule existed" arithmetic for all 404 uncovered rows; every headline number; the 10 family chains; the 8 unresolved step labels. Listing order respects every stated link in the 123 chains without a cycle; the 3 flows with a cycle are flagged. |
| **G2** only what the sources state | **PASS** | Names, tactics, revoked / deprecated flags, 409 mitigation entries, 46 cross-references and their analytic counts equal the separate parse. Every technique row, tactic, mitigation, cross-reference, chain and step carries a source. The set of columns is fixed by a test; no judgement column exists. The Markdown table is exactly what the renderer gives for the JSON. |
| **G3** version 1 is untouched | **PASS** | `kg_v1.json` sha256 is still `b964fd1f...9955137`. No v1 file differs from `kg-v1` (builder, query module, checks, slim ATLAS file, v1 tests). v1 tests: 30 passed, 2 skipped, as before. |
| **G4** Kavach's decisions are untouched | **PASS** | `git diff step1-L-accepted -- kavach scripts`: 0 files. No file under `kavach/` or `scripts/` names `kavach_kg`. The gap module imports nothing from `kavach`. Full suite: 1,522 passed, 3 skipped, 0 failed (on `kg-v1`: 1,502 passed, 3 skipped; the +20 are the new file). |
| **G5** same output every time, offline | **PASS** | Two builds with network sockets blocked: byte-identical JSON and Markdown, identical to the committed files. Three separate builds with hash seeds 0, 1, 12345: one pair of hashes (JSON `aa0aee54...`, 1,635,592 bytes; Markdown `847f0471...`, 66,136 bytes). No timestamp or machine path in either. |
| **G6** no test data | **PASS** | During a build the only files opened are the v1 graph, the slim ATLAS file and the ATT&CK file (checked by recording every `open`). The code names no test dataset. |
| **G7** tests and licences | **PASS** | 20 new tests: 20 passed, 0 skipped. No new dependency (standard library and `kavach_kg` only; no requirements file changed). No token-shaped string in the two outputs. One line added to `THIRD_PARTY_NOTICES.md`. |

**Decision by the marks: GO.** G1 to G7 pass. No mark was moved.

## Reported: headline numbers

"Covered" = an active rule has a `direct` link to the step's technique, or to the technique it is an
official sub-technique of (the same reading as v1). It means a rule cites the technique, not that the
rule would fire.

| | |
|---|---|
| Chains | 126 (85 ATLAS case studies + 41 Attack Flow flows) |
| Techniques used in chain steps | **430** (ATLAS 197, ATT&CK 233) |
| Techniques covered | **27** (ATLAS 6, ATT&CK 21): 20 by a direct link, 7 through a direct link on the parent technique |
| Techniques not covered | **403** (ATLAS 191, ATT&CK 212): 10 have only a weaker link, 7 a weaker link on the parent, 386 no link at all |
| Steps that state a technique | 1,638; covered 193 |
| Chains with at least 2 / 3 / 4 covered steps | **40 / 24 / 16** (ATLAS alone: 11 / 2 / 1). With weaker links counted: 45 / 31 / 27 |
| Prompt-injection family (10 chains) | 2 of 7 up to 4 of 20 covered; eight chains at 2, one at 3, one at 4. Weaker links add nothing here |

The ten uncovered techniques that appear in the most chains:

| Technique | Name | Chains | Steps |
|---|---|---|---|
| AML.T0065 | LLM Prompt Crafting | 30 | 34 |
| AML.T0053 | AI Agent Tool Invocation | 20 | 23 |
| AML.T0015 | Evade AI Model | 19 | 19 |
| AML.T0012 | Valid Accounts | 17 | 21 |
| AML.T0048.003 | User Harm | 17 | 19 |
| AML.T0025 | Exfiltration via Cyber Means | 17 | 17 |
| AML.T0079 | Stage Capabilities | 16 | 20 |
| AML.T0093 | Prompt Infiltration via Public-Facing Application | 15 | 16 |
| AML.T0047 | AI-Enabled Product or Service | 15 | 15 |
| T1059.001 | PowerShell | 13 | 25 |

"What would help most" (chains that would gain a covered step; counts the technique and its uncovered
official sub-techniques, so a parent can rank above its own row in the table above):

| Technique | Name | Chains gaining | Newly at 2 covered | Family chains gaining |
|---|---|---|---|---|
| AML.T0048 | External Harms | 40 | 19 | 4 |
| AML.T0065 | LLM Prompt Crafting | 30 | 16 | 9 |
| AML.T0017 | Develop Capabilities | 24 | 10 | 1 |
| T1059 | Command and Scripting Interpreter | 23 | 4 | 0 |
| AML.T0053 | AI Agent Tool Invocation | 20 | 9 | 8 |
| AML.T0010 | Supply Chain Compromise | 20 | 4 | 3 |
| AML.T0008 | Acquire Infrastructure | 19 | 6 | 0 |
| AML.T0015 | Evade AI Model | 19 | 1 | 0 |
| AML.T0048.003 | User Harm | 17 | 8 | 3 |
| AML.T0012 | Valid Accounts | 17 | 7 | 0 |

What the sources already say about the 403 uncovered techniques: 139 have at least one ATLAS mitigation
(409 mitigation entries in all); 46 carry ATLAS's own cross-reference to an ATT&CK technique, and all 46
of those ATT&CK techniques have at least one analytic.

## What was built

| Part | File |
|---|---|
| Builder, queries (`GapView`) and table renderer; standard library only | `kavach_kg/gaps.py` |
| Generated gap view (1.6 MB JSON) | `kavach_kg/data/kg_gaps_v1.json` |
| Readable table (generated) | `docs/knowledge-graph-gaps.md` |
| Tests (20) | `tests/test_knowledge_graph_gaps.py` |

Inputs: the v1 graph file, the slim ATLAS 2026.11 file (mitigations and cross-references), and the
ATT&CK v20.1 file (analytic counts only). Their sha256 values are recorded in the JSON.

Queries: `GapView.technique(id)`, `GapView.chain(id)`, `GapView.uncovered(framework)`,
`GapView.what_would_help_most(top, framework)`, `GapView.family_chains()`.

## Choices made while building (each stated in the output; none adds a link)

1. **Weaker links are shown, not counted.** A technique reached only through a Sigma tag or an Atomic
   test is "not covered" and carries the label `weaker`; every chain also reports k with weaker links.
2. **Sub-techniques.** As in v1, a step on a sub-technique is covered when a rule cites its official
   parent, and is labelled `direct-via-parent`. A rule on a sub-technique does not cover the parent.
3. **"If a rule existed"** counts the technique's own steps plus the uncovered steps of its official
   sub-techniques. Besides "chains gaining a covered step" it gives chains newly reaching 2, 3 and 4
   covered steps, and how many family chains gain.
4. **Order of listing.** Steps are listed so that every stated "leads to" link points forward, ties by
   step id; each step also lists its stated links. Three Attack Flow flows contain a cycle (Ivanti
   Vulnerabilities, Maastricht University Ransomware, Target Breach) and are flagged; their remaining
   steps follow in id order.
5. **Mitigations are copied for exactly the technique they are stated for.** A mitigation stated only
   for a parent is not repeated on its sub-techniques.
6. **Analytic counts appear only where ATLAS gives a cross-reference**, as the marks describe. ATT&CK
   techniques used in Attack Flow steps do not get their own analytic count here.
7. **The 8 step labels that are not official ids** (from v1) count in n, can never be covered, and are
   listed at the end of the table.

## What this does not show

- Nothing here says a rule can be written for any technique, or that Kavach could observe it.
- "Covered" is a citation, not a detection. No rule was run on any step.
- The "chains gaining" numbers treat one technique at a time; they do not add up across rows.
- No test dataset was read. No alert, verdict or switch exists.

## How to rebuild and re-check

```
PYTHONHASHSEED=0 .venv/bin/python -I kavach_kg/gaps.py     # writes the JSON and the Markdown table
PYTHONHASHSEED=0 .venv/bin/python -I -m pytest tests/test_knowledge_graph_gaps.py tests/test_knowledge_graph.py -q
```
