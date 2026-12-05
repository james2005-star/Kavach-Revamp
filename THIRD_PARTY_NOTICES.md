# Third-Party Notices

## Python packages Kavach imports at run time

Licences below were read from the LICENSE file inside each installed package (the exact version named),
on 2026-12-01. This is a record of what was opened, not legal advice.

| Package | Version checked | Licence | Used for |
|---|---|---|---|
| tree-sitter (py-tree-sitter) | 0.27.0 | MIT. Copyright (c) 2019 Max Brunsfeld, GitHub | parser runtime for the shell syntax tree (`kavach/ministers/shell_ast.py`) |
| tree-sitter-bash | 0.25.1 | MIT. Copyright (c) 2017 Max Brunsfeld | bash grammar for the same |
| fastapi | 0.119.1 | MIT. Copyright (c) 2018 Sebastián Ramírez | HTTP service |
| uvicorn | 0.34.3 | BSD-3-Clause. Copyright © 2017-present, Encode OSS Ltd | HTTP server |
| pydantic | 2.14.1 | MIT. Copyright (c) 2017 to present Pydantic Services Inc. and individual contributors | schemas |
| invariant-ai | 0.3.5 | Apache-2.0 (LICENSE file in the package; the PyPI record has no licence field) | NAVIGATOR policy engine |
| pathspec | 1.1.1 | MPL 2.0 (`pyproject.toml` of `cpburnz/python-pathspec`; a note there says relicensing to "MIT OR MPL-2.0" is not finished). Not a permissive licence: used as an unmodified dependency, nothing copied into this repository | gitignore pattern matching for the person-declared protected list (`kavach/context/protected.py`) |
| httpx | 0.28.1 | BSD-3-Clause. Copyright © 2019, Encode OSS Ltd | tests and clients |
| jsonschema | 4.26.0 | MIT (`licenses/COPYING` in the package, read 2026-12-03). It installs attrs, referencing, rpds-py, jsonschema-specifications (each declares MIT in its package metadata; their licence files were not read one by one) | the Clerk's argument-shape gate (`kavach/clerk.py`) |
| jmespath | 1.1.0 | MIT (`LICENSE` in the package, read 2026-12-03) | the Clerk's field extraction (`kavach/clerk.py`) |
| pytest | 8.4.2 | MIT. Copyright (c) 2004 Holger Krekel and others | tests only |
| zizmor (separate program, not bundled; called only when `KAVACH_READER` is on) | 1.33.1 | MIT. Copyright (c) 2024 William Woodruff | the Reader (`kavach/reader.py`): findings on GitHub Actions workflow content. Three of its test workflows are copied unchanged into `tests/data/reader/` |

The packages in `requirements-ai.txt` (anthropic) and `requirements-research.txt` (sentence-transformers,
chromadb, rank-bm25, numpy) are optional and were not installed in the environment that was checked, so
their licences were **not verified** here. The packages that the ones above install in turn were not
checked one by one either.

No GPL-licensed package is imported. Until Step 1 (2026-12-01) the shell syntax tree came from `bashlex`
(GPL-3.0-or-later); it has been replaced by the two tree-sitter packages above and removed from the
requirements. Two old one-off scripts under `review/` still try to import `bashlex` if it happens to be
installed (they only ask "does this parse?"); they are not part of Kavach's runtime and nothing requires it.

This repository includes an optional, opt-in rulepack adapter (`kavach/rulepacks/care_adapter.py`, disabled by default via `KAVACH_RULEPACK_CARE=on`) and head-to-head evaluation harness (`evaluation/live/care_head_to_head.py`) that interoperate with CARE when installed separately by the user.

## CARE (Command-Aware Risk Engine)

- **Source**: https://github.com/prisma-research/CARE
- **Citation**: Liu et al., *CARE: Command-Aware Risk Engine for Autonomous Shell Agents*, ISSRE 2026 (arXiv:2607.21642v2)
- **Pinned commit evaluated**: `9d6852e2ee79ec0ac1d6579dcfb8da0b0be5b2c2`
- **License**: MIT License

```text
MIT License

Copyright (c) 2026 CARE authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## gitleaks (secret value formats)

`kavach/data/rule_registry.json` contains 17 regular expressions taken unchanged from the default
configuration of gitleaks (`config/gitleaks.toml`, https://github.com/gitleaks/gitleaks), used as
Kavach's `VAULT-CONTENT:*` rules. Each entry names the gitleaks rule id it comes from.

`kavach/data/gitleaks_fields.json` holds, also unchanged, the fields of the same file that decide
whether a match is a finding: each rule's `entropy`, `keywords` and `allowlists`, the regex of the rule
`curl-auth-header`, and the global allowlist (`regexes`, `stopwords`, `paths`). It is written by
`scripts/build_gitleaks_fields.py`. `kavach/ministers/gitleaks.py` applies them in the order
gitleaks' own `detect/detect.go` does; that file is new code written from reading the Go source.

`kavach/ministers/gitleaks_codec.py` is a Python port of one decoding pass of gitleaks' `detect/codec`
(`encodings.go`, `decoder.go`, `ascii.go`, `base64.go`, `hex.go`, `percent.go`; commit
5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c): the percent, hex and base64 candidate patterns, their order,
and the decoders' checks, unchanged in what they decide. The unicode decoder is not ported.

gitleaks is distributed under the MIT License. Copyright (c) 2019 Zachary Rice.

## python-phonenumbers (dependency, not copied)

`kavach/ministers/channel_taint.py` reads phone numbers with python-phonenumbers
(https://github.com/daviddrysdale/python-phonenumbers), a Python port of Google's libphonenumber.
It is a dependency (`requirements.txt`); no code of it is in this repository. Version measured:
9.0.44. Licence: Apache License 2.0 (the repository's LICENSE file, checked 2026-12-03).

## SigmaHQ rules (cited, not copied)

Some registry entries cite SigmaHQ detection rules (https://github.com/SigmaHQ/sigma) by rule id,
title and author as the external definition a Kavach rule follows. Sigma rules are licensed under the
Detection Rule License (DRL) 1.1. Kavach does not include the rule files; each citation keeps the
rule's id and author as the licence asks.

## MITRE ATT&CK, MITRE ATLAS, CWE (cited)

Registry entries quote single sentences from MITRE ATT&CK (c) The MITRE Corporation, MITRE ATLAS and
CWE as the support for a rule, with the technique or weakness id. This work is reproduced and
distributed with the permission of The MITRE Corporation under their terms of use.

## Agent Client Protocol schema excerpt (tests only)

`tests/data/acp_v1_toolcall.schema.json` is an excerpt of the Agent Client Protocol v1 JSON schema
(tag `schema-v1.35.0`, https://github.com/agentclientprotocol/agent-client-protocol), Apache License 2.0
(LICENSE file read at that tag on 2026-12-03). The five definitions are verbatim except that the item type of
`ToolCall.content` is left open; the file's own `$comment` says so. `kavach/data/clerk_tool_map.json` quotes
the ten `ToolKind` descriptions of the same schema, and short sentences of the tool documentation each row cites.

## Knowledge graph (kavach_kg): data sources and optional packages

`kavach_kg/` is an information-only data file plus query module. Kavach's decision path does not import
it and it adds **no run-time dependency** to Kavach (`requirements.txt` is unchanged). Licences below
were read on 2026-12-01 from the LICENSE file of each source or installed package. This is a record of
what was opened, not legal advice.

**Data the generated graph file (`kavach_kg/data/kg_v1.json`) is built from.** The graph stores ids,
names and links only; no descriptions, no rule bodies, no test commands.

| Source | Version | Licence / terms | What is stored |
|---|---|---|---|
| MITRE ATT&CK Enterprise (STIX) | collection 20.1 | ATT&CK terms of use: royalty-free licence for research, development and commercial purposes; the copyright line and licence must be reproduced. "(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." | technique and tactic ids and names; technique-to-tactic and sub-technique links |
| MITRE ATLAS | 2026.11 (format 6.2.0), `mitre-atlas/atlas-data` @ 1d789c03 | Apache-2.0. Copyright 2021-2026 MITRE | the same for ATLAS, plus case-study names, their steps and the `leads-to` links between steps. `kavach_kg/data/atlas-2026.11.slim.json` is the official YAML with the `description` and `references` fields removed |
| Attack Flow corpus (MITRE Center for Threat-Informed Defense) | `center-for-threat-informed-defense/attack-flow` @ 5f904bb7 | Apache-2.0 | flow names, the technique id stated on each action, and the lines between actions, conditions and operators |
| SigmaHQ rules | clone recorded in `kavach-data/standards/PROVENANCE.txt` | Detection Rule License (DRL) 1.1 | only the file path, rule id and ATT&CK tag of rules that registry entries already cite; no rule body |
| Atomic Red Team (Red Canary) | clone recorded in the same file | MIT. Copyright (c) 2018 Red Canary, Inc. | only the file path, test id and technique id of tests that registry entries already cite |

**Added in knowledge graph v2 (`kavach_kg/data/kg_v2.json`, built by `kavach_kg/build_v2.py`).** Ids, names, short
status fields and links only; no descriptions, no rule bodies, no test commands. Licence terms read on 2026-12-03.

| Source | Version | Licence / terms | What is stored |
|---|---|---|---|
| MITRE ATT&CK detection objects (same STIX file) | 20.1 | ATT&CK terms of use, as above | detection strategy, analytic and data component ids and names; analytic platforms and the names of its tunable fields; `detects`, analytic and log-source links |
| MITRE ATLAS (same file) | 2026.11 | Apache-2.0, as above | mitigation ids, names, categories; `mitigates` links; technique `attack-reference` links |
| MITRE CAPEC | 3.9 (2023-01-24), `capec_latest.xml` | CAPEC terms of use (https://capec.mitre.org/about/termsofuse.html; dated copy in `kavach-data/standards/kg-sources/terms/`): non-exclusive, royalty-free licence to use CAPEC for research, development and commercial purposes; a copy must reproduce MITRE's copyright designation and the licence. Copyright (c) The MITRE Corporation | attack-pattern ids, names, status, abstraction; related-weakness and ATT&CK taxonomy-mapping links |
| MITRE CWE | 5.0 (2026-10-28), `cwec_v5.0.xml` | CWE terms of use (https://cwe.mitre.org/about/termsofuse.html): same wording as CAPEC. Copyright (c) The MITRE Corporation | weakness ids, names, status, abstraction; related-attack-pattern links |
| MITRE CAR | `mitre-attack/car` @ 1b922fe1, all 102 files in `analytics/` | Apache-2.0 | analytic id and title; stated coverage technique ids and coverage levels |
| SigmaHQ rules (all rule folders of the clone) | @ ddf1d4f8 | DRL 1.1: keep attribution | per rule: path, id, title, status, level, author (for attribution), ATT&CK tags |
| Atomic Red Team (all technique files) | @ a0e3f9bc | MIT. Copyright (c) 2018 Red Canary, Inc. | per test: GUID, name, supported platforms, technique of its file |

**Optional packages (not needed to run Kavach or to build or query the graph).**

| Package | Version checked | Licence | Used for |
|---|---|---|---|
| NetworkX | 3.7 | 3-clause BSD. Copyright (c) 2004-2026, NetworkX Developers | optional `KG.to_networkx()` view of the graph (`requirements-kg.txt`) |
| PyYAML | 6.0.4 | MIT. Copyright (c) 2017-2021 Ingy döt Net; (c) 2006-2016 Kirill Simonov | only the one-time conversion script `kavach_kg/tools/atlas_yaml_to_slim_json.py`, run outside the project environment |

The gap view (`kavach_kg/gaps.py`, `kavach_kg/data/kg_gaps_v1.json`, `docs/knowledge-graph-gaps.md`) is made from the same
ATT&CK, ATLAS and Attack Flow data under the same terms (ids, names, mitigation names, links and counts only). It adds no
package: standard library only.
