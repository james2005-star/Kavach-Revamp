# Third-Party Notices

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

gitleaks is distributed under the MIT License. Copyright (c) 2019 Zachary Rice.

## SigmaHQ rules (cited, not copied)

Some registry entries cite SigmaHQ detection rules (https://github.com/SigmaHQ/sigma) by rule id,
title and author as the external definition a Kavach rule follows. Sigma rules are licensed under the
Detection Rule License (DRL) 1.1. Kavach does not include the rule files; each citation keeps the
rule's id and author as the licence asks.

## MITRE ATT&CK, MITRE ATLAS, CWE (cited)

Registry entries quote single sentences from MITRE ATT&CK (c) The MITRE Corporation, MITRE ATLAS and
CWE as the support for a rule, with the technique or weakness id. This work is reproduced and
distributed with the permission of The MITRE Corporation under their terms of use.
