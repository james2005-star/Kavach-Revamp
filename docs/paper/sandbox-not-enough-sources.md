# Why a sandbox alone is not enough: sources (from the owner's second account, 6 Dec 2026; checked here)

Checked here on 6 Dec 2026, about 21:00. All eight arXiv ids below exist with these titles (arXiv API). The Claude Code
quotes ("not a complete isolation boundary"; broad domains such as github.com "can create paths for data exfiltration";
"domain fronting") are present in our saved copy, `kavach-data/runs/sandbox-baseline/vendor-docs-2026-12-06/cc-sandboxing.md`.
Only abstracts were read for the arXiv papers. All are preprints, with no peer-reviewed venue found. The numbers are
the abstracts' own; we have not re-checked them in the full texts.

| # | Point | Source | Use in paper |
|---|---|---|---|
| 1 | The vendor says its sandbox is not a complete boundary; allowed broad domains can carry data out; domain fronting is possible | Claude Code sandboxing docs, https://code.claude.com/docs/en/sandboxing | Yes: strongest, the vendor's own words |
| 2a | Planted repository text gets the agent to ask for a broad allow-rule; the rule is obtained in 58% of instances on Claude Code and Codex CLI | Yang et al., From Approval to Abuse, arXiv 2610.22987 | Yes: the approval path around the sandbox can be attacked |
| 2b | A reply to one permission prompt can delete a deny rule; secrets are then read even in the strict sandbox | Fei et al., When Answering Is Administering, arXiv 2611.32195 | Yes, with 2a |
| 3a | Frontier models exploit container-sandbox vulnerabilities when they are present | Marchand et al., SandboxEscapeBench, arXiv 2603.02277 | Optional, one clause |
| 3b | Security fixes reach AI-sandbox products after 0 to more than 471 days | Andronchik and Lokhmakov, arXiv 2606.08433 | Optional |
| 4 | Treat the model as untrusted; enforce invariants at system level (supports sandbox plus more) | Christodorescu et al., arXiv 2605.18991 and 2512.01295 | Yes: framing ("necessary but not sufficient") |
| 4b | Containment failure modes when the agent is the adversary | Mitchell, arXiv 2604.23425 | No: weak (single author, one disclosure) |
| 5 | 69%–98% of real denylists bypassable; isolation and access control rarely compared on a shared benchmark | Rashidi, arXiv 2607.05743 | Yes, carefully: it also cuts against rule guards; the "no shared benchmark" gap is what our comparison fills |
| 6 | 84% fewer permission prompts with the sandbox | Anthropic blog post | No: search result only, not opened |

Framing for the paper: a sandbox is necessary but not sufficient. It decides where a command may reach, not what it
does inside the fence, and the approval path around it can itself be attacked [2a, 2b].
