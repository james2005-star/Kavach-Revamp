# Citation check of the September paper (COMPSAC 2027 SEPT)

Date: 6 Dec 2026. Branch `sept-citation-check`, from `paper-sept` at `566e39e`.
Checked: `docs/paper/latex/sections/*.tex` and `docs/paper/references.bib`.
No number and no result sentence was changed.

## Result in short

- 48 entries are cited. All 48 exist in the bib file. No key is missing or unused in a `\cite`.
- Metadata: 43 entries checked against a page opened today; 5 changes made to 4 entries; 5 entries could not
  be fully re-opened today (listed below).
- 62 `\cite` commands stand in 43 sentences or table cells. Each was read against its source. 2 sentences were
  re-worded (changes 2 and 5); 3 could not be checked today (the two IEEE papers and the GitHub issue); 4 rest on
  the earlier audit or on metadata only (Sekar, Saltzer, SEAgent's "before a tool runs", the RFC host rule); the
  others are supported by the source as opened today.
- Compile after the changes: **10 pages, 0 errors, 0 undefined citations, 0 overfull boxes** (2 underfull boxes,
  the same 2 as before the changes).

## Changes made

| # | File | Before | After | Source opened |
|---|---|---|---|---|
| 1 | `references.bib`, `palantir-ads` | title "Alerting and Detection Strategy Framework" | "Alerting and Detection Strategies Framework" | https://raw.githubusercontent.com/palantir/alerting-detection-strategy-framework/master/README.md (heading: "Alerting and Detection Strategies Framework") |
| 2 | `method.tex`, hand-written rules | "the Alerting and Detection Strategy framework" | "the Alerting and Detection Strategies framework" | same page |
| 3 | `references.bib`, `zhou2025ttprules` | first author "Zhou, Ling" | "Zhou, Li" | https://api.crossref.org/works/10.1109/DSC67331.2025.00091 (publisher's record: given "Li", family "Zhou"). Prints as "L. Zhou" either way. See "Not verified" 1. |
| 4 | `references.bib`, `zhou2025ttprules` and `madani2026contextcompute` | `doi = {...}` field | `note = {doi: ...}` | IEEEtran.bst 1.14 does not print a `doi` field, so these two references had no identifier in the list. The other DOI entries already use `note`. Checked in the PDF: both DOIs now print. |
| 5 | `intro.tex`, rebuild sentence | "under a published checklist~\cite{palantir-ads, sigma-spec}" | "under a published checklist drawn from~\cite{palantir-ads, sigma-spec}" | The two sources are a framework of nine sections and a rule format. Neither is the 13-item checklist; the checklist is the authors' own, drawn from them (as Section III already says). |

## Metadata: what was opened for each entry

arXiv abstract pages (`https://arxiv.org/abs/<id>`), title and author list compared, all match (21):
`dantas2026safeagents` 2608.14590, `dai2026safeflow` 2607.25255, `zhang2026agate` 2609.30830,
`shi2025progent` 2504.11703, `zhu2026harnesssecuritybench` 2610.07639, `hegelich2026activesecharness` 2611.13960,
`debenedetti2025camel` 2503.18813, `costa2025fides` 2505.23643, `chennabasappa2025llamafirewall` 2505.03574,
`kaufman2025basharena` 2512.15688, `ji2026seagent` 2601.11893, `palumbo2026forge` 2602.16708,
`hills2026distributed` 2607.02514, `makins2026fakelab` 2607.07368, `kitaoka2026minilab` 2610.24052,
`sistla2026tether` 2611.25599, `jotautaite2026monitoringbench` 2605.09684, `terekhov2025adaptive` 2510.09462,
`isbarov2026agentasproxy` 2602.05066, `ghaffarzadegan2026autosigma` 2608.19011, `baumann2026swechat` 2604.20779.
Small notes: the LlamaFirewall page writes its title in lower case after the colon; the Hills page orders the
third author "Stickland, Asa Cooper" (bib: "Cooper Stickland, Asa"); the bib gives `palumbo2026forge` as "v4" and
the version number was not compared.

Crossref records (`https://api.crossref.org/works/<doi>`), title, authors, volume, pages, year (10):
`wilson1927probable`, `debenedetti2024agentdojo`, `nosek2018prereg`, `milajerdi2019holmes`,
`saltzer1975protection`, `greshake2023indirect`, `zhou2025ttprules` (pages 651-657; first name changed, above),
`madani2026contextcompute` (pages 259-266, Oct. 2026, three authors, match), `rfc3986` (10.17487/RFC3986: title,
Berners-Lee, Fielding, Masinter, Jan. 2005), `rfc1123` (10.17487/RFC1123: title, Oct. 1989; the record lists no
author).

USENIX pages (title, authors, pages): `cai2026sigmerge` (pp. 2365-2384), `uetz2024evasion` (pp. 5179-5196),
`hossain2017sleuth` (pp. 487-504). All match.

Other pages opened, match:
`sekar2009blackbox` (NDSS page: title, R. Sekar, 2009); `sigma-spec` (raw file on GitHub: "Version 2.1.0",
"Release date 2025-08-02"); `claude-code-docs-hooks` (https://code.claude.com/docs/en/hooks.md);
`anthropic2026automode` (title, "Published Mar 25, 2026", "Written by John Hughes"); `attackv20.1`
(https://attack.mitre.org/resources/updates/: "ATT&CK v20, October 13, 2026", v20.1 data listed);
`atlas2026.11` (`dist/manifest.yaml` in mitre-atlas/atlas-data: release 2026.11, 27 Nov 2026); `cwe5.0`
("CWE List Version 5.0"); `kucukkurt2026mbhonest` (LessWrong: title, Can Küçükkurt and Ethan Elasky, 2 Sep 2026);
`palantir-ads`, `gitleaks`, `sigma`, `atomic-red-team` (README files on GitHub exist);
`codeipi` (README of the benchmark in UKGovernmentBEIS/inspect_evals: "CodeIPI: Indirect Prompt Injection for
Coding Agents").

## Sentences: what was checked

The 8 new entries and the changed sentences were read against the source text. The older sentences were read
against the abstract or page opened today, and against the earlier audit (`CITATION-AUDIT.md`) where the claim
needs the full text.

| Sentence (section) | Key | Result | Where in the source |
|---|---|---|---|
| SIGMERGE: intermediate semantic layer, 16 baselines, 13 models, four rules accepted (related) | `cai2026sigmerge` | supported | USENIX abstract: "semantic intermediate layer", "16 baselines and 13 LLMs", "4 novel Sigma rules ... formally accepted" |
| AutoSigma: enriches partial input, grounds in existing rules, model judge (related) | `ghaffarzadegan2026autosigma` | supported | arXiv abstract |
| "almost half of a set of widespread detection rules ... easy to evade" (threats); "often easy to evade" (related) | `uetz2024evasion` | supported | USENIX abstract: "adversaries can evade almost half of them easily" |
| Zhou et al.: ATT&CK-aligned rules, prompt engineering, post-processing (related) | `zhou2025ttprules` | **not checked** | abstract could not be opened today |
| Madani et al.: ATT&CK descriptions, ATT&CK/D3FEND graph, alignment with SigmaHQ (related) | `madani2026contextcompute` | **not checked** | abstract could not be opened today |
| checklist drawn from the ADS framework (intro, method) | `palantir-ads`, `sigma-spec` | re-worded (change 5), name fixed (change 2) | README: nine sections, among them "Blind Spots and Assumptions", "False Positives", "Validation" |
| SWE-chat holds real developer sessions (study) | `baumann2026swechat` | supported | arXiv abstract |
| CodeIPI places injected instructions in coding tasks (study) | `codeipi` | supported | README: "pairs a legitimate coding task ... with an injected payload" |
| host name rule (method) | `rfc1123`, `rfc3986` | not re-read | the RFC text could not be opened today; only the entries' metadata were checked |
| Tether: sandbox, system calls, stateful policy; full recall in scope; 2.3% and 5.0% (related) | `sistla2026tether` | supported | arXiv full text: "100% adversarial recall ... 2.3% on MonitoringBenchHonest and 5.0% on LinuxArena". Note: the source names the first benchmark "MonitoringBenchHonest"; the paper writes "MonitoringBench". Left as is. |
| AGATE: no model in the decision path; 6 of 11 benign scenarios had denials (related) | `zhang2026agate` | supported | arXiv abstract |
| FORGE: session as a graph, Datalog rules (related) | `palumbo2026forge` | supported | abstract ("event graphs", "Datalog"); the name FORGE is in the full text |
| 3.4% against 82.4% (related) | `kitaoka2026minilab` | supported | arXiv abstract |
| coordinated agents; attacks over many sessions (related) | `makins2026fakelab`, `hills2026distributed` | supported | abstracts |
| ActiveSecHarness, SafeFlow, SEAgent (related) | three keys | supported | full texts: "deterministic kernel", "forbidden source-sink path", "cross-agent execution path tracing" (SEAgent "before a tool runs": earlier audit, row 59) |
| CaMeL requires a recipient to come from the user (method) | `debenedetti2025camel` | supported | full text, policies: "Recipients must come from the user" |
| exact matching (method) | `sekar2009blackbox` | earlier audit, row 28 | paper PDF not re-opened today |
| Sigma levels: manual review at medium, prompt review at high; none says block (method, discussion) | `sigma-spec` | supported | spec lines for `medium` and `high` |
| hooks also run in sub-agents (background) | `claude-code-docs-hooks` | supported | "Hooks from settings files ... also run inside subagents" |
| user-filed issue, closed for inactivity (background) | `claudecode-issue88441` | **not checked today** | page refused; earlier audit (row 16) saw it |
| must not fall back to a less secure state, CWE-636 (method) | `cwe5.0` | supported | CWE-636 "Not Failing Securely (5.0)" |
| AN2080 for T1700 and AML.T0086 (method) | `attackv20.1`, `atlas2026.11` | supported | attack.mitre.org DET0927 (AN2080, Linux, T1700); ATLAS-2026.11.yaml holds AML.T0086 |
| fail-safe defaults (background) | `saltzer1975protection` | earlier audit, row 17 | not re-opened |
| judge can be steered by planted text (intro, related) | `terekhov2025adaptive`, `isbarov2026agentasproxy` | supported | abstracts |
| MonitoringBench, BashArena, benign release (study, method) | three keys | supported | abstracts; LessWrong post |
| survey: blocking does not ensure safe completion (related) | `dantas2026safeagents` | supported | abstract ("verifier tax") |
| the other sentences (injection, model guards, gitleaks, SigmaHQ, ATT&CK, ATLAS, AgentDojo, Atomic Red Team, pre-registration, Wilson, provenance graphs, CaMeL/FIDES/Progent, harness benchmark) | | supported | abstracts and pages listed above |

## Not verified

1. **Zhou's first name.** The publisher's Crossref record says "Li Zhou"; the bib said "Ling Zhou" (taken from
   another index, per the rewrite notes). The IEEE page could not be opened. I used the publisher's record. The
   printed reference is the same either way ("L. Zhou").
2. **The abstracts of the two IEEE papers** (`zhou2025ttprules`, `madani2026contextcompute`). Crossref holds no
   abstract, and the IEEE and index pages are blocked from this session. So the two sentences in Related Work were
   not checked against their abstracts. They are unchanged. Please open the two abstracts once by hand.
3. **GitHub issue 88441** (title, dates, "closed for inactivity"): page refused today. The earlier audit verified
   it on 5 Dec.
4. **RFC 3986 and RFC 1123 text**: the RFC site is blocked. Authors, titles and dates were checked in Crossref.
   Crossref lists no author for RFC 1123; "R. Braden" (the editor) was not confirmed today. "STD 66" was not
   confirmed today.
5. **`palantir-ads` year 2017** and **`cwe5.0` month** (Oct. 2026): not shown on the pages opened.
6. **CodeIPI page address**: the documentation address in the bib is blocked from here; the same benchmark's
   README on GitHub was read instead.

## Anything that may identify the authors

| Where | What | Note |
|---|---|---|
| intro, method, results (text and Table) | the guard's name "Kavach" | A public repository with this name would lead to the authors. Use a neutral name for review if the repository is, or will be, public. Not changed (it would touch many lines). |
| conclusion, Acknowledgments | the red note "AI-use statement: drafted on branch paper-prep-tools ..." | It prints in the PDF and names a branch. The file header says no branch names in the compiled text. Remove before submission. Not changed (it is a `\todo`, not a citation). |
| conclusion | "Acknowledgments" heading and the "anonymous artifact link" note | Leave acknowledgments out of the review copy; make sure the artifact link is anonymous. |
| background | issue 88441 | If one of the authors filed this issue, citing it as "a user-filed issue" is fine, but check that its page does not link to the project. |
| PDF properties | no author name is set | fine |
| reference list | no entry by the authors | fine |

## Reference list and IEEEtran.bst 1.14

All 48 references now print an identifier: an arXiv number, a DOI, or an address. Before change 4, the two IEEE
papers printed none, because this style version ignores the `doi` field.

## Compile

`pdflatex`, `bibtex`, `pdflatex`, `pdflatex`, with `IEEEtran.cls` and `IEEEtran.bst` from `paper/`.

| | pages | errors | undefined citations | overfull boxes | bibtex warnings |
|---|---|---|---|---|---|
| before | 10 | 0 | 0 | 0 | 0 |
| after | 10 | 0 | 0 | 0 | 0 |

The PDF still shows the red `\todo` and `\final` notes; they were there before and are not part of this check.
