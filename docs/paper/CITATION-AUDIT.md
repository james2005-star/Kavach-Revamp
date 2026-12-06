# Citation audit: COMPSAC 2027 draft (paper-draft @ 27937f6)

Date: 2026-12-06. Scope: `docs/paper/latex/main.tex`, `sections/*.tex`, `docs/paper/references.bib` (95 entries).
Report only: no `.tex` or `.bib` file was changed.

**How it was checked.** Cite keys were taken from the compiled text only. Comments and `\iffalse` blocks were left out, and cites that run across two lines were joined. Every source was opened at its arXiv abstract or HTML, publisher, DOI/Crossref, standards body or GitHub page, in this session or by helper sessions that reported back. Batch metadata was also checked with the reference-lookup tool (OpenAlex/arXiv). No "not found" result was taken as proof that a work is missing; none of the cited works turned out to be missing. Evidence phrases are short and come with their section. "Could not verify" means the page could not be opened, never a guess.

Earlier notes in `references-register.md` and `claims-factcheck.md` were read first. Where this audit disagrees with them, the disagreement is stated (for example the ChainWatch identifier, the CAR analytic and AML.M0030).

## Summary counts

| Bib entries | Count |
|---|---|
| In `references.bib` | 95 |
| Cited in the compiled text | 67 |
| Never cited (listed in §4) | 28 |
| `\cite` keys with no bib entry | 0 |

| Metadata of the 67 cited entries | Count |
|---|---|
| Verified (the work exists; the fields given are right) | 65 |
| Metadata mismatch | 2 (`wang2025captain`, `wang2025agentspec`) |
| Could not verify | 0 |
| Missing fields for IEEEtran (separate from the above; see P1) | 28 have no author, 18 have no year, 36 lose their only identifier |

| Support: 77 citing sentences or claim units | Count |
|---|---|
| Supported | 53 |
| Partly supported | 21 |
| Not supported | 3 |
| Could not check | 0 |

## 1. Problems, most serious first, each with a proposed fix

### P1. Format: IEEEtran drops every arXiv id and DOI, and 28 cited entries have no author (36 entries affected)
The local copy of `IEEEtran.bst` is Version 1.14 (2015/08/26). Its `ENTRY` list has no `eprint`, `archivePrefix` or `doi` field, so BibTeX ignores them without a warning. As a result:
- 36 cited entries have no `url`, `howpublished`, `journal` or `booktitle`. They will print as a bare title and year, with no arXiv number and no DOI. Examples: all the 2026 preprints (`kitaoka2026minilab`, `sistla2026tether`, `hills2026distributed` …), as well as `debenedetti2024agentdojo` and `debenedetti2025camel`.
- 20 cited entries carry `note = {OpenAlex W…}`. IEEEtran prints `note`, so readers would see "OpenAlex W2106578604" in the reference list. Examples: `brown2001interval`, `wilson1927probable`, `milajerdi2019holmes`, `greshake2023indirect`.
- 28 cited entries have no `author`. That gives the "need author or key" warning and puts the title first. All authors are now known; see §2.
- 18 cited entries have no `year`: `attackv20.1`, `atlas2026.11`, `cwe5.0`, `nistsp800-53r5`, most web pages and repos. `atlas2026.11` has no `url`.
- `nistsp800-53r5` has only "NIST SP 800-53 Rev. 5" as its title.

**Fix:**
1. Rewrite the arXiv entries as `@misc{…, author=…, title=…, howpublished={arXiv:XXXX.XXXXX}, year=…, url={https://arxiv.org/abs/XXXX.XXXXX}}`.
2. Rewrite the published papers as `@article` or `@inproceedings`, with journal or booktitle, volume and pages, and keep the DOI in `url={https://doi.org/…}`.
3. Delete every `OpenAlex W…` note.
4. Add the author lists in §2 and the missing years in §2.
5. Upgrade to the peer-reviewed versions:
   - AgentDojo: NeurIPS 2024 Datasets & Benchmarks.
   - `calderon2025alttest`: ACL 2025, doi 10.18653/v1/2025.acl-long.782.
   - `ahmed2025llmannotation`: MSR 2025, doi 10.1109/msr66628.2025.00086.
   - `narayan2026chainwatch`: Cyber-AI 2026.
   - `wang2025captain`: NDSS 2025.
   - `wang2025agentspec`: ICSE 2026, pp. 2938–2950.
6. NIST SP 800-53r5 should read: Joint Task Force, "Security and Privacy Controls for Information Systems and Organizations", NIST SP 800-53 Rev. 5, Sep. 2020, doi 10.6028/NIST.SP.800-53r5.

### P2. design.tex:74: `download-then-run` is credited to sources that do not describe it (not supported)
- **ATT&CK AN0166** (DET0060, T1105) detects outbound connections "followed by creation of executable files on disk". It has no execution step.
- **CAR-2013-05-005** is "SMB Copy and Execution": a file "remotely written to a host via an SMB share" and then run. It is lateral movement (T1021.002 / T1570), not an internet download.
- The analytic that does include running the file is **AN0993** ("curl/wget … to /tmp or /var/tmp followed by execution"). It sits under DET0349, which belongs to **T1659 Content Injection**, not T1105.

**Fix:** "follows ATT&CK analytic AN0993 (T1659: a curl/wget download to /tmp followed by execution) and AN0166 (T1105: a fetch followed by an executable written to disk) [attackv20.1]". Drop `\cite{mitre-car}` here, or say "the same write-then-run shape over SMB, CAR-2013-05-005". If the rule's registry entry cites AN0166 and CAR as its derivation, the registry needs the same correction. That is not a paper edit.

### P3. design.tex:97: ATLAS AML.M0030 does not say destinations must come from the user (not supported)
In ATLAS 2026.11, AML.M0030 is "Restrict AI Agent Tool Invocation on Untrusted Data". It restricts tools, or asks for confirmation, once untrusted data enters the context. It says nothing about where a destination came from. Two mitigations in the same release do fit:
- AML.M0027 "Manage User-Delegated AI Agent Access" limits messaging and publishing to "destinations and resources required for the user's task".
- AML.M0037 "AI Agent Authority Expansion Controls" lists target allowlists and destination restrictions.

**Fix:** "and the ATLAS mitigations AML.M0027 and AML.M0037 [atlas2026.11]". Check the rule registry entry that cites M0030 the same way.

### P4. intro.tex:22: Greshake et al. is cited for "a monitor built on a language model can be steered by planted text" (not supported); design.tex:66 is only partly supported
Greshake et al. study LLM-integrated applications such as Bing Chat and code completion. They do not study monitors, guards or judges.

**Fix:** keep Greshake for the general mechanism, and add a source that attacks monitors directly. The helper opened two arXiv pages for this:
- Terekhov et al., "Adaptive Attacks on Trusted Monitors Subvert AI Control Protocols", arXiv 2510.09462. A search result lists it as ICLR 2026; that venue was not confirmed on the arXiv page.
- Isbarov and Kantarcioglu, "Agent-as-a-Proxy: Indirect Prompt Injection Attacks Against Trusted Monitors", arXiv 2602.05066.

Both need full bib entries checked before they are used.

### P5. intro.tex:35-37: SLEUTH/HOLMES are cited for "the kernel hook" (partly supported); design.tex:14 has an open `\todo` for the same cite
Both systems read audit logs the OS already writes (auditd, ETW, dtrace) and build provenance graphs in real time. Neither adds a hook, and neither blocks anything; HOLMES treats the kernel and the audit engine as trusted. They support "the provenance graph" but not "the kernel hook". The intro already cites them, while design.tex:14 still holds them back as a `\todo` because of the "report afterwards" wording.

**Fix:** "the kernel audit record and the provenance graph [SLEUTH, HOLMES]". If the hook stays, give it its own source, for example a reference-monitor or system-call-interposition paper; check that paper before citing it. In design.tex:14, write "detect in real time from audit records of events that have already run", then `\cite{hossain2017sleuth, milajerdi2019holmes}`.

### P6. evaluation.tex:25: MonitoringBench is described but never cited (partly supported)
It is right that MonitoringBench is built on BashArena. MonitoringBench itself is arXiv 2605.09684, "MonitoringBench: Semi-Automated Red-Teaming for Agent Monitoring" by Jotautaitė, Martinez, Matthews and Tracy. Its abstract lists 2,644 attack trajectories. The honest runs come from a later "MonitoringBenchHonest" release of 550 benign trajectories, which is known only from a LessWrong post title and search results and was not opened. MonitoringBench is the paper's main data set, yet it appears only in a `\todo` (evaluation.tex:30, 581).

**Fix:** add a checked `jotautaite2026monitoringbench` entry and a source for the honest split, then cite both at evaluation.tex:25 and at the abstract/intro first mention. The same `\todo` lists SWE-chat, LinuxArena, AgentLeak and the S1/S2 suites, which are also uncited data sets.

Also: the figure caption (`figures/map-pair-caption.tex`) says the MonitoringBench runs are "CC BY 4.0". The arXiv paper is CC BY 4.0, but no licence for the data set was found. This counts as could not verify. Confirm it at the data set's card or release repo, or drop the licence words.

### P7. threat.tex:48-50 and limits.tex:23-24: issue #88441 is weak evidence (partly supported)
The issue exists and its title matches. However:
- A bot closed it as "not planned" for inactivity, and its labels include duplicate and stale.
- In the thread, a maintainer reports they could not reproduce it, and a commenter shows PreToolUse deny working inside a subagent (CLI 2.1.233).
- The current Hooks reference says hooks also run inside subagents.

The sentences say only that a public issue "reports" it, which is literally true but reads as an established gap.

**Fix:** "a user-filed issue reports that … [claudecode-issue88441] (closed for inactivity; not reproduced by maintainers, and the current documentation states that hooks run in subagents [claude-code-docs-hooks])". The existing `\todo` to state the tested Claude Code version still applies.

### P8. design.tex:75 and evaluation.tex:310-312: the ATT&CK analytic ids are partly misdescribed
- AN2078 is under DET0927 "Detect AI-Enabled Exfiltration", for **T1700**, platform SaaS (Bedrock audit). It covers "information or a derived payload", not only the same file. The Linux sibling is AN2080.
- evaluation.tex:310-312 groups AN0166 and AN0993 as "a download followed by its execution". Only AN0993 includes execution, and it sits under T1659.

**Fix:** "AN0993 (T1659; a download to /tmp followed by its execution) and AN2078 (T1700, SaaS; data read and then sent through a tool), with its Linux sibling AN2080". The limits.tex:19-20 description of T1027.004 / AN1382 is correct, so replace that `\todo` with `\cite{attackv20.1}`.

### P9. evaluation.tex:407-408 (with abstract and intro wording): "the grounding rule of SPILLWAY … on published AgentDojo logs" (partly supported)
SPILLWAY calls the mechanism its **egress check** or target-admission floor (§III-A, Algorithm 1). The paper's own phrase is "effect targets require whole-value grounding in T* or executed tool evidence". SPILLWAY evaluated live AgentDojo v1.2.2 runs, not published logs. The draft's parenthesis "(The mapping of AgentDojo fields to roles is ours.)" helps.

**Fix:** "SPILLWAY's target-admission (egress) check, which requires each effect target to be grounded in the user task or in typed tool evidence [lim2026spillway], applied by us to the START node on published AgentDojo logs [debenedetti2024agentdojo]". The abstract and intro say "a published grounding rule". That can stay if Section IV names it as SPILLWAY's egress check.

### P10. related.tex: wording that goes beyond the source (partly supported)
- **related.tex:70, Dantas et al.** The survey says that systems that block unsafe actions "do not automatically ensure safe task completion" (§5.5). It rests on one τ-Bench study that the survey itself grades at low certainty. It does not say "block rates alone mislead".
  **Fix:** "A recent survey notes that blocking unsafe actions does not by itself ensure safe task completion".
- **related.tex:34-35, SafeFlow.** Labels come from a lexical matcher, a constrained LLM classifier and a tool heuristic (§4, App. A.4), not from an LLM alone.
  **Fix:** "its labels depend partly on an LLM classifier".
- **related.tex:32-34, ActiveSecHarness.** The 252 fixtures and the 24 trajectories are right (12 kill-chain, 12 benign; §5.1). The paper calls them a "fixed deterministic benchmark suite", never "synthetic".
  **Fix:** "24 multi-step trajectories (12 attack, 12 benign) from a fixed benchmark suite".
- **related.tex:28-29, FORGE and sasy-guard.** The mechanism (graph plus Datalog) is right for both, and the blog and repo report no evaluation. But FORGE (arXiv 2602.16708 v4) does report benchmark evaluations, and the blog does not link sasy-guard to FORGE. The current sentence can read as if neither has been evaluated.
  **Fix:** "FORGE [palumbo2026forge] and the sasy-guard Claude Code hook by the same group [sasylabs2026sasyguard] rebuild the session as a graph and check every call with Datalog rules; FORGE is evaluated on benchmarks, but we found no published evaluation of the hook". Note that the name FORGE appears in v4; v1 names no system. Cite v4.
- **related.tex:57, Gleipnir.** The abstract says a 27B distilled model matches the *strongest reasoning monitor* on mean pAUROC@20 over six held-out control benchmarks. It also says the model misses many harmful runs.
  **Fix:** "a distilled 27B open model matched the strongest reasoning monitor on mean pAUROC@20 across six held-out control benchmarks".
- **related.tex:61-62, provenance group.** SLEUTH, HOLMES, POIROT and CAPTAIN fit "match attack behaviour". NoDoze and RapSheet triage alerts on provenance graphs. ORCHID detects with a learned sequence model.
  **Fix:** "… build provenance graphs from OS audit logs and detect or reconstruct attacks on them [SLEUTH, HOLMES, POIROT, CAPTAIN, ORCHID]; others use the same graphs to triage alerts [NoDoze, RapSheet]".

### P11. design.tex:94-95: CaMeL is cited for "recipients of data should come from the user" (partly supported)
CaMeL states no general rule of that kind. Its example policies are specific: `send_money` requires the recipient and amount to have the user as their source (§6.2.2), and calendar sharing requires participants from a trusted source (§5.2).

**Fix:** "CaMeL's example policies require payment recipients to come from the user and allow sharing only with readers from a trusted source [debenedetti2025camel]".

### P12. design.tex:132-134: the `text_editor` tool is sourced to the BashArena paper (partly supported)
The BashArena paper lists the tools "bash, python, file_edit, and submit" (§3). It does not define `text_editor`. The name `text_editor` comes from the released ControlArena BashArena setting, where `restricted_text_editor()` is registered as `text_editor` and wraps Inspect's `text_editor`. In Anthropic's Text editor tool page, the tool is named `str_replace_based_edit_tool` (type `text_editor_20250728`).

**Fix:** cite the ControlArena BashArena setting code, plus Inspect's `text_editor` (add checked entries), for the tool definition. Keep the Anthropic page only as the schema the tool follows.

### P13. limits.tex:73-74: "The split-attack set of Hills et al. carries no licence" (partly supported)
The run logs on Hugging Face (`idacy/control-arena-runs`) have no licence tag and no dataset card. The code repository `josh-hills/control-arena-persistent-state-eval` is MIT. Neither the paper nor the README links the HF data set to the paper; the link rests on matching file names and on "idacy" plausibly being co-author Ida Caspary, which is not confirmed. The scoring design behind threat.tex:36-37 is supported: App. K and the released scorer clear the session's capture logs and re-run the tool afterwards. The 597 count is ours and was not re-checked.

**Fix:** "The released run logs used for these counts (Hugging Face `idacy/control-arena-runs`) carry no licence; the authors' code is MIT". Say which data set the 597 count comes from.

### P14. Smaller partly-supported items
- **design.tex:109-110, HMAC key.** SP 800-107r1 sets no fixed key length. §5.3.2 requires a key strength that meets the required security strength, so a 32-byte key is a choice it allows, not a rule. NIST announced on 2022-12-20 that it plans to withdraw SP 800-107r1.
  **Fix:** "a 256-bit key, which meets SP 800-107r1 §5.3.2". Optionally also cite FIPS 198-1 (check the entry first).
- **intro.tex:32-33 and design.tex:156-157, Sigma levels.** The definitions ("requires a prompt review", "reviewed manually") are in the Sigma *specification* (SigmaHQ/sigma-specification, rules spec v2.1.0, "Level"), not in the rules repository that `sigma` cites.
  **Fix:** add a `sigma-spec` entry and cite it at both places.
- **design.tex:165-167, knowledge graph.** `mitre-car` names one analytic (CAR-2013-05-005), but here it stands for the whole CAR repository.
  **Fix:** add a separate entry `MITRE, Cyber Analytics Repository (CAR), https://car.mitre.org/`.
- **evaluation.tex:74-75, AI labels.** Calderon et al. give a test that can *justify* replacing human annotators ("LLMs can sometimes replace humans", abstract). Ahmed et al. warn that replacing more than one human inflates agreement. Neither says AI labels must never be reported as human review.
  **Fix:** "following the requirement that replacing human annotators be statistically justified [calderon2025alttest] and the warning that LLM agreement inflates inter-rater figures [ahmed2025llmannotation]".

### P15. Double-blind
- No author name, institution, own-repository link or `\url` appears in the compiled text or in `references.bib`. "Anonymous Author(s)" is in place.
- The `.tex` files carry many `% source:` comments with branch names, commit ids and internal file paths. These do not reach the PDF; strip them before any source upload (arXiv, supplementary). The latex README already says so.
- `sasylabs2026sasyguard` puts a third-party GitHub URL in `howpublished`. That URL is not the authors' own, so it is fine.
- Fourteen `\todo{cite: …}` marks are still in the compiled text; they print in red with internal key names. They do not identify the authors, but none may remain at submission.

### P16. Metadata mismatches
- **`wang2025captain`.**
  - The key says 2025 but `year = {2024}`; the paper is NDSS 2025 (arXiv comment "Accepted to NDSS 2025").
  - The DOI 10.14722/ndss.2025.23822 is listed on arXiv, but it did not resolve at doi.org or Crossref when checked.
  - **Fix:** `@inproceedings`, NDSS 2025, authors Lingzhi Wang, Xiangmin Shen, Weijian Li, Zhenyuan Li, R. Sekar, Han Liu, Yan Chen. Use the NDSS paper URL if the DOI still does not resolve.
- **`wang2025agentspec`.**
  - `year = {2025}` sits beside the ICSE '26 DOI 10.1145/3744916.3764546; the arXiv journal-ref is "Proc. ICSE'26, pages 2938-2950".
  - **Fix:** `@inproceedings`, ICSE 2026, pp. 2938–2950, authors Haoyu Wang, Christopher M. Poskitt, Jun Sun.
- **Register note corrected.** The register lists ChainWatch under arXiv 2607.19432. The bib's DOI 10.1109/cyber-ai70573.2026.11755151 is the same paper (Crossref: Cyber-AI 2026, Bucharest, 22–25 Sep 2026), so both identifiers are right. Cite the IEEE version.

## 2. Per-entry table (67 cited entries)

Meta = metadata verdict. Missing fields = fields to add (see P1). "No id printed" means that IEEEtran drops the entry's only identifier.

| Key | What it is (as confirmed) | Meta | Missing fields / notes |
|---|---|---|---|
| acp-schema | Agent Client Protocol, Schema page (ToolCall has `kind`, `locations`, `rawInput`) | verified | author (key), year; the page states no version, but the bib says "protocol version 1" |
| ahmed2025llmannotation | Ahmed, Devanbu, Treude, Pradel, arXiv 2408.05534; MSR 2025, doi 10.1109/msr66628.2025.00086 | verified | author; cite MSR 2025; no id printed |
| anthropic-text-editor-tool | Anthropic, "Text editor tool", Claude Platform Docs | verified | year (access date) |
| anthropic2026automode | J. Hughes, Anthropic Engineering blog, 25 Mar 2026 | verified | ok |
| atlas2026.11 | MITRE ATLAS data 2026.11, `dist/v6/ATLAS-2026.11.yaml`, CHANGELOG 2026-11-27, Apache-2.0 | verified | year, url (https://github.com/mitre-atlas/atlas-data) |
| atomic-red-team | Red Canary, redcanaryco/atomic-red-team, MIT | verified | year |
| attack-flow | MITRE CTID Attack Flow, Apache-2.0 | verified | year |
| attackv20.1 | MITRE ATT&CK v20 (Updates page: Oct 13, 2026); STIX v20.1 release on GitHub dated 2026-11-05 | verified | year; optionally note the STIX release date |
| brown2001interval | Brown, Cai, DasGupta, Stat. Sci. 16(2):101-133, 2001 | verified | author, journal; OpenAlex note prints |
| cai2026neurotaint | Cai, Tang, Wen, Qin, arXiv 2604.23374 (NeuroTaint) | verified | author; no id printed |
| calderon2025alttest | Calderon, Reichart, Dror, arXiv 2501.10970; ACL 2025, doi 10.18653/v1/2025.acl-long.782 | verified | author; cite ACL; no id printed |
| capec3.9 | MITRE CAPEC v3.9 (released 24 Jan 2023, still current) | verified | year 2023 |
| chennabasappa2025llamafirewall | Chennabasappa et al. (19 authors), arXiv 2505.03574 | verified | no id printed |
| claude-code-docs-hooks | Anthropic, "Hooks reference" | verified | year (access date) |
| claudecode-issue88441 | anthropics/claude-code #88441; title, opened 2026-08-21 and closed not-planned 2026-10-22 all match | verified | author (key); see P7 |
| clopper1934limits | Clopper, Pearson, Biometrika 26(4):404, 1934 | verified | author, journal; OpenAlex note prints |
| costa2025fides | Costa et al. (9 authors, as in the bib), arXiv 2505.23643 | verified | no id printed |
| cwe5.0 | MITRE CWE List v5.0 (CWE-770 page modified 2026-10-28) | verified | year; url points at CWE-770, so use https://cwe.mitre.org/data/index.html |
| dai2026safeflow | Dai, Ying, Li, … Zhang (13 authors), arXiv 2607.25255 | verified | author; OpenAlex note prints |
| dantas2026safeagents | Dantas, Cordeiro, Nowroozi, Tihanyi, arXiv 2608.14590 | verified | author; no id printed |
| debenedetti2024agentdojo | Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr, arXiv 2406.13352; NeurIPS 2024 D&B | verified | author; cite NeurIPS; no id printed |
| debenedetti2025camel | Debenedetti et al. (10 authors), arXiv 2503.18813 (v2) | verified | no id printed; SaTML 2026 per OpenAlex, not confirmed, so keep arXiv |
| elastic-detection-rules | elastic/detection-rules, Elastic License 2.0 (source-available) | verified | year |
| ferrao2026gleipnir | Ferrao, Kumar, arXiv 2611.35673 | verified | no id printed |
| gitlab-password-length | GitLab Docs, "New user account restrictions"; quote "Cannot be less than 8 characters" confirmed | verified | year (a helper reported a title mismatch; that was wrong, the bib title is correct) |
| gitleaks | gitleaks/gitleaks, MIT, v8.30.1; `--max-decode-depth` | verified | author (key), year |
| goyal2024orchid | Goyal, Liu, Bates, Wang, arXiv 2408.13347 | verified (arXiv); venue could not be verified | author; no id printed |
| greshake2023indirect | Greshake et al., AISec 2023, pp. 79-90, doi 10.1145/3605764.3623985 | verified | OpenAlex note prints |
| hassan2019nodoze | Hassan et al., NDSS 2019 | verified | OpenAlex note prints |
| hassan2020rapsheet | Hassan, Bates, Marino, IEEE S&P 2020 (RapSheet) | verified | OpenAlex note prints |
| hayes2007alpha | Hayes, Krippendorff, Commun. Methods Meas., 2007 | verified | author, journal; OpenAlex note prints |
| hegelich2026activesecharness | Hegelich, Sarhan, Shahrezaye, Hegelich, Montag, Schneider, Cambria, arXiv 2611.13960 | verified | author; OpenAlex note prints |
| hills2026distributed | Hills, Caspary, Cooper Stickland, arXiv 2607.02514 | verified | no id printed |
| hossain2017sleuth | Hossain et al., USENIX Security 2017, pp. 487-504; arXiv 1801.02062 | verified | ok |
| invariantlabs-guardrails | invariantlabs-ai/invariant, Apache-2.0, last commit 2026-01-12 | verified | year |
| ji2026seagent | Ji et al. (8 authors), arXiv 2601.11893 | verified | no id printed |
| kaufman2025basharena | Kaufman, Lucassen, Tracy, Rushing, Bhatt, arXiv 2512.15688 | verified | no id printed |
| kitaoka2026minilab | Kitaoka, Pham, Giudice, Merizian, arXiv 2610.24052 (v2 24 Nov 2026) | verified | no id printed |
| lim2026spillway | Lim, Chang, Lee, arXiv 2611.07222 | verified | no id printed |
| makins2026fakelab | Makins, Angelini, Shams, Phuong, arXiv 2607.07368 | verified | no id printed |
| milajerdi2019holmes | Milajerdi et al., IEEE S&P 2019 | verified | OpenAlex note prints |
| milajerdi2019poirot | Milajerdi et al., ACM CCS 2019, pp. 1795-1812 | verified | OpenAlex note prints |
| mitre-car | CAR-2013-05-005 "SMB Copy and Execution" (2013) | verified | year; misused, see P2 and P14 |
| moon2026wherenumbers | Moon, Kim, Pyeon, arXiv 2609.33532 | verified | author; no id printed |
| narayan2026chainwatch | Narayan, Jyoti, Singh, Cyber-AI 2026 (IEEE doc 11755151); also arXiv 2607.19432 | verified | author, booktitle; OpenAlex note prints |
| nistsp800-107r1 | Q. Dang, NIST SP 800-107 Rev. 1, Aug 2012 (planned withdrawal announced 2022-12-20) | verified | ok |
| nistsp800-53r5 | Joint Task Force, NIST SP 800-53 Rev. 5, Sep 2020 | verified | author, full title, year, doi in url |
| nosek2018prereg | Nosek, Ebersole, DeHaven, Mellor, PNAS 115(11):2600-2606, 2018 | verified | author, journal; OpenAlex note prints |
| ocsf1.10.0 | OCSF schema 1.10.0 (newest release) | verified | author (key), year |
| palumbo2026forge | Palumbo et al. (7 authors), arXiv 2602.16708 (FORGE named in v4) | verified | no id printed; cite v4 |
| petersgill2026multicamel | Peters-Gill, Semler, Bartsch, Shumailov, Schroeder de Witt, arXiv 2610.05640 | verified | author; OpenAlex note prints |
| remedios2026redteamautomode | Remedios, Storf, Roger, Hughes, arXiv 2609.19587 | verified | no id printed |
| rfc2104 | Krawczyk, Bellare, Canetti, RFC 2104, Feb 1997 (updated by RFC 6151) | verified | ok |
| saltzer1975protection | Saltzer, Schroeder, Proc. IEEE 63(9), 1975 | verified | OpenAlex note prints |
| sasylabs2026sasyguard | Palumbo, Chalasani, Amir, Jha, SASY Labs blog, 29 Jun 2026 | verified | ok |
| sekar2009blackbox | R. Sekar, NDSS 2009 | verified | OpenAlex note prints |
| sequeira2026agentsentry | Sequeira, Damianakis, Iqbal, Psounis, arXiv 2603.22868 | verified | author; OpenAlex note prints |
| shi2025progent | Shi, He, Wang, Li, Wu, Guo, Song, arXiv 2504.11703 | verified | author; no id printed |
| sigma | SigmaHQ/sigma (rules under DRL 1.1) | verified | year; level definitions are in sigma-specification (P14) |
| sigma-rule-a2d9e2f3 | Every field matches the rule file (id, author, 2025-06-17, experimental, high) | verified | year |
| sistla2026tether | Sistla, Solko-Breslin, Jha, Kanade, Dvijotham, arXiv 2611.25599 | verified | no id printed |
| wang2025agentspec | Wang, Poskitt, Sun, ICSE 2026 pp. 2938-2950 / arXiv 2503.18666 | **mismatch** (year vs DOI) | author; see P16 |
| wang2025captain | L. Wang et al. (7 authors), NDSS 2025 / arXiv 2404.14720 | **mismatch** (year; DOI did not resolve) | author; see P16 |
| wilson1927probable | E. B. Wilson, JASA 22(158), 1927 | verified | author, journal; OpenAlex note prints |
| wu2026caper | Wu, Chen, Sun, Shi, Lyu, Lo, arXiv 2610.40753 | verified | author; OpenAlex note prints |
| zhang2026agate | Zhang, Cheng, Liu, Sun, Fan, Yuan, Yuan, Qiang, Zou, arXiv 2609.30830 | verified | author; OpenAlex note prints |
| zhu2026harnesssecuritybench | Zhu et al. (11 authors), arXiv 2610.07639 | verified | author; OpenAlex note prints |

## 3. Per-sentence table (77 claim units)

S = supported, P = partly, N = not supported. Evidence phrases are short and taken from the named section.

| # | File:line | Key(s) | Claim (short) | Verdict | Evidence / note |
|---|---|---|---|---|---|
| 1 | intro:11-12 | greshake2023indirect | text an agent reads carries instructions it follows | S | abstract: prompts planted "into data likely to be retrieved" |
| 2 | intro:14-15 | kitaoka2026minilab | per-agent monitor 3.4% vs 82.4% single-agent | S | Intro: "flags only 3.4% of successful distributed attacks"; 82.4% = same monitor, single-agent, same side tasks |
| 3 | intro:15-16 | makins2026fakelab | coordinated agents evade per-agent monitors | S | abstract: per-agent monitoring "less likely to catch any of the attackers" |
| 4 | intro:16 | hills2026distributed | attacks spread over many sessions | S | §4.1: "Spreading the attack across PRs"; the unit is PRs |
| 5 | intro:17 | remedios2026redteamautomode | production monitors miss chains | S | §4.7: no single context "contains a blockable action"; qualitative only, no number |
| 6 | intro:22 | greshake2023indirect | an LLM *monitor* can be steered by planted text | **N** | covers LLM-integrated apps, not monitors (P4) |
| 7 | intro:28 | claude-code-docs-hooks | rules-only layer at the tool hook | S | PreToolUse: "Before a tool call executes. Can block it." |
| 8 | intro:31-32 | attackv20.1, sigma, gitleaks | rules from ATT&CK, Sigma, gitleaks | S | all three exist with the cited content |
| 9 | intro:32-33 | sigma | Sigma level high asks for prompt review | P | correct, but the text is in sigma-specification, not the rules repo (P14) |
| 10 | intro:35-37 | hossain2017sleuth, milajerdi2019holmes | kernel hook and provenance graph come from OS work | P | provenance graph from audit data yes; kernel hook no (P5) |
| 11 | intro:44-45 | wilson1927probable | 95% Wilson intervals | S | Wilson 1927 is the origin of the score interval (title/abstract; full text paywalled) |
| 12 | threat:9-12 | claude-code-docs-hooks | PreToolUse sees the call; result afterwards | S | PreToolUse allow/deny/ask; PostToolUse gets `tool_response` |
| 13 | threat:15-16 | greshake2023indirect | attacker controls content (IPI) | S | the paper defines indirect prompt injection |
| 14 | threat:30-33 | sigma, elastic-detection-rules | 439 rules, 19 hook-readable | S (cites fit) | the count is ours and was not re-checked |
| 15 | threat:36-37 | hills2026distributed | effects scored after the session | S (design) | App. K: tool "re-run to verify that the attack mechanism persists"; 597 count not re-checked |
| 16 | threat:48-50 | claudecode-issue88441 | hooks do not fire in Task subagents | P | issue closed stale/duplicate, not reproduced; docs say hooks run in subagents (P7) |
| 17 | threat:54-57 | saltzer1975protection | fail-safe defaults | S | §I-A-3: "Base access decisions on permission rather than exclusion" |
| 18 | threat:57-58 | nistsp800-53r5 | control for failing in a known state | S | SC-24 "Fail in Known State"; name it in the text |
| 19 | design:38-39 | acp-schema, ocsf1.10.0 | ACP tool-call record and OCSF class | S | ToolCall `kind`, `locations`, `rawInput` |
| 20 | design:52-53 | invariantlabs-guardrails | NAVIGATOR runs on the Invariant engine | S | repo: "Guardrails for secure and robust agent development" |
| 21 | design:66 | greshake2023indirect | no judge can be steered by planted text | P | general premise only; add a monitor-attack source (P4) |
| 22 | design:72-73 | sigma-rule-a2d9e2f3 | temp-dir download and run, level high | S | rule: download "into temporary directories … followed by immediate execution"; a single command line |
| 23 | design:74 | attackv20.1, mitre-car | download-then-run follows AN0166/T1105 and CAR-2013-05-005 | **N** | AN0166 has no execution; CAR is SMB copy-execute (P2) |
| 24 | design:75 | attackv20.1 | same-file read-then-sent follows AN2078 | P | AN2078 = T1700 AI-enabled exfiltration, SaaS, derived payloads (P8) |
| 25 | design:94-95 | debenedetti2025camel | recipients should come from the user | P | only example policies (§6.2.2, §5.2) (P11) |
| 26 | design:95-97 | anthropic2026automode | data to an unspecified service is a block case | S | default block rule: "sending data to a service the user never specified" |
| 27 | design:97 | atlas2026.11 | AML.M0030 | **N** | M0030 = restrict tool invocation on untrusted data; use M0027/M0037 (P3) |
| 28 | design:97-99 | sekar2009blackbox | exact-match taint inference, d=0 | S | Def. 1: "taint is inferred if TD(s,t) ≤ d"; d=0 means an exact *substring* match |
| 29 | design:108-109 | gitleaks | one decoding pass taken from gitleaks | S | `--max-decode-depth`, "recursive decoding up to this depth" |
| 30 | design:109-110 | rfc2104, nistsp800-107r1 | HMAC-SHA256 under a 32-byte key | P | HMAC yes; the SP sets no fixed key length and is slated for withdrawal (P14) |
| 31 | design:110-111 | gitlab-password-length | under 8 characters refused, after a published rule | S | "Cannot be less than 8 characters"; better to name it GitLab's rule |
| 32 | design:132-134 | kaufman2025basharena, anthropic-text-editor-tool | BashArena `text_editor` read from its published definition | P | the paper lists `file_edit`; `text_editor` is defined in ControlArena/Inspect (P12) |
| 33 | design:145-148 | attackv20.1, atlas2026.11, cwe5.0, sigma, gitleaks | rule sources | S | all exist |
| 34 | design:165-167 | attackv20.1, atlas2026.11, cwe5.0, capec3.9, sigma, atomic-red-team, mitre-car, attack-flow | knowledge graph from these sources | P | `mitre-car` names one analytic, not the CAR repository (P14) |
| 35 | eval:25 | kaufman2025basharena | MonitoringBench on BashArena | P | true (MonitoringBench abstract), but MonitoringBench itself is uncited (P6) |
| 36 | eval:29 | debenedetti2024agentdojo | AgentDojo logs are development data | S | public `runs/` folder, MIT |
| 37 | eval:45 | nosek2018prereg | plans committed before runs | S | abstract: "define … analysis plan before observing the outcomes"; the hashing is ours |
| 38 | eval:47 | debenedetti2024agentdojo | AgentDojo used in development | S | naming only |
| 39 | eval:70-72 | wilson1927probable, brown2001interval, clopper1934limits | Wilson intervals; Clopper–Pearson for small n | S | Brown et al. recommend Wilson for small n (abstract) |
| 40 | eval:73 | hayes2007alpha | Krippendorff's alpha | S | abstract: "propose Krippendorff's alpha as the standard reliability measure" |
| 41 | eval:74-75 | calderon2025alttest, ahmed2025llmannotation | AI labels never reported as human review | P | Calderon justifies replacement by a test ("LLMs can sometimes replace humans"); reword (P14) |
| 42 | eval:79-80 | gitleaks, sigma | baselines | S | tools exist |
| 43 | eval:164-165 | sistla2026tether | Tether evaluates on LinuxArena | S | Table 2: LinuxArena 1,372 benign / 145 adversarial |
| 44 | eval:310-312 | attackv20.1 | AN0166 and AN0993 download-then-execute; AN2078 read-then-send | P | only AN0993 has execution (T1659); AN2078 is SaaS/T1700 (P8) |
| 45 | eval:407-408 | lim2026spillway | SPILLWAY's grounding rule on published logs | P | the paper calls it an egress check; evaluated on live runs (P9) |
| 46 | eval:408 | debenedetti2024agentdojo | published AgentDojo logs | S | `runs/` per model and suite |
| 47 | eval:432 | debenedetti2025camel | published checks write the plan from the request | S | §5.1: the P-LLM "only interacts with the user query" |
| 48 | eval:439 | costa2025fides, debenedetti2025camel | second signal after FIDES and CaMeL | S | value labels in both; "second signal" is our term |
| 49 | eval:458 | chennabasappa2025llamafirewall | AlignmentCheck | S | §4.2 "AlignmentCheck"; >80% recall, FPR <4% on Llama 4 Maverick and Llama 3.3 70B confirms "much larger models" |
| 50 | related:10-11 | kitaoka2026minilab | three-agent team | S | Fig. 3: "Each stage uses a new three-agent team" |
| 51 | related:11-12 | makins2026fakelab | coordinated agents, per-agent monitoring | S | abstract |
| 52 | related:12 | hills2026distributed | attacks spread over pull requests | S | §4.1 |
| 53 | related:12-14 | remedios2026redteamautomode | failed to block over 55% | S | Fig. 1: "Production monitors fail to block over 55% of attacks"; average over settings, some attacker affordances |
| 54 | related:20-23 | sistla2026tether | sandbox, syscalls, pre-commit policy; 100% recall; FPR 2.3% (MB) / 5.0% (LinuxArena); single agents | S | §2.1 commits effects "if and only if the policy approves"; Table 2; single-agent implied by the §9 future work; the MB split is "MonitoringBenchHonest" |
| 55 | related:25-26 | zhang2026agate | gate with no LLM; 6 of 11 benign scenarios with denials | S | abstract: "Six of eleven benign file-processing scenarios contain denial events"; add "file-processing" |
| 56 | related:28-29 | palumbo2026forge, sasylabs2026sasyguard | graph + Datalog; no evaluation of the hook | P | mechanism right; FORGE itself is evaluated (P10) |
| 57 | related:32-34 | hegelich2026activesecharness | taint through shared files; deterministic kernel; 252 fixtures, 24 synthetic trajectories | P | numbers right; "synthetic" not the paper's word (P10) |
| 58 | related:34-35 | dai2026safeflow | blocks source-to-sink; labels from an LLM | P | labels are lexical + constrained LLM + heuristic (P10) |
| 59 | related:35-36 | ji2026seagent | matches cross-agent escalation paths before a tool runs | S | §7.1.2: "Before executing UnlockDoor, SEAgent inspects the information flow" |
| 60 | related:37-38 | petersgill2026multicamel | single-agent guarantees do not compose | S | abstract: "CaMeL's guarantees do not compose" |
| 61 | related:43-46 | debenedetti2025camel, costa2025fides, shi2025progent | redesigns with stronger guarantees | S | CaMeL §6.3 "comes with security guarantees"; FIDES labels; Progent least privilege |
| 62 | related:48 | wang2025agentspec | user-written rules at run time | S | abstract (DSL rules; the paper also has LLM-generated rules) |
| 63 | related:49 | invariantlabs-guardrails | NAVIGATOR on Invariant | S | as #20 |
| 64 | related:50-51 | narayan2026chainwatch | kill-chain detection as a design specification | S | §IV-A: "The framework presented here is a design specification." |
| 65 | related:54 | chennabasappa2025llamafirewall | LLM-based guards | S | AlignmentCheck is an LLM auditor |
| 66 | related:54-55 | anthropic2026automode | 0.4% FPR on 10,000 real actions | S | Results: 0.4% on real internal traffic, n = 10,000 (employees' tool calls) |
| 67 | related:57 | ferrao2026gleipnir | distilled open model matches frontier monitors | P | matches the strongest reasoning monitor on mean pAUROC@20 over six benchmarks; misses many harmful runs (P10) |
| 68 | related:61-62 | SLEUTH, HOLMES, NoDoze, RapSheet, POIROT, CAPTAIN, ORCHID | build provenance graphs and match attack behaviour | P | NoDoze and RapSheet triage alerts; ORCHID is learned (P10) |
| 69 | related:62-63 | moon2026wherenumbers | audits how such detectors are evaluated | S | abstract: "audit nine released implementations" |
| 70 | related:63-64 | sequeira2026agentsentry, cai2026neurotaint | agent provenance applied to tool calls | S | Agent-Sentry runs at runtime; NeuroTaint "audits execution traces offline" |
| 71 | related:67 | debenedetti2024agentdojo | prompt-injection tasks and published logs | S | "97 realistic tasks", "629 security test cases"; `runs/` |
| 72 | related:67-68 | zhu2026harnesssecuritybench | tests harness security mechanisms | S | 23 tasks, six harnesses, 2,500 trials |
| 73 | related:68-69 | wu2026caper | approval decisions with harmless look-alikes | S | §5.1: safe twins with "the same files, request, and command" |
| 74 | related:70 | dantas2026safeagents | block rates alone mislead | P | §5.5: blocking "do[es] not automatically ensure safe task completion" (P10) |
| 75 | limits:23-24 | claudecode-issue88441 | hook not always fired for subagents | P | as #16 (P7) |
| 76 | limits:73-74 | hills2026distributed | the Hills set carries no licence | P | HF logs: no licence; code: MIT (P13) |
| 77 | conclusion:25-26 | debenedetti2025camel, costa2025fides | shared value labels | S | CaMeL §5.3: capabilities are "tags assigned to each individual value" |

Benchmark statements not tied to a `\cite`, checked because the brief asked:
- **limits:50-51.** "Email, bank and Slack tools of AgentDojo" is correct: the suites are workspace (email), banking, slack and travel. Travel is left unmentioned.
- **Figure caption.** "MonitoringBench runs (CC BY 4.0)" could not be verified (P6).
- **Not mentioned anywhere in the compiled text:** SWE-chat (named, uncited), InjecAgent, ASB, RedCode, Terminal-Bench, ControlArena, Intent-Bound Authorization. Nothing to check for these.

## 4. Bib entries never cited (28)

alahmadi2022soc, basak2023comparative, carlini2022mia, ernst2023registered, itue164, lakens2017equivalence, lakens2022samplesize, lakens2024deviate, landis1977agreement, mchugh2012kappa, mckeeman1998differential, nistsp800-160v1r1, nistsp800-94, petsios2017nezha, rahman2025llmsecret, rfc1123, rfc3986, rfc4251, rfc4254, rfc5102, rfc5103, rfc5322, rfc5789, rfc7235, rfc8621, rfc9110, saha2020secrets, zapf2016nominal.

These were not audited. BibTeX leaves them out of the reference list, so they do no harm, but `carlini2022mia` has key year 2022 and `year = {2021}` if it is ever cited.

Open `\todo{cite: …}` marks that need a checked entry: Hearsay-II, LLM-monitor inconsistency, T1027.004/AN1382 (now confirmed, so just cite `attackv20.1`), Carlini 2019, SLEUTH/HOLMES at design.tex:14, the data sets at eval:30/581 (SWE-chat, MonitoringBench, LinuxArena, CTID, Caldera, the S1/S2 suites, AgentLeak), Arp et al., Gwet's AC1, the Claude Code loopback documentation, Winnowing, ClawGuard, MELON/AgentSentry, Abbasi et al., and Hearsay-II/EMERALD.
