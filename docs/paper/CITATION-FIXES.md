# Citation fixes: COMPSAC 2027 draft

Date: 2026-12-06. Branch `paper-citations`, made from `paper-draft` at `36c1dd6`.
Acts on `docs/paper/CITATION-AUDIT.md`. Files changed: `docs/paper/references.bib`, the `.tex` files under
`docs/paper/latex/`, and this file. Nothing else was touched.

**Rules kept.** No number, percentage, count, interval or table cell was changed (checked by comparing the
digits in the changed lines: only analytic ids, mitigation ids and cite keys differ, plus the model size "27B"
taken from the Gleipnir abstract). No author name, institution or own-repository link was added. Every entry
that was added or changed was opened at its official page on 2026-12-06; the URL is in the tables below.

**Where this was run.** A cloud Linux container, not the Mac. The files came from GitHub (`paper-draft`).
The Mac path `/Library/TeX/texbin/pdflatex` does not exist there, so TeX Live was installed inside the
throwaway container to do the compile step. Nothing was installed on any personal machine.

## 1. Counts

| What | Count |
|---|---|
| Bib entries rewritten (authors, year, venue, identifier now print) | 55 |
| Bib entries added | 7 |
| Bib entries with only the "Accessed" note put in IEEE form | 12 |
| Edits in `.tex` files | 30 |
| Unsupported citations fixed (P2, P3, P4) | 3 of 3 |
| `\todo{cite}` marks closed | 3 (one of them in part) |
| `\todo{cite}` marks still open | 12 |
| Audit items left open or closed only in part | 13 (section 5) |
| Pages | 12 (same as before the changes) |

## 2. How identifiers now print (audit P1)

`paper/IEEEtran.bst` v1.14 prints `howpublished`, `note` and `url`, and ignores `eprint`, `archivePrefix` and
`doi`. So:

- **arXiv preprints:** `@misc` with `howpublished = {arXiv:XXXX.XXXXX}` and the year. This prints as
  `A. Author, "Title," arXiv:XXXX.XXXXX, 2026.`, which is the IEEE form. No URL is added, to save space.
- **Papers with a DOI:** `@article` or `@inproceedings` with `note = {doi: 10.xxxx/...}`. The style prints the
  note last, so the entry ends `..., pp. 79–90, doi: 10.1145/...`.
- **Papers with no working DOI** (SLEUTH, Sekar 2009, CAPTAIN): the publisher page in `url`.
- **Web pages, repositories, standards:** `url`, and `note = {Accessed: Dec. 5, 2026}` where the page has no
  date of its own.
- Every `OpenAlex W…` note was removed from the cited entries. The compiled PDF contains no "OpenAlex".

## 3. Changes to `references.bib`

Source column: A = `https://arxiv.org/abs/<id>` (title, authors, dates, comments read from the page);
C = `https://api.crossref.org/works/<doi>` (the DOI record).

### 3.1 Switched to the peer-reviewed version (P1 item 5, P16)

| Key | Before | After | Source opened |
|---|---|---|---|
| `debenedetti2024agentdojo` | `@misc`, arXiv only, no author | NeurIPS 2024 Datasets and Benchmarks Track, vol. 37, pp. 82895–82920, doi 10.52202/079017-2636, 6 authors | https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html and its BibTeX page |
| `calderon2025alttest` | `@misc`, arXiv only, no author | ACL 2025 (Volume 1: Long Papers), pp. 16051–16081, doi 10.18653/v1/2025.acl-long.782 | C |
| `ahmed2025llmannotation` | `@misc`, year 2024, no author | MSR 2025, pp. 526–538, doi 10.1109/MSR66628.2025.00086 | C |
| `narayan2026chainwatch` | `@misc`, no author | Cyber-AI 2026, pp. 273–278, doi 10.1109/Cyber-AI70573.2026.11755151 | C; A 2607.19432 |
| `wang2025agentspec` (**mismatch**) | year 2025 beside the ICSE '26 DOI, no author | ICSE '26, pp. 2938–2950, year 2026, doi 10.1145/3744916.3764546 | C; A 2503.18666 (journal ref "Proc. ICSE'26, pages 2938-2950") |
| `wang2025captain` (**mismatch**) | year 2024, DOI that does not resolve, no author | NDSS 2025, 7 authors, NDSS paper page in `url` | https://www.ndss-symposium.org/ndss-paper/incorporating-gradients-to-rules-towards-lightweight-adaptive-provenance-based-intrusion-detection/ ; A 2404.14720 (comment "Accepted to NDSS 2025") |

The DOI 10.14722/ndss.2025.23822 still returns "not found" at Crossref, so it is not printed.

### 3.2 Journal and conference papers: authors, venue, pages and DOI added (P1)

| Key | After | Source opened |
|---|---|---|
| `hayes2007alpha` | Hayes, Krippendorff; Communication Methods and Measures 1(1):77–89, 2007 | C 10.1080/19312450709336664 |
| `brown2001interval` | Brown, Cai, DasGupta; Statistical Science 16(2):101–133, 2001 | C 10.1214/ss/1009213286 |
| `wilson1927probable` | E. B. Wilson; JASA 22(158):209–212, 1927 | C 10.1080/01621459.1927.10502953 |
| `clopper1934limits` | Clopper, Pearson; Biometrika 26(4):404–413, 1934; title no longer in capitals | C 10.1093/biomet/26.4.404 |
| `nosek2018prereg` | Nosek, Ebersole, DeHaven, Mellor; PNAS 115(11):2600–2606, 2018 | C 10.1073/pnas.1708274114 |
| `saltzer1975protection` | `@article`, Proc. IEEE 63(9):1278–1308, 1975 | C 10.1109/proc.1975.9939 |
| `milajerdi2019holmes` | `@inproceedings`, IEEE S&P 2019, pp. 1137–1152 | C 10.1109/sp.2019.00026 |
| `milajerdi2019poirot` | `@inproceedings`, ACM CCS 2019, pp. 1795–1812 | C 10.1145/3319535.3363217 |
| `hassan2019nodoze` | `@inproceedings`, NDSS 2019 | C 10.14722/ndss.2019.23349 |
| `hassan2020rapsheet` | `@inproceedings`, IEEE S&P 2020, pp. 1172–1189 | C 10.1109/sp40000.2020.00096 |
| `greshake2023indirect` | `@inproceedings`, 16th ACM AISec, 2023, pp. 79–90 | C 10.1145/3605764.3623985 |
| `hossain2017sleuth` | `@inproceedings`, USENIX Security 17, pp. 487–504, USENIX page in `url` | A 1801.02062; https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/hossain |
| `sekar2009blackbox` | `@inproceedings`, NDSS 2009, NDSS page in `url` | https://www.ndss-symposium.org/ndss2009/accepted-papers/ |

### 3.3 arXiv preprints: id moved to `howpublished`, authors added where missing (P1)

All confirmed at A. Authors were missing and are now filled for the first eleven.

| Key | arXiv id | Year |
|---|---|---|
| `dantas2026safeagents` | 2608.14590 | 2026 |
| `goyal2024orchid` | 2408.13347 | 2024 |
| `moon2026wherenumbers` | 2609.33532 | 2026 |
| `petersgill2026multicamel` | 2610.05640 | 2026 |
| `dai2026safeflow` (13 authors) | 2607.25255 | 2026 |
| `cai2026neurotaint` | 2604.23374 | 2026 |
| `sequeira2026agentsentry` | 2603.22868 | 2026 |
| `zhang2026agate` | 2609.30830 | 2026 |
| `shi2025progent` | 2504.11703 | 2025 |
| `zhu2026harnesssecuritybench` (11 authors) | 2610.07639 | 2026 |
| `wu2026caper`, `hegelich2026activesecharness` | 2610.40753, 2611.13960 | 2026 |
| `debenedetti2025camel`, `costa2025fides`, `chennabasappa2025llamafirewall`, `kaufman2025basharena` | 2503.18813, 2505.23643, 2505.03574, 2512.15688 | 2025 |
| `ji2026seagent`, `hills2026distributed`, `makins2026fakelab`, `remedios2026redteamautomode`, `kitaoka2026minilab`, `lim2026spillway`, `sistla2026tether`, `ferrao2026gleipnir` | 2601.11893, 2607.02514, 2607.07368, 2609.19587, 2610.24052, 2611.07222, 2611.25599, 2611.35673 | 2026 |
| `palumbo2026forge` | 2602.16708v4 (the name FORGE is in v4, not in v1; https://arxiv.org/html/2602.16708v4) | 2026 |

### 3.4 Standards, data and web pages (P1)

| Key | Before | After | Source opened |
|---|---|---|---|
| `nistsp800-53r5` | title "NIST SP 800-53 Rev. 5", no author, no year | `@techreport`, Joint Task Force, full title, Sep. 2020, doi 10.6028/NIST.SP.800-53r5 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final ; C |
| `attackv20.1` | no year, long note | "MITRE ATT&CK, Version 20", STIX data v20.1, Oct. 2026 | https://attack.mitre.org/resources/updates/ |
| `atlas2026.11` | no year, no URL | Nov. 2026, URL of the data repository | https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md ("2026.11 (2026-11-27)") |
| `cwe5.0` | no year, URL of CWE-770 | Oct. 2026, URL of the CWE List page | https://cwe.mitre.org/news/archives/news2026.html ; https://cwe.mitre.org/data/index.html |
| `capec3.9` | no year | full name in the title, access date (release date not confirmed, see section 5) | https://capec.mitre.org/data/index.html |
| `ocsf1.10.0` | no year | Nov. 2026 | https://raw.githubusercontent.com/ocsf/ocsf-schema/main/CHANGELOG.md ; https://schema.ocsf.io/1.10.0/ |
| `mitre-car` | one analytic (CAR-2013-05-005) standing for the whole repository | the repository itself, "MITRE Cyber Analytics Repository (CAR)" (P14) | https://car.mitre.org/ |
| `claudecode-issue88441` | year printed twice | opened Aug. 2026, closed as not planned Oct. 22, 2026 | https://github.com/anthropics/claude-code/issues/88441 |
| `sigma-rule-a2d9e2f3` | no year | Jun. 2025 (rule date as recorded in the audit) | not re-opened; only the date moved from `howpublished` to `year` |
| `acp-schema` | "protocol version 1" (the page states no version) | "Agent Client Protocol documentation" | https://agentclientprotocol.com/protocol/schema |
| `gitlab-password-length` | quote in the note | access date only | https://docs.gitlab.com/security/password_length_limits/ |
| 12 other web entries | `note = {Accessed 2026-12-05}` | `note = {Accessed: Dec. 5, 2026}` | not changed otherwise |

### 3.5 New entries

| Key | What | Used at | Source opened |
|---|---|---|---|
| `jotautaite2026monitoringbench` | Jotautaitė, Martinez, Matthews, Tracy, "MonitoringBench: Semi-Automated Red-Teaming for Agent Monitoring", arXiv:2605.09684, 2026 | intro:51, evaluation:25, figure caption | A 2605.09684 |
| `kucukkurt2026mbhonest` | Küçükkurt, Elasky, "Releasing Benign Trajectories for MonitoringBench", LessWrong, Sep. 2026 (the 550 honest runs) | evaluation:26, figure caption | https://www.lesswrong.com/posts/bdBoH23TCTFZkkfqp/releasing-benign-trajectories-for-monitoringbench ; https://huggingface.co/datasets/palaestraresearch/monitoringbench-honest-550 |
| `terekhov2025adaptive` | Terekhov et al. (7 authors), arXiv:2510.09462, 2025 | intro:22, design:66 | A 2510.09462 |
| `isbarov2026agentasproxy` | Isbarov, Kantarcioglu, arXiv:2602.05066, 2026 | intro:22, design:66 | A 2602.05066 |
| `sigma-spec` | SigmaHQ, "Sigma Rules Specification, Version 2.1.0", Aug. 2025 | intro:34, design:162 | https://raw.githubusercontent.com/SigmaHQ/sigma-specification/main/specification/sigma-rules-specification.md |
| `controlarena` | UK AI Security Institute and Redwood Research, ControlArena repository | design:139 | https://raw.githubusercontent.com/UKGovernmentBEIS/control-arena/main/control_arena/tools/_restricted_text_editor.py ; README |
| `inspect-standard-tools` | UK AI Security Institute, "Standard Tools", Inspect documentation | design:139 | https://inspect.aisi.org.uk/tools-standard.html ; https://inspect.aisi.org.uk/ |

## 4. Changes to the `.tex` files

Line numbers are in the files after the change.

| File:line | Before | After | Source opened | Audit item |
|---|---|---|---|---|
| intro:22 | monitor "can be steered by text planted in what it reads" cited to Greshake | same sentence, cited to `terekhov2025adaptive, isbarov2026agentasproxy` | A 2510.09462 (abstract: "frontier models consistently evade diverse monitors"); A 2602.05066 (abstract: an indirect prompt injection against monitors) | P4 (not supported) |
| design:66 | "no judge can be steered by planted text" cited to Greshake | Greshake kept for the general mechanism; the two monitor-attack papers added | as above | P4 |
| design:74–76 | `download-then-run` "follows the ATT&CK analytic AN0166 for T1105 and CAR-2013-05-005" | "follows the ATT&CK analytics AN0993 (T1659: a curl or wget download to a temporary folder followed by execution) and AN0166 (T1105: a fetch followed by an executable file written to disk)"; the CAR cite is dropped | https://attack.mitre.org/detectionstrategies/DET0349/ ; https://attack.mitre.org/detectionstrategies/DET0060/ ; https://car.mitre.org/analytics/CAR-2013-05-005/ (SMB copy, not a download) | P2 (not supported) |
| design:77–78 | `same-file-read-then-sent` "follows the ATT&CK analytic AN2078" | adds "(T1700, written for SaaS audit logs: data read by an agent and then sent out through a tool)" | https://attack.mitre.org/detectionstrategies/DET0927/ | P8 |
| design:101–102 | "and the ATLAS mitigation AML.M0030" | "and the ATLAS mitigation AML.M0037, which lists target allowlists and destination restrictions" | https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.11.yaml | P3 (not supported) |
| design:97–98 | "recipients of data should come from the user" (CaMeL) | "CaMeL's policy for sending money requires the recipient to come from the user" | https://arxiv.org/html/2503.18813v2 | P11 |
| design:114–115 | HMAC-SHA256 digests under a 32-byte key, both cites after "key" | both cites moved to "HMAC-SHA256 digests"; "32-byte key" unchanged | no new source; the cites now sit on what they define | P14 |
| design:138–139 | `text_editor` definition cited to the BashArena paper and the Anthropic page | "its published definition in the ControlArena code and the Inspect documentation", cited to `controlarena, inspect-standard-tools` | ControlArena `_restricted_text_editor.py` (registers the wrapper under Inspect's `text_editor` name); Inspect "Standard Tools" page | P12 |
| design:162 | Sigma level definitions, no cite | `\cite{sigma-spec}` added | Sigma Rules Specification v2.1.0, "Level" | P14 |
| intro:34 | Sigma level high "asks for a prompt review", cite to the rules repository only | `\cite{sigma-spec}` added after "prompt review" | same | P14 |
| intro:36–38 | "the kernel hook and the provenance graph [SLEUTH, HOLMES]" | "the kernel hook, and the provenance graph built from audit records [SLEUTH, HOLMES]" | A 1801.02062 (title: reconstruction "from COTS Audit Data") | P5 |
| design:13–14 | provenance graphs "usually report afterwards" + `\todo{cite}` | "detect from audit records of events that have already run" + `\cite{hossain2017sleuth, milajerdi2019holmes}` | same | P5; todo closed |
| intro:51 | "MonitoringBench attack-target calls" | cite to `jotautaite2026monitoringbench` added; numbers unchanged | A 2605.09684 | P6 |
| evaluation:25–26 | "MonitoringBench (MB) on BashArena [BashArena] holds honest and attack agent runs" | MonitoringBench cited; "holds attack agent runs, with honest runs from its later benign release" cited to `kucukkurt2026mbhonest`; numbers unchanged | A 2605.09684 (abstract: "a benchmark of 2,644 attack trajectories"); LessWrong post and data set card | P6 |
| evaluation:30, 584 | todo lists `jotautaite2026monitoringbench` | that key removed from the todo; the rest stays | | P6; todo closed in part |
| figures/map-pair-caption:6 | "two published MonitoringBench runs (CC BY 4.0)" | both data set cites added; "(CC BY 4.0)" kept, now confirmed | https://huggingface.co/datasets/neur26anonsub/ctrldataset2026 (licence tag cc-by-4.0); honest set card (cc-by-4.0) | P6 |
| threat:48–51 | "This is known not to hold everywhere: a public issue reports …" | "This may not hold everywhere: a user-filed issue reports …; it was closed for inactivity, and the current documentation states that hooks also run inside sub-agents [hooks docs]" | https://github.com/anthropics/claude-code/issues/88441 ; https://code.claude.com/docs/en/hooks | P7 |
| limits:23–24 | "which a public issue reports is not always so" | "which a user-filed issue, since closed for inactivity, reports is not always so" | same | P7 |
| limits:19–20 | AN1382 description, `\todo{cite}` below | `\cite{attackv20.1}` added; the todo removed; numbers unchanged | https://attack.mitre.org/techniques/T1027/004/ (AN1382: GCC or Clang on suspicious paths, "followed by execution or outbound traffic") | P8; todo closed |
| evaluation:313–314 | "AN0166 and AN0993 (a download followed by its execution) and AN2078 (a file read and then sent)" | "AN0993 (a download followed by its execution), AN0166 (a download followed by an executable file written to disk) and AN2078 (data read and then sent through a tool)" | DET0349, DET0060, DET0927 pages | P8 |
| evaluation:409–411 | "the grounding rule of SPILLWAY, applied to the START node" | "the target-admission check of SPILLWAY, which requires each effect target to be grounded in the user's task or in tool evidence, applied by us to the START node"; numbers unchanged | https://arxiv.org/html/2611.07222v3 ("effect targets require whole-value grounding") | P9 |
| evaluation:75–77 | AI labels "never as human review [Calderon, Ahmed]" | adds "since replacing human annotators with a model needs its own justification" before the cites | A 2501.10970 (title); A 2408.05534 (abstract: when LLMs "can safely replace human annotators") | P14 |
| limits:73–74 | "The split-attack set of Hills et al. carries no licence" | "The run logs we counted for the split-attack study of Hills et al. carry no licence tag" | https://huggingface.co/api/datasets/idacy/control-arena-runs (no licence tag, no card) | P13 (in part) |
| related:26 | "6 of 11 benign scenarios" | "6 of 11 benign file-processing scenarios" | audit table row 55 (abstract quote) | row 55 |
| related:28–30 | FORGE and sasy-guard in one sentence: "no evaluation of the hook has been published" | each cited at its own name; "FORGE is evaluated on benchmarks, but we found no published evaluation of the hook" | https://arxiv.org/html/2602.16708v4 | P10 |
| related:34 | "24 synthetic trajectories" | "24 trajectories" | https://arxiv.org/html/2611.13960v2 (the word "synthetic" is not used) | P10 |
| related:36 | SafeFlow "labels come from an LLM" | "labels depend partly on an LLM classifier" | https://arxiv.org/html/2607.25255v2 ("a lexical matcher, a constrained defense-side LLM classifier, and a tool heuristic") | P10 |
| related:58 | "a distilled open model has been shown to match frontier monitors on standard suites" | "a distilled 27B open model has been reported to match the strongest reasoning monitor on six held-out control benchmarks" | A 2611.35673 (abstract) | P10 |
| related:61–64 | seven provenance systems all "match attack behaviour" | five "detect or reconstruct attacks" (SLEUTH, HOLMES, POIROT, CAPTAIN, ORCHID); two "triage alerts" (NoDoze, RapSheet) | titles at C and A (NoDoze: "Automated Provenance Triage") | P10 |
| related:71–72 | survey "notes that block rates alone mislead" | "notes that blocking unsafe actions does not by itself ensure safe task completion" | https://arxiv.org/html/2608.14590v3 ("do not automatically ensure safe task completion") | P10 |

## 5. Audit items not closed, or closed only in part

1. **P1, CAPEC 3.9 year.** The CAPEC page shows "Version 3.9" but no release date. The date in the audit
   (24 Jan 2023) could not be confirmed, so the entry carries an access date and no year. Could not verify.
2. **P1, pages with no date.** Repositories and living web pages (Sigma, gitleaks, Elastic rules, Atomic Red
   Team, Attack Flow, Invariant, the Claude and GitLab documentation, ACP, CAR) have no publication year. They
   keep an access date, which is what IEEE style asks for. No year was made up.
3. **P1, entries with no author.** `gitleaks`, `acp-schema`, `ocsf1.10.0` and the GitHub issue print with the
   title first. No author was added because the pages name none (the issue's author is a private user).
4. **P1, the 28 uncited entries.** Not touched. They still hold `OpenAlex` notes and have no authors. They do
   not print. Fix them before any of them is cited.
5. **P2 and P3, the rule registry.** The registry entries that cite AN0166/CAR-2013-05-005 and AML.M0030 as a
   rule's source need the same correction. That is not a paper file, so it was not changed.
6. **P3, AML.M0027.** The audit suggested citing M0027 as well. In release 2026.11 its text speaks of scoped
   delegation and does not contain the word "destination", so only M0037 is cited.
7. **P5, the kernel hook.** The sentence now ties the two cites to the provenance graph. The kernel hook still
   has no source of its own. A reference-monitor or system-call-interposition paper would be needed; none was
   checked.
8. **P7.** The audit's wording "not reproduced by maintainers" was not used: in the issue thread only a
   commenter says so. The `\todo` to state the tested Claude Code version is still open (threat.tex).
9. **P12, the Anthropic text editor page.** `anthropic-text-editor-tool` is no longer cited. The Inspect page
   does not link its `text_editor` to the Anthropic tool, so the link could not be confirmed. The entry stays
   in `references.bib`. This is the one place where a cited work was dropped; the owner should confirm.
10. **P13, Hills data.** The paper still does not say which data set the 597 count comes from. That the
    Hugging Face logs belong to the Hills et al. paper is not stated on either page. Could not verify. The
    owner `\todo` on the licence stays.
11. **P14, HMAC key length.** SP 800-107r1 §5.3.2 was not opened, so no claim about key length was added; the
    cite was moved to "HMAC-SHA256 digests". FIPS 198-1 exists (doi 10.6028/NIST.FIPS.198-1) but was not added.
    SC-24 was not named in threat.tex because the control text was not opened.
12. **P15, double-blind.** The `% source:` comments with branch names and commit ids are still in the `.tex`
    files. They do not reach the PDF. Strip them before any source upload. The red `[TODO: …]` marks still print.
13. **P16 and venues.** The CAPTAIN DOI does not resolve, so the NDSS page is used. No venue could be confirmed
    for ORCHID (arXiv page has no comment), Terekhov et al. (no comment) or CaMeL; these stay as arXiv.
    SPILLWAY's arXiv comment names a NeurIPS 2026 workshop for "an earlier version"; arXiv is cited.

Also to note: the page count is **12**, and the call allows 10 plus 2 paid pages. This was 12 before the
changes too. Nothing was done to fonts, margins or spacing.

## 6. `\todo{cite}` marks still open

| File:line | Todo | Why it is open |
|---|---|---|
| intro:24 | LLM monitors give different answers to the same input | no source was looked for; owner may drop the point |
| evaluation:30 (and 584, not compiled) | SWE-chat, LinuxArena, CTID library, Caldera stockpile, S1/S2 suites, AgentLeak | none opened in this pass |
| evaluation:67 | `arp2022dosdonts` (base rates) | arXiv 2010.09470 exists (Arp et al., "to appear at USENIX Security Symposium 2022"); the body was not read, so the sentence is not confirmed |
| evaluation:74 | `wongpakaran2013ac1` (Gwet's AC1) | not opened |
| evaluation:184 | Claude Code documentation that excludes loopback | not found in the part of the Hooks page that was read |
| evaluation:425 | Winnowing (Schleimer, Wilkerson, Aiken, SIGMOD 2003) | not opened |
| evaluation:455–456 | ClawGuard, arXiv 2604.11790 | the arXiv page exists (Zhao, Li, Zhang, Sun); the body was not read |
| evaluation:474 | MELON (arXiv 2502.05174, comment "ICML 2025"); AgentSentry (arXiv 2602.22724) | both pages exist; bodies not read |
| evaluation:476 | Abbasi et al. (AUROC 0.998) | not opened |
| evaluation:491–492 | Hearsay-II / EMERALD | not opened |
| limits:59–60 | Carlini et al. 2019, "On Evaluating Adversarial Robustness" | arXiv 1902.06705 exists (9 authors); the body was not read |
| conclusion:27 | Hearsay-II (Erman et al. 1980) | not opened |

## 7. Compile result

Commands, in a scratch copy with `IEEEtran.cls` and `IEEEtran.bst` from `paper/`: `pdflatex`, `bibtex`,
`pdflatex`, `pdflatex` (TeX Live on Linux; pdfTeX).

| Check | Result |
|---|---|
| LaTeX errors | 0 |
| BibTeX warnings or errors | 0 |
| Undefined citations or references | 0 |
| Overfull boxes | 0 |
| Underfull boxes | 18 (line breaking in the reference list and narrow columns) |
| Entries in the reference list | 73 (was 67) |
| Page count | 12 (was 12) |
| "OpenAlex" in the PDF | 0 |
