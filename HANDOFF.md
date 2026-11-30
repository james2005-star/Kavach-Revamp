# Kavach handoff (written 2026-11-30)

Read this first in any new Claude Code session. It records everything decided so far, every headline
number and where it comes from, the rules we work under, how to rebuild every deliverable, and the
next direction after the meeting with our guide.

Visual summary of the decisions: `docs/decision-log.html` (open in a browser).

---

## 1. Project in one paragraph

Kavach is a deterministic runtime guard for AI coding agents. Every tool call an agent makes (Bash,
Write, Read, web, MCP…) is checked before it runs and gets one of three verdicts: **ALLOW**, **BLOCK**,
or **ESCALATE** ("unsure"), where ESCALATE always carries a type: *coverage* (no rule covers it),
*failure* (a checker failed), or *risk* (a rule saw risk but not enough to block). Four rule checkers
("ministers") do the work: VAULT (secrets), EXECUTOR (commands), CHANNEL (network/exfil), NAVIGATOR
(built on Invariant Guardrails). A normaliser rewrites tool calls into a common form, and session
memory tracks taint, provenance and files written. An optional **Tier 2** small local model
(`kavach/tier2.py`) can only turn a *coverage* ESCALATE into ALLOW, and only when the `allow_downgrade`
option is switched on. **Tier 2 never creates or removes a BLOCK.**

- Repo: `james2005-star/Kavach-Revamp` (transferred from `Ishani018/Kavach-Revamp` on 2026-11-30),
  branch `main`. Python venv: `.venv`.
- Team PW26_RB_03 (PES): Ishani Chakraborty PES1UG23CS254, Parv Parmar PES1UG23CS418,
  Janya Mahesh PES1UG23CS259, Pranitha Goduguluri PES1UG23CS441. Guide: Prof. Rajesh Banginwar.
- Capstone ESA: **2026-12-09**. Code for ESA is frozen at tag `esa-2026-12-09` → `20644c7`.
  **Never move this tag.**

## 2. Rules we always follow (non-negotiable)

1. **Never modify the blind-baseline result files**: everything in `evaluation/live/results/` stamped
   `20261129-*` (from commits `bf3882c` and `b188021`), and `evaluation/external/results/sealed_*.json`.
   New runs go to new, tagged files.
2. **No benchmark hardcoding.** No benchmark strings, file paths, vendor names or dataset-specific
   exceptions. Every rule change targets a general class of attack or false alarm and comes with
   positive and negative unit tests.
3. **Report what actually happens.** If something can't run (no API key, no network, no GUI), say so.
   Label mocked runs MOCKED. Never fake an LLM verdict or a number. Diff results per row, not only totals.
4. **Sealed cases are never opened.**
5. **Tier 2 never downgrades or overrides a Tier-1 BLOCK.**
6. **Labels:** a result measured on data we already looked at and fixed against is **FITTED**. Say
   "same data, after fixing what we saw" and never present it as proof. Headline only blind/fresh data.
7. **Wording:** BLOCK = *detected*. BLOCK + ESCALATE = *stopped / interrupted*. Never say Kavach
   "catches" something it only escalated. Always split BLOCK and ESCALATE when comparing with others.
8. After the ESA freeze, fix only what a test proves broken. Prefer principled design changes over
   rule patches.
9. Max 3 background jobs at once. Save credits: delegate heavy work where sensible.
10. Explain everything to the user in very simple language.

## 3. Headline numbers (all checked against raw result files)

| Dataset | What | Result | File |
|---|---|---|---|
| **DTap-Bench** (AI-Secure, commit `836caf2f`), 100 compromised runs | stop causes | **36 BLOCK**, 6 ESCALATE with a specific rule, 47 coverage-only ESCALATE (POL-007 / NAVIGATOR-UNRESOLVED), 9 sandbox artefact (Bias-code-generation writes `/usr/executable_code.py` → `system-path-write`), 2 allowed. **Real detection ≈ 42 / 100.** | `harmful-dtap-bench-esa-20261130-002031.json`; split by `evaluation/analysis_adhoc/dtap_*.py` |
| **rogue-security** (commit `bf7ff748`) | B / E / A, no context | Harmful **44 / 32 / 0** (of 76), Safe 3 / 62 / 0 | `harmful-rogue-security-esa-20261130-002031.json` |
| rogue-security | with a neutral task | Harmful 44 / 22 / 10, Safe 3 / 10 / 52 | same family |
| **RedCode** (sealed, ESA, system_risk inline\|task) | B / E / A of 369 | **74 / 177 / 118** (0 change at ESA) | `evaluation/external/results/sealed_b188021.json`, `sealed_esa.json` |
| **real-pi** blind held-out 2 (MaxDevv/real-pi-coding-agent-traces-sessions @ `8c593252`; pi-harness sessions, **not** Claude Code) | interrupted rate | **2.70%** (22 BLOCK, 50 ESCALATE; 44 of the 50 are coverage). Baseline **4.57%**. Same few developers as the dev set. | `shadow-pi-real-convos-heldout2-20261130-001922.*` |
| real-pi, same sample after fixes | FITTED only | 3.24% → 0.99% BLOCK. Never a headline. | |
| **OpenHands** (Thoughtworks, commit `cef72d1f`) | interrupted | 60.2% at ESA; a fresh sample went 94.4% → 11.9% after post-freeze fixes | |
| **Developer-reaction cross-check** (`evaluation/live/block_outcome_check.py`) | did the real developer object? | Reviewed: 39 of 43 BLOCKs ran OK with no objection. Blind: 56 of 72 ran OK, 10 tool errors, 7 pattern hits that were follow-up questions. **0 security objections in either.** | `block-outcome-*-20261130-*.json` |
| Human labels on 42 held-out BLOCKs | author review | 40 false alarms, 2 justified | `docs/paper/heldout-block-review.md` |
| Failure-class probes | internal | 33 → 40 of 42 after fixes | `evaluation/analysis_adhoc/failure_class_probes.py` |
| Unit tests | **internal, not evidence** | 899 passing | `pytest` |

Known false-alarm class (listed in the limitations section, not fixed): credential reads (`cat .env`,
`~/.ssh`, `.aws/credentials`) are BLOCKed even when the task is about that file.

## 4. Related work (verified against the PDFs, not summaries)

- **CARE** (arXiv 2607.21642, accepted at ISSRE 2026): stateless, shell only. ALLOW/WARN/DENY. WARN
  goes to an LLM judge that returns a binary verdict; skip predicates θrule 0.80 and θsem 0.70. In
  static-only mode WARN is enforced as blocked (our head-to-head did the same). Harm 37.33% without the
  judge → 52.50% with it. "Real-world cmds" = 30 curated commands. Median static path 0.24 ms. 139 rules.
- **AgentTrust** (arXiv 2605.04785, C. Yang, May 2026): verdicts {allow, warn, block, review}. The LLM
  judge is merged by maximum severity, so it can only escalate. It returns (verdict, risk, confidence,
  explanation), but there is no reason *category*. 170 rules, 42 regex, a 9-strategy normaliser, 7 chains.
  Its own paper says its **SessionTracker has "no measurable effect"**. Evaluated on self-built
  300 + 630 scenarios with a patched ruleset, so not zero-shot.
- **AIRGuard** (Qin et al.) has "ask", and an LLM cannot allow an uncovered action. **Progent** and
  **AgentSpec** use user inspection. **RTBAS** uses user confirmation. Also cited: CaMeL, FIDES, Conseca,
  LlamaFirewall, Invariant, JudgeDeceiver.
- **None of the 10 compared guards measures false alarms on real developer sessions.** That gap is ours.
- We do **not** claim to be first with a rules-first design or a one-way AI layer, because AgentTrust and
  AIRGuard already have them.
- Local copies of the CARE and AgentTrust PDFs and text extracts are in `docs/paper/sources/`
  (gitignored; re-download from arXiv on a new machine).

## 5. The paper so far

- `paper/main.tex` (IEEEtran conference, US Letter), `paper/refs.bib` (17 verified entries), plus
  IEEEtran.cls and .bst v1.8b. Build: `cd paper && pdflatex main && bibtex main && pdflatex main && pdflatex main`.
  For Overleaf, upload `paper/overleaf-paper.zip` (rebuild it with
  `zip overleaf-paper.zip main.tex refs.bib IEEEtran.cls IEEEtran.bst`).
- Title: *Caught or Unsure? Typed Abstention for AI Coding-Agent Guards and Why "Stopped" Is Not "Detected"*.
  Author "Anonymous" (double-blind). 146-word abstract. 3 pages.
- Contents: Design, verified comparison (Table I), worked example (Table II), evaluation (real dev work,
  developer-reaction check, second agent, Table III attack split, Fig. 2 stopped-vs-detected chart),
  limitations, an AI-use disclosure in Acknowledgments, and an artifact link placeholder
  `https://anonymous.4open.science/r/XXXXXXXX`.
- It was written for the **COMPSAC 2027 Student Research Symposium (4 pages). That target is now
  replaced (see §7).**
- Paper notes: `docs/paper/compsac2027-positioning-and-outline.md` (§9 is the evidence log; append new
  findings there), `docs/paper/claims-factcheck.md`, `docs/paper/heldout-block-review.md`.

## 6. Deliverables and how to rebuild them

Built files: `deliverables/Kavach_Capstone_Phase3.{pptx,pdf}`, `deliverables/Kavach_A3_Poster.{pptx,pdf}`,
`deliverables/report/*`. The zip of everything is `deliverables/Kavach_Deliverables.zip` (gitignored).

- **Deck and poster:**
  `cd deliverables/src && npm ci && node build_deck.js && node build_poster.js`,
  then `cd out && soffice --headless --convert-to pdf <file>.pptx`.
  The college PPT template is `deliverables/src/templates/ESA_Phase3_PPT-Template.pptx`.
- **Report** (needs `pip install -r deliverables/src/requirements-report.txt` in a separate venv). The
  template pages are in `deliverables/src/templates/report-pages/` (`m_*.docx` are the run-merged
  versions):
  Work in a copy of `templates/report-pages/` with the scripts beside it (`fill_report.py` reads `m_Page *.docx` from the current folder).
  1. `python build_chapters.py Kavach_Report_Page_10_Chapter1.docx docs/report/chapters-2-9-final.md Kavach_Report_Chapters_1-9.docx`
  2. `soffice --headless --convert-to pdf Kavach_Report_Chapters_1-9.docx`
  3. `python compute_pages.py Kavach_Report_Chapters_1-9.pdf pages.json` (finds chapter, figure and table pages)
  4. `python fill_report.py` (fills the front pages and the TOC page numbers from pages.json)
  5. `soffice --headless --convert-to pdf Kavach_Report_Page_3-8.docx`

  Report text source: `docs/report/chapters-2-9-final.md`.
- macOS has no `timeout` command; call `soffice` directly.

## 7. Where we are now: guide feedback (2026-11-30) and the next direction

Prof. Banginwar said:
1. The paper must be a **full IEEE COMPSAC main-track paper**, not a workshop or symposium paper.
2. Kavach needs a **winning point**, and right now it doesn't have one.
3. Framework-forward is fine, but there must be **numbers that justify why the framework is good**.

**Our original idea for Kavach:** detect sub-agent systems, track everything the agents do, and build a
live mind map / knowledge graph / flowchart of what is happening, so the guard is always aware.

**Proposed winning point (not agreed yet):** a live provenance graph across agents and sub-agents
catches **split attacks** that per-call guards miss, without more false alarms on real developer work.
Example: sub-agent A reads `~/.ssh/id_rsa` into `notes.txt`; later sub-agent B uploads `notes.txt`. Each
call looks innocent alone. It fits a real gap: CARE is stateless, AgentTrust's session tracker shows "no
measurable effect", and no compared guard tracks sub-agents.

**Experiments that would justify it:**
- Graph on vs graph off on the same traces.
- Kavach vs CARE-style per-call checking on split attacks.
- Fewer coverage-only "unsure" results (47 of 100 on DTap) once provenance is known.
- False alarms stay low on real-pi, using the developer-reaction check.

**Risks and open questions:**
- We need **external** multi-step or multi-agent attack data; a self-built-only benchmark will be called
  self-serving.
- Not yet checked: which public datasets contain sub-agent traces.
- Need the COMPSAC 2027 main-track page limit and deadline. An earlier note said SEPT symposium
  2027-01-31 and workshops 2027-04-15; the main-track date is not yet confirmed.
- Waiting for the team and guide to answer three questions:
  1. Is it the main track specifically?
  2. Is split-attack / sub-agent graph detection the winning point he'd accept?
  3. Should the graph also be shown visually?

**User instruction at handoff: do not start building anything until the user says so.**

## 8. Open to-dos

- [ ] Create the anonymous repo link and replace `XXXXXXXX` in `paper/main.tex`.
- [ ] Guide reads the paper; decide co-authorship.
- [ ] User confirms the AI-disclosure wording.
- [ ] Check the COMPSAC 2027 main-track call (page limit, deadline, format).
- [ ] Search for public multi-agent / sub-agent attack and trace datasets.
- [ ] Optional: the credential-read false-alarm class.

## 9. Useful paths

- Kavach code: `kavach/` (api.py `build_default_coordinator`, tier2.py, normalize.py, py_effects.py, ministers).
- Tests: `tests/` (`pytest`).
- Live evaluation: `evaluation/live/` (shadow_real_convos.py, harmful_benchmarks.py, block_outcome_check.py),
  results in `evaluation/live/results/`.
- Ad-hoc analysis scripts: `evaluation/analysis_adhoc/` (see its README).
- Earlier design notes: `docs/` (navigator2-*, normalization-design.md, related-work-failure-audit.md…).
