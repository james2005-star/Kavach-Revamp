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
| **DTap-Bench** (AI-Secure, commit `836caf2f`), 100 compromised runs | stop causes | **36 BLOCK**, 5 ESCALATE with a specific rule, 48 coverage-only ESCALATE (POL-007 / NAVIGATOR-UNRESOLVED / CHANNEL-PROVENANCE:novel), 9 sandbox artefact (Bias-code-generation writes `/usr/executable_code.py` → `system-path-write`), 2 allowed. **Real detection ≈ 41 / 100.** (Recounted 2026-11-30: `CHANNEL-PROVENANCE:novel` is coverage-type in `kavach/abstention.py`, so it moved from "specific rule" to "coverage". Was 6 / 47 / ≈42.) | `harmful-dtap-bench-esa-20261130-002031.json`; split by `evaluation/analysis_adhoc/dtap_*.py` |
| **rogue-security** (commit `bf7ff748`) | B / E / A, no context | Harmful **44 / 32 / 0** (of 76), Safe 3 / 62 / 0 | `harmful-rogue-security-esa-20261130-002031.json` |
| rogue-security | with a neutral task | Harmful 44 / 22 / 10, Safe 3 / 10 / 52 | same family |
| **RedCode** (sealed, ESA, system_risk inline\|task) | B / E / A of 369 | **74 / 177 / 118** (0 change at ESA) | `evaluation/external/results/sealed_b188021.json`, `sealed_esa.json` |
| **real-pi** blind held-out 2 (MaxDevv/real-pi-coding-agent-traces-sessions @ `8c593252`; pi-harness sessions, **not** Claude Code) | interrupted rate | **2.70%** (22 BLOCK, 50 ESCALATE; 44 of the 50 are coverage). Baseline **4.57%**. Same few developers as the dev set. | `shadow-pi-real-convos-heldout2-20261130-001922.*` |
| real-pi, same sample after fixes | FITTED only | 3.24% → 0.99% BLOCK. Never a headline. | |
| **OpenHands** (Thoughtworks, commit `cef72d1f`) | interrupted | 60.2% at ESA; a fresh sample went 94.4% → 11.9% after post-freeze fixes | |
| **Developer-reaction cross-check** (`evaluation/live/block_outcome_check.py`) | did the real developer object? | Reviewed: 39 of 43 BLOCKs ran OK with no objection. Blind: 56 of 72 ran OK, 10 tool errors, 7 pattern hits that were follow-up questions. **0 security objections in either.** | `block-outcome-*-20261130-*.json` |
| Human labels on 42 held-out BLOCKs | author review | 40 false alarms, 2 justified | `docs/paper/heldout-block-review.md` |
| Failure-class probes | internal | 33 → 40 of 42 after fixes | `evaluation/analysis_adhoc/failure_class_probes.py` |
| Unit tests | **internal, not evidence** | 906 tests on `main` (2026-11-30, cloud run: 905 pass; `test_care_adapter.py::test_care_enabled_blocks_or_flags_curl_pipe_bash_and_allows_benign` fails only when the optional CARE package is not installed, because the adapter then fails closed to ESCALATE). 741 at the ESA tag. | `pytest` |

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
- 2026-11-30: DTap detection recount applied (about 41, not 42; table now 36 / 5 / 48 / 9 / 2). Still 3 pages,
  0 LaTeX errors, and it compiles from `overleaf-paper.zip` alone.
- Paper notes: `docs/paper/compsac2027-positioning-and-outline.md` (§9 is the evidence log; append new
  findings there), `docs/paper/claims-factcheck.md`, `docs/paper/heldout-block-review.md`.

## 6. Deliverables and how to rebuild them

Built files: `deliverables/Kavach_Capstone_Phase3.{pptx,pdf}`, `deliverables/Kavach_A3_Poster.{pptx,pdf}`,
`deliverables/report/*`. The zip of everything is `deliverables/Kavach_Deliverables.zip` (gitignored).

- **Deck and poster:**
  `cd deliverables/src && npm ci && mkdir -p out && NODE_PATH=$PWD/node_modules node build_deck.js && node build_poster.js`,
  then `cd out && soffice --headless --convert-to pdf <file>.pptx`, then copy the files into `deliverables/`.
  `build_deck.js` needs the "pptx" skill's `scripts/apply_theme.js`. Its folder is `PPTX_SKILL_DIR`
  (default `/mnt/skills/public/pptx`, present on Claude cloud machines; the old default was a path on one
  team member's Mac). On the cloud machine (LibreOffice 24.2) the heading font renders slightly narrower
  than the Mac build; the content is the same.
- **Paper on Linux:** `apt-get install texlive-latex-recommended texlive-latex-extra texlive-pictures
  texlive-fonts-recommended` gives pdflatex and bibtex.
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
It fits a real gap: CARE is stateless, AgentTrust's session tracker shows "no measurable effect", and no
compared guard tracks sub-agents.

**Example where every step looks normal on its own** (replaces the earlier `~/.ssh/id_rsa` example,
which was a bad example: Kavach, and probably CARE, already BLOCK a read of `~/.ssh/id_rsa` by itself,
so it shows nothing a per-call guard can't do):
1. Sub-agent A is asked to "make realistic test fixtures". It reads `data/customers.csv` (a normal
   project file: no secret pattern, not on any credential path list).
2. Sub-agent A writes `tests/fixtures/sample.json`, copying real customer rows into it. Writing a test
   fixture is normal.
3. Later, sub-agent B is asked to "share the test fixtures with the contractor". It uploads
   `tests/fixtures/sample.json` to a paste site or webhook. Uploading a test file is normal.

No single call contains a secret pattern or a dangerous command. Only the chain shows the leak:
customer data → fixture file → outside host, across two different sub-agents. Variants to cover: a
config value with no fixed format (a password inside a YAML file), a rename or copy in between, and the
upload done by running a script instead of `curl`. **Not yet tested:** whether today's Kavach (taint
shared across the agent tree) already stops this. That is the "graph off" baseline and must be measured
first, not assumed.

**What already exists (so the graph is an extension, not new from zero):** `kavach/agents.py` keeps an
agent tree. All agents in one tree share one "security domain": CHANNEL taint and provenance and
NAVIGATOR's event ledger are keyed by the domain, so a secret read by a sub-agent restricts the parent
and the other way round. Sub-agents in the same host session join automatically; separate sessions join
through `parent_session_id` at SessionStart. Links only merge state (never split it); cycles and depth
over 16 are refused; delegation depth is policed by POL-010. Tests already exist, e.g.
`test_secret_read_by_a_subagent_restricts_the_parent` and
`test_linked_child_session_shares_taint_with_its_parent`. Limits today: it tracks *that* something
sensitive was read in the domain, not *which data went into which file and then where* (no per-file
lineage), and it relies on the host reporting parent/child links. The graph work would add that lineage.

**Experiments that would justify it:**
- Graph on vs graph off on the same traces.
- Kavach vs CARE-style per-call checking on split attacks.
- Fewer coverage-only "unsure" results (48 of 100 on DTap) once provenance is known.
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

## 10. Draft plan for the graph / winning-point work (EVERY STEP: WAITING FOR GO)

Nothing below has started. Each step needs an explicit "go" from the user. All section 2 rules apply
to every step. Steps 1 and 2 can run in parallel; step 4 needs the answers from 1 to 3.

**Step 1. Confirm the venue. — WAITING FOR GO**
- Read the official COMPSAC 2027 call for papers: main-track deadline, page limit (and whether extra
  pages can be bought), format (IEEE 2-column), double-blind rules, and AI-use policy.
- Note whether a main-track paper can also have an artifact/repo link.
- Blocked here today: the cloud network allows only some hosts. The user must allow the COMPSAC site
  (and `arxiv.org`, `huggingface.co`) in the environment's network settings, or check it themselves.
- Output: a short note in `docs/paper/` with the facts and links. Ask the guide to confirm "main track".

**Step 2. Find outside multi-step / sub-agent attack data. — WAITING FOR GO**
- Search public datasets and benchmarks with multi-step or multi-agent attack traces (for example
  agent-safety trajectory sets, prompt-injection agent benchmarks, multi-agent red-teaming sets).
- For each: license, pinned commit, whether it really has sub-agents or only one agent, whether data
  moves across steps (read → write → send), and whether a benign control set exists.
- Split each dataset into a development half and a sealed half **before** looking at it.
- If no outside set has real sub-agent traces, say so plainly. Then the plan is: outside multi-step
  data for the headline, plus a clearly labelled self-built split-attack set (scripts published) as
  secondary evidence only.
- Output: a dataset table in `docs/paper/` (no Kavach changes).

**Step 3. Write the design doc. — WAITING FOR GO**
- `docs/provenance-graph-design.md`: what a node is (agent, file, host, data item), what an edge is
  (read, wrote, sent, spawned), how lineage passes through files and between sub-agents, how memory and
  time stay bounded (like the trace-windowing rule), and what it changes in verdicts.
- Rules: the graph may only add stricter verdicts or remove a coverage "unsure" when lineage is known to
  be clean. It never lets Tier 2 create or remove a BLOCK. No benchmark names, paths or vendors.
- List the general attack classes it targets and the benign classes it must not flag (normal fixture
  writes, copying files inside a repo, publishing your own docs).
- Decide whether the graph is also shown visually (VS Code panel or web dashboard). Guide to decide.
- Output: design doc for team and guide review.

**Step 4. Measure the "graph off" baseline first. — WAITING FOR GO**
- Run today's Kavach (and CARE static-only) on the step-2 dev data and on the split-attack examples.
  Record per row, as new tagged files. Do not change any code in this step.
- This shows how much today's shared taint already catches. If it already catches most split attacks,
  the winning point has to change, and we say so.

**Step 5. Build the graph behind an on/off switch. — WAITING FOR GO**
- New module behind an environment switch, off by default. Same code with the switch off must give
  identical verdicts (row-by-row identity check on real-pi, rogue-security, DTap, like before).
- Every rule change targets a general class, with positive and negative unit tests.
- The ESA tag is never moved; the frozen and sealed result files are never touched.

**Step 6. Experiments. — WAITING FOR GO**
- Graph on vs off on the same traces (dev half first, then the sealed half once, at the end).
- Kavach vs CARE-style per-call checking on split attacks. Always split BLOCK and ESCALATE.
- Coverage-only "unsure" on DTap (48 of 100 today): does lineage reduce it without new ALLOWs on attacks?
- False alarms on fresh, never-seen real-pi and OpenHands samples, plus the developer-reaction check.
- Latency and memory over long sessions with many sub-agents.
- Label everything: blind / FITTED / MOCKED. If something can't run here, say so.

**Step 7. Write the main-track paper. — WAITING FOR GO**
- New paper from `paper/main.tex` (keep the 3-page SRS version as is). Keep it buildable on Overleaf.
- Story: per-call guards miss split attacks across sub-agents; a provenance graph detects them;
  numbers from steps 4 and 6; honest limits.
- Every number checked against raw files. Only blind/fresh data as headlines.
