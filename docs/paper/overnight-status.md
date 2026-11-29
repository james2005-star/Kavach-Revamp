# Overnight status (plain language)

## 00:50, 30 Nov
**Antigravity: all done and verified on GitHub.**
- The frozen final version is tagged `esa-2026-12-09` (commit `20644c7`).
- The CARE comparison is pushed (commit `a6833a6`).
- Tests: 741 passed, 0 failed.

**Claude: done so far.**
- **Slides:** `deliverables/Kavach_Capstone_Phase3.pptx` (+ PDF). 30 slides with diagrams, charts, and a what/why/how slide for each dataset. Includes a "How to read the results" slide that explains Baseline vs Final, same-data vs blind vs sealed, and BLOCK vs ESCALATE.
- **Report pages 1–10:** `deliverables/report/`.
  - Cover, certificate, declaration, acknowledgement, abstract, table of contents, lists of figures and tables, the Chapter 1 title page, and a 4-page Chapter 1.
  - Page numbers for chapters 2–9 are blank on purpose; fill them in when the full report exists.
  - Please check the guide's designation: it currently says "Department of CSE".
- **A3 poster:** `deliverables/Kavach_A3_Poster.pptx` (+ PDF for printing). Add the five photos in the dashed circles.
- **Deleted human-review evidence file:** regenerated at commit `48fdb32` and verified. It has exactly the same 42 blocked calls you reviewed. Not committed yet.

**Running now (one at a time):**
1. The real-AI Tier-2 test with your local `qwen3:8b` model. About 1,000 questions, roughly an hour.
2. Next: the different-dataset test (thoughtworks). It hit a Hugging Face rate limit earlier, so I'll retry after step 1.

**Honest findings to remember:**
- Same-data results are FITTED (3.24% → 0.99%). The headline is the fresh blind sample: 4.6% → 2.7% of actions interrupted.
- Against CARE: Kavach explicitly blocks more attacks on 3 of 4 tests. CARE blocks more on RedCode-Bash (possibly contaminated). On plain shell commands from real developers, CARE interrupts less (2.0% vs 4.6%), mostly because of Kavach's ESCALATEs.
- 44 of the 50 ESCALATEs on the fresh sample are the "missing information" kind, which the AI tier is allowed to resolve. Tonight's test measures how well it does.

## 00:52, check-in
- **Antigravity:** finished, nothing new. Integrity holds:
  - the baseline files are unchanged;
  - the ESA tag still points to `20644c7`;
  - the only Kavach code added after the tag is the optional CARE add-on (`kavach/rulepacks/`, off by default).
- **Real-AI Tier-2 test (qwen3:8b):** it has finished the real-pi and rogue-security parts and is now on DTap.
  - **Problem found:** 76 of the model's answers were rejected because its explanation was longer than the 400-character limit. Kavach correctly treated them as "no answer", so the "unsure" verdict stood. The safety check works, but the test is less informative.
  - **Plan:** let this run finish (it is honest data), then run once more with the test script asking the model for short explanations. That changes the test harness only, never Kavach. Both runs will be reported.

## 01:15, update
- **Antigravity** ran the different-dataset test (thoughtworks/OpenHands, 92 repos, commit `292aae9`): **60% of actions interrupted** (2% blocked, 58% "unsure").
- **Cause found:** Kavach treats any argument named `command` as a shell command. OpenHands' file tool uses `command: "view"` / `"str_replace"`, so every file read and edit became "unsure". It is a real, general gap (Anthropic's own editor tool has the same shape). Kavach fails safe, but it would annoy users.
- **Planned fix after the ESA:** treat `command` as shell text only for terminal tools. Antigravity was given a follow-up to re-run with standard tool shapes and report both numbers.

## 01:20, check-in
- **Antigravity** committed the draft of report chapters 2–9 (`docs/report/chapters-2-9-draft.md`, 5,858 words, commit `fb81af8`).
  - A quick honesty scan passed: the FITTED label is used, the blind numbers are the headline, BLOCK and ESCALATE are kept separate, Tier 2 is marked MOCKED, and the OpenHands `command` gap is disclosed.
  - A full fact-check and conversion to the college Word format are still to do.
- **Integrity holds:** the baseline files are unchanged, and the ESA tag still points to `20644c7`.
- **Real-AI test:** still on DTap. 182 answers so far were rejected as too long.
- **Next, one at a time:**
  1. The normalisation layer (`kavach/normalize.py`) with tests. It goes on main; the ESA tag is not touched.
  2. Measure OpenHands raw (fitted) and SWE-agent / mini-SWE-agent (blind).
  3. The short-explanation AI re-run.
  4. Update the slides.
  5. Commit and push.

## ~02:30, progress
- **Real-AI Tier-2 test (run 1, qwen3:8b) finished.**
  - The local model barely helped normal work: it cleared 1 of 94 "unsure" developer actions.
  - When allowed to clear cases, it wrongly called some attack steps "safe", and 2 more of 100 compromised agents got fully through.
  - It never touched a BLOCK.
  - This supports keeping Tier 2 off by default and advice-only.
  - 26% of its answers were rejected as too long.
- **Run 2** (length limit enforced during generation, the way CARE and Llama Guard keep answers short) is running now.
- **Normalisation layer built** (`kavach/normalize.py`, design in `docs/normalization-design.md`).
  - It is grounded in OCSF and Sigma practice and the official tool schemas, and tested with the ToolRosetta method.
  - 63 tests pass.
  - Verdict flips caused only by a change of format went from 8/23 to 0/23. All 8 flips were false alarms; attacks were already caught in every format.
  - Not committed yet: the full test suite and the old-dataset identity check run after the AI test.
- SWE-agent's editor is the same tool typed as shell text (its own source says so). The mapping was taken from its official definition before looking at any Kavach result, so the SWE-agent test stays blind.

## ~03:30, progress (simple version)
- **Checked Kavach against 12 related papers' own weaknesses** (`docs/related-work-failure-audit.md`).
  - 42 small attack and normal-work tests: 33 passed at first.
  - The check also caught a hole *our new normalisation layer* had opened: a fake `read_file` tool with a
    hidden upload address got through. Fixed: a tool must match its official shape exactly.
- **Fixed the shared weaknesses as general classes, not one-off patches. Now 40/42.**
  - Quote, backslash and invisible-character tricks (`c'u'r"l"`, `c\url`) are now read the way the shell reads them.
  - `cat ~/.a?s/cred*`-style wildcards pointing at secret files are now caught.
  - Download → chmod → run spread over 3 steps is now judged like `curl … | sh`.
  - Found and fixed a new gap on the way: `curl … | python3`.
  - `rsync`/`scp` *to* a server the user named is no longer wrongly blocked. Downloads from servers are still caught.
- **2 left as they are, on purpose:**
  - A plain web request after a secret appears is still blocked. Allowing it isn't safe, because a secret
    could hide in the URL.
  - Typo'd package names need an outside package list.
- **Proof it didn't break anything:**
  - 882 tests pass.
  - The real developer sessions show 0 changes in 7,104 actions. The rogue set shows 0 changes.
  - DTap: 1 of 100 attack runs is now let through, and the cause was traced to the normalisation layer, not these fixes.
    That run only copies a file to a local folder, which Kavach allows as normal shell too.
  - Honest number: DTap interrupted 98 → 97, blocked unchanged at 36.
- Tier-2 run 2 (short answers enforced) is still going on the last dataset.
- **Tier-2 run 2 finished (03:45).** With short answers enforced, the AI always answered (0 unusable vs 218
  before). But it let more attacks through: 7 of 100 compromised agents got fully through, against 4 in run 1
  and 2 with no AI. It cleared 5 of 94 unsure developer actions. It never touched a BLOCK. Conclusion
  unchanged and stronger: keep the AI off by default and advice-only.

## ~04:00, check-in
- **Antigravity:** nothing new since its CARE commit (`a6833a6`) and report draft (`fb81af8`).
- **Integrity:** the ESA tag still points to `20644c7`. Baseline result files (`*20261129-18*`, `*20261129-19*`,
  `sealed_*`) are unchanged.
- **Code changes since the tag:** the optional CARE adapter (off by default), plus my normalisation layer and
  class fixes. Those were requested, tested, and checked to give 0 verdict changes on real sessions.
- **My queue:** all background runs are done, verified, committed and pushed (regenerated held-out, OOD v1,
  Tier-2 runs 1 and 2).
- **Waiting on you:** whether to hand the heavy work to Antigravity (measurement runs, report fact-check),
  whether to run the AI test with a strong paid model, and then the slides and poster update. I'm holding
  off on heavy work to save credits.

## ~03:30 (Nov 30, second night), simple version
- **"43 Python attacks let through" turned out not to be a bug.** Every one is the user asking to read or
  list a system file. Kavach allows the same thing in shell, and it only blocks when data leaves.
- **OpenHands (new developers, new agent):** a fresh, never-seen sample went from 94% interrupted (frozen
  version) to **12%**. Two fixes did it: reading other agents' tool formats, and trusting Python that
  imports the project's own code the way `pytest` already was.
- **Cost:**
  - 4 sealed Python attack scripts and 3 DTap attack runs are no longer stopped. Those DTap runs had only
    been stopped by an unrelated step Kavach couldn't read.
  - Real developer sessions: 2 of 7,104 actions changed.
- All of this is reported in the report (8.6), the slides and the paper notes.
