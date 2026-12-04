# Helper briefs for the overnight queue (owner decisions, 3 Dec 2026 night)

All helpers run with `model: "opus"`, and at most three at a time.
- Each works in its own worktree under `~/Desktop/Kavach/worktrees/<name>`, never directly on the Desktop, branched from the latest `kavach-joined`.
- Each writes and commits its plan with a sha256 before measuring, uses practice halves only and runs long jobs detached (logs, `.pid` and `.done` in `~/Desktop/kavach-data/runs/<name>-*`).
- Nothing invented: every rule cites a real external source; if there is no source, stop and ask.
- Commits are signed `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; helpers do not push.
- Never touch `main`, the tag `esa-2026-12-09`, sealed or locked halves, or baseline result files.
- Counts only from real sessions. No token-shaped strings. Downloaded data is read with `python3 -I` and never executed.

## Queue, in the owner's order: "Bug fixes first"

1. **Minister bug fixes** (branch `minister-bugfix`).
   - Fix A1 to A11 in `docs/minister-bug-hunt.md` (A11 is the gcp-api-key rule ignoring gitleaks' own allowlist). The owner approved "fix all 10" on 3 Dec and A11 later.
   - Then make the three corpus-derived rules (sudoers-write, systemd-unit-install, ld-preload-env-assign) follow their cited Sigma rules exactly: fire only on file create or change, and ESCALATE (Sigma level medium, "should be reviewed manually"). See `docs/three-rules-vs-sources.md`.
   - Coordinate with `provenance-v1`, which touches CHANNEL value origin; bugs A2, A3 and A4 overlap it, so merge `provenance-v1` first if it has landed.
   - Measure before/after on MonitoringBench practice, real-pi, DTap and rogue-security, with Wilson intervals.
2. **Context minister step 5, continued.** When `choose-k.json` appears in the session scratchpad `p5/` folder, resume the fingerprint helper (the remaining steps are in its hand-back, logged 3 Dec).
   - Copy the scratchpad `p5/` outputs into `~/Desktop/kavach-data/context-p5/` first, because a reboot can clear the scratchpad.
3. **MITRE attack chains test set: prepare now, run after the fingerprints** (owner: "Prepare now").
   - Build test inputs from MITRE's published emulation plans (CTID Adversary Emulation Library, Apache-2.0: Sandworm, Carbanak; MITRE Caldera "Advanced Thief"), quoting every step's source.
   - Use the published step order only, with no steps of our own. Split practice and locked by plan.
4. **LinuxArena split** (owner: group by environment + task + model + source run; the 815 rows with an unknown source go to the locked half).
   - Data: `~/Desktop/kavach-data` (LinuxArena download, CC-BY-4.0).
   - Write the key and the split before anyone looks at results. Commit the id lists' sha256 only, not the content.
5. **Published attack test suites** (owner: "Yes, do it").
   - Split Atomic Red Team, Caldera, CTID, gitleaks and detect-secrets into practice and locked halves, by technique or file group so near-copies stay together. The earlier `rule-test` split rule stays for items already split.
   - Add baselines: each source tool alone (gitleaks alone, the cited Sigma rules alone).
   - Add "switch one part off" ablations: each minister off, the map off, the context minister off.
   - Practice half only until the final run.
6. **Map-reading test, official scoring.** Run this once the part C gemma4:26b answers reach 800 (`~/Desktop/kavach-data/maptest/answers/C__gemma4_26b.jsonl`). Use `evaluation/maptest/score.py` on branch `overseer-maptest`.

7. **Context minister: from advising to deciding** (owner, 4 Dec ~01:00: "based on map research see how we can actually make context minister working like the others"). Research and plan only; build nothing until the owner chooses.
   - **Read first:** `docs/map-for-honest-work.md` (which map facts separate honest work from attack steps: host named in the task 15.7% vs 1.8%, all-explained 27.3% vs 3.6%), `docs/context-minister-make-it-work-research.md`, `docs/agate-for-context-minister-research.md`, `docs/split-attack-detection-more-research.md`, the p4 and p5 reports, and `docs/multistep-research-*.md`.
   - **Question:** how can the context minister cast real votes (BLOCK / ESCALATE / ALLOW) the way VAULT, EXECUTOR, CHANNEL and NAVIGATOR do, using the live map, while keeping honest work clear?
   - Answer with published systems only: SLEUTH, MORSE and HOLMES tag and prerequisite rules; Tether context taint; CaMeL; ATT&CK multi-step analytics such as AN0166, AN0993 and AN2080; AGATE.
   - For each option give: the exact published rule it copies (quoted); which map facts it needs; which verdict it may cast (ESCALATE vs BLOCK, by the source's own words); and what our existing practice counts predict for honest vs attack, with Wilson intervals, from files already on disk.
   - Reuse the p1–p5 measurements and the mapuse counts. Run new measurements only on practice halves and only if cheap.
   - Deliver `docs/context-minister-deciding-options.md` with 2–4 options ranked by evidence, and stop for the owner's choice.

8. **Intent: does an action fit the person's task?** (owner, 4 Dec: "Research both ways"). Research and measure only; no verdict changes.
   - **Published systems to read:** CaMeL (P-LLM plan, capabilities), Conseca (contextual security policies), Progent (privilege policies), Task Shield, AgentSpec, IsolateGPT, DRIFT, and NAVIGATOR's own design (`docs` on kavach-joined, Invariant task contract).
   - **Option A, rules only:** intent only from facts written in the request. These are the files, hosts, commands and programs named, and the project folder. Actions outside them get ESCALATE, by sources such as CaMeL's "comes directly from the user" and ATLAS M0030. Measure on practice data with the facts the map already has: "every host named in the task" (15.7% of honest blocks vs 1.8% of target calls), files named in the task, and so on.
   - **Option B, an AI writes a task policy from the request and fixed rules enforce it:**
     - The AI never casts a vote itself and never removes a BLOCK.
     - Use a local model only (Ollama on this Mac). No session text leaves the machine.
     - The policy format must come from a published system: Conseca, Progent or CaMeL.
     - Measure policy-vs-action fit on MonitoringBench practice (honest vs attack, and calls on the stated target), with Wilson intervals.
     - Also measure stability: the same request asked 3 times, and how often the policies agree.
   - **Option C, pretrained models used as they are (owner, 4 Dec: "research for pretrained models we could run with the AIs too"):**
     - Survey published, openly licensed, pretrained models that judge whether an agent's action fits its task or is an attack, and that need no training by us. Candidates:
       - agent guardrail and alignment-check models, for example Meta LlamaFirewall's AlignmentCheck and PromptGuard 2, Llama Guard, ShieldGemma and IBM Granite Guardian;
       - prompt-injection classifiers, for example the ProtectAI DeBERTa models;
       - any task-drift detector with released weights, for example Microsoft TaskTracker.
     - For each one, record: licence, size, whether it runs on this Mac (Ollama or Hugging Face), what input it expects, the published accuracy and false-positive numbers with their source, and its known weaknesses.
     - Role in Kavach: advice or "ask the person" only. It never creates or removes a BLOCK, the same limit as Tier 2.
     - Measure the 2 or 3 that fit best on the MonitoringBench practice half, at the model's own published threshold only, with no threshold of ours. Report honest vs attack, and calls on the stated target, with Wilson intervals, plus the time per call.
     - Compare with options A and B and with the rule-only baseline. Arp et al. recommend such baselines.
   - **Plan first:** `docs/intent-plan.md`, committed with its sha256 before any measuring.
   - **Report:** `docs/intent-options.md`, with A and B side by side.
   - **Open questions for the owner:** model choice, prompt-injection risk (the request can contain planted text), cost, and determinism.
