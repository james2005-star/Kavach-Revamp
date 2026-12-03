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
