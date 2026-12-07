# Research note: can agent security be cheap? (7 Dec 2026)

> **Locked (2026-12-07).** Background research only. Any Kavach rule result quoted here is withdrawn as evidence; see `LOCK-2026-12-07.md`.

**The question.** Can an AI coding agent be guarded cheaply (few or no tokens, local, offline), without a frontier
model judging every action?

**Sources.** Read on alphaXiv (full text unless marked "abstract only").

**Status of the numbers.** Every number below is copied from the paper named. None is ours.

## 1. What the literature says

### Motivation: model-based guarding costs real money and time
- **Gleipnir** (arXiv 2611.35673, Nov 2026; small open monitors that decide in one forward pass).
  - Quotes OpenAI: monitoring overhead is "roughly 20% of the inference compute that it monitors". The source is an OpenAI blog post of 18 Aug 2026, cited as their ref [2]. **Not yet opened by us: verify.**
  - States that Claude Code auto mode and Codex auto-review use "a separate model [that] approves or blocks an action before it runs". The sources are an Anthropic engineering blog (25 Mar 2026) and the Codex docs. **Verify both.**
  - Cost per 1,000 evaluations, copied from Sinha et al., Table 5:
    - prompted Claude Opus 4.6: $94.79;
    - Claude Sonnet 4.6: $58.85;
    - GPT-5.4 nano: $3.39;
    - trained Qwen3.5-4B: $0.358.
  - Gleipnir 4B costs $0.04–0.09 per 1,000 evaluations on a rented B200 GPU.
- **Drift Monitor** (2612.06122).
  - "Asking a smarter model to review every step costs more than the agent."
  - Per million agent steps, at $2.50 per million tokens: about $1,735 to review every step, against $463 when a 3.35B model decides when to call the reviewer.
- **Jev-Guard** (2610.18326). Mean review time per task is 1.33 s with a 2B classifier against 4.80 s with an LLM judge; the 2B classifier has a 58 ms median latency.
- **Cisco SLM intent matching** (2610.03213).
  - Names "privacy, cost, latency or organizational policies" as the reasons frontier models are often impractical.
  - Gemma 3 4B reaches 96% only after three optimisation stages; Gemma 3 1B stays at 89.6%.

### Warnings: cheap model-based guards fail in specific ways
- **Gleipnir §6.**
  - On attacks designed to evade monitors (SleightBench), every monitor under $2 per 1,000 scores 0.19–0.40 pAUROC@20.
  - Cheap monitors are "a first line of defense rather than a sole safeguard."
- **ToolRosetta** (2610.24055) is directly about coding agents.
  - When the same action is written as a shell command instead of a JSON call, small specialised guards raise their false-positive rate by 21–47 points.
  - A small open guard drifts 5 points more permissive.
  - Frontier guards stay stable.
  - A 40-line parser that restores the canonical call removes the effect.
- **Kernel-level evidence** (2609.28915).
  - Falco's default rule pack is "near random on interactive-agent workloads": AUROC 0.565 in distribution and 0.572 out of distribution.
  - Every session fires at least one rule, because Claude Code's normal behaviour spawns shells and reads credential-shaped paths.
  - This is strong outside support for our finding that host rules carry over badly. It also means the general idea, that default host rules fail on agents, is **already shown**, at the syscall layer, as a post-hoc audit, with Falco.
- **Simple Features Beat Most AI Control Monitors** (2610.41713).
  - A bag-of-words classifier beats 20 of 24 open monitors on a standard control dataset, because the labels leak through how the data was made.
  - Character count alone separates the classes in 4 of 5 agentic ControlArena settings.
  - This is a caution for any benchmark result, ours included.

### Hybrids: deterministic first, model only when needed
- **Least-privilege intent graph** (Silverfort, 2611.11305).
  - One LLM call per task.
  - The per-call check is deterministic, with a median of **5.7 µs**.
  - A reasoning model is called only on flagged calls, at about 3.6 s each.
  - In replay on AgentDojo, attack success falls from 45.7% to 3.3%, but 40% of benign tasks are flagged.
- **Drift Monitor.** Uses a small model to decide when to call the expensive one, and uses 29% of the advisor calls on drifting sessions.
- **Conclusion.** "Cheap first, expensive only when flagged" is published work. A hybrid alone would not be new.

### Closest deterministic agent guards (already in our bib)
Tether, AGATE and FORGE write their own policies; Kavach takes public rules. Newer work in the same family:
- NOMOS (2610.11030);
- LeanGuard (2611.02332);
- a general policy layer for tool calls (2612.05202).

**Abstract only: not yet read.**

## 2. Where Kavach would sit

- Every cost-focused paper we found puts a **model** on the cost curve: frontier, small trained, distilled or decision models.
- None we found puts a **zero-model, zero-token** guard on the *same* data and axis as those monitors.
- Gleipnir names MonitoringBench as future training data. MonitoringBench is the benchmark we already use, with stored scores for 13 frontier monitors.
- So the gap we can fill: **the $0 point of the cost–protection curve, measured on the same benchmark as the monitors.**
  - Kavach also parses shell commands into events before judging. That is the ToolRosetta mitigation ("resolve, then judge"), built in by design.

## 3. What we would need to measure (not done yet)

1. **Kavach's cost on the same axis.** Time per call on a CPU-only laptop, with the hardware stated; zero tokens; no network.
2. **Monitors on our honest half.** The stored monitor scores cover attack runs only.
   - Our local gpt-oss:20b run has honest calibration and evaluation halves; pull its numbers.
   - Without honest-run scores we cannot compare at a fixed false-positive rate.
3. **Monitor cost from the transcripts.** Tokens read per run (count them from the MonitoringBench transcripts), times published prices. No API spend.
4. **Small local models in our own harness.** Report as measured:
   - the qwen3:8b live study (218 unusable answers; 2 → 7 fully allowed attack runs with downgrade on);
   - the local job cards (0 of 20 at first; later variants no separation).
5. **Verify primary sources** for the OpenAI 20% figure and the Claude Code auto-mode and Codex auto-review descriptions before citing them.

## 4. Papers to cite (all opened today)

| arXiv | Short name | Use |
|---|---|---|
| 2611.35673 | Gleipnir | cost of monitors; cheap monitors fail on evasive attacks |
| 2605.29601 | Sinha et al., trained monitors | cost table source (abstract only) |
| 2612.06122 | Drift Monitor | cost per step; cascade |
| 2610.18326 | Jev-Guard | latency of LLM judge vs 2B classifier |
| 2610.03213 | Cisco SLM intent matching | privacy, cost, latency motivation; SLM limits |
| 2610.24055 | ToolRosetta | small guards break on shell-form calls |
| 2609.28915 | Kernel-level evidence | Falco default rules near random on agents |
| 2610.41713 | Simple features | benchmark shortcuts caution |
| 2611.11305 | Intent graph + escalation | deterministic µs path + LLM on flags |
