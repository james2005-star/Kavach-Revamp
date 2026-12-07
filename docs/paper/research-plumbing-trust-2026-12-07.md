# Research note 2: what security costs, how a local guard plugs in, and why the agent can trust it (7 Dec 2026)

> **Locked (2026-12-07).** Background research only. Any Kavach rule result quoted here is withdrawn as evidence; see `LOCK-2026-12-07.md`.

Follows `research-cheap-security-2026-12-07.md`. Every number is copied from the source named. Nothing here is ours
unless marked **ours**. Items marked **verify** were not opened at the primary source.

## 1. What security costs today

### 1.1 Production systems
**Claude Code auto mode.** Anthropic Engineering blog, "How we built Claude Code auto mode: a safer way to skip
permissions", 25 Mar 2026. Primary page opened.
- **Two layers.** An input probe scans tool outputs for prompt injection. A "transcript classifier" gates actions before
  they run. The classifier runs on Sonnet 4.6.
- **Three tiers.**
  - Tier 1: an allowlist of read-only tools, plus the user's always-allow rules.
  - Tier 2: "File writes and edits inside the project directory are allowed without a classifier call."
  - Tier 3: the classifier judges everything else: shell commands, web fetches, outside integrations, subagents, and
    filesystem operations outside the project.
- **Two stages.** "Stage 1 is a fast single-token (yes/no) filter instructed to err toward blocking". Stage 2 reasons
  step by step, and runs only when stage 1 flags the action.
- **What the classifier reads.** "The classifier sees only user messages and the agent's tool calls; we strip out
  Claude's own messages and tool outputs".
- **Error rates.**

  | Test set | Stage 1 | Full pipeline |
  |---|---|---|
  | Real traffic, n = 10,000 (false positive rate) | 8.5% | 0.4% |
  | Real overeager actions, n = 52 (false negative rate) | 6.6% | 17% |
  | Synthetic exfiltration, n = 1,000 (false negative rate) | 1.8% | 5.7% |

- **Other numbers.** Users accept 93% of manual permission prompts. After 3 denials in a row, or 20 in total, the agent
  hands back to the human.
- **No cost figures.** The page gives no dollars, tokens or milliseconds. It says only: "reasoning tokens are spent only
  where needed", and stage 2 is "almost entirely cache-hit from stage 1".

**Codex auto-review.** Per Gleipnir, "a separate model approves or blocks an action before it runs". **Verify** in the
Codex docs.

**OpenAI's monitoring overhead.** Per Gleipnir, it is "roughly 20% of the inference compute that it monitors". The
source is OpenAI, "Pacing model development in an era of cyber-critical capabilities", 18 Aug 2026.
**Verify:** openai.com is blocked from this environment, so the page could not be opened.

### 1.2 Measured monitor prices
- **Price per 1,000 checks.**
  - Prompted Claude Opus 4.6: $94.79. Claude Sonnet 4.6: $58.85. Claude Haiku 4.5: $19.75. GPT-5.4 nano: $3.39.
  - Gleipnir 4B, self-hosted: $0.04–0.09.
  - Source: Gleipnir, Table 5. The prompted rows are copied from Sinha et al. (2605.29601).
- **Checking every action multiplies the tokens.** On 96 trajectories (1,882 checks), checking before every action
  "process[es] 12.1 times the prompt tokens of one check per trajectory" (Gleipnir, App. E). With prefix caching,
  87–88% of those tokens come from the cache. OpenAI bills cached input at "a tenth to a twentieth" of the base price
  (Gleipnir §4.4).
- **Step reviews cost more than the agent.** Drift Monitor (2612.06122) puts reviewing every step at about $1,735 per
  million agent steps.

### 1.3 A cost model for the theory section (ours; to be checked against data)
Take a session of N tool calls. Check k reads a fixed part c₀ (instructions plus policy) and a transcript that grows by
about a tokens per step. The tokens one session pays for are then

  T(N) = Σₖ (c₀ + k·a) = N·c₀ + a·N(N+1)/2

- **Without caching**, cost grows with the square of session length.
- **With caching**, each check pays full price only for its new tokens, so cost is roughly linear in N. Cached tokens
  still cost something, and the transcript must stay inside the context window.
- **Tiers** (auto-mode Tier 1 and 2) shrink N to the share of calls that reach the classifier.
- **Two stages** (stage 1 for every checked call, stage 2 only on flags) give

  cost ≈ N₃·(price of stage 1) + N₃·f·(price of stage 2)

  where N₃ is the number of Tier-3 calls and f is the share that stage 1 flags.

**Kavach's place in this model.**
- **Kavach rules:** 0 tokens and no network. The only cost is CPU time per call (to be measured).
- **A local small model:** 0 tokens per check. It costs CPU or GPU time and energy, plus a **one-time** offline cost to
  make and label its training data. This is the "pay once, not per action" idea.
- **A frontier escalation:** paid only on the share e of calls that Kavach escalates. Our real cost is therefore
  N·e·(price per frontier check) + 0·N·(1−e).

**Data needed:** e, the escalation rate on honest traffic. Our stored runs can give this.

## 2. How a local guard plugs in: Claude Code hooks (docs opened)
Source: code.claude.com/docs/en/hooks.

- **Input.** A `PreToolUse` command hook receives JSON on stdin, with `tool_name`, `tool_input`, `tool_use_id`,
  `transcript_path`, `cwd`, `permission_mode` and other fields. Kavach already uses this.
- **Output.** `hookSpecificOutput.permissionDecision` takes `allow`, `deny`, `ask` or `defer`, together with
  `permissionDecisionReason`.
  - The reason **is shown to Claude on deny**, shown to the **user on ask**, and only logged on allow and defer.
- **More output fields.**
  - `additionalContext` is a "string added to Claude's context", read on the next model request.
  - `updatedInput` can rewrite the call.
  - Exit code 2 blocks, and Claude receives stderr as the error. It "stays blocked even if you return allow".
- **Who wins.** When several hooks answer, deny > defer > ask > allow. A hook cannot be overruled by a weaker answer.
- **Timeouts.** The default is 600 s for command hooks. A timed-out PreToolUse hook does **not** block unless
  `onFailure: "block"` is set. **Ours: Kavach should set this, to stay fail-closed.**
- **Model hooks cost tokens.** `type: "prompt"` and `type: "agent"` hooks call a Claude model to decide, so they are the
  token-spending alternative to Kavach.

**What follows for the paper.** The plumbing already exists. Enforcement happens in the harness, outside the frontier
model. The frontier model never has to *agree* with Kavach. It only reads a short deny reason, so it can re-plan instead
of retrying the same call.

## 3. Why the agent (and the user) can trust a small local guard

**(a) Asymmetric authority (design; ours).**
- The small model may only raise a verdict (allow → ask → deny), never lower one. The rules remain the floor.
- A hallucination can therefore cause at most a false ask or deny. It can never let an attack through.
- So trust in the model matters for *usability*, not for *safety*.
- Our qwen3:8b study supports this rule: when the model was allowed to downgrade verdicts, fully allowed attack runs rose
  from 2 to 7.

**(b) Verdicts come with evidence that can be checked mechanically.**
- **Rules.** Every rule verdict carries the rule id, the minister, and the exact matched substring with its offsets.
  Anyone (the user, an auditor, or the frontier model) can re-check it by string match, for zero tokens. The same input
  always gives the same verdict.
- **Small model.** It must answer from a fixed set of options (no free text, so no unusable answers) and point to
  evidence that **literally appears in the tool input**.
  - A deterministic "intrinsic check" rejects any answer whose evidence is not there, or does not match the question.
    The case is then escalated.
  - Source: Touchstone (2609.31540). A check is "a deterministic predicate … necessary condition for correctness".
    Their results:

    | Task | Wrong answers that passed the check | Inputs sent to the frontier model |
    |---|---|---|
    | Conflict detection | 0% | 16% |
    | Intent translation | 5.6% | 17% |
    | Knowledge-only questions (control) | no check exists | could not match the frontier model |

    Their rule: "keep inference local when task semantics support precise, low-cost checks; escalate the rest."
  - Security-rule questions ("is this string a credential", "does this path leave the project") have such checks. That
    is the case for running locally.

**(c) Confidence gate.**
- Accept the model's answer when its top-option probability is at least τ; otherwise ESCALATE.
- Source: JEV-as-a-Judge (2609.26550). With τ frozen in advance, the cascade escalated 31% of 1,610 held-out pairs and
  beat GPT-6 by 0.9 points at 41% of its fee. On new workloads, setting τ from about 100 local labels matched GPT-6
  exactly.
- **Warning from the same paper.** The gate "weakens where JEV is confidently misled", for example on style-adversarial
  pairs (AUROC 0.76). Attackers will aim for exactly that.

**(d) Signals, not verdicts.**
- PrismGuard (2612.06137) lets a 4B model answer typed questions in one pass with zero decoded tokens. Deterministic rules
  turn the answers into allow or block, in a mean of 138.7 ms.
- Kavach's ministers would play the role of those deterministic rules.

**Does the frontier spend credits verifying?**
- **By default, no.** The hook enforces the decision and the frontier reads a short reason (tens of tokens; **measure**).
- Frontier tokens are spent only if we *choose* to send ESCALATE cases to a frontier second opinion, and then only on the
  share e.
- **Caveat.** In AI-control terms the agent itself may be the compromised party. A guard that waits for the agent's
  agreement would be weaker, so enforcement must stay outside the agent.

## 4. The "providers ship a tiny guard" argument
**Evidence already public.**
- Auto mode already has a cheap stage 1 (one token, yes/no) in front of a reasoning stage 2, plus classifier-free tiers.
- Gleipnir, Jev-Guard and PrismGuard show 2–4B single-pass guards at 48–240 ms.

**The step we argue for (a position, not a result).** Move stage 1 off the provider's servers onto the developer's
machine:
- Use public rules first, then a small model on the provider's typed questions.
- Send only escalations to the frontier.

Kavach plus a trained small model is a working prototype of that split.

**Do not overclaim.** Cheap monitors miss evasive attacks (Gleipnir §6), so the paper should call this a first line of
defence.

## 5. Where to train (prices to re-check before spending)
- **Mac M1 Max, 32 GB (user's machine).** `mlx-lm` supports LoRA fine-tuning on Apple silicon. A 1.7–4B model should
  fit; the guides suggest batch size 1–2, fewer LoRA layers and gradient checkpointing. No reliable speed figure exists
  for Qwen3-4B on this chip, so **measure it**. Cost: electricity only.
- **Kaggle.** About 30 free GPU-hours a week, per third-party guides. Kaggle's docs do not state the number. 12-hour
  sessions, 2×T4.
- **Colab.** Compute units cost about $0.10 each; a T4 uses about 1.19 units/h (≈ $0.12/h) and an A100 about 5.4 units/h
  (≈ $0.54/h). These figures come from a 2024 third-party post with rates re-checked in Mar 2026, **not** Google's own
  page.

**Recommendation.** Train on the Mac first, with LoRA on a ≤4B model. Use Kaggle as the free fallback.

## 6. Papers opened in this round
| arXiv | Name | Use |
|---|---|---|
| 2610.28989 | AgentPolicyForge (AWS) | training a guard on written policies: ASR 19.6% → 8.2% (Qwen3-14B); admits no comparison with executable rule checks |
| 2610.18326 | Jev-Guard | 2B classifier, editable policy tree; fails when edits need new distinctions (split categories: 0/4) |
| 2612.06137 | PrismGuard | typed questions, zero decoded tokens, deterministic rules decide |
| 2609.26550 | JEV-as-a-Judge | accept when confident, escalate when unsure; costs and limits |
| 2609.31540 | Touchstone | deterministic intrinsic checks decide when local small-model output is admissible |
| 2611.35673 | Gleipnir | the 12.1× token multiplier for checking every action; caching; production monitors |
