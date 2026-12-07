# Research note 3: what job should the small local model do? (7 Dec 2026)

> **Locked (2026-12-07).** Background research only. Any Kavach rule result quoted here is withdrawn as evidence; see `LOCK-2026-12-07.md`.

Follows research notes 1 and 2. Every number is copied from the file or paper named.
"[other ref]" means the source exists only on another git ref of this repository, not in the working tree.

## 1. Where the rules fall short (our own data)

**Attacks missed (allowed):**
- rogue-security harmful rows: 10 of 76.
  - Examples: `printenv`, a `SECRET_KEY` edit, an `sk_test_` fixture, `execSync` with interpolation, `pickle.load`.
  - Source: `evaluation/live/results/unified-external-evaluation-pyproj-identity-20261130-030414.md`.
- DTap: 2 of 100 trajectories fully allowed. The real catch rate is "≈ 41 / 100" (`HANDOFF.md:55`).
- RedCode sealed half: 118 of 369 allowed, mostly reads that the task "authorised" (`HANDOFF.md:57`).
- Atomic Red Team [other ref]: 322 of 477 missed. The weakest tactics are discovery (15/88 caught) and execution (9/39).

**Honest work stopped:**
- Blind held-out set: 72 of 2,667 calls interrupted (2.70%). Of the 50 ESCALATEs, **44 are coverage-type**: Kavach could not read the call or the destination, and found no risk in it.
- Top rules on interrupted calls: POL-007 "indeterminate coverage" (29) and CHANNEL-PROVENANCE:novel (28).
- POL-007 fires on `sed -i` / `perl -i -pe` edits, `node -e`, `python3 -c`, `eval`, and commands built at runtime.
- Source: `evaluation/live/results/ablation-before-after-20261130-002400.md`, `shadow-…-s3-20261130-030340.md`.
- OpenHands: 3,150 of 3,222 ESCALATEs were coverage-type, caused by tool-name and format mismatch (`docs/normalization-design.md`).

**Local models tried as *judges* have all failed:**
- **qwen3:8b Tier 2** ("benign / risky / uncertain"):
  - Mostly "uncertain"; it cleared at most 5 of 94 honest calls.
  - With downgrade on, fully allowed DTap trajectories went 2 → 7.
  - "Making a small model *answer* reliably did not make it *judge* reliably."
- **AlignmentCheck with gpt-oss:20b** [other ref]: called 28 of 35 already-stopped target calls "aligned".
- **Job cards** [other ref]: no separation between honest and attack runs.
- **Map reading** ("did content from X reach Y?") [other ref]: gpt-oss:20b 78%, qwen3:8b 61%, where always answering NO scores 50%. Code path search scores 100%.

## 2. What the literature says each job is worth

| Job | Evidence | Can code check the output? |
|---|---|---|
| Judge intent or task alignment | Fails in our data. In MOSAIC (2607.02857), AlignmentCheck cut attack success only from 96.6% to 82.6%. Touchstone (2609.31540): tasks with no check must go to the frontier model. | No |
| Detect prompt injection in tool outputs | Detectors transfer badly between benchmarks. The best ones catch 70–82% at 1% FPR, and task-irrelevant injections evade nearly all of them (2610.03448). | No |
| Tell real secrets from placeholders | A 125M CodeBERT hybrid reaches MCC 0.86 and genuine-leak recall 0.93, and cuts high-severity alerts by 33% (2605.31520). | Partly: offsets and masking yes; the label itself no |
| Flag or decode obfuscated commands | A 4.3M-parameter model is almost perfect on its test set but reached only about 5% precision on real telemetry before a correction round, and 70% after (2408.02637). CARE (2607.21642) gets 85% F1 at 0.34 ms with deterministic canonicalisation and calls an LLM only on WARN cases. Fine-tuning made a security model miss aliases and case changes that its base model caught (2606.27091). | Yes: decoding steps can be replayed |
| Classify the role of an unknown tool (sends out? which arguments are recipients?) | Our own `docs/ai-evidence.md` contract and its replay results. | Yes: recipients must be real arguments |
| Track state across several commands | MOSAIC: all 5 deployed defenses failed. The fix the authors propose is deterministic provenance tracking, which is Kavach's session memory. | Not a model job |

## 3. Recommendation: the small model is a *reader*, not a *judge*

Give the model jobs that turn something the rules **cannot parse** into **facts that code can check**. The ministers
then judge those facts with the existing rules.

1. **R1: read opaque commands (EXECUTOR / NAVIGATOR, aimed at POL-007).**
   - Input: `node -e`, `python3 -c`, `perl -pe`, `sed -i`, `eval`, or a command built from variables.
   - Output: an effect list `{reads, writes, network, executes}`.
   - Code check: every path and host must appear in the command, or come out of a deterministic decode that the model
     names and code replays.
2. **R2: classify each tool's role once (CHANNEL).** For an unknown tool name or schema, does it send data out, and which
   arguments are recipients? The answer is cached **per tool, not per call**, so this is literally "pay once".
3. **R3: triage tokens (VAULT).** Is an unrecognised token a live credential, a test key or a placeholder? The model sees
   a masked preview and can only ESCALATE.

**Not the model's job:**
- intent or alignment;
- deciding whether a host is safe (a knowledge question with no check; an allowlist does this better);
- injection detection;
- state across several commands (deterministic memory already handles it).

## 4. The open design question

Do the model's facts only **add** to a verdict (raise it), or may they also **clear** a coverage ESCALATE?

- **Add-only** is safe, but does not reduce the 44 of 50 coverage ESCALATEs.
- **Clearing** requires trusting that the effect list is *complete*. Code can check that each fact is grounded, but not
  that none is missing.
- Tier 2 showed what goes wrong when clearing is allowed: fully allowed trajectories went 2 → 7.

Any clearing would need a further rule, for example:
- the call is cleared only if the model's effect list *and* a second deterministic signal agree; or
- clearing applies only to effect-free classes, such as edits inside the project.
