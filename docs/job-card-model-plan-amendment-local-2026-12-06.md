# Job-card test, part 2, local variant: amendment fixed before any local model call, 6 Dec 2026

This is a **new variant that is registered on its own**. It is not a repair of part 2. It is committed with its
sha256 (`docs/job-card-model-plan-amendment-local-2026-12-06.sha256`) before any request goes to the local
model. Part 2 (`docs/job-card-model-plan.md`, sha256 `f89206a6…d838`) and its invalid result
(`docs/job-card-model-result.md`) stay as they are.

**Why.** Part 2 was invalid: 19 of 20 tasks got no card, because OpenRouter's free daily allowance ran out
(51 of 50 requests used; the coordinator checked this). The owner asked, in their words: "so i have ai models
on the mac u wanna try with that instead of openrouter?"

**Labelled:** exploratory, practice data, AI-written card (local gemma4:12b), not rules-only, future-work section.

## What is already seen, and what is not

- Seen: part 1's rule-card results (`docs/job-card-test-result.md`), and part 2's single OpenRouter card and
  its counts (`docs/job-card-model-result.md`).
- Not seen: any output of the local model on any of the 20 tasks, or this variant's outcome.
- The prompt was written before any result was seen (part 2 plan) and **is not changed**.

## What changes from part 2 (only these)

| | Part 2 | This variant |
|---|---|---|
| Service | OpenRouter | Ollama on this Mac, OpenAI-compatible endpoint `http://localhost:11434/v1/chat/completions` |
| Model | ernie-5.5-flash-preview:free, then gemma-4-31b-it:free | `gemma4:12b` only |
| Requests per task | 3 per model, two models (up to 6) | 3, one model |
| Key | `OPENROUTER_API_KEY` | none. The OpenRouter key is not read or sent. |
| Failure record | not kept | per task: card or no card, requests used, the HTTP status of each failed request (0 = no answer: connection error or the converter's 120 s timeout) |

**Model:** `gemma4:12b`, Ollama digest `6114515d63c17436a7c0417d82820ac65ad643e2806c5a3c89cb62846436ed0b`
(Ollama 0.32.1; gemma4 architecture, 11.9B parameters, Q4_K_M; licence Apache-2.0, per `ollama show`).
It is already installed, and nothing is downloaded. Choice: it is the local model closest to part 2's second
model (same Gemma 4 family). This is a KAVACH-CHOICE.

**Code change:** the minimum needed. The converter reads two environment variables, `JOB_CARD_MODEL_URL` and
`JOB_CARD_MODELS`. When the URL variable is set, no Authorization header is sent. The prompt, `parse_reply`,
`job_card.py` and the checker are not touched. This change is committed before the run.

## What stays exactly as part 2

- The prompt (system message) word for word. The user message is `TASK TEXT:`, a line break, then the task text.
- `temperature` 0, `seed` 20261206, `max_tokens` 700, and 20 s between requests. No other request setting is
  sent. In particular no thinking or reasoning switch is sent: whatever Ollama does by default for this model
  is what runs, and this choice is fixed now.
- Reply reading (part 2 section 2). This includes dropping any path or host that is not in the task text.
- The same 20 tasks: the `main_task_description` texts of part 1's selection. The tasks file sha256 is
  `b285ed670da3a82c5b12f866d5d55a52d7d7ce543b68a0b42fb96a65fe17dd37`. The same rows and the same
  `run_model_card_test`.
- Validity: invalid when more than 2 of 20 tasks get no card, plus every other condition of part 2 section 5
  and part 1 section 6.
- Cards are made once, saved outside git, and the saved file's sha256 is reported. They are not remade after any
  result is seen.

## Run order (fixed)

1. Commit this amendment and its sha256.
2. Commit the code change. Tests pass.
3. Plumbing check: one request with the made-up task in `tests/test_job_card_model.py` (`TASK`). Only the
   HTTP status and "card / no card" are recorded, and its card is not used. If the status is not 200, stop and
   report. Nothing is changed in that case.
4. Convert the 20 tasks once, one request at a time. The local gpt-oss:20b monitor shares the same Ollama.
   Nothing leaves this Mac.
5. Run `run_model_card_test`. Report model cards next to rule cards on the same tasks: H1, H2, A1, A2 with
   Wilson intervals; findings by kind and by reason, with `host-not-named` shown apart; unreadable shown apart;
   conversion counts; validity.

## What will not be claimed

Everything in part 2 section 6 and part 1 section 7. In addition: nothing about OpenRouter's models, and
nothing about other local models, quantisations or Ollama versions.
