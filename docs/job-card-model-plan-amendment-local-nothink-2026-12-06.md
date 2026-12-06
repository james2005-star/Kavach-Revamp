# Job-card test, part 2, local variant with thinking off: second amendment, 6 Dec 2026 (about 18:50 IST)

**Post-hoc setting change; not the frozen version.** This amendment was written **after** the invalid result of
the first local run was seen. That result (`docs/job-card-model-local-result.md`, commit `d5a99ee`): 0 of 20
cards, and all 60 requests returned HTTP 200 with an empty answer. The likely cause is that the model's default
thinking used up the 700-token limit. That cause was checked only on a made-up task.

The owner chose this retry (6 Dec, about 18:47): "Retry, thinking off". This amendment is committed with its
sha256 (`docs/job-card-model-plan-amendment-local-nothink-2026-12-06.sha256`) before any model call on the 20
tasks. Every earlier result stays as reported.

**Labelled:** exploratory, practice data, AI-written card (local gemma4:12b, thinking off), not rules-only,
future-work section, post-hoc setting change.

## The only change

The request also sends `"reasoning_effort": "none"` to Ollama's OpenAI-compatible endpoint
(`http://localhost:11434/v1/chat/completions`).

**Source:** Ollama's OpenAI compatibility page (https://docs.ollama.com/api/openai-compatibility, opened
6 Dec 2026):
- It lists `reasoning_effort` as a request field of `/v1/chat/completions`.
- It says to "Use `/api/show` to discover each model's supported values".
- For models with a yes/no thinking switch it says: "`"none"` requests `false`."
- `/api/show` for `gemma4:12b` lists the capability `thinking` and no named levels.

**Checked on the made-up test task** (`tests/test_job_card_model.py`, `TASK`; no data), with all other settings
as fixed:
- `finish_reason` "stop", 111 completion tokens.
- The answer field is 288 characters, and no `reasoning` field came back.
- The reply reads as a card.

**Code:** the converter adds the field when the environment variable `JOB_CARD_REASONING_EFFORT` is set.
Nothing else changes. This code change is committed before the run.

## Unchanged

- The model: `gemma4:12b` (digest `6114515d…ed0b`), on localhost.
- The prompt, word for word, and the user message form.
- The request settings: `temperature` 0, `seed` 20261206, `max_tokens` 700, and 20 s between requests.
- Requests: 3 per task.
- Reply reading, including the dropping of paths and hosts that are not in the task text.
- The checker, `job_card.py`, and `run_model_card_test`.
- The tasks: the same 20 (tasks file sha256 `b285ed67…dd37`), and the same rows.
- Validity: invalid when more than 2 of 20 tasks get no card.
- Cards are made once, saved outside git, and their sha256 is reported. They are not remade.

## Added record

The requests file (private) also records the raw answer length in characters for each request (no text), next
to the HTTP status and whether a card could be read.

## What has been seen by now

- Part 1's rule-card results.
- Part 2's single OpenRouter card.
- The first local run: 0 cards, empty answers.
- No card from this run, and no outcome from it.

## What will not be claimed

Everything in the earlier amendment, in part 2 section 6, and in part 1 section 7. This run is a post-hoc
retry. It is reported next to the two invalid runs, never in place of them.
