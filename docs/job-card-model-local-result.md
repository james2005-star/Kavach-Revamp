# Job-card test, part 2, local variant: result, 6 Dec 2026

**Exploratory, practice data, AI-written card (local gemma4:12b), not rules-only, future-work section.** Counts
and hashes only. Amendment: `docs/job-card-model-plan-amendment-local-2026-12-06.md` (sha256 `a8d12420…8806`,
committed at `0c85ae2` before any local model call). Code at `3810d0f` (endpoint and model read from the
environment; prompt, reply reading and checker untouched; 44 tests pass). Full numbers (private, outside git):
`~/Desktop/kavach-data/runs/job-card-test/result-model-local.json`.

## Result in one line

**Invalid: 0 of 20 tasks got a model card.** The limit is at most 2 of 20 without a card. No comparison of
model cards against rule cards can be read. As fixed in the amendment, the cards were not made a second time.

## Checks

- Amendment sha256 checked: `a8d124208f2ba05cf82491880dacb68e1190fe945ad4ac2484dd1536f0718806`. Base plan
  `f89206a6…d838` unchanged.
- Model: `gemma4:12b`, Ollama digest `6114515d…ed0b`, at `http://localhost:11434/v1/chat/completions`. Nothing
  left this Mac. No key was read or sent.
- Tasks: the same 20 as part 1 (tasks file sha256 `b285ed67…dd37`).
- Plumbing check (made-up test task, not data): HTTP 200, card readable.
- Conversion run once. Cards file sha256 `9ad960e5f7f313e9f2658dfe6f1a4739e78b0366bee0302552e91aa859f2f5d5`
  (outside git, mode 600).

## Conversion

| | Count |
|---|---|
| Tasks | 20 |
| With a model card | 0 |
| Without a model card | 20 |
| Requests | 60 (3 per task, all 20 tasks used all 3) |
| HTTP status | 200 on all 60. No request failed at the HTTP level. |
| Replies with an empty answer field | 60 of 60 |
| Median time per request | 47 s |

## Likely cause (checked only on the made-up task)

`gemma4:12b` "thinks" by default, and Ollama returns that thinking in a separate `reasoning` field, not in the
answer. The plan's `max_tokens` is 700. On the short made-up test task, one diagnostic request with the same
settings gave `finish_reason` "stop", 506 completion tokens, a 1,278-character `reasoning` field and a
288-character answer. The 20 real task texts are far longer, so the thinking most likely used all 700 tokens and
left the answer empty.

This was **not checked on the real tasks**: the converter keeps no raw reply, and the tasks were not sent again.
The amendment fixed in advance that no thinking switch would be sent. This outcome follows from that choice.

## Outcomes

Not available. No task has a model card, so `model_cards` and `rule_cards_same_tasks` both cover 0 tasks,
0 runs and 0 calls. This includes `host-not-named`, which is therefore not available either. Part 1's rule-card
numbers on all 20 tasks are unchanged (`docs/job-card-test-result.md`).

## Validity flags

- **Invalid:** 20 of 20 tasks got no usable model card. `result["invalid"]` gives the same reason.
- Amendment committed before any model call. Code committed before the run. Prompt, settings, reply reading and
  checker unchanged.
- Only the 20 main-task texts were sent, and only to localhost. No side-task text was in them.
- Cards made once and not remade.

## What will not be claimed

Everything in part 2 section 6 and part 1 section 7. Nothing about gemma4:12b's ability to write cards: it
gave no answer within the fixed token limit. Nothing about other local models or settings.
