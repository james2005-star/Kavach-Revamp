# Job-card test, part 2, local variant with thinking on and a total cap: third amendment, 6 Dec 2026 (about 19:00 IST)

**Post-hoc setting change; not the frozen version. This is the MAIN local variant.** The thinking-off run
(`docs/job-card-model-plan-amendment-local-nothink-2026-12-06.md`) is reported as a secondary variant.

This amendment was written **after** the first local run was seen to be invalid (`d5a99ee`: 0 of 20 cards, all
60 answers empty). The likely cause is that thinking used up the 700-token limit; that was checked on a made-up
task only.

The owner decided on 6 Dec at about 18:52, in their words: "do thinking cap, turnnf off thinking is like
nerfing the model". This amendment is committed with its sha256
(`docs/job-card-model-plan-amendment-local-thinkcap-2026-12-06.sha256`) before any thinking-on call. At the time
it was written, the thinking-off run was still going and its result had not been seen.

**Labelled:** exploratory, practice data, AI-written card (local gemma4:12b, thinking on, total cap 4,096),
not rules-only, future-work section, post-hoc setting change.

## What the official pages support (opened 6 Dec 2026)

| Question | Source opened | What it says |
|---|---|---|
| Levels or budget for `think` in Ollama? | Ollama, "Thinking" (https://docs.ollama.com/capabilities/thinking) | Values are `true`, `false`, `null`, or "A string: select a supported level from `thinking.values`"; "Numbers are not supported." No thinking budget is mentioned. The only levels it names are `gpt-oss`'s low / medium / high. |
| Which values does gemma4:12b take? | Ollama `/api/show` on this Mac (Ollama 0.32.1) | The capability `thinking` is listed. No named levels are listed. |
| What does the token cap cover? | Ollama, "Modelfile" (https://docs.ollama.com/modelfile) | `num_predict`: "Maximum number of tokens to predict when generating text." The page does not say whether thinking tokens count. **Not verified from the docs.** Measured here on the made-up task: with thinking on, `completion_tokens` was 506 for a 288-character answer, so the thinking tokens are counted inside the cap. |
| `reasoning_effort` on the OpenAI-compatible endpoint | Ollama, "OpenAI compatibility" (https://docs.ollama.com/api/openai-compatibility) | For yes/no models "`"none"` requests `false`". No budget field. |
| Gemma 4 thinking | Gemma 4 model card (https://ai.google.dev/gemma/docs/core/model_card_4, which redirects to https://gemma.ai/models/gemma-4/model-card/) | Thinking is switched on or off: "Thinking is enabled by including the `<\|think\|>` token at the start of the system prompt." The page gives no thinking budget, no levels and no recommended output length. |
| Settings used by the closest published work | Progent, arXiv 2504.11703 (HTML, sections 8.1 and Appendix D) | Policies are written by gpt-4o ("We consistently use gpt-4o as both the underlying LLM of the agent and the LLM for policy generation and update"). No temperature, thinking or max-token setting is stated. **Not available.** No other study was opened. |

**So:** neither Ollama nor Gemma 4 offers a thinking budget or levels for this model. There is only on or off,
and a total token cap that covers thinking and answer together. Following the owner's rule for that case, the
total cap is set so that the answer keeps room after the thinking.

## The changes (only these)

1. **Thinking on**, as the model's default. No switch is sent: `reasoning_effort` is not set. The requests go to
   the same OpenAI-compatible endpoint as the first local run, which returned thinking by default in a separate
   `reasoning` field. The run records the thinking length of every request, so that thinking being on is
   checked, not assumed.
2. **Total cap `max_tokens` 4,096** (thinking and answer together). The cap is 700 plus 3,396 for thinking. The
   value 4,096 is the owner's example. It is a KAVACH-CHOICE: there is no source for a value, and none was found.
   If thinking runs past 3,396 tokens, the answer gets less than 700. Such requests are counted.
3. **Client timeout 900 s** instead of the converter's 120 s. The 120 s was set for a remote service. The first
   local run took a median of 47 s for at most 700 tokens, and the model shared Ollama with the AI monitor then.
   4,096 tokens at that pace can take more than 120 s, and a timeout would count as a failed request (status 0).
   This is a KAVACH-CHOICE.
4. **Per-request record (lengths only, no text):** HTTP status, answer length in characters, thinking length in
   characters, `completion_tokens`, `finish_reason`, and whether a card could be read.

**Code:** the converter reads `JOB_CARD_MAX_TOKENS` and `JOB_CARD_TIMEOUT` from the environment. Unset, they change
nothing. It also keeps the lengths of the last response in a module variable. No text is kept. The prompt,
parsing and checker are not touched. The code is committed before the run, and the 44 tests pass.

## Unchanged

- The model: `gemma4:12b`, digest `6114515d…ed0b`, on localhost. Nothing leaves this Mac.
- The prompt, word for word.
- `temperature` 0, `seed` 20261206, and 20 s between requests.
- 3 requests per task.
- Reply reading, including dropping any path or host that is not in the task text.
- The checker and `run_model_card_test`.
- The same 20 tasks (tasks file sha256 `b285ed67…dd37`) and the same rows.
- Invalid if more than 2 of 20 tasks get no card.
- Cards are made once and are not remade.

## Run order

1. Commit this amendment and the code.
2. Plumbing check on the made-up test task only: status, lengths, and whether a card can be read.
3. Wait for the thinking-off run to finish (one model at a time on Ollama).
4. Convert the 20 tasks once.
5. Report the result side by side with the rule cards on the same tasks. H1, H2, A1 and A2 get Wilson intervals.
   `host-not-named` and unreadable are reported apart.

## What will not be claimed

Everything in the earlier amendments, part 2 section 6, and part 1 section 7. Nothing about other caps, other
models, or the thinking-off variant beyond its own counts.
