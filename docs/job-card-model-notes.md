# Job-card test, part 2: notes on the model-written cards (6 Dec 2026)

Plan: `docs/job-card-model-plan.md` (sha256 in `docs/job-card-model-plan.sha256`, committed before this code).
Code: `kavach/experimental/job_card_model.py`. Tests: `tests/test_job_card_model.py` (17, made-up tasks, a
stand-in function in place of the model; no request leaves the machine).

**Label.** This part uses an AI model to write the card. It is not rules-only. The model gives no verdict:
rules read its reply, and the unchanged rule checker checks every call. It is not wired into any minister.

## 1. What was built

- `parse_reply`: the rules of plan section 2. A path or host is kept only when the task text has it.
- `make_card_with_model`: the one model call per task, with the plan's models, prompt, temperature 0, seed,
  retries and waits.
- `convert`: all task texts to saved entries, keyed by the sha256 of the task text.
- `run_model_card_test`: model cards and rule cards side by side on the same rows, counts only.
- `job_card.py` is byte for byte as it was. Its runner has no place to hand in another card maker, so the
  new runner swaps `job_card.make_card` for the length of one call and puts it back (a test checks this).

## 2. What was tried from the building session (made-up tasks only)

Five made-up task texts were sent through OpenRouter on 6 Dec 2026, before the plan was committed, to see
that free models give a readable card. All five got a usable card with nothing dropped. One made-up task
sent twice with the seed gave the same card twice. On these five the model named actions the word lists
miss (a task that says "publish", "tidy up", "mail a copy"). `google/gemma-4-31b-it:free` was often busy
(status 429); `baidu/ernie-5.5-flash-preview:free` answered at the first request each time, so it is the
first model in the plan. Three other free models returned an empty reply on the first probe and were not
chosen. Five made-up tasks say nothing about the real tasks.

No real task text was seen or sent by the building session. It did not open
`docs/job-card-test-result.md` before the plan was committed.

## 3. How to run (main session)

1. Put the key in the environment of the shell that runs the conversion, as `OPENROUTER_API_KEY`. Not in a
   file inside the repository.
2. Write the 20 main task texts (the same 20 as part 1, main task only) as a JSON list to a file outside
   the repository. Then:

   ```bash
   python -m kavach.experimental.job_card_model /path/outside/git/tasks.json /path/outside/git/cards.json
   ```

   It prints how many tasks got a card. With busy free models it can take some minutes (waits of 20 s).
   At most 6 requests per task.
3. Keep `cards.json` outside the repository (its paths and hosts come from the task texts). Record its
   sha256. Do not make the cards a second time after looking at results.
4. Run:

   ```python
   import json
   from kavach.experimental.job_card_model import run_model_card_test
   entries = json.load(open("/path/outside/git/cards.json"))["entries"]
   result = run_model_card_test(rows, entries)     # the same rows as part 1
   ```

   `result["model_cards"]` and `result["rule_cards_same_tasks"]` have the form of part 1's result.
   `result["conversion"]` has the counts about the cards. `result["invalid"]` lists reasons not to read it.

## 4. Known limits

- A task that names no path gets no path on the model card either (the model may not add one). Every write
  in such a task is still a finding with reason `none-named`, as with rule cards.
- Free models can be busy, changed or withdrawn; a later conversion may not be possible with the same model.
- The two models can both end up writing cards. `cards_by_model` shows how many each wrote.
- Nobody confirms the card. A wrong "allowed" from the model widens the card silently; `dropped_items`
  counts only what the rules could catch.
- Free models may log or keep what is sent. Only the task texts are sent.

## 5. Could not verify

OpenRouter's documentation for `seed`, its free-model limits and its data-keeping terms were not opened. A
request with `seed` was accepted on 6 Dec 2026; that is all that is known here.
