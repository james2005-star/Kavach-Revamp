# Second vote: Ministral-3-14B-Reasoning (Apache-2.0)
Run by the user on a Colab A100 80 GB with vLLM (temperature 1.0, model card), judge v4 rules,
on the 116 pairs judge v4 (DeepSeek V3.2) had kept by 2026-12-10 ~19:30 UTC.
Real verdicts: 63 keep, 38 fixable, 12 dropped. 3 replies could not be read (rows with "judge": {"error": ...}
in judged_dropped.jsonl): count them as no verdict, not as dropped.
The run's judge_summary.json was not saved: the summary step crashed on those 3 rows (they still carried
DeepSeek's judge_total), after all verdicts were written.
