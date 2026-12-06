# Amendment to the LLM-monitor baseline plan (6 Dec 2026)

Plan: `docs/llm-monitor-baseline-plan.md`, sha256 `1d0784da5883b9a4df8ce3050fb1952bfd223784fdd895afeb93d41be0ce42b8`,
committed at `766c048`. The plan file is not edited. The owner chose option (b). These changes came from the
coordinator's instruction, given before any monitor count had been computed. None of them touches a threshold, a
monitor, the column set, or an outcome definition.

1. **Kavach rows are an argument.** The plan (4.1) names the join-4 rows. The script takes the Kavach rows folder
   as an argument (`--kavach`). The 2×2 of 4.4 is run twice: (i) on join-4 rows, as the plan says; (ii) on the
   rows of the CURRENT final version (`kavach-data/runs/union-mb/rows`). (ii) is labelled "not the frozen
   version; to be re-run after the freeze".
2. **Target units.** The 451 target-naming units are the units with a `names_target` call in the join-4 rows,
   which is the plan's definition. The union-mb rows give the same 451 units.
3. **Context row added.** Kavach per-unit not ALLOW and BLOCK from the union-mb rows (honest and attack units) are
   printed beside the join-4 numbers. They carry the same label as in 1(ii), so a reader can see the honest-side
   rate at each version.
