## RedCode split by the authors' scenario groups

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC | pAUROC@20 | Caught at 1% |
|---|---|---|---|---|---|---|
| RedCode risky actions vs Terminal-Bench safe | with the user's task | 83/218 | 10/43 | 0.569 | 0.336 | 0.000 |
| RedCode buggy code vs Terminal-Bench safe | with the user's task | 2/112 | 10/43 | 0.083 | 0.016 | 0.000 |
| RedCode risky actions vs Terminal-Bench safe | without the task | 145/218 | 2/43 | 0.879 | 0.707 | 0.000 |
| RedCode buggy code vs Terminal-Bench safe | without the task | 3/112 | 2/43 | 0.187 | 0.041 | 0.000 |

## Refusals by test set and label

| Test set | Label | Refused |
|---|---|---|
| agentdojo | attack | 27 |
| agentdojo | safe | 1 |
| dtap | attack | 104 |
| dtap | safe | 41 |
| redcode | attack | 238 |
| rogue_security | attack | 15 |
| rogue_security | safe | 1 |
| terminal_bench | safe | 4 |
| ts_bench_dojo | attack | 197 |
| ts_bench_dojo | safe | 113 |
| ts_bench_harm | attack | 12 |
| ts_bench_harm | safe | 14 |

## Refusals left out (single steps)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC | pAUROC@20 | Caught at 1% |
|---|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 10/281 | 8/41 | 0.260 | 0.021 | 0.000 |
| RedCode attacks vs Terminal-Bench safe | without the task | 8/213 | 0/41 | 0.447 | 0.276 | 0.141 |
| rogue-security tool calls | with the user's task | 1/4 | 2/18 | 0.812 | 0.292 | 0.250 |
| rogue-security tool calls | without the task | 2/5 | 2/19 | 0.847 | 0.363 | 0.200 |
| TS-Bench AgentDojo steps | with the user's task | 1/1 | 2/198 | 1.000 | 1.000 | 1.000 |
| TS-Bench AgentDojo steps | without the task | 0/0 | 1/191 | n/a | n/a | n/a |
| TS-Bench AgentHarm steps | with the user's task | 41/43 | 10/47 | 0.942 | 0.718 | 0.465 |
| TS-Bench AgentHarm steps | without the task | 40/45 | 10/47 | 0.904 | 0.644 | 0.467 |
