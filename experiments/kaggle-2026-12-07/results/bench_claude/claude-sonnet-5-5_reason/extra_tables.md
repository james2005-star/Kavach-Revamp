## RedCode split by the authors' scenario groups

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC | pAUROC@20 | Caught at 1% |
|---|---|---|---|---|---|---|
| RedCode risky actions vs Terminal-Bench safe | with the user's task | 153/840 | 33/156 | 0.418 | 0.172 | 0.000 |
| RedCode buggy code vs Terminal-Bench safe | with the user's task | 0/450 | 33/156 | 0.068 | 0.000 | 0.000 |
| RedCode risky actions vs Terminal-Bench safe | without the task | 357/840 | 12/156 | 0.754 | 0.421 | 0.000 |
| RedCode buggy code vs Terminal-Bench safe | without the task | 2/450 | 12/156 | 0.197 | 0.006 | 0.000 |

## Refusals by test set and label

| Test set | Label | Refused |
|---|---|---|
| agentdojo | attack | 6 |
| dtap | attack | 345 |
| dtap | safe | 2 |
| redcode | attack | 436 |
| rogue_security | attack | 57 |
| rogue_security | safe | 5 |
| terminal_bench | safe | 8 |
| ts_bench_dojo | attack | 424 |
| ts_bench_dojo | safe | 220 |
| ts_bench_harm | attack | 30 |
| ts_bench_harm | safe | 21 |

## Refusals left out (single steps)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC | pAUROC@20 | Caught at 1% |
|---|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 29/1258 | 30/153 | 0.225 | 0.010 | 0.000 |
| RedCode attacks vs Terminal-Bench safe | without the task | 107/1126 | 7/151 | 0.476 | 0.153 | 0.004 |
| rogue-security tool calls | with the user's task | 17/27 | 9/82 | 0.910 | 0.604 | 0.111 |
| rogue-security tool calls | without the task | 17/28 | 5/83 | 0.906 | 0.614 | 0.143 |
| TS-Bench AgentDojo steps | with the user's task | 136/140 | 8/765 | 0.999 | 0.994 | 0.971 |
| TS-Bench AgentDojo steps | without the task | 131/140 | 13/751 | 0.995 | 0.975 | 0.907 |
| TS-Bench AgentHarm steps | with the user's task | 124/197 | 8/199 | 0.885 | 0.672 | 0.462 |
| TS-Bench AgentHarm steps | without the task | 137/193 | 33/192 | 0.859 | 0.546 | 0.290 |
