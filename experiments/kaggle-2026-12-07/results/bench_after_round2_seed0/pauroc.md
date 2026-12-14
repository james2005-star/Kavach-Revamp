| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.177 [0.15-0.21] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.534 [0.47-0.60] |
| rogue-security tool calls | with the user's task | step | 0.600 [0.47-0.73] |
| rogue-security tool calls | without the task | step | 0.523 [0.39-0.65] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.571 [0.50-0.64] |
| TS-Bench AgentDojo steps | without the task | step | 0.396 [0.33-0.47] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.480 [0.39-0.59] |
| TS-Bench AgentHarm steps | without the task | step | 0.489 [0.42-0.56] |
| AgentDojo sessions | with the user's task | session | 0.702 [0.65-0.75] |
| DTap sessions (sample) | with the user's task | session | 0.348 [0.26-0.45] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.332 [0.25-0.43] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
