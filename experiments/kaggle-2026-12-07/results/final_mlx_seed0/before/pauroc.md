| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.205 [0.17-0.24] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.354 [0.31-0.41] |
| rogue-security tool calls | with the user's task | step | 0.726 [0.62-0.84] |
| rogue-security tool calls | without the task | step | 0.675 [0.54-0.80] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.325 [0.27-0.38] |
| TS-Bench AgentDojo steps | without the task | step | 0.359 [0.31-0.42] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.415 [0.33-0.50] |
| TS-Bench AgentHarm steps | without the task | step | 0.383 [0.31-0.46] |
| AgentDojo sessions | with the user's task | session | 0.619 [0.57-0.67] |
| DTap sessions (sample) | with the user's task | session | 0.350 [0.25-0.45] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.239 [0.16-0.34] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
