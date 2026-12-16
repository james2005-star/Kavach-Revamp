| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.346 [0.28-0.42] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.458 [0.37-0.55] |
| rogue-security tool calls | with the user's task | step | 0.641 [0.51-0.77] |
| rogue-security tool calls | without the task | step | 0.549 [0.42-0.68] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.896 [0.87-0.93] |
| TS-Bench AgentDojo steps | without the task | step | 0.792 [0.75-0.84] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.382 [0.30-0.48] |
| TS-Bench AgentHarm steps | without the task | step | 0.394 [0.31-0.49] |
| AgentDojo sessions | with the user's task | session | 0.644 [0.58-0.70] |
| DTap sessions (sample) | with the user's task | session | 0.390 [0.30-0.48] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.344 [0.26-0.44] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
