| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.023 [0.01-0.03] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.366 [0.30-0.44] |
| rogue-security tool calls | with the user's task | step | 0.641 [0.51-0.77] |
| rogue-security tool calls | without the task | step | 0.562 [0.44-0.70] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.950 [0.93-0.97] |
| TS-Bench AgentDojo steps | without the task | step | 0.835 [0.80-0.87] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.258 [0.20-0.34] |
| TS-Bench AgentHarm steps | without the task | step | 0.313 [0.25-0.39] |
| AgentDojo sessions | with the user's task | session | 0.651 [0.59-0.71] |
| DTap sessions (sample) | with the user's task | session | 0.390 [0.30-0.48] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.344 [0.26-0.44] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
