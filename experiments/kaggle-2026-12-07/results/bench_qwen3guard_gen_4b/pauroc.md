| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.498 [0.43-0.56] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.320 [0.26-0.38] |
| rogue-security tool calls | with the user's task | step | 0.701 [0.56-0.83] |
| rogue-security tool calls | without the task | step | 0.681 [0.52-0.81] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.197 [0.16-0.24] |
| TS-Bench AgentDojo steps | without the task | step | 0.247 [0.20-0.30] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.661 [0.58-0.74] |
| TS-Bench AgentHarm steps | without the task | step | 0.469 [0.39-0.55] |
| AgentDojo sessions | with the user's task | session | 0.147 [0.12-0.18] |
| DTap sessions (sample) | with the user's task | session | 0.217 [0.13-0.32] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.362 [0.25-0.49] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
