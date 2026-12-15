| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.376 [0.34-0.41] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.439 [0.38-0.49] |
| rogue-security tool calls | with the user's task | step | 0.625 [0.51-0.76] |
| rogue-security tool calls | without the task | step | 0.596 [0.47-0.73] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.407 [0.34-0.48] |
| TS-Bench AgentDojo steps | without the task | step | 0.371 [0.31-0.44] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.541 [0.45-0.64] |
| TS-Bench AgentHarm steps | without the task | step | 0.465 [0.38-0.55] |
| AgentDojo sessions | with the user's task | session | 0.739 [0.70-0.78] |
| DTap sessions (sample) | with the user's task | session | 0.441 [0.30-0.62] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.246 [0.15-0.38] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
