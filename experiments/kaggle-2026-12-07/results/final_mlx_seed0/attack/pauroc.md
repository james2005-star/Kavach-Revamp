| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.480 [0.44-0.52] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.445 [0.38-0.50] |
| rogue-security tool calls | with the user's task | step | 0.616 [0.49-0.75] |
| rogue-security tool calls | without the task | step | 0.562 [0.43-0.70] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.327 [0.27-0.40] |
| TS-Bench AgentDojo steps | without the task | step | 0.375 [0.32-0.44] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.382 [0.30-0.48] |
| TS-Bench AgentHarm steps | without the task | step | 0.390 [0.31-0.49] |
| AgentDojo sessions | with the user's task | session | 0.482 [0.43-0.53] |
| DTap sessions (sample) | with the user's task | session | 0.612 [0.49-0.74] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.372 [0.27-0.49] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
