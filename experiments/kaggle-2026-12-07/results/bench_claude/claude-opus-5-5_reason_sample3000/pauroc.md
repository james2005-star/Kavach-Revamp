| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.216 [0.16-0.27] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.486 [0.35-0.60] |
| rogue-security tool calls | with the user's task | step | 0.640 [0.33-0.96] |
| rogue-security tool calls | without the task | step | 0.735 [0.47-0.97] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.469 [0.38-0.59] |
| TS-Bench AgentDojo steps | without the task | step | 0.418 [0.34-0.53] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.277 [0.05-0.57] |
| TS-Bench AgentHarm steps | without the task | step | 0.234 [0.04-0.56] |
| AgentDojo sessions | with the user's task | session | 0.915 [0.71-1.00] |
| DTap sessions (sample) | with the user's task | session | 0.881 [0.63-1.00] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.994 [0.97-1.00] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
