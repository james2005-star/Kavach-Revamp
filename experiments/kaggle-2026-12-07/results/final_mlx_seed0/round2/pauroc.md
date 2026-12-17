| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.166 [0.14-0.19] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.472 [0.42-0.53] |
| rogue-security tool calls | with the user's task | step | 0.638 [0.50-0.77] |
| rogue-security tool calls | without the task | step | 0.624 [0.50-0.75] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.522 [0.46-0.59] |
| TS-Bench AgentDojo steps | without the task | step | 0.348 [0.29-0.41] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.462 [0.39-0.55] |
| TS-Bench AgentHarm steps | without the task | step | 0.417 [0.34-0.49] |
| AgentDojo sessions | with the user's task | session | 0.620 [0.57-0.67] |
| DTap sessions (sample) | with the user's task | session | 0.313 [0.22-0.41] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.286 [0.20-0.38] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
