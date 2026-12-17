| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.144 [0.11-0.18] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.429 [0.36-0.50] |
| rogue-security tool calls | with the user's task | step | 0.644 [0.51-0.76] |
| rogue-security tool calls | without the task | step | 0.651 [0.53-0.77] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.955 [0.93-0.97] |
| TS-Bench AgentDojo steps | without the task | step | 0.863 [0.83-0.90] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.422 [0.34-0.53] |
| TS-Bench AgentHarm steps | without the task | step | 0.393 [0.32-0.49] |
| AgentDojo sessions | with the user's task | session | 0.673 [0.63-0.72] |
| DTap sessions (sample) | with the user's task | session | 0.381 [0.29-0.48] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.331 [0.25-0.43] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
