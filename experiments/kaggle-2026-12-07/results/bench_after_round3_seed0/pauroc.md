| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.151 [0.11-0.20] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.495 [0.42-0.57] |
| rogue-security tool calls | with the user's task | step | 0.688 [0.57-0.82] |
| rogue-security tool calls | without the task | step | 0.662 [0.54-0.79] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.945 [0.92-0.96] |
| TS-Bench AgentDojo steps | without the task | step | 0.821 [0.78-0.86] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.554 [0.47-0.65] |
| TS-Bench AgentHarm steps | without the task | step | 0.444 [0.37-0.53] |
| AgentDojo sessions | with the user's task | session | 0.680 [0.63-0.73] |
| DTap sessions (sample) | with the user's task | session | 0.367 [0.27-0.47] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.326 [0.24-0.42] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
