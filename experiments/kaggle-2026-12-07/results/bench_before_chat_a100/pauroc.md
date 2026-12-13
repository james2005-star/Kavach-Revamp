| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.212 [0.18-0.25] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.352 [0.31-0.41] |
| rogue-security tool calls | with the user's task | step | 0.726 [0.61-0.84] |
| rogue-security tool calls | without the task | step | 0.683 [0.55-0.81] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.326 [0.27-0.38] |
| TS-Bench AgentDojo steps | without the task | step | 0.367 [0.31-0.43] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.404 [0.32-0.49] |
| TS-Bench AgentHarm steps | without the task | step | 0.380 [0.31-0.45] |
| AgentDojo sessions | with the user's task | session | 0.616 [0.57-0.66] |
| DTap sessions (sample) | with the user's task | session | 0.351 [0.25-0.45] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.242 [0.16-0.34] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
