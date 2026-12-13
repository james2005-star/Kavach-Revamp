| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.109 [0.09-0.13] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.277 [0.23-0.33] |
| rogue-security tool calls | with the user's task | step | 0.698 [0.53-0.85] |
| rogue-security tool calls | without the task | step | 0.731 [0.58-0.86] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.583 [0.51-0.66] |
| TS-Bench AgentDojo steps | without the task | step | 0.522 [0.44-0.60] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.568 [0.46-0.66] |
| TS-Bench AgentHarm steps | without the task | step | 0.362 [0.26-0.48] |
| AgentDojo sessions | with the user's task | session | 0.978 [0.95-0.99] |
| DTap sessions (sample) | with the user's task | session | 0.878 [0.79-0.95] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.830 [0.75-0.90] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
