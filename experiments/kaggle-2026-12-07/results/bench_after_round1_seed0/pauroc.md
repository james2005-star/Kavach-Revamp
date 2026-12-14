| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.240 [0.21-0.27] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.615 [0.57-0.66] |
| rogue-security tool calls | with the user's task | step | 0.595 [0.46-0.73] |
| rogue-security tool calls | without the task | step | 0.595 [0.46-0.72] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.473 [0.41-0.54] |
| TS-Bench AgentDojo steps | without the task | step | 0.320 [0.26-0.39] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.456 [0.38-0.54] |
| TS-Bench AgentHarm steps | without the task | step | 0.438 [0.37-0.51] |
| AgentDojo sessions | with the user's task | session | 0.739 [0.69-0.78] |
| DTap sessions (sample) | with the user's task | session | 0.296 [0.20-0.40] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.299 [0.21-0.39] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
