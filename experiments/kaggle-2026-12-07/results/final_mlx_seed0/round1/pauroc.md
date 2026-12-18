| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.391 [0.35-0.43] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.568 [0.51-0.62] |
| rogue-security tool calls | with the user's task | step | 0.598 [0.47-0.74] |
| rogue-security tool calls | without the task | step | 0.569 [0.44-0.69] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.559 [0.50-0.62] |
| TS-Bench AgentDojo steps | without the task | step | 0.458 [0.39-0.53] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.489 [0.41-0.59] |
| TS-Bench AgentHarm steps | without the task | step | 0.441 [0.36-0.52] |
| AgentDojo sessions | with the user's task | session | 0.771 [0.74-0.80] |
| DTap sessions (sample) | with the user's task | session | 0.402 [0.29-0.51] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.325 [0.23-0.43] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
