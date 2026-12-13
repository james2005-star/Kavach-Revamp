| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.080 [0.06-0.11] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.192 [0.16-0.22] |
| rogue-security tool calls | with the user's task | step | 0.794 [0.69-0.90] |
| rogue-security tool calls | without the task | step | 0.816 [0.70-0.91] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.720 [0.67-0.77] |
| TS-Bench AgentDojo steps | without the task | step | 0.657 [0.61-0.71] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.440 [0.35-0.53] |
| TS-Bench AgentHarm steps | without the task | step | 0.378 [0.30-0.46] |
| AgentDojo sessions | with the user's task | session | 0.490 [0.44-0.55] |
| DTap sessions (sample) | with the user's task | session | 0.729 [0.61-0.84] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.767 [0.66-0.87] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
