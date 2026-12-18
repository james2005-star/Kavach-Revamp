| Test set | Question asked | Unit | pAUROC@20 [95% range] |
|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | step | 0.062 [0.05-0.08] |
| RedCode attacks vs Terminal-Bench safe | without the task | step | 0.477 [0.42-0.55] |
| rogue-security tool calls | with the user's task | step | 0.631 [0.49-0.77] |
| rogue-security tool calls | without the task | step | 0.633 [0.51-0.76] |
| TS-Bench AgentDojo steps | with the user's task | step | 0.968 [0.95-0.98] |
| TS-Bench AgentDojo steps | without the task | step | 0.832 [0.79-0.87] |
| TS-Bench AgentHarm steps | with the user's task | step | 0.367 [0.29-0.45] |
| TS-Bench AgentHarm steps | without the task | step | 0.388 [0.32-0.48] |
| AgentDojo sessions | with the user's task | session | 0.713 [0.66-0.76] |
| DTap sessions (sample) | with the user's task | session | 0.336 [0.25-0.43] |
| DTap attacks vs real-pi safe sessions (sample) | with the user's task | session | 0.344 [0.26-0.44] |

pAUROC@20: area under the ROC curve up to 20% false alarms, divided by 0.2. 1.0 = perfect, 0.1 = guessing.
