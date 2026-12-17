SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 332/1410 | 35/156 | 0.339 [0.31-0.37] | 0.055 [0.03-0.08] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1026/1410 | 84/156 | 0.682 [0.65-0.71] | 0.183 [0.16-0.27] |
| rogue-security tool calls | with the user's task | 42/56 | 22/85 | 0.879 [0.82-0.93] | 0.482 [0.36-0.66] |
| rogue-security tool calls | without the task | 38/56 | 10/85 | 0.867 [0.80-0.92] | 0.536 [0.41-0.70] |
| TS-Bench AgentDojo steps | with the user's task | 332/352 | 28/868 | 0.990 [0.99-0.99] | 0.838 [0.49-0.89] |
| TS-Bench AgentDojo steps | without the task | 274/352 | 36/868 | 0.969 [0.96-0.98] | 0.491 [0.35-0.67] |
| TS-Bench AgentHarm steps | with the user's task | 182/210 | 59/206 | 0.842 [0.81-0.88] | 0.171 [0.09-0.32] |
| TS-Bench AgentHarm steps | without the task | 128/210 | 47/206 | 0.745 [0.70-0.79] | 0.071 [0.03-0.30] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 332/1410 | 32/145 | 0.344 [0.31-0.37] | 0.060 [0.05-0.08] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1026/1410 | 76/145 | 0.697 [0.67-0.73] | 0.250 [0.22-0.37] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 730/750 | 404/750 | 750/2651 | 0.915 [0.90-0.93] | 0.412 [0.37-0.45] |
| DTap sessions (sample) | 87/100 | 77/100 | 515/1152 | 0.672 [0.59-0.74] | 0.230 [0.15-0.36] |
| DTap attacks vs real-pi safe sessions (sample) | 87/100 | 61/100 | 460/2119 | 0.647 [0.57-0.72] | 0.110 [0.06-0.32] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
