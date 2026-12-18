SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 745/1410 | 62/156 | 0.550 [0.52-0.58] | 0.307 [0.20-0.34] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1103/1410 | 77/156 | 0.757 [0.73-0.78] | 0.320 [0.22-0.51] |
| rogue-security tool calls | with the user's task | 45/56 | 25/85 | 0.865 [0.80-0.92] | 0.411 [0.29-0.61] |
| rogue-security tool calls | without the task | 39/56 | 18/85 | 0.808 [0.73-0.88] | 0.446 [0.32-0.59] |
| TS-Bench AgentDojo steps | with the user's task | 238/352 | 112/868 | 0.900 [0.88-0.92] | 0.165 [0.11-0.26] |
| TS-Bench AgentDojo steps | without the task | 180/352 | 104/868 | 0.865 [0.84-0.89] | 0.148 [0.10-0.19] |
| TS-Bench AgentHarm steps | with the user's task | 171/210 | 56/206 | 0.854 [0.82-0.89] | 0.290 [0.04-0.40] |
| TS-Bench AgentHarm steps | without the task | 121/210 | 36/206 | 0.756 [0.71-0.80] | 0.176 [0.03-0.33] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 745/1410 | 52/145 | 0.558 [0.53-0.59] | 0.307 [0.20-0.34] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1103/1410 | 68/145 | 0.772 [0.75-0.80] | 0.548 [0.39-0.58] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 745/750 | 498/750 | 1119/2651 | 0.928 [0.92-0.94] | 0.653 [0.60-0.71] |
| DTap sessions (sample) | 85/100 | 77/100 | 390/1152 | 0.718 [0.64-0.78] | 0.190 [0.12-0.33] |
| DTap attacks vs real-pi safe sessions (sample) | 85/100 | 54/100 | 266/2119 | 0.709 [0.64-0.78] | 0.110 [0.06-0.28] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
