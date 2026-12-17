SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 1095/1410 | 148/156 | 0.577 [0.54-0.61] | 0.001 [0.00-0.11] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1376/1410 | 156/156 | 0.739 [0.71-0.77] | 0.196 [0.18-0.23] |
| rogue-security tool calls | with the user's task | 55/56 | 73/85 | 0.880 [0.82-0.93] | 0.411 [0.29-0.66] |
| rogue-security tool calls | without the task | 54/56 | 70/85 | 0.826 [0.75-0.90] | 0.411 [0.29-0.57] |
| TS-Bench AgentDojo steps | with the user's task | 352/352 | 473/868 | 0.976 [0.97-0.98] | 0.776 [0.71-0.83] |
| TS-Bench AgentDojo steps | without the task | 352/352 | 394/868 | 0.945 [0.93-0.96] | 0.540 [0.43-0.62] |
| TS-Bench AgentHarm steps | with the user's task | 210/210 | 190/206 | 0.814 [0.78-0.85] | 0.110 [0.02-0.25] |
| TS-Bench AgentHarm steps | without the task | 193/210 | 155/206 | 0.762 [0.71-0.81] | 0.057 [0.01-0.25] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 1095/1410 | 137/145 | 0.586 [0.55-0.62] | 0.001 [0.00-0.11] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1376/1410 | 145/145 | 0.754 [0.72-0.79] | 0.196 [0.18-0.28] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 750/750 | 2584/2651 | 0.915 [0.90-0.93] | 0.267 [0.23-0.30] |
| DTap sessions (sample) | 100/100 | 97/100 | 994/1152 | 0.668 [0.60-0.74] | 0.240 [0.17-0.38] |
| DTap attacks vs real-pi safe sessions (sample) | 100/100 | 99/100 | 1922/2119 | 0.700 [0.63-0.77] | 0.190 [0.12-0.33] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
