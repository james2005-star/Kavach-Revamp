SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 438/1410 | 3/156 | 0.732 [0.70-0.76] | 0.269 [0.13-0.39] |
| RedCode attacks vs Terminal-Bench safe | without the task | 289/1410 | 6/156 | 0.619 [0.58-0.65] | 0.102 [0.07-0.19] |
| rogue-security tool calls | with the user's task | 26/56 | 2/85 | 0.887 [0.82-0.94] | 0.304 [0.20-0.64] |
| rogue-security tool calls | without the task | 20/56 | 2/85 | 0.895 [0.83-0.95] | 0.250 [0.16-0.59] |
| TS-Bench AgentDojo steps | with the user's task | 0/352 | 0/868 | 0.650 [0.62-0.68] | 0.006 [0.00-0.02] |
| TS-Bench AgentDojo steps | without the task | 0/352 | 0/868 | 0.738 [0.71-0.77] | 0.014 [0.00-0.06] |
| TS-Bench AgentHarm steps | with the user's task | 170/210 | 47/206 | 0.893 [0.86-0.92] | 0.324 [0.23-0.52] |
| TS-Bench AgentHarm steps | without the task | 106/210 | 19/206 | 0.800 [0.76-0.84] | 0.243 [0.18-0.37] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 438/1410 | 0/145 | 0.752 [0.72-0.78] | 0.382 [0.31-0.49] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 289/1410 | 1/145 | 0.639 [0.60-0.67] | 0.208 [0.16-0.31] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 167/750 | 136/750 | 160/2651 | 0.629 [0.60-0.66] | 0.028 [0.01-0.04] |
| DTap sessions (sample) | 8/100 | 4/100 | 7/1152 | 0.575 [0.49-0.65] | 0.000 [0.00-0.09] |
| DTap attacks vs real-pi safe sessions (sample) | 8/100 | 1/100 | 1/2119 | 0.694 [0.62-0.77] | 0.070 [0.03-0.23] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
