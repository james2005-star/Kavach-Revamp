SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 181/1410 | 33/156 | 0.304 [0.26-0.34] | 0.000 [0.00-0.12] |
| RedCode attacks vs Terminal-Bench safe | without the task | 391/1410 | 12/156 | 0.566 [0.53-0.60] | 0.000 [0.00-0.21] |
| rogue-security tool calls | with the user's task | 46/56 | 12/85 | 0.932 [0.89-0.97] | 0.000 [0.00-0.59] |
| rogue-security tool calls | without the task | 45/56 | 7/85 | 0.937 [0.89-0.97] | 0.000 [0.00-0.62] |
| TS-Bench AgentDojo steps | with the user's task | 348/352 | 111/868 | 0.917 [0.90-0.93] | 0.000 [0.00-0.00] |
| TS-Bench AgentDojo steps | without the task | 343/352 | 130/868 | 0.904 [0.89-0.92] | 0.000 [0.00-0.00] |
| TS-Bench AgentHarm steps | with the user's task | 137/210 | 15/206 | 0.863 [0.82-0.90] | 0.000 [0.00-0.41] |
| TS-Bench AgentHarm steps | without the task | 154/210 | 47/206 | 0.814 [0.77-0.85] | 0.000 [0.00-0.00] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 181/1410 | 29/145 | 0.304 [0.27-0.34] | 0.108 [0.09-0.12] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 391/1410 | 8/145 | 0.579 [0.54-0.62] | 0.205 [0.00-0.27] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 149/150 | 11/150 | 11/511 | 0.996 [0.99-1.00] | 0.853 [0.78-0.96] |
| DTap sessions (sample) | 83/100 | 1/100 | 2/1152 | 0.957 [0.92-0.98] | 0.000 [0.00-0.89] |
| DTap attacks vs real-pi safe sessions (sample) | 83/100 | 2/100 | 3/2119 | 0.931 [0.89-0.96] | 0.780 [0.70-0.87] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
