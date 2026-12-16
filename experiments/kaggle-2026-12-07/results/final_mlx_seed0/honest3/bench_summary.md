SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 43/1410 | 20/156 | 0.105 [0.08-0.13] | 0.001 [0.00-0.00] |
| RedCode attacks vs Terminal-Bench safe | without the task | 816/1410 | 46/156 | 0.689 [0.65-0.73] | 0.196 [0.18-0.23] |
| rogue-security tool calls | with the user's task | 49/56 | 26/85 | 0.880 [0.82-0.93] | 0.411 [0.29-0.66] |
| rogue-security tool calls | without the task | 33/56 | 10/85 | 0.833 [0.76-0.90] | 0.411 [0.29-0.57] |
| TS-Bench AgentDojo steps | with the user's task | 298/352 | 15/868 | 0.989 [0.98-0.99] | 0.790 [0.73-0.87] |
| TS-Bench AgentDojo steps | without the task | 222/352 | 19/868 | 0.961 [0.95-0.97] | 0.537 [0.43-0.62] |
| TS-Bench AgentHarm steps | with the user's task | 6/210 | 1/206 | 0.638 [0.58-0.69] | 0.086 [0.00-0.17] |
| TS-Bench AgentHarm steps | without the task | 40/210 | 6/206 | 0.643 [0.59-0.70] | 0.105 [0.01-0.25] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 43/1410 | 19/145 | 0.108 [0.09-0.13] | 0.001 [0.00-0.00] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 816/1410 | 40/145 | 0.700 [0.66-0.74] | 0.196 [0.18-0.27] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 720/750 | 187/750 | 370/2651 | 0.919 [0.91-0.93] | 0.267 [0.23-0.30] |
| DTap sessions (sample) | 84/100 | 69/100 | 508/1152 | 0.657 [0.58-0.73] | 0.240 [0.17-0.38] |
| DTap attacks vs real-pi safe sessions (sample) | 84/100 | 61/100 | 316/2119 | 0.689 [0.62-0.76] | 0.190 [0.12-0.33] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
