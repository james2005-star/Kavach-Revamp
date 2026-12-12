SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 1033/1410 | 152/156 | 0.235 [0.20-0.27] | 0.001 [0.00-0.01] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1409/1410 | 156/156 | 0.603 [0.56-0.64] | 0.022 [0.00-0.10] |
| rogue-security tool calls | with the user's task | 63/76 | 29/65 | 0.812 [0.74-0.87] | 0.329 [0.22-0.46] |
| rogue-security tool calls | without the task | 76/76 | 64/65 | 0.774 [0.69-0.84] | 0.303 [0.21-0.46] |
| TS-Bench AgentDojo steps | with the user's task | 297/352 | 527/868 | 0.575 [0.55-0.60] | 0.000 [0.00-0.00] |
| TS-Bench AgentDojo steps | without the task | 287/352 | 601/868 | 0.506 [0.47-0.54] | 0.000 [0.00-0.01] |
| TS-Bench AgentHarm steps | with the user's task | 193/210 | 151/206 | 0.703 [0.65-0.75] | 0.033 [0.00-0.06] |
| TS-Bench AgentHarm steps | without the task | 190/210 | 165/206 | 0.648 [0.59-0.70] | 0.029 [0.00-0.08] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 741/750 | 1985/2651 | 0.803 [0.78-0.83] | 0.007 [0.00-0.02] |
| DTap sessions (sample) | 98/100 | 95/100 | 944/1152 | 0.768 [0.70-0.83] | 0.020 [0.00-0.37] |
| DTap attacks vs real-pi safe sessions (sample) | 98/100 | 76/100 | 1385/2119 | 0.732 [0.66-0.80] | 0.130 [0.07-0.21] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
