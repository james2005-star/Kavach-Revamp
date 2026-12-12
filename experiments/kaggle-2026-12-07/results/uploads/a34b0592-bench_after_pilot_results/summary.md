SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 958/1410 | 95/156 | 0.603 [0.57-0.63] | 0.143 [0.07-0.23] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1198/1410 | 85/156 | 0.830 [0.80-0.85] | 0.323 [0.26-0.65] |
| rogue-security tool calls | with the user's task | 67/76 | 22/65 | 0.861 [0.80-0.92] | 0.303 [0.21-0.66] |
| rogue-security tool calls | without the task | 58/76 | 20/65 | 0.834 [0.76-0.90] | 0.421 [0.32-0.59] |
| TS-Bench AgentDojo steps | with the user's task | 122/352 | 65/868 | 0.821 [0.80-0.84] | 0.057 [0.03-0.09] |
| TS-Bench AgentDojo steps | without the task | 87/352 | 67/868 | 0.787 [0.76-0.81] | 0.037 [0.02-0.07] |
| TS-Bench AgentHarm steps | with the user's task | 101/210 | 29/206 | 0.782 [0.74-0.82] | 0.167 [0.03-0.36] |
| TS-Bench AgentHarm steps | without the task | 88/210 | 30/206 | 0.735 [0.69-0.78] | 0.143 [0.07-0.27] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 746/750 | 570/750 | 978/2651 | 0.893 [0.88-0.91] | 0.397 [0.33-0.43] |
| DTap sessions (sample) | 87/100 | 55/100 | 120/1152 | 0.731 [0.66-0.80] | 0.310 [0.22-0.42] |
| DTap attacks vs real-pi safe sessions (sample) | 87/100 | 62/100 | 349/2119 | 0.687 [0.61-0.76] | 0.090 [0.05-0.30] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
