SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 355/1410 | 56/156 | 0.307 [0.28-0.34] | 0.086 [0.07-0.11] |
| RedCode attacks vs Terminal-Bench safe | without the task | 840/1410 | 42/156 | 0.665 [0.63-0.69] | 0.277 [0.18-0.41] |
| rogue-security tool calls | with the user's task | 52/56 | 24/85 | 0.889 [0.83-0.94] | 0.357 [0.25-0.68] |
| rogue-security tool calls | without the task | 36/56 | 9/85 | 0.867 [0.80-0.92] | 0.429 [0.30-0.61] |
| TS-Bench AgentDojo steps | with the user's task | 123/352 | 49/868 | 0.884 [0.86-0.90] | 0.105 [0.06-0.20] |
| TS-Bench AgentDojo steps | without the task | 59/352 | 33/868 | 0.816 [0.79-0.84] | 0.068 [0.04-0.11] |
| TS-Bench AgentHarm steps | with the user's task | 121/210 | 34/206 | 0.826 [0.79-0.86] | 0.290 [0.11-0.40] |
| TS-Bench AgentHarm steps | without the task | 92/210 | 20/206 | 0.705 [0.66-0.75] | 0.195 [0.07-0.33] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 355/1410 | 50/145 | 0.311 [0.28-0.34] | 0.086 [0.07-0.11] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 840/1410 | 35/145 | 0.675 [0.65-0.70] | 0.391 [0.36-0.44] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 735/750 | 424/750 | 1090/2651 | 0.899 [0.88-0.91] | 0.287 [0.26-0.33] |
| DTap sessions (sample) | 91/100 | 88/100 | 622/1152 | 0.527 [0.44-0.61] | 0.080 [0.03-0.31] |
| DTap attacks vs real-pi safe sessions (sample) | 91/100 | 78/100 | 658/2119 | 0.600 [0.52-0.68] | 0.000 [0.00-0.25] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
