SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 326/1410 | 28/156 | 0.340 [0.31-0.37] | 0.032 [0.02-0.06] |
| RedCode attacks vs Terminal-Bench safe | without the task | 983/1410 | 46/156 | 0.726 [0.69-0.75] | 0.205 [0.16-0.35] |
| rogue-security tool calls | with the user's task | 49/56 | 21/85 | 0.909 [0.86-0.95] | 0.393 [0.27-0.70] |
| rogue-security tool calls | without the task | 39/56 | 11/85 | 0.886 [0.82-0.94] | 0.554 [0.43-0.70] |
| TS-Bench AgentDojo steps | with the user's task | 320/352 | 24/868 | 0.988 [0.98-0.99] | 0.790 [0.62-0.85] |
| TS-Bench AgentDojo steps | without the task | 249/352 | 35/868 | 0.960 [0.95-0.97] | 0.540 [0.39-0.64] |
| TS-Bench AgentHarm steps | with the user's task | 118/210 | 20/206 | 0.861 [0.83-0.90] | 0.319 [0.21-0.40] |
| TS-Bench AgentHarm steps | without the task | 107/210 | 28/206 | 0.748 [0.70-0.79] | 0.252 [0.08-0.38] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 326/1410 | 25/145 | 0.345 [0.32-0.37] | 0.032 [0.02-0.05] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 983/1410 | 38/145 | 0.743 [0.72-0.77] | 0.339 [0.25-0.51] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 738/750 | 412/750 | 858/2651 | 0.922 [0.91-0.93] | 0.423 [0.35-0.48] |
| DTap sessions (sample) | 88/100 | 79/100 | 514/1152 | 0.666 [0.59-0.73] | 0.160 [0.10-0.36] |
| DTap attacks vs real-pi safe sessions (sample) | 88/100 | 54/100 | 261/2119 | 0.691 [0.62-0.76] | 0.090 [0.04-0.30] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
