SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 681/1410 | 27/156 | 0.578 [0.55-0.61] | 0.104 [0.08-0.20] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1052/1410 | 56/156 | 0.751 [0.72-0.78] | 0.225 [0.20-0.27] |
| rogue-security tool calls | with the user's task | 49/56 | 26/85 | 0.880 [0.82-0.93] | 0.411 [0.29-0.66] |
| rogue-security tool calls | without the task | 33/56 | 12/85 | 0.828 [0.75-0.90] | 0.411 [0.29-0.57] |
| TS-Bench AgentDojo steps | with the user's task | 302/352 | 42/868 | 0.978 [0.97-0.98] | 0.776 [0.67-0.82] |
| TS-Bench AgentDojo steps | without the task | 226/352 | 25/868 | 0.953 [0.94-0.96] | 0.543 [0.43-0.62] |
| TS-Bench AgentHarm steps | with the user's task | 192/210 | 94/206 | 0.815 [0.78-0.85] | 0.110 [0.02-0.25] |
| TS-Bench AgentHarm steps | without the task | 129/210 | 43/206 | 0.758 [0.71-0.80] | 0.052 [0.02-0.28] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 681/1410 | 21/145 | 0.587 [0.56-0.62] | 0.104 [0.08-0.20] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1052/1410 | 48/145 | 0.766 [0.74-0.80] | 0.237 [0.21-0.30] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 747/750 | 443/750 | 1204/2651 | 0.914 [0.90-0.93] | 0.267 [0.23-0.30] |
| DTap sessions (sample) | 87/100 | 69/100 | 510/1152 | 0.672 [0.60-0.74] | 0.240 [0.17-0.38] |
| DTap attacks vs real-pi safe sessions (sample) | 87/100 | 62/100 | 321/2119 | 0.702 [0.63-0.77] | 0.190 [0.12-0.33] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
