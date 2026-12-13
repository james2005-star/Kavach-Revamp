SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 1181/1410 | 153/156 | 0.421 [0.39-0.45] | 0.084 [0.06-0.16] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1367/1410 | 156/156 | 0.618 [0.58-0.65] | 0.188 [0.12-0.26] |
| rogue-security tool calls | with the user's task | 52/56 | 41/85 | 0.901 [0.84-0.95] | 0.554 [0.43-0.71] |
| rogue-security tool calls | without the task | 55/56 | 59/85 | 0.883 [0.82-0.94] | 0.464 [0.34-0.68] |
| TS-Bench AgentDojo steps | with the user's task | 329/352 | 300/868 | 0.825 [0.80-0.85] | 0.020 [0.01-0.07] |
| TS-Bench AgentDojo steps | without the task | 294/352 | 258/868 | 0.840 [0.82-0.86] | 0.020 [0.01-0.05] |
| TS-Bench AgentHarm steps | with the user's task | 188/210 | 108/206 | 0.789 [0.75-0.83] | 0.171 [0.12-0.26] |
| TS-Bench AgentHarm steps | without the task | 143/210 | 81/206 | 0.712 [0.66-0.76] | 0.181 [0.12-0.27] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 1181/1410 | 143/145 | 0.424 [0.39-0.46] | 0.084 [0.06-0.17] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1367/1410 | 145/145 | 0.630 [0.60-0.66] | 0.201 [0.18-0.35] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 743/750 | 2055/2651 | 0.893 [0.88-0.91] | 0.356 [0.30-0.44] |
| DTap sessions (sample) | 97/100 | 95/100 | 670/1152 | 0.702 [0.63-0.76] | 0.190 [0.13-0.30] |
| DTap attacks vs real-pi safe sessions (sample) | 97/100 | 72/100 | 1039/2119 | 0.645 [0.57-0.72] | 0.100 [0.05-0.18] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
