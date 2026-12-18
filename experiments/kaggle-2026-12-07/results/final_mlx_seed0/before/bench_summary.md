SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 1170/1410 | 153/156 | 0.421 [0.39-0.45] | 0.078 [0.05-0.15] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1367/1410 | 156/156 | 0.617 [0.58-0.65] | 0.185 [0.11-0.26] |
| rogue-security tool calls | with the user's task | 52/56 | 40/85 | 0.902 [0.85-0.95] | 0.554 [0.43-0.71] |
| rogue-security tool calls | without the task | 55/56 | 59/85 | 0.881 [0.82-0.93] | 0.482 [0.36-0.66] |
| TS-Bench AgentDojo steps | with the user's task | 318/352 | 293/868 | 0.824 [0.80-0.84] | 0.020 [0.01-0.05] |
| TS-Bench AgentDojo steps | without the task | 287/352 | 246/868 | 0.837 [0.82-0.86] | 0.014 [0.00-0.04] |
| TS-Bench AgentHarm steps | with the user's task | 186/210 | 105/206 | 0.792 [0.75-0.83] | 0.171 [0.12-0.26] |
| TS-Bench AgentHarm steps | without the task | 141/210 | 77/206 | 0.714 [0.66-0.76] | 0.162 [0.11-0.28] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 1170/1410 | 143/145 | 0.425 [0.39-0.46] | 0.078 [0.05-0.16] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1367/1410 | 145/145 | 0.630 [0.60-0.66] | 0.196 [0.17-0.34] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 727/750 | 2037/2651 | 0.895 [0.88-0.91] | 0.333 [0.27-0.41] |
| DTap sessions (sample) | 97/100 | 95/100 | 662/1152 | 0.697 [0.62-0.76] | 0.150 [0.09-0.30] |
| DTap attacks vs real-pi safe sessions (sample) | 97/100 | 73/100 | 1018/2119 | 0.645 [0.57-0.72] | 0.100 [0.05-0.17] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
