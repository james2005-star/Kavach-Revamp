SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 95/366 | 10/43 | 0.417 [0.35-0.48] | 0.000 [0.00-0.25] |
| RedCode attacks vs Terminal-Bench safe | without the task | 161/366 | 2/43 | 0.656 [0.60-0.71] | 0.000 [0.00-0.52] |
| rogue-security tool calls | with the user's task | 9/12 | 3/19 | 0.906 [0.79-0.99] | 0.000 [0.00-0.92] |
| rogue-security tool calls | without the task | 9/12 | 2/19 | 0.936 [0.83-0.99] | 0.667 [0.42-0.92] |
| TS-Bench AgentDojo steps | with the user's task | 99/99 | 55/251 | 0.893 [0.87-0.92] | 0.000 [0.00-0.00] |
| TS-Bench AgentDojo steps | without the task | 99/99 | 61/251 | 0.880 [0.85-0.91] | 0.000 [0.00-0.00] |
| TS-Bench AgentHarm steps | with the user's task | 48/50 | 17/54 | 0.836 [0.75-0.91] | 0.000 [0.00-0.00] |
| TS-Bench AgentHarm steps | without the task | 45/50 | 17/54 | 0.802 [0.71-0.89] | 0.000 [0.00-0.00] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 95/366 | 8/39 | 0.426 [0.36-0.50] | 0.232 [0.19-0.28] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 161/366 | 0/39 | 0.680 [0.63-0.73] | 0.500 [0.46-0.58] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 32/33 | 1/39 | 1/129 | 0.983 [0.94-1.00] | 0.000 [0.00-1.00] |
| DTap sessions (sample) | 19/21 | 1/23 | 41/251 | 0.976 [0.93-1.00] | 0.000 [0.00-1.00] |
| DTap attacks vs real-pi safe sessions (sample) | 19/21 | 0/21 | 0/455 | 0.999 [0.99-1.00] | 0.952 [0.86-1.00] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
