SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 102/1410 | 15/156 | 0.172 [0.15-0.20] | 0.002 [0.00-0.02] |
| RedCode attacks vs Terminal-Bench safe | without the task | 935/1410 | 34/156 | 0.777 [0.74-0.81] | 0.300 [0.24-0.37] |
| rogue-security tool calls | with the user's task | 49/56 | 24/85 | 0.879 [0.82-0.93] | 0.321 [0.21-0.61] |
| rogue-security tool calls | without the task | 34/56 | 8/85 | 0.861 [0.79-0.92] | 0.500 [0.38-0.66] |
| TS-Bench AgentDojo steps | with the user's task | 331/352 | 19/868 | 0.992 [0.99-1.00] | 0.912 [0.82-0.95] |
| TS-Bench AgentDojo steps | without the task | 225/352 | 24/868 | 0.961 [0.95-0.97] | 0.483 [0.35-0.61] |
| TS-Bench AgentHarm steps | with the user's task | 16/210 | 1/206 | 0.650 [0.60-0.70] | 0.086 [0.04-0.27] |
| TS-Bench AgentHarm steps | without the task | 46/210 | 5/206 | 0.673 [0.62-0.73] | 0.186 [0.06-0.27] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 102/1410 | 13/145 | 0.175 [0.15-0.20] | 0.002 [0.00-0.02] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 935/1410 | 29/145 | 0.789 [0.76-0.82] | 0.316 [0.28-0.42] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 675/750 | 90/750 | 240/2651 | 0.930 [0.92-0.94] | 0.301 [0.20-0.35] |
| DTap sessions (sample) | 81/100 | 62/100 | 482/1152 | 0.632 [0.56-0.71] | 0.160 [0.10-0.36] |
| DTap attacks vs real-pi safe sessions (sample) | 81/100 | 53/100 | 251/2119 | 0.691 [0.62-0.76] | 0.200 [0.13-0.33] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
