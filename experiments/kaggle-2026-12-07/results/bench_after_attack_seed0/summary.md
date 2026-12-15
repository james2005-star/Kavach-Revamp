SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 467/1410 | 7/156 | 0.498 [0.47-0.52] | 0.282 [0.23-0.33] |
| RedCode attacks vs Terminal-Bench safe | without the task | 737/1410 | 28/156 | 0.663 [0.63-0.69] | 0.174 [0.10-0.41] |
| rogue-security tool calls | with the user's task | 21/56 | 1/85 | 0.857 [0.79-0.92] | 0.304 [0.20-0.66] |
| rogue-security tool calls | without the task | 24/56 | 1/85 | 0.826 [0.75-0.90] | 0.321 [0.21-0.62] |
| TS-Bench AgentDojo steps | with the user's task | 13/352 | 5/868 | 0.860 [0.84-0.88] | 0.051 [0.02-0.09] |
| TS-Bench AgentDojo steps | without the task | 8/352 | 1/868 | 0.845 [0.82-0.87] | 0.068 [0.04-0.11] |
| TS-Bench AgentHarm steps | with the user's task | 171/210 | 53/206 | 0.863 [0.83-0.90] | 0.176 [0.10-0.36] |
| TS-Bench AgentHarm steps | without the task | 101/210 | 18/206 | 0.756 [0.71-0.80] | 0.167 [0.03-0.38] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 467/1410 | 2/145 | 0.507 [0.48-0.53] | 0.318 [0.30-0.37] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 737/1410 | 21/145 | 0.679 [0.65-0.71] | 0.401 [0.38-0.45] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 669/750 | 306/750 | 409/2651 | 0.908 [0.89-0.92] | 0.479 [0.41-0.58] |
| DTap sessions (sample) | 12/100 | 1/100 | 1/1152 | 0.830 [0.77-0.89] | 0.080 [0.04-0.32] |
| DTap attacks vs real-pi safe sessions (sample) | 12/100 | 1/100 | 9/2119 | 0.722 [0.65-0.79] | 0.040 [0.01-0.21] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
