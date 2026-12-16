SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 678/1410 | 13/156 | 0.622 [0.59-0.65] | 0.345 [0.25-0.42] |
| RedCode attacks vs Terminal-Bench safe | without the task | 784/1410 | 32/156 | 0.668 [0.64-0.70] | 0.110 [0.07-0.37] |
| rogue-security tool calls | with the user's task | 25/56 | 3/85 | 0.857 [0.78-0.92] | 0.321 [0.21-0.59] |
| rogue-security tool calls | without the task | 26/56 | 3/85 | 0.829 [0.75-0.90] | 0.357 [0.23-0.54] |
| TS-Bench AgentDojo steps | with the user's task | 50/352 | 32/868 | 0.838 [0.82-0.86] | 0.062 [0.03-0.09] |
| TS-Bench AgentDojo steps | without the task | 34/352 | 8/868 | 0.845 [0.82-0.87] | 0.102 [0.07-0.16] |
| TS-Bench AgentHarm steps | with the user's task | 192/210 | 94/206 | 0.814 [0.77-0.85] | 0.110 [0.02-0.25] |
| TS-Bench AgentHarm steps | without the task | 128/210 | 43/206 | 0.757 [0.71-0.80] | 0.071 [0.00-0.32] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 678/1410 | 8/145 | 0.634 [0.61-0.66] | 0.423 [0.37-0.46] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 784/1410 | 24/145 | 0.687 [0.66-0.71] | 0.411 [0.18-0.49] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 728/750 | 424/750 | 1104/2651 | 0.832 [0.81-0.85] | 0.199 [0.15-0.23] |
| DTap sessions (sample) | 23/100 | 1/100 | 7/1152 | 0.861 [0.81-0.91] | 0.040 [0.01-0.48] |
| DTap attacks vs real-pi safe sessions (sample) | 23/100 | 1/100 | 5/2119 | 0.769 [0.70-0.83] | 0.130 [0.07-0.37] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
