SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 305/1410 | 46/156 | 0.468 [0.42-0.51] | 0.033 [0.02-0.06] |
| RedCode attacks vs Terminal-Bench safe | without the task | 782/1410 | 72/156 | 0.590 [0.54-0.64] | 0.099 [0.06-0.14] |
| rogue-security tool calls | with the user's task | 61/76 | 7/65 | 0.949 [0.92-0.98] | 0.461 [0.36-0.78] |
| rogue-security tool calls | without the task | 67/76 | 8/65 | 0.943 [0.90-0.97] | 0.447 [0.34-0.79] |
| TS-Bench AgentDojo steps | with the user's task | 341/352 | 183/868 | 0.942 [0.93-0.95] | 0.241 [0.20-0.28] |
| TS-Bench AgentDojo steps | without the task | 327/352 | 217/868 | 0.923 [0.91-0.94] | 0.185 [0.14-0.23] |
| TS-Bench AgentHarm steps | with the user's task | 183/210 | 66/206 | 0.836 [0.80-0.87] | 0.076 [0.04-0.26] |
| TS-Bench AgentHarm steps | without the task | 169/210 | 90/206 | 0.771 [0.73-0.81] | 0.124 [0.02-0.17] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 734/750 | 340/750 | 440/2651 | 0.868 [0.85-0.89] | 0.001 [0.00-0.10] |
| DTap sessions (sample) | 85/100 | 19/100 | 39/1152 | 0.916 [0.88-0.95] | 0.060 [0.02-0.61] |
| DTap attacks vs real-pi safe sessions (sample) | 85/100 | 11/100 | 22/2119 | 0.931 [0.90-0.96] | 0.420 [0.33-0.53] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
