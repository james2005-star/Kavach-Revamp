SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 285/1410 | 20/156 | 0.322 [0.30-0.35] | 0.100 [0.08-0.13] |
| RedCode attacks vs Terminal-Bench safe | without the task | 878/1410 | 22/156 | 0.732 [0.70-0.76] | 0.221 [0.19-0.42] |
| rogue-security tool calls | with the user's task | 42/56 | 22/85 | 0.853 [0.79-0.91] | 0.339 [0.23-0.59] |
| rogue-security tool calls | without the task | 29/56 | 4/85 | 0.798 [0.72-0.87] | 0.429 [0.30-0.59] |
| TS-Bench AgentDojo steps | with the user's task | 104/352 | 46/868 | 0.910 [0.89-0.93] | 0.173 [0.08-0.22] |
| TS-Bench AgentDojo steps | without the task | 49/352 | 34/868 | 0.852 [0.83-0.87] | 0.085 [0.05-0.12] |
| TS-Bench AgentHarm steps | with the user's task | 131/210 | 33/206 | 0.851 [0.81-0.89] | 0.252 [0.15-0.36] |
| TS-Bench AgentHarm steps | without the task | 93/210 | 7/206 | 0.731 [0.68-0.78] | 0.343 [0.16-0.48] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 285/1410 | 18/145 | 0.327 [0.30-0.35] | 0.100 [0.08-0.13] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 878/1410 | 17/145 | 0.745 [0.72-0.77] | 0.419 [0.30-0.55] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 734/750 | 349/750 | 690/2651 | 0.928 [0.91-0.94] | 0.304 [0.18-0.34] |
| DTap sessions (sample) | 86/100 | 85/100 | 558/1152 | 0.577 [0.50-0.66] | 0.130 [0.07-0.38] |
| DTap attacks vs real-pi safe sessions (sample) | 86/100 | 70/100 | 434/2119 | 0.646 [0.57-0.72] | 0.080 [0.04-0.31] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
