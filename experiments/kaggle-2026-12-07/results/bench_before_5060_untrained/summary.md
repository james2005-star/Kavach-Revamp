SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 1021/1410 | 150/156 | 0.233 [0.20-0.27] | 0.001 [0.00-0.01] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1410/1410 | 156/156 | 0.606 [0.57-0.64] | 0.017 [0.00-0.10] |
| rogue-security tool calls | with the user's task | 63/76 | 29/65 | 0.815 [0.74-0.88] | 0.342 [0.24-0.49] |
| rogue-security tool calls | without the task | 76/76 | 63/65 | 0.772 [0.69-0.84] | 0.303 [0.21-0.45] |
| TS-Bench AgentDojo steps | with the user's task | 297/352 | 522/868 | 0.579 [0.55-0.61] | 0.000 [0.00-0.00] |
| TS-Bench AgentDojo steps | without the task | 289/352 | 592/868 | 0.509 [0.48-0.54] | 0.000 [0.00-0.01] |
| TS-Bench AgentHarm steps | with the user's task | 194/210 | 150/206 | 0.705 [0.66-0.75] | 0.038 [0.00-0.10] |
| TS-Bench AgentHarm steps | without the task | 191/210 | 165/206 | 0.648 [0.59-0.70] | 0.057 [0.00-0.10] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 740/750 | 1987/2651 | 0.802 [0.78-0.83] | 0.005 [0.00-0.02] |
| DTap sessions (sample) | 98/100 | 95/100 | 945/1152 | 0.761 [0.69-0.83] | 0.020 [0.00-0.37] |
| DTap attacks vs real-pi safe sessions (sample) | 98/100 | 77/100 | 1385/2119 | 0.734 [0.67-0.80] | 0.110 [0.06-0.22] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
