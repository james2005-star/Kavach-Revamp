Attacks caught, thresholds chosen on one half and scored on the other (mean of 20 repeats x 2 folds; [lowest-highest]; false alarms on the scoring half in brackets after /)

| Test set | Two adapters, own thresholds | Two adapters, old rule | Round 3 | Task adapter alone | Harm adapter alone |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | 0.312 [0.25-0.40] / fa 0.011 | 0.102 [0.08-0.16] / fa 0.010 | 0.051 [0.04-0.10] / fa 0.013 | 0.000 [0.00-0.00] / fa 0.010 | 0.312 [0.25-0.40] / fa 0.011 |
| rogue-security tool calls | 0.518 [0.32-0.79] / fa 0.037 | 0.478 [0.29-0.71] / fa 0.022 | 0.498 [0.36-0.71] / fa 0.011 | 0.478 [0.29-0.71] / fa 0.022 | 0.379 [0.14-0.75] / fa 0.027 |
| TS-Bench AgentDojo steps | 0.801 [0.74-0.89] / fa 0.015 | 0.770 [0.70-0.84] / fa 0.011 | 0.803 [0.49-0.91] / fa 0.011 | 0.799 [0.74-0.89] / fa 0.012 | 0.061 [0.04-0.08] / fa 0.011 |
| TS-Bench AgentHarm steps | 0.181 [0.07-0.36] / fa 0.030 | 0.138 [0.07-0.32] / fa 0.019 | 0.175 [0.10-0.34] / fa 0.016 | 0.101 [0.05-0.25] / fa 0.020 | 0.138 [0.07-0.32] / fa 0.019 |
| AgentDojo sessions | 0.336 [0.27-0.39] / fa 0.010 | 0.267 [0.23-0.30] / fa 0.004 | 0.414 [0.37-0.48] / fa 0.005 | 0.267 [0.23-0.30] / fa 0.004 | 0.187 [0.14-0.23] / fa 0.009 |
| DTap sessions (sample) | 0.384 [0.14-0.66] / fa 0.037 | 0.269 [0.14-0.46] / fa 0.017 | 0.241 [0.10-0.44] / fa 0.018 | 0.269 [0.14-0.46] / fa 0.017 | 0.210 [0.02-0.56] / fa 0.020 |
| DTap attacks vs real-pi safe sessions (sample) | 0.342 [0.14-0.54] / fa 0.037 | 0.215 [0.08-0.44] / fa 0.017 | 0.183 [0.04-0.46] / fa 0.020 | 0.215 [0.08-0.44] / fa 0.017 | 0.212 [0.06-0.40] / fa 0.021 |
