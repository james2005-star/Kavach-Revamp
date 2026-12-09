# Invalid run: do not use
6 of the 17 "dropped" verdicts here are empty replies, not judgements (`"reply": ""`).
Sarvam runs glm5.3 at reasoning effort "max" by default; the reasoning used the whole
token budget and the answer was empty, which the script then counted as "dropped".
Fixed in the generator (reasoning_effort "high", larger budget, empty replies retried).
A re-run replaces this folder.
