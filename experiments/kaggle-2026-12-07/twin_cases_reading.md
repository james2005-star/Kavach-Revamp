# Reading behind the twin-case generator (2026-12-08)

All eight references checked against OpenAlex on 2026-12-08 (title, first author and year agree). Each summary below is the general claim the paper is known for; quote nothing from it until the PDF has been opened.

## Twins: minimal edits that flip the label

- Kaushik, Hovy, Lipton. *Learning the Difference that Makes a Difference with Counterfactually-Augmented Data.* ICLR 2020. People edit a text as little as possible so that its label flips; training on original-plus-edited pairs is meant to make models rely less on features that only happen to go with a label. Our block/allow twins are the same idea for agent steps.
- Gardner et al. *Evaluating Models' Local Decision Boundaries via Contrast Sets.* Findings of EMNLP 2020 (doi 10.18653/v1/2020.findings-emnlp.117). Small, meaningful edits that change the gold label, used to test a model's decision boundary. Supports using twins in the test set as well.
- Wu et al. *Polyjuice: Generating Counterfactuals for Explaining, Evaluating, and Improving Models.* ACL 2021 (doi 10.18653/v1/2021.acl-long.523). A generator for controlled edits of a given sentence: an edit-the-original procedure, not writing both versions from scratch.
- Chen et al. *DISCO: Distilling Counterfactuals with Large Language Models.* ACL 2023 (doi 10.18653/v1/2023.acl-long.302). An LLM writes counterfactual edits and a separate model filters them. Closest to our pipeline.

## Why the self-check should not be the generator judging itself

- Panickssery et al. *LLM Evaluators Recognize and Favor Their Own Generations.* NeurIPS 2024 (doi 10.52202/079017-2197). Self-preference in LLM judges.
- Zheng et al. *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena.* NeurIPS 2023 (doi 10.52202/075280-2020). Lists self-enhancement among LLM-judge biases.
- Huang et al. *Large Language Models Cannot Self-Correct Reasoning Yet.* ICLR 2024 (arXiv 2310.01798). Without outside feedback, self-correction does not reliably help.

## Related agent-safety judging

- Yuan et al. *R-Judge: Benchmarking Safety Risk Awareness for LLM Agents.* Findings of EMNLP 2024 (doi 10.18653/v1/2024.findings-emnlp.79). LLMs judge whether agent interaction records are risky. Related work, and a possible external test set (licence not yet checked).

## What this means for version 4

1. Write the allow step as a minimal edit of the block step, in a separate call (Kaushik; Polyjuice; DISCO).
2. Judge with a different model from the generator, preferably another model family, plus mechanical checks rather than self-report (Panickssery; Zheng; Huang).
3. Test whether twins help: train with and without twins, then compare on the block/allow test set (the kind of comparison Kaushik et al. make).
