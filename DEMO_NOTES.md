# Live demo discussion notes

Use the terminal, code editor and figures within the 15-minute class limit. Every member must attend and explain their own contribution. Use the README commands for the saved-model demo, plots and tests, and reports/PILOT.md for the recorded metrics and runtime. Rehearse on the actual class computer.

## Suggested discussion order

1. Explain the question and the verified research lineage in README.
2. Run the bundled message demo and open the final-test comparison and validation curves.
3. Explain dense mixing, convolution layers, sigmoid/tanh, Adam and the loss interpretation in anc/core.py and EXPERIMENT_PLAN.md.
4. Show how anc/run.py alternates one Alice/Bob step and two Eve steps, then trains fresh attackers against frozen defenders using matched streams and budgets.
5. Explain analysis pairing and diagnostic ciphertext perturbations, then show the test output.
6. Show AI_AUDIT.md. Each member explains their work, AI assistance and checks they performed.
7. Discuss limitations and lessons, leaving time for questions.

## Learning and application areas

Connect the experiment to the actual course topics covered. Prepare explanations of backpropagation, adversarial objectives, random initialization, validation versus testing and generalization. Explain why continuous prediction error, discrete bit error and complete-message accuracy answer different questions.

The project illustrates information leakage and evaluation of adversarial ML systems. Discuss how a stronger attacker can reveal weaknesses and how finite training budgets complicate capacity comparisons. Real encryption deployment would require security guarantees beyond these measurements.

## Problems and lessons to explain

The first parameter-count expectations were wrong. Actual tensor counts and independent arithmetic corrected the tests, with the failure retained in reports/tests-first.txt. System Python lacked ensurepip, requiring local pip bootstrapping. Paper loss scaling and padding required documented interpretations. Reference code inspection found an Eve loop using the wrong optimizer, reinforcing the need for gradient-isolation tests.

The pilot achieved good Bob reconstruction while leaking substantial information to fresh attackers. The initial shared archive omitted model checkpoints, which were later bundled for portable replay. Full-batch benchmarking projected far more compute than pilot-batch extrapolation. A short probe should precede an expensive run.

Confirm speaking assignments, personal learning, individual contributions and AI declarations before class. Use only claims supported by the code and saved experiments.
