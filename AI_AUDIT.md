# AI assistance audit

Date: 2026-10-26. This project was generated and executed with Codex assistance. We specified the research question, architectures, controls, verification requirements and stopping point. No subagents were used. Human scientific review remains necessary.

## Adopted AI outputs

AI wrote the model/training/evaluation/plot/demo code, configurations, tests, and ran tests, a smoke workflow and one bounded pilot.

Source identity: arXiv 1610.06918v1 PDF SHA256 `6dd591c37b93a5a9f64ba3ac5d1ec1efa55b8ec2e6cbfb48c36605385778d860`; reference commit `30efea2b4d170c862703ff16f0fd5ad4ab76ddc7`. Local downloaded copies are under `sources/`, ignored by Git. The reference's incorrect Eve update is at `neural_encryption.py:80`; dense input shape/global-mixing issue is in `net.py`. The obsolete reference TensorFlow dependencies were not installed.

## Issues found and actions taken

1. Sandboxed network lookup failed; source download and local environment package installation succeeded using approved network access. Neither requested source remained inaccessible.
2. System Python lacked pip/ensurepip. A standard venv attempt failed. Bootstrapped pip inside the local `.venv` only; no global Python packages or drivers were modified. Pip reported a non-writable global cache and disabled caching; this did not fail installation/training.
3. First verification had one failure and seven passes: AI's manually expected parameter counts were wrong. Actual tensor counts and independent layer arithmetic established 1111/599/717. Corrected tests and prose, not model widths. Original failure output is retained in `reports/tests-first.txt`; current passing verification is recorded in `reports/submission-verification.txt`.
4. Paper's raw-L1 definition vs N/2 chance target is ambiguous for −1/+1 representation. Chose half-L1 message error and per-example quadratic penalty, explicitly documented in the plan. SAME padding is a documented inference.
5. Full-study seed values are reserved separately (1101–1103, 1201–1203) to avoid reusing pilot final-test streams. No training hyperparameters were tuned from pilot test results; the pilot has one fixed configuration and no retries.

## Verification evidence

Eight automated tests passed before training the pilot. They cover global FC connectivity, shapes, widths/parameter counts, data representation, independent RNG streams, Eve's ciphertext-only API, optimizer isolation, finite gradients and changed intended weights, frozen defenders during both fresh attacks, prediction-preserving state-dict roundtrips (absolute tolerance 1e-7), hand-calculated metrics/objective, and a seeded random-guess sanity control.

The complete smoke workflow exercised defender training, two fresh attacks, validation checkpoint selection, final evaluation, plotting and loading for a terminal demonstration. Smoke predictions were near chance; this was execution evidence only. The bundled pilot retains its original histories, configuration metadata, selected checkpoints, status and timings. Historical smoke artifacts and duplicate console transcripts were removed during consolidation. Full developer runs retain additional source snapshots and training state in ignored `runs/`. See `reports/PILOT.md` for the measured pilot outcome and explicit limitations.

At the original pilot execution, no local project Git commit was available (the mounted .git was an empty read-only directory); each run uses code hashes and a source snapshot for revision provenance. Reference repository commit is available and recorded. Generated run data are ignored but retained on disk; someone sharing this project must separately archive them.

## Remaining human checks

- Read sections 2.4–2.5 and independently approve the loss-scale interpretation, padding and initialization departures before treating this as a reproduction study.
- Review optimizer boundaries, RNG/data separation, validation selection and final-test discipline in code; automated tests are evidence, not a formal proof.
- Decide whether the pilot defender quality/confidentiality is suitable and choose realistic full budgets using resources available. Do not tune against the exposed final test; use the reserved full streams or new seeds.
- Run the planned replication set only after that decision, report all failures, and analyze paired differences at defender level. One pilot seed cannot answer the general capacity question.
- Check course/institution rules for disclosing AI assistance and cite the paper/reference appropriately. No novelty or cryptographic security claim is justified.

## Streamlined interface (2026-10-28)

Added `study.py` setup/run/view commands to orchestrate existing scientific stages. Updated run instructions with the relocated project path. Added tests for incomplete-budget rejection, stopping before final evaluation, preservation of failed runs, and view-only behavior. Existing experiment code and saved results are unchanged. The historical wrapper verification passed 11 tests. Current verification is recorded in `reports/submission-verification.txt`; a fresh smoke workflow exercises the wrapper. No full study is launched by this change.

## Submission audit update, 2026-11-27

This section extends the historical audit above. Git history now exists. The current AI-assisted workflow used Codex for repository inspection, code review, configuration validation, artifact discovery and pairing, analysis plots, security diagnostics, tests, documentation, and submission preparation. The analysis contribution is recorded in commits 9c4fc21 through 1c6cc98 and summarized in the role table below. The authorship of those commits alone does not establish a person's unaided contribution or which AI tool they used.

### Coverage by role

| Role | AI assistance and adopted output | Verification and human responsibility |
|---|---|---|
| Research and references | Codex inspected the central paper and reference code, documented interpretations, and located earlier/later scholarly papers | Official proceedings and paper text verify citation direction. Members must read the relevant passages themselves |
| Models and training | Codex generated model, loss, sampling, optimization and workflow code | Tests cover tensor shapes, counts, gradient isolation, streams, freezing and checkpoint roundtrips. Members must explain these boundaries |
| Analysis and security | AI-assisted repository work added pairing, provenance checks, aggregation and diagnostic attacks | Automated tests and a real pilot checkpoint demonstration verify execution. Claims remain limited to empirical measurements |
| Testing and results | Codex ran smoke/pilot checks and a bounded full-batch timing probe | Published pilot metrics come from saved artifacts. A probe extrapolates runtime, without demonstrating completion of the full study |
| Packaging and documentation | Codex formatted Python code, added explanatory docstrings, clone/demo instructions and live-demo notes, and bundled three selected pilot checkpoints | Clean-export verification records command outcomes. Original checkpoint bytes are preserved and checked against saved hashes |
| Group coordination and speaking | Codex suggested topics and timing for a maximum 15-minute live demo | Every member must confirm their own contributions, attend, and explain their work. The assistant cannot verify attendance or personal learning |

### Individual declarations requiring group confirmation

The conversation identifies the repository owner and a partner, but does not establish the complete roster, actual division of work, or every member's AI history. Each member must add their name, actual tasks, AI systems used (or an explicit declaration of no AI use), accepted/changed/rejected outputs, checks personally performed, and remaining issues. The role table above covers observed project-level assistance. Individual declarations are pending and must be completed before submission.

### Reference verification and AI errors

The research lineage is Goodfellow et al. (2014) → Abadi and Andersen (2016) → Meraouche et al. (2023). The last paper cites the central published paper, without a claim that it cites this student project.

- Verified Goodfellow et al., *Generative Adversarial Nets*, using the official NeurIPS proceedings. [Proceedings](https://proceedings.neurips.cc/paper/2014/hash/f033ed80deb0234979a61f95710dbe25-Abstract.html)
- Verified Abadi and Andersen, *Learning to Protect Communications with Adversarial Neural Cryptography*, arXiv 1610.06918. Its introduction and references identify Goodfellow et al. (2014a) and explain the adversarial-training relationship. [Full text](https://arxiv.org/html/1610.06918v1)
- Verified Meraouche, Dutta, Tan and Sakurai, *Learning asymmetric encryption using adversarial neural networks*, Engineering Applications of Artificial Intelligence 123 (2023), 106220, DOI 10.1016/j.engappai.2023.106220. The publisher's indexed introduction explicitly names Abadi and Andersen (2016), and its indexed references include the central title. Direct page fetching returned HTTP 403, so verification used the publisher's search-indexed article text rather than claiming unrestricted PDF access. [Publisher](https://www.sciencedirect.com/science/article/pii/S0952197623004049)

No fabricated or misattributed scholarly reference was identified during this check. A search result incorrectly dated a secondary listing of the 2016 paper as 2018. The README uses the verified 2016 arXiv date. No unverified references were adopted. Human members must independently verify the linked papers and citation passages as required by the assignment.

An earlier assistant runtime discussion mentioned roughly four hours at pilot batch size. A short actual batch-4096 probe later measured 22.07 seconds for 200 defender cycles, 10.61 seconds for 400 baseline steps and 14.05 seconds for 400 wider steps, projecting about 52 hours across the configured full study. This is a short-run extrapolation and is not proof of sustained throughput. Historical reports retain their original estimates with their original batch-size qualifications.

### Submission verification

Current command results are recorded in reports/submission-verification.txt. The initial 8-test count above is historical. The submitted suite has 92 tests. The saved-model demo loads the original pilot checkpoints. A fresh small workflow checks training through final evaluation. Analysis and diagnostics operate on the bundled pilot. Full experiment completion, class attendance, and individual AI declarations remain human responsibilities.

Formatting note. Black 26.10.1 stalled on a test file during submission preparation. Its temporary processes were stopped. Black 24.10.0 completed formatting successfully. An executable AST comparison confirms that formatting and explanatory docstrings preserve the original executable structure.

## Repository consolidation on 2026-11-28

Codex consolidated run instructions into README.md, experimental decisions into EXPERIMENT_PLAN.md, measured outcomes into reports/PILOT.md and presentation topics into DEMO_NOTES.md. Internal development plans, overlapping reports, stale unavailable-checkpoint output and duplicate generated tables/transcripts were removed. Original pilot data, selected models, three presentation figures, benchmark measurements, tests and reports/tests-first.txt remain. Unused imports were removed from study.py and anc/run.py. Verification results are recorded in reports/submission-verification.txt.
