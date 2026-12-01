# Supplementary AI audit evidence

This file retains supporting details from the earlier audit that complement the finalized [team verification log](AI_AUDIT.md). The full previous version is preserved in Git history at commit `8f6065b`. The primary log contains the 24 verified, failed and qualified entries, member attributions and lessons learned.

## Original source identity

The inspected arXiv 1610.06918v1 PDF had SHA-256 `6dd591c37b93a5a9f64ba3ac5d1ec1efa55b8ec2e6cbfb48c36605385778d860`. The inspected reference repository revision was `30efea2b4d170c862703ff16f0fd5ad4ab76ddc7`. Downloaded copies are under ignored `sources/` in the developer checkout. The reference's obsolete TensorFlow dependencies were not installed.

At the original pilot execution, the mounted project `.git` directory had no usable local commit. Runs therefore retained source hashes and snapshots. Current revisions are tracked in Git. Complete new runs include additional training state and source snapshots under ignored `runs/`; the portable selected pilot artifacts are under `reports/pilot/`.

## Setup and implementation decisions

Sandboxed network lookup initially failed. Approved network access allowed source downloads and local package installation. System Python lacked pip/ensurepip, so pip was bootstrapped inside `.venv`. A non-writable global pip cache disabled caching without preventing installation. Global Python packages and drivers were unchanged.

The implementation interprets the paper's L1 scaling using half-L1 bit-equivalent message error and a per-example quadratic penalty. SAME padding is a documented inference. Detailed architecture, optimizer settings, selection rules and interpretation limits remain in [EXPERIMENT_PLAN.md](EXPERIMENT_PLAN.md).

The initial project audit recorded no subagents. The team specified the research question, architectures, controls, verification requirements and stopping point, with Codex assistance used for implementation and verification.

## Experiment and verification history

The original pilot used one fixed configuration without hyperparameter tuning from exposed final-test results. Subsequent execution checks repeated the pipeline. Reserved full-study defender seeds are 1101–1103 and attacker seeds are 1201–1203. The full multi-seed study remains unrun.

Eight tests passed before the original pilot. The October 28 wrapper verification passed 11 tests. The later suite has 92 tests. [Current verification](reports/submission-verification.txt) records clean-export checks, fresh smoke/pilot workflows, viewing, paired analysis and checkpoint-backed diagnostics. The original parameter-count failure remains in [tests-first.txt](reports/tests-first.txt).

A separate short batch-4096 chat probe measured 22.07 seconds for 200 defender cycles, 10.61 seconds for 400 baseline steps and 14.05 seconds for 400 wider steps. It projected about 52 sequential training hours, consistent with the retained development benchmark. That probe differs from the 100-step benchmark reported in [PILOT.md](reports/PILOT.md). Both are runtime extrapolations, with sustained throughput and convergence unverified.

## Additional reference check

No fabricated or misattributed scholarly reference was identified during the recorded check. A secondary search listing incorrectly dated the 2016 paper as 2018. The README uses the verified 2016 arXiv date. The earlier/later papers and citation lineage are listed in the [README](README.md#verified-research-lineage). Publisher access limitations are recorded in entry 17 of the primary log.

## Repository consolidation

On November 28, Codex consolidated run instructions into README.md, experimental decisions into EXPERIMENT_PLAN.md, measured outcomes into reports/PILOT.md and demo topics into DEMO_NOTES.md. Duplicate console outputs, overlapping reports, internal plans and a stale unavailable-checkpoint report were removed. Tests, original pilot artifacts, selected models, three presentation figures, benchmark measurements and tests-first.txt were retained.

On November 30, the finalized PDF was converted into the primary Markdown audit. Its historical references to removed files were redirected to retained tests or Git history. This supplement retains unique earlier evidence without repeating the primary verification table.
