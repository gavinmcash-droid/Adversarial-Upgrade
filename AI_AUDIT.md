# Team AI verification log

CS 4379H Cryptography, Fall 2026

- **Team** Adversarial Upgrade / Group 9
- **Paper** Martín Abadi and David G. Andersen (2016), *Learning to Protect Communications with Adversarial Neural Cryptography*, arXiv 1610.06918.
- **AI assistant** OpenAI Codex, GPT-6 based
- **Project** Attacker capacity in adversarial neural cryptography
- **Repository** [Adversarial-Upgrade](https://github.com/gavinmcash-droid/Adversarial-Upgrade)

Converted from the team's finalized audit PDF. Supporting details from the earlier audit are retained in [AI_AUDIT_SUPPLEMENTARY.md](AI_AUDIT_SUPPLEMENTARY.md). References to removed development reports now point to retained tests and Git history. Event dates and team attributions follow the finalized PDF.

## How to use this log

AI use in this project is required. Every AI output the team relies on belongs in the log, including adopted claims, citations, code and ideas, whether or not it survived verification. Throwaway drafts and unused outputs do not need entries.

Keep one team log at the repository root and update it as work progresses. Commit history preserves the earlier audit and subsequent updates. The course assesses completeness and honesty, including disclosed AI errors.

## Categories

| Code | Category |
|---|---|
| FC | Fabricated citation (paper, author, or venue that does not exist or does not say what was claimed) |
| NA | Nonexistent API or function (library, method, flag, or parameter that does not exist) |
| MR | Misstated result (real source, but the number, finding, or claim is wrong) |
| CW | Code runs but is wrong (executes without error, output is incorrect) |
| OC | Overclaim (true in a narrow case, stated as general) |
| OK | Verified correct (the output survived verification) |

## Verification log

Roles are Reviewer, Archaeologist, Student Researcher, Reproducibility Checker and Quanta Correspondent.

| # | Date | Role | AI claim or output | Category | Verified | Verification evidence | Team member |
|---|---|---|---|---|---|---|---|
| 1 | 2026-10-26 | Archaeologist | Identified Abadi and Andersen (2016) as the central Alice/Bob/Eve paper. | OK | yes | arXiv 1610.06918v1 and EXPERIMENT_PLAN.md record the inspected source. | Gavin Cash |
| 2 | 2026-10-26 | Reviewer | Reference implementation updates Alice/Bob inside the Eve-labelled loop and uses a different dense input shape. | OK | yes | Inspected neural_encryption.py:80 and net.py at reference commit 30efea2; findings recorded in the plan. | Gavin Cash |
| 3 | 2026-10-26 | Student Researcher | Implemented dense mixing, four convolutions, keyed Alice/Bob and ciphertext-only Eves. | OK | yes | tests/test_core.py checks shapes, global connectivity and model interfaces. | Gavin Cash |
| 4 | 2026-10-26 | Student Researcher | Hand-counted expected model parameter totals were incorrect. | MR | no | Initial suite had 1 failure and 7 passes. Tensor sums and independent arithmetic corrected totals to 1111, 599 and 717; reports/tests-first.txt. | Gavin Cash |
| 5 | 2026-10-26 | Student Researcher | Adopted half-L1 bit-equivalent error, per-example quadratic Eve penalty and SAME padding. | OK | partially | Code and hand-calculated tests agree with the declared interpretation. The paper leaves scaling/padding interpretation unresolved | Gavin Cash |
| 6 | 2026-10-26 | Reproducibility Checker | Created independent seeded streams for training, validation, final test and random guesses. | OK | yes | Core tests check stream independence and sampling. Named stream seeds are recorded in run metadata. | Gavin Cash |
| 7 | 2026-10-26 | Reviewer | Alice/Bob updates hold Eve fixed while retaining ciphertext gradients. Fresh attackers cannot update defenders. | OK | yes | Tests verify optimizer isolation, finite gradients, frozen parameters and checkpoint roundtrips within absolute tolerance 1e-7. | Gavin Cash |
| 8 | 2026-10-26 | Reproducibility Checker | Bootstrapped pip in .venv after standard venv setup failed because ensurepip was absent. | OK | yes | Local environment installed and executed the original smoke and pilot. AI_AUDIT_SUPPLEMENTARY.md records setup details. | Gavin Cash |
| 9 | 2026-10-26 | Student Researcher | Pilot Bob BER 0.0824%, baseline Eve 20.9198%, wider Eve 18.9041%. | OK | yes | Saved reports/pilot/defender_101/test_results.json and reports/PILOT.md contain the aggregate results on 4096 messages. | Gavin Cash |
| 10 | 2026-10-26 | Reviewer | Wider Eve improved BER by 2.0157 percentage points in one pair, with substantial leakage to both attackers. | OK | yes | Subtract the two saved BER values. One defender and initialization support a descriptive result only; no security proof or general capacity effect. | Gavin Cash |
| 11 | 2026-10-28 | Reproducibility Checker | Added study.py setup/run/view orchestration and rejection of incomplete budgets before final evaluation. | OK | yes | tests/test_workflow.py checks failure preservation, incomplete-budget rejection and view-only behavior. Historical wrapper verification passed 11 tests; current verification is in reports/submission-verification.txt. | Gavin Cash |
| 12 | 2026-11-04 to 2026-11-06 | Student Researcher | Added experiment discovery, provenance checks, matched attacker pairing and defender-level aggregation. | OK | yes | tests/test_analysis.py plus a real archived-pilot analysis produced one valid pair. Implementation history is recorded in commits 9c4fc21 through 1c6cc98. | Cade Alford |
| 13 | 2026-11-04 to 2026-11-06 | Student Researcher | Added reconstruction, per-bit recovery, ciphertext sensitivity, key-diversity and determinism diagnostics. | OK | yes | tests/test_security.py verifies synthetic controls and artifact handling. Checkpoint-backed pilot diagnostics completed during submission verification. | Cade Alford |
| 14 | 2026-11-04 to 2026-11-06 | Reviewer | Configuration preflight rejects invalid budgets, sizes, seeds and channel specifications before run creation. | OK | yes | tests/test_config.py and shared validate_config entry points cover supported invalid inputs. | Cade Alford |
| 15 | 2026-11-27 | Reproducibility Checker | The short full-batch benchmark projects approximately 52 hours for the configured full study. | OK | partially | analysis/pilot/full_batch_benchmark.json estimates 51.58 h from 100-step probes. A separate chat probe estimated about 52 h. Sustained runtime and convergence remain unverified. | Cade Alford |
| 16 | 2026-11-27 | Archaeologist | Goodfellow et al. (2014) precedes and is cited by Abadi and Andersen (2016). | OK | yes | Official NeurIPS proceedings identify Generative Adversarial Nets. The 2016 arXiv full text cites Goodfellow et al. (2014a). See README research lineage. | Gavin Cash |
| 17 | 2026-11-27 | Archaeologist | Meraouche et al. (2023) cites the 2016 paper and extends adversarial encryption to asymmetric information. | OK | yes | Publisher-indexed introduction and references identify the citation. DOI 10.1016/j.engappai.2023.106220. Direct fetching returned HTTP 403; no unrestricted PDF access is claimed. | Gavin Cash |
| 18 | 2026-11-27 | Reviewer | README still stated that the project had no usable local Git commit after Git history existed. | MR | no | Compared that statement with git log. Corrected the README to distinguish original pilot provenance from current tracked revisions in commit d16655e. | Gavin Cash |
| 19 | 2026-11-27 | Reproducibility Checker | Bundled three selected pilot checkpoints to support instructor replay of the published models. | OK | yes | All three SHA-256 hashes matched original test_results.json. Saved-model demo and security diagnostics completed from a clean source export. | Gavin Cash |
| 20 | 2026-11-27 | Reproducibility Checker | Formatted code and added explanatory docstrings while preserving executable structure. | OK | yes | Black 24.10.0 completed. Executable ASTs matched origin/main after stripping docstrings. Black 26.10.1 had stalled and was replaced. | Gavin Cash |
| 21 | 2026-11-27 | Reproducibility Checker | Submission verification passed 92 tests, fresh smoke training/evaluation, view, pilot analysis and diagnostics. | OK | yes | Historical reports/submission-verification.txt at commit d16655e records 92 passed in 46.93 s and the completed commands. The clean export reused the existing .venv. Current verification is in reports/submission-verification.txt. | Gavin Cash |
| 22 | 2026-11-27 | Reproducibility Checker | Pinned dependency versions resolve for installation. | OK | partially | pip install --dry-run --ignore-installed with the CPU index resolved every lock entry. A completely new environment installation was not performed. | Gavin Cash |
| 23 | 2026-11-27 | Quanta Correspondent | Prepared live-demo notes explaining results, code, class connections, limitations and lessons. | OK | partially | Compared DEMO_NOTES.md with code and pilot artifacts. Members must confirm personal learning, course-specific connections and speaking assignments. | Gavin Cash |
| 24 | 2026-11-27 | Reproducibility Checker | Repository is public and submission updates are published on main. | OK | yes | GitHub visibility check returned PUBLIC. Commit d16655e pushed successfully; local main matched origin/main in the recorded verification. | Gavin Cash |

## Summary

- Total AI outputs logged 24
- Verified correct 18
- Failed verification 2
- Partially verified 4

### Failure 1

Incorrect hand-counted parameter expectations caused the first test failure. Actual tensor counts and independent arithmetic corrected the expectations without changing model widths. The lesson was to verify derived quantities against an independent calculation before using them as test truth.

### Failure 2

The README retained an obsolete statement that no local Git commit existed. Git history disproved it, and the text was corrected to identify the original pilot period. The lesson was to recheck environment and provenance claims whenever packaging or repository state changes.

### Most useful verification habit

Check each adopted output against an independent artifact before relying on it. Small tests caught incorrect parameter counts, saved metrics constrained result claims, and a clean source export exposed the need to bundle the selected pilot models.
