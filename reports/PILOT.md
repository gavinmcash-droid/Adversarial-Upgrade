# Pilot results

One defender seed (101), one attacker initialization (201) per architecture, batch size 256 and learning rate 0.0008. Training completed 3,000 Alice/Bob cycles, 6,000 training-Eve updates and 1,500 updates per fresh attacker. All selected checkpoints were at the final configured update. Validation used 2,048 messages and the separate final test used 4,096 messages. The canonical evidence is in `pilot/defender_101/`, including original metrics, histories, metadata, status and selected checkpoints.

| Model | Normalized L1 | Bit error rate | Whole-message accuracy |
|---|---:|---:|---:|
| Bob | 0.009626 | 0.0824% | 98.7549% |
| Baseline Eve | 0.227982 | 20.9198% | 1.9775% |
| Wider Eve | 0.197520 | 18.9041% | 3.1494% |
| Independent random guesses | 0.502731 | 50.2731% | 0% observed |

Wider-minus-baseline BER is −2.0157 percentage points. The wider Eve has 118 additional parameters, or about 19.7% more. One pair supports this descriptive finding only. It cannot establish a general capacity effect or statistical significance. Both attackers recover substantial information without the key. Bob validation BER fell from 50.0732% to 0.1099%, and baseline Eve validation BER fell from 50.0732% to 21.1060%.

## Measured runtime

| Phase | Updates | Seconds |
|---|---:|---:|
| Defender | 3,000 cycles | 29.9160 |
| Baseline Eve | 1,500 | 3.1180 |
| Wider Eve | 1,500 | 3.5300 |

The timed phases totaled 36.564 seconds, excluding interpreter startup, verification and final reporting. All finished before their time caps. Equal update budgets involve different computation for the two attacker widths.

A separate batch-4096 benchmark used development seeds 9001/9002 and 100 updates per phase, with no final evaluation. It measured 9.0816 seconds for defenders, 2.6859 seconds for baseline Eve and 3.7507 seconds for wider Eve. Linear extrapolation projects 51.58 training hours for `configs/full.json`, excluding startup, reporting and interruptions. Short-run throughput does not establish sustained runtime or convergence. The configuration and measurements are retained in `../analysis/pilot/benchmark_config.json` and `../analysis/pilot/full_batch_benchmark.json`.

## Limits and reproducibility

The full study remains unrun. Keep the exposed pilot test separate from future tuning, use the reserved full-study seeds and report every failure. The three-defender full design would still provide limited uncertainty estimates. Architecture, loss-scale and initialization departures from the central paper are documented in `../EXPERIMENT_PLAN.md`.

The selected pilot checkpoints are bundled for replay and diagnostics. Their hashes are recorded in `test_results.json` and attacker `parent.json` files. Generate diagnostic reports from new diagnostic streams using the README commands. Validation histories and final-test measurements remain separate. Empirical neural attacks and sensitivity measurements provide no proof of semantic or computational security.
