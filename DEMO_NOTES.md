# Live demo information

Use the code editor, terminal, and saved figures. The class limit is 15 minutes, all members must attend, and each member must explain their own contribution. These are reference notes for a live demonstration.

## Suggested allocation

| Time | Material to show |
|---|---|
| 0–2 minutes | Research question, research lineage in README, and experiment controls |
| 2–5 minutes | Saved-model terminal demo and pilot comparison figures |
| 5–9 minutes | Model, objectives, training stages, and independent data streams in code |
| 9–11 minutes | Analysis, security diagnostics, and automated verification |
| 11–13 minutes | Each member's contributions and AI audit |
| 13–15 minutes | Failures, limitations, lessons, and questions |

Divide these topics among the actual team members before class. Every member should run the demo and be able to explain the files they claim. Member names and individual AI use require confirmation in AI_AUDIT.md.

## Demo commands and evidence

Complete the README setup before class. From the repository root, run these commands with unused output names.

```bash
.venv/bin/python -m anc.run demo --config configs/pilot.json --root reports/pilot
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.analysis --root reports/pilot --output analysis/live_demo_01
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.security --defender reports/pilot/defender_101 --output analysis/live_security_01 --samples 1024
.venv/bin/python -m pytest -q
```

Open the generated PNGs and JSON report. Read reports/pilot/defender_101/test_results.json to show original held-out metrics. The terminal examples are three illustrations, so use the aggregate test table for conclusions. As a fallback, show the checked-in analysis/pilot figures and reports/pilot-demo.txt. Rehearse installation and commands on the actual class computer before the presentation.

## Recorded pilot data

One defender seed, one initialization per attacker, 4,096 held-out messages with 16 bits each. Defender training used 3,000 Alice/Bob cycles and 6,000 training-Eve updates. Each fresh Eve used 1,500 updates. Batch size was 256.

| Model | Normalized continuous L1 | Bit error rate | Complete-message accuracy |
|---|---:|---:|---:|
| Bob | 0.009626 | 0.0824% | 98.7549% |
| Baseline Eve | 0.227982 | 20.9198% | 1.9775% |
| Wider Eve | 0.197520 | 18.9041% | 3.1494% |
| Random guesses | 0.502731 | 50.2731% | 0% observed |

Wider-minus-baseline BER is −2.0157 percentage points in this one pair. Wider Eve has 717 parameters, compared with 599 for baseline. The result supports a descriptive comparison for this pilot. One pair cannot establish a general capacity effect or significance. Both attackers recover substantial plaintext information. The full multi-seed study remains unrun.

## Code explanations to prepare

- `anc/core.py` defines the dense and convolution layers, independent synthetic data streams, three metrics, losses, and optimizer isolation. Alice and Bob take 16 data values plus 16 key values. Eve takes only 16 ciphertext values. Alice and Bob each have 1,111 parameters. Values represent bits using minus/plus one and outputs use tanh.
- `anc/run.py` alternates one Alice/Bob step with two training-Eve steps. Alice receives gradients through Eve while Eve weights are held fixed. Eve sees detached ciphertext during its own updates. Fresh attackers train against frozen defenders, using equal update budgets and the same data stream. Checkpoints are selected on validation continuous error before the separate final test.
- `study.py` installs dependencies and orchestrates verification, training, and evaluation. It preserves logs and stops on incomplete budgets. `anc/config.py` rejects invalid configurations before a new run is created.
- `anc/analysis.py` validates artifacts and pairs baseline and wider attackers by defender and initialization seed. For multiple initializations, it averages within defenders before aggregating defenders. Validation curves and final-test comparisons have separate figures.
- `anc/security.py` measures reconstruction, per-bit error, plaintext/key bit-flip sensitivity, alternative-key diversity, and repeated-input determinism on diagnostic streams. These measurements require selected checkpoints.

## Learning, class connections, and application areas

Prepare explanations of backpropagation, sigmoid/tanh activations, dense versus convolution layers, Adam optimization, adversarial objectives, random initialization, and generalization. Use the actual course vocabulary and lectures when describing class connections.

The project illustrates why training loss and held-out performance are different, why continuous L1 and discrete bit errors must be reported separately, and why a stronger attacker can expose weaknesses. Applications include controlled privacy experiments, studying information leakage, and learning to evaluate adversarial ML systems. Deployment as a real encryption system would need security guarantees beyond these experiments.

## What went wrong and lessons

The first tests failed because the expected parameter counts were hand-counted incorrectly. Tensor counts and independent arithmetic corrected that mistake. System Python lacked ensurepip, requiring a local pip bootstrap. Paper loss scaling and padding required explicit interpretations, so the plan records those choices. A reference implementation's Eve loop updated the wrong optimizer, which reinforced the need to inspect reference code and test gradient isolation.

The pilot learned good Bob reconstruction but leaked information to both fresh attackers. That outcome is part of the result. The earlier archived results omitted checkpoints, preventing an instructor from replaying trained-model diagnostics. The submission now includes the selected models. Full-batch runtime was much longer than the pilot-batch estimate suggested, showing why a benchmark should precede a larger experiment.

## Group confirmation before class

Confirm member names, task ownership, AI tools and accepted outputs for every role, and the specific course topics used. Show AI_AUDIT.md during the demo. Explain which parts were AI assisted and how they were verified. Claim only work each member can explain and evidence they actually reviewed.
