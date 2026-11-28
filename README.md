# Attacker capacity in adversarial neural cryptography

This Python/PyTorch experiment trains Alice and Bob with a training Eve, then compares fresh baseline and wider Eves against the same frozen defenders. The completed single-seed pilot demonstrates good Bob reconstruction and substantial plaintext recovery by both attackers. [Results and runtime](reports/PILOT.md) · [Experimental controls](EXPERIMENT_PLAN.md) · [AI audit](AI_AUDIT.md)

## Install and test

Tested on Linux x86_64 with Python 3.12 and CPU PyTorch. Setup requires internet access and installs the pinned packages inside `.venv`. The bundled demo runs offline after installation.

```bash
git clone https://github.com/gavinmcash-droid/Adversarial-Upgrade.git
cd Adversarial-Upgrade
python3 study.py setup
.venv/bin/python -m pytest -q
```

`setup` bootstraps local pip when system ensurepip is absent. If installation fails, inspect its error and rerun setup after resolving the connection or disk-space issue. Exact versions are in `requirements.lock.txt`. Cross-platform bitwise reproducibility is unverified.

## Replay the bundled pilot

The original metrics, validation histories, metadata and three selected checkpoints are in `reports/pilot/`. Synthetic plaintext and keys are generated from fixed named seeds, so no external dataset is required. Load checkpoints only from trusted sources.

```bash
.venv/bin/python -m anc.run demo --config configs/pilot.json --root reports/pilot
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.analysis --root reports/pilot --output analysis/demo_01
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.security --defender reports/pilot/defender_101 --output analysis/security_01 --samples 1024
```

Open `analysis/demo_01/final_test_comparison.png`, `paired_differences.png` and `validation_curves.png`. The security output contains reconstruction, per-bit recovery and ciphertext-sensitivity figures plus `security_report.json`. The original comparison figures are also retained in `analysis/pilot/`. Each reporting command requires a new output directory outside its input tree.

## Run a new experiment

```bash
python3 study.py run --profile pilot --root runs/pilot_01
python3 study.py view --root runs/pilot_01
```

Use a new run directory each time. `run` verifies the code, trains defenders and both fresh attacker widths, checks completed budgets, then evaluates once. `view` plots saved validation histories and displays saved-model examples and metrics. The original bundled pilot predates this wrapper, so use the replay commands above for it.

Profiles are `smoke` for an execution check, `pilot` for a bounded learning experiment and `full` for the proposed three-defender study. Custom settings use `--config configs/my_study.json` instead of `--profile`. Original pilot training phases took about 37 seconds on the recorded machine, plus verification and startup. The full profile remains unrun. Short full-batch probes project roughly 52 hours of sequential CPU training, with uncertain sustained throughput.

Each run preserves its configuration, source snapshots, versions, checkpoint identities, validation histories and stage logs. Inspect `workflow_status.json`, stage logs and `workflow_error.txt` after a failure. Partial budgets stop the wrapper before final evaluation. Existing final test results are preserved and must not guide tuning. Failed runs have no automatic resume.

## Functionality and interpretation

Working features include CPU training, validation checkpoint selection, saved-model demos, one-time held-out evaluation, paired analysis and empirical security diagnostics. The application has no live dashboard, production encryption interface, public-key implementation or formal security guarantee. The completed evidence is one pilot pair. Wider Eve has 717 parameters versus 599 for baseline. Equal updates do not imply equal computation.

| Metric | Definition | Better reconstruction |
|---|---|---|
| Normalized L1 | Mean absolute prediction error divided by 2 | Lower |
| Bit error rate | Fraction of incorrect predicted signs, with zero assigned +1 | Lower |
| Message accuracy | Fraction of entirely correct 16-bit messages | Higher |

Random independent guesses have expected BER 50%. Chance-level BER alone cannot establish confidentiality. The live-demo discussion topics are in [DEMO_NOTES.md](DEMO_NOTES.md).

## Code map

- `anc/core.py` implements networks, synthetic data, objectives, metrics and isolated optimizer steps.
- `anc/run.py` implements training, checkpoint loading, evaluation, plots and message examples.
- `anc/config.py` validates configurations. `anc/paths.py` protects reporting input trees.
- `anc/analysis.py` validates artifacts, pairs attackers and aggregates within defenders before comparing defenders.
- `anc/security.py` measures reconstruction and ciphertext behavior on diagnostic streams.
- `study.py` orchestrates setup/run/view. `tests/` verifies scientific and workflow safeguards.

## Verified research lineage

The central paper for this project is Abadi and Andersen (2016). The following earlier and later papers establish its research lineage. These papers discuss the published research, and do not cite this student repository.

- Ian J. Goodfellow, Jean Pouget-Abadie, Mehdi Mirza, Bing Xu, David Warde-Farley, Sherjil Ozair, Aaron Courville, and Yoshua Bengio (2014), *Generative Adversarial Nets*, NeurIPS 27, pp. 2672–2680. Foundational adversarial training. The 2016 paper explicitly cites it as Goodfellow et al. (2014a) in its introduction and references. [Official proceedings](https://proceedings.neurips.cc/paper/2014/hash/f033ed80deb0234979a61f95710dbe25-Abstract.html)
- Martín Abadi and David G. Andersen (2016), *Learning to Protect Communications with Adversarial Neural Cryptography*, arXiv 1610.06918. This project's Alice/Bob/Eve setup is based on this paper, with departures documented in the experiment plan. [Paper and metadata](https://arxiv.org/abs/1610.06918) · [Full text and references](https://arxiv.org/html/1610.06918v1)
- Ishak Meraouche, Sabyasachi Dutta, Haowen Tan, and Kouichi Sakurai (2023), *Learning asymmetric encryption using adversarial neural networks*, Engineering Applications of Artificial Intelligence 123, article 106220, DOI 10.1016/j.engappai.2023.106220. A later extension using asymmetric information and stronger empirical attackers. Its introduction explicitly attributes adversarial neural encryption to Abadi and Andersen (2016), which also appears in its references. This project implements the symmetric experiment. [Publisher article](https://www.sciencedirect.com/science/article/pii/S0952197623004049)

Existence and citation direction were checked against the official proceedings, arXiv full text, and the publisher's indexed introduction and references on 2026-11-27. The 2023 work is a later research example, without a claim that it is the latest publication. Verification details and access limitations are in [AI_AUDIT.md](AI_AUDIT.md).
