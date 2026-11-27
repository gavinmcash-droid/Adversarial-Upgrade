# Attacker capacity in adversarial neural cryptography

## Public submission and quick start

Submit [the public GitHub repository](https://github.com/gavinmcash-droid/Adversarial-Upgrade). This is a local Python command-line application. Linux x86_64 with Python 3.12 is the tested environment. Installation needs internet access and disk space for CPU PyTorch. After setup, the bundled demo runs offline. No GPU, API key, external dataset, server deployment, or paid service is required.

```bash
git clone https://github.com/gavinmcash-droid/Adversarial-Upgrade.git
cd Adversarial-Upgrade
python3 study.py setup
.venv/bin/python -m pytest -q
```

### Demonstrate the published pilot without training

The repository includes synthetic-data generation code, fixed seeds, original pilot metrics and validation histories, and the three selected `best.pt` checkpoints. These are the saved models behind the published pilot results. Load only trusted checkpoints. Use the lower-level commands because the original pilot predates the workflow wrapper.

```bash
.venv/bin/python -m anc.run demo --config configs/pilot.json --root reports/pilot
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.analysis --root reports/pilot --output analysis/class_demo_01
MPLCONFIGDIR=.cache/matplotlib .venv/bin/python -m anc.security --defender reports/pilot/defender_101 --output analysis/class_security_01 --samples 1024
```

Open `analysis/class_demo_01/final_test_comparison.png`, `paired_differences.png`, and `validation_curves.png`. The security directory contains reconstruction and sensitivity figures plus `security_report.json`. Use new output names on subsequent runs. The checked-in `analysis/pilot/` figures remain available immediately. Its historical security report records that checkpoints were unavailable at the time it was generated. Generate a new report with the now-bundled checkpoints using the command above.

To reproduce training, use `python3 study.py run --profile pilot --root runs/class_pilot_01`, then `python3 study.py view --root runs/class_pilot_01`. Original pilot training phases took approximately 37 seconds on the recorded machine, with additional startup and verification time. Exact timing and bitwise outputs can vary by environment. Synthetic plaintext/key batches are regenerated from named seeds. No downloaded training data are needed. Saved final test results should be inspected, and evaluation of a completed run refuses to overwrite them.

### Final functionality and limitations

Working functionality includes CPU training, fresh baseline/wider attackers, validation checkpoint selection, one-time test evaluation, saved-model examples, validation plots, paired comparison reports, configuration checks, and checkpoint-backed empirical security diagnostics. Stage failures and incomplete budgets are saved for inspection.

The completed scientific result is a single-seed pilot. The full three-defender study has not been executed. There is no automatic resume, live dashboard, public-key implementation, production encryption interface, or proof of confidentiality. The pilot attackers recover substantial information. Full-batch benchmarking in this checkout projected about 52 hours of sequential training, based on a short probe rather than a completed multi-day run. Budget and thermal effects remain uncertain.

For the live class demo, use [DEMO_NOTES.md](DEMO_NOTES.md). Each member must confirm their contribution and AI-use entry in [AI_AUDIT.md](AI_AUDIT.md).

## Verified research lineage

The central paper for this project is Abadi and Andersen (2016). The following earlier and later papers establish its research lineage. These papers discuss the published research, and do not cite this student repository.

- Ian J. Goodfellow, Jean Pouget-Abadie, Mehdi Mirza, Bing Xu, David Warde-Farley, Sherjil Ozair, Aaron Courville, and Yoshua Bengio (2014), *Generative Adversarial Nets*, NeurIPS 27, pp. 2672–2680. Foundational adversarial training. The 2016 paper explicitly cites it as Goodfellow et al. (2014a) in its introduction and references. [Official proceedings](https://proceedings.neurips.cc/paper/2014/hash/f033ed80deb0234979a61f95710dbe25-Abstract.html)
- Martín Abadi and David G. Andersen (2016), *Learning to Protect Communications with Adversarial Neural Cryptography*, arXiv 1610.06918. This project's Alice/Bob/Eve setup is based on this paper, with departures documented in the experiment plan. [Paper and metadata](https://arxiv.org/abs/1610.06918) · [Full text and references](https://arxiv.org/html/1610.06918v1)
- Ishak Meraouche, Sabyasachi Dutta, Haowen Tan, and Kouichi Sakurai (2023), *Learning asymmetric encryption using adversarial neural networks*, Engineering Applications of Artificial Intelligence 123, article 106220, DOI 10.1016/j.engappai.2023.106220. A later extension using asymmetric information and stronger empirical attackers. Its introduction explicitly attributes adversarial neural encryption to Abadi and Andersen (2016), which also appears in its references. This project implements the symmetric experiment. [Publisher article](https://www.sciencedirect.com/science/article/pii/S0952197623004049)

Existence and citation direction were checked against the official proceedings, arXiv full text, and the publisher's indexed introduction and references on 2026-11-27. The 2023 work is a later research example, without a claim that it is the latest publication. Verification details and access limitations are in [AI_AUDIT.md](AI_AUDIT.md).

## Three-command workflow

From the repository root, the streamlined interface is:

```bash
python3 study.py setup
python3 study.py run --profile pilot --root runs/pilot_easy_01
python3 study.py view --root runs/pilot_easy_01
```

`setup` installs locked dependencies only in `.venv`; skip it if already installed. `run` runs verification, trains defenders, trains fresh baseline/wider attackers, checks that all configured budgets completed, then evaluates once. `view` generates validation plots and displays saved-model examples and final metrics without retraining or reevaluating. Open the printed `validation.png` paths to see the plots; this is not a live dashboard.

For a tiny execution check, replace `pilot` with `smoke`. The `full` profile is explicit and expensive; inspect its budget before using it. Use a new root each time. A custom configuration is supported with `--config configs/my_study.json` instead of `--profile`. These wrappers retain the original stage commands below.

The wrapper copies the configuration to the run root, saves its own source, writes stage logs and `workflow_status.json`, and stops on errors or incomplete budgets. Failed runs remain intact; automatic resume is not implemented. Inspect `verification.log`, `defender.log`, `attack.log`, `evaluate.log` and any `workflow_error.txt` there. Scientific outputs remain in each `defender_<seed>/` directory. The `view` shortcut expects a wrapper-created run; use the detailed commands for older runs.

The extra original commands reflected both added research controls and an unnecessarily exposed internal workflow. This interface keeps the controls while reducing manual orchestration. It does not change architectures, objectives, data streams or checkpoints from existing experiments.


A small, controlled Python/PyTorch student project: train Alice and Bob with a training Eve, freeze the selected defender pair, then compare fresh baseline and wider Eves. No claim of cryptographic security, novelty, or improvement over the paper. Start with [EXPERIMENT_PLAN.md](EXPERIMENT_PLAN.md), [reports/PILOT.md](reports/PILOT.md), and [RESULTS_ANALYSIS.md](RESULTS_ANALYSIS.md).

## Detected environment and installation

Tested on Linux x86_64, Intel Core 7 150U (12 logical CPUs), 15 GiB RAM, Python 3.12.3. No `nvidia-smi`, NVIDIA device, or available CUDA backend detected. CPU only, one PyTorch thread, deterministic algorithms requested. No global packages or GPU drivers installed. PyTorch 2.14.1+cpu, NumPy 2.5.4, Matplotlib 3.11.2, pytest 9.1.1; all exact installed versions in `requirements.lock.txt`.

An existing developer checkout may have `.venv`. A fresh clone needs installation. The recommended setup command is above. If automatic setup fails because system ensurepip is absent, use this local bootstrap from the repository root:

```bash
cd /path/to/Adversarial-Upgrade
python3 -m venv --without-pip .venv
curl -L --fail https://bootstrap.pypa.io/get-pip.py -o /tmp/anc-get-pip.py
.venv/bin/python /tmp/anc-get-pip.py
.venv/bin/python -m pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.lock.txt
```

The normal `python3 -m venv .venv` failed here because system ensurepip is absent; the above bootstrap installs pip only inside `.venv`. Internet is required for installation. The lock pins versions, not distribution hashes; exact bitwise reproducibility across platforms/versions is not promised.

## Verification and smoke workflow

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m anc.run defender --config configs/smoke.json --root runs/smoke_repeat
.venv/bin/python -m anc.run attack --config configs/smoke.json --root runs/smoke_repeat
.venv/bin/python -m anc.run evaluate --config configs/smoke.json --root runs/smoke_repeat
MPLCONFIGDIR=/tmp/anc-mpl .venv/bin/python -m anc.run plot --config configs/smoke.json --root runs/smoke_repeat
.venv/bin/python -m anc.run demo --config configs/smoke.json --root runs/smoke_repeat
```

Use a new root on each rerun; existing runs are never overwritten. Smoke checks execution, **not learning or confidentiality**. The terminal demo displays three example plaintexts and thresholded predictions from Bob and both saved Eves; examples are not aggregate evidence.

## Pilot commands

The initial pilot has already been run; read its results before spending more compute. To reproduce it deliberately with the same fixed settings:

```bash
.venv/bin/python -m anc.run defender --config configs/pilot.json --root runs/pilot_repeat
.venv/bin/python -m anc.run attack --config configs/pilot.json --root runs/pilot_repeat
.venv/bin/python -m anc.run evaluate --config configs/pilot.json --root runs/pilot_repeat
MPLCONFIGDIR=/tmp/anc-mpl .venv/bin/python -m anc.run plot --config configs/pilot.json --root runs/pilot_repeat
.venv/bin/python -m anc.run demo --config configs/pilot.json --root runs/pilot_repeat
```

Inspect the existing pilot without retraining or reevaluating:

```bash
cat reports/PILOT.md
cat runs/pilot/defender_101/test_results.json
MPLCONFIGDIR=/tmp/anc-mpl .venv/bin/python -m anc.run plot --config configs/pilot.json --root runs/pilot
.venv/bin/python -m anc.run demo --config configs/pilot.json --root runs/pilot
```

`configs/full.json` proposes three defender seeds and three attacker initializations per architecture per defender (18 fresh Eves). **The full experiment has not been launched.** Its budgets need a resource decision first; see the runtime estimate and limitations in the pilot report. Each command requires the same configuration saved with the defender. Do not change settings after inspecting the final test set. New exploratory tuning must reserve new test seeds.

## Analyze saved experiments

Generate paired baseline/wider comparisons from a completed saved study without retraining or rerunning final evaluation:

```bash
MPLCONFIGDIR=/tmp/anc-mpl .venv/bin/python -m anc.analysis \
  --root reports/pilot --output analysis/pilot-repeat
```

For a run that still contains checkpoints, generate diagnostic-stream reconstruction and ciphertext-sensitivity measurements:

```bash
MPLCONFIGDIR=/tmp/anc-mpl .venv/bin/python -m anc.security \
  --defender runs/<study>/defender_<seed> \
  --output analysis/<study>-defender-<seed>-security --samples 1024
```

Both commands require a new output directory outside the input experiment tree. The analyzer rejects malformed metrics, histories, budgets and available provenance fields. Archived results without checkpoints cannot cryptographically authenticate the recorded checkpoint hashes; the security command reports missing checkpoints as an explicit limitation rather than fabricating measurements. These diagnostics remain empirical attacks, not proofs of cryptographic security.

## A student's guide to the files

- `anc/core.py`: a neural network is a trainable function. Alice transforms plaintext plus key into 16 real ciphertext values. Bob uses ciphertext plus key to reconstruct plaintext. Eve gets only ciphertext. Dense layers mix all inputs; convolutions apply learned local rules. The optimizer adjusts weights using error gradients. This file also defines sampling, objectives and metrics.
- `anc/run.py`: command-line training, validation selection, loading, final evaluation, plotting and demo. The two training stages are separate. Fresh Eves cannot update the frozen defenders.
- `anc/analysis.py`: read-only artifact validation, matched attacker pairing, defender-level aggregation, tables and plots.
- `anc/security.py`: checkpoint-backed diagnostic reconstruction, sensitivity, key-diversity and determinism measurements on separate data streams.
- `anc/config.py`: preflight validation shared by the training entry points.
- `configs/*.json`: seed lists, update counts, batches, time limits and independently configured Eve widths. An update is one optimizer step; a defender cycle includes one AB and two Eve steps.
- `tests/`: model/training, workflow, configuration, artifact-analysis and security-diagnostic coverage. Prediction roundtrip tolerance is absolute 1e-7, relative 0.
- `EXPERIMENT_PLAN.md`: controls, source findings, architecture decisions, loss scaling, full-study analysis and limitations.
- `AI_AUDIT.md`: AI contributions, failures, verification evidence and human checks still needed.
- `requirements.lock.txt`: tested package versions.

Each run saves metadata (config, seeds, runtime framework/platform, reference revision, code hashes, package versions), an executable-source snapshot, validation history, status and checkpoints. Attacker provenance includes the frozen defender checkpoint hash and data seed. `best.pt` is selected only by validation; `last.pt` preserves the final state. `history.jsonl` is raw validation evidence; `test_results.json` is a separate one-time final test result. Status records actual updates and runtime, including time limits/failures. Checkpoints use trusted local files only. The original pilot predates the project Git history. Its retained source hashes and snapshots provide the original revision identity. Current source revisions are tracked in Git.

New checkpoints, plots and downloaded sources live under ignored `runs/` and `sources/`. The three selected pilot checkpoints are bundled under `reports/pilot/` for the instructor demo. Small result evidence is copied to `reports/` for review. Archive complete new runs separately when sharing their exact trained models. Failure directories are preserved; there is no automatic resume command.

## Reading metrics

All three are reported separately, on a 0–1 scale:

| Metric | Meaning | Better reconstruction |
|---|---|---|
| `normalized_l1` | Mean absolute continuous prediction error divided by 2 | Lower |
| `bit_error_rate` | Fraction of predicted signs wrong; zero maps to +1 | Lower |
| `message_accuracy` | Fraction of complete 16-bit messages correct | Higher |

A random independent bit guess has expected BER 50%, with sampling fluctuations. Continuous error is not discrete BER. Chance-level BER does not prove absence of information leakage. A wider model may perform better, worse, or similarly under a finite optimization budget.
