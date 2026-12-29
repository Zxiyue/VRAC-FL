# VRAC-FL: experimental artifacts

A Verifiable Recovery Audit Chain for Privacy-Preserving Federated Learning

This release candidate contains the recorded experimental measurements, final figure PDFs, data analysis and source-code snapshots for the manuscript. It does not contain the public datasets themselves, secret-bearing runtime records, or full model-bearing archives. No measurements were obtained by digitizing published plots.

## Reproduce the manuscript figures (no additional training)

Install Python 3.10+ with NumPy, pandas and Matplotlib, then run:

    python -m venv .venv
    # Linux/macOS: source .venv/bin/activate
    # Windows PowerShell: .venv\Scripts\Activate.ps1
    python -m pip install -r requirements-analysis.txt
    python analysis/verify_results.py
    python reproduce_figures.py

Original Fig. 4–10 PDFs are in figures/. Regenerated figures are written to regenerated/. Rendering metadata/fonts may differ. No new training or blockchain deployment is necessary.

## Experiment coverage

| Manuscript | Experiment | Recorded data (data/ unless specified) | Plotting script (analysis/) |
|---|---|---|---|
| Fig. 4 | 8 schemes, MNIST IID and non-IID, 50 rounds; NP duplicates omitted | main_comparison_rounds.csv, baseline_rounds.csv, packing_rounds.csv | plot_fig4_7_9.py |
| Fig. 5–6 | 9 configurations, 18 × 50 = 900 observations including packing ablation | figure5_6_plot_values.csv, role_rounds.csv, role_availability.csv | plot_fig5_6.py |
| Fig. 7 | A40, 11 client counts × 10 rounds, 110 formal observations | scale100_rounds_verified.csv, figure7_scale100_values.csv | plot_fig4_7_9.py |
| Fig. 8(a) | 3 model sizes × 2 datasets, matched IID FedAvg accuracy | Fig8_model.csv, v39_rounds.csv, recent_rounds.csv, mnist_fedavg_supplement_rounds.csv, fedavg50_rounds.csv | plot_fig8_10.py |
| Fig. 8(b) | CIFAR-10 10k/25k/50k, fixed TinyCNN | Fig8_data.csv, v39_rounds.csv | plot_fig8_10.py |
| Fig. 9 | 10 clients, threshold 6, six actual controlled dropout cases | figure9_original_dropout_values.csv, evidence_metrics/v21_dropout_threshold10/ | plot_fig4_7_9.py |
| Sec. 6.5.1 | v39 recovery and public-audit cases | dropout_*.csv, audit_*.csv | verify_results.py |
| Fig. 10(a,b) | v39 online audit and gas | Fig10_online_gas.csv, v39_rounds.csv, v39_summary.csv | plot_fig8_10.py |
| Fig. 10(c,d) | v38 offline and local-chain replay; three repeats | Fig10_replay.csv, evidence_metrics/v38_audit_replay/ | plot_fig8_10.py |

**Counts and deduplication.** provenance/experiment_manifest.csv indexes 51 distinct normal training sessions, 2,310 recorded rounds (800 frozen comparator records + 1,510 subsequent records). The 800 include 100 supplementary FLBL2-Optimized observations, not an extra main baseline. The 900 observations in Fig. 5–6 comprise 700 main comparator, 100 VRAC-FL and 100 VRAC-FL-NP rounds; they are a subset of the 2,310, not additional runs. The packed rows reused in ablation and the 50k data-volume configuration are not distinct repetitions. The 12 A40 pilot rounds are marked phase=pilot, excluded from Fig. 7. Supplementary CIFAR-10 100-round and larger FedAvg non-IID records are retained but not plotted in the final manuscript. There are also 83 successful v39 controlled/fault-prefix recovery rounds, 3 fault attempts, 56 audit outcomes, six separate v21 threshold cases, and 60 schedule repetitions and 828 replay sessions per audit environment. Same-seed runs are not independent random-seed replicates.

## Contents

- data/: per-round exports, final plot tables/summaries, scheme labels and supplemental results. Missing observations remain blank.
- evidence_metrics/: native metric CSV extracts from available source archives, six v21 threshold cases, v38 replay schedules/sessions, and v39 dropout timings. Native metric files may duplicate normalized exports. This is not a complete set of original archives.
- figures/: exact Fig. 4–10 PDFs used in the final manuscript.
- analysis/: figures and numerical validation. Optional archive tools need original run archives.
- code/: source snapshots and baseline reproduction adapters. Read code/README.md before full experiments.
- docs/: environment, statistical scope and numerical verification checks.
- provenance/: archive names/hashes, per-run manifest and file provenance. Historical v37 timing is separated and not used for current VRAC-FL results.

The system's protocol time and recorded payload measurements are not physical network throughput or equivalent security guarantees. Role times are not additive wall time. Sample SDs describe rounds within one session; replay SDs describe three repeated schedules. Async audit overlaps training. FLBL2 includes recorded RPC/IPFS traffic at system level, not fully attributable at role level. v21 dropout and v38 replay are distinct from v39 online training. See docs/measurement_notes.md.

## Data and code availability

The numerical/figure artifact was checked from existing records, without fresh training. Full re-execution also requires public datasets, the specified environments, external dependencies and (for original archive verification) full run archives. Third-party author code and binaries whose redistribution rights have not been confirmed are excluded. The authors must confirm code redistribution rights and choose the license before the repository becomes public. The stable URL and release tag should be inserted in the manuscript after publication of the artifacts and access verification.

To independently confirm the release artifact integrity, run python verify_integrity.py. The frozen SHA-256 list excludes regenerated plots and the checksum list itself.
