# Full experiment source

Original frozen archives (snapshots/) are supplied for author review and reproducibility. Unpack the chosen source into a separate directory, read its README, install public datasets and dependencies, configure a fresh local test chain and new keys. No training was rerun here.

| Snapshot | Purpose |
|---|---|
| VRAC_v39_source_snapshot.zip | main MNIST packed experiments |
| VRAC_v39_ext.zip | model/data extension and packing ablation |
| VRAC_v39_scale100.zip | A40 client scaling |
| VRAC_v39_followup.zip | dropout, audit and CIFAR-10 FedAvg50 |
| VRAC_v39_cifar100.zip | supplementary CIFAR-10 100-round runs |
| VRAC_v39_cifar_model_screen.zip | supplementary CIFAR-10 FedAvg model runs |
| VRAC_v38_audit.zip | audit replay |
| VRAC_v21_E01_Recovery.zip | historical controlled dropout |

Original v39 README documents bash run.sh v39-pilot and bash run.sh v39-main. Read other original READMEs for specific commands and prerequisites. Paths and test environment variables must be adapted; never reuse private keys. Snapshot checksums are preserved. The MNIST supplement overlay matches both formal archives.

Baselines are adapter subsets from stage02b (PriVeriFL), stage04b (PPFL-AA original branch), stage05f (DVFL-VC), stage08dual (Dual-VFL) and stage07a (FLBL2). They are not claims of standalone identical reproductions of all upstream implementations. Original local validation archives, third-party author directories and binaries are deliberately excluded. Original SHA256SUMS may describe omitted files.

- PriVeriFL: the Java bridge and metadata are supplied; acquire the compatible Paillier toolbox JAR under its own terms and verify the specified digest.
- FLBL2: acquire upstream source from https://github.com/bmukhambetiyar/FLBL2 and match AUTHOR_SHA256SUMS. The upstream author/ subset is not redistributed.
- Retain third-party notices from source snapshots. Confirm all redistribution rights and select the repository/data license before publication.
- Historical v21 and v38 full protocol replay also needs original inputs/older base code. Only numeric output and analysis code are needed for paper-figure reproduction. Original signed evidence, models, keys and raw datasets are not bundled.
