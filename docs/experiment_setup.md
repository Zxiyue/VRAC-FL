# Experiment configuration

## Primary evaluation
- Linux: NVIDIA GeForce RTX 3090 (24 GB), 12 CPU cores, 86 GB RAM, 350 GB disk.
- Python 3.13.5, PyTorch 2.8.0 (CUDA 12.8), Torchvision 0.23.0, NumPy 2.1.2, gmpy2 2.3.2, Cryptography 51.0.1.
- Node.js 22.23.5, Hardhat 2.30.0, Ethers.js 6.17.0, Solidity 0.8.20. KGC, CS and clients are independent processes; HTTP communication. Hardhat is local, not public-mainnet pricing.
- MNIST 60,000 training samples, CIFAR-10 50,000. Main comparison: 5 clients, 50 rounds, seed 2026; common initial model and matched data partitions. SGD, cross entropy, client learning rate 0.15, server learning rate 1, batch size 32, 1 local epoch.
- Models: MNIST TinyCNN/MediumCNN/LargeCNN, 6,794/26,698/105,866 parameters; CIFAR-10 8,786/34,522/136,874. Training volume: 10k/25k/50k CIFAR-10 IID.
- VRAC-FL: 2048-bit threshold Paillier, 521-bit Pedersen group parameters, secp256r1 ECDSA, quantization scale 10^4, modulus 2^32, update bound 10^6, mask bound 50, 40-bit fields, 51 parameters per block, threshold 3 for five clients. NP uses one parameter per block. Baselines use their respective cryptographic and encoding conditions.
- GMP arithmetic, fixed-base precomputation, batch multi-exponentiation, coefficient caching; fixed-width binary ciphertext/share transport, lossless float64 model transport (distinct from fixed-point quantization).

## Final client scalability
Single A40 (48 GB), 12 available logical CPUs, 86 GiB RAM. Same MNIST IID 60,000 examples, TinyCNN 6,794 parameters, 51 parameters per block (134 blocks per vector), threshold ceil(0.6n). Sizes 5,10,20,30,40,50,60,70,80,90,100 with one independent 10-round session each, 110 formal rounds. 12 pilot rounds excluded. Old G1/v27–v29 data not used. All 10 rounds for manuscript; R2–R10 diagnostic only.

## Recovery and audit
Fig. 9: v21 n=10 t=6 controlled omission, six independently initialized one-round cases; 0–40% succeeds, 50% aborts. v39 follow-up: n=5 t=3, controlled upload/share sets, selected integer checks and valid/invalid audit evidence. Real process disconnection is a separate diagnosis, not a successful recovery. Fig.10 online and gas: v39 MNIST 50 rounds per partition, asynchronous audit. Fig.10 replay: v38 offline or replayed local chain, intervals 1/5/10/20/50, incremental/prefix, three repeats per configuration; no direct comparison to live audit.
