# VRAC Stage05F — Cui paper-aligned reimplementation

## Status / acceptance
2026-12-22. Based on frozen Stage05D, not Stage05E. Protocol alignment implemented
and 18 local **scalar-model state-only** cases passed. Real group/native and full MNIST
tests NOT yet executed in this workspace; server gates are mandatory. No new performance
measurements. Do not infer original paper's entire security theorem from this package.
The original paper, DOI 10.1109/TDSC.2026.3674195, algorithms 1–4 and supplement Fig.6/7,
Appendix A/B/C/D/F drive the changes. Neither original source code nor all implementation
details are provided. Stage05D/E archives remain unchanged.

## Server commands (same existing environment)
Upload zip into /root/VRAC/incoming. Then:
```bash
cd /root/VRAC/incoming
unzip -o VRAC_repro_stage05f.zip
cd VRAC_repro_stage05f
sha256sum -c SHA256SUMS
bash run_gates.sh
bash run_pilots.sh
```
Only after the last command prints "PASS ADMISSION: native gates + both full-model oracle pilots":
```bash
bash run_main_50.sh
```
This last script runs IID then Non-IID, each 5 clients × 31 coordinators × 50 rounds.
Do not parallelize on the same GPU or mix with old runs. It checks pilot archive source hashes,
real backend and complete oracle results, dataset/partition/initial model and historical 05D
trajectory parity. A discrepancy is a hard stop for investigation, not a request to change
parameters or skip checks. Main 50-round runs disable the independent replay oracle (which
is not part of the protocol), but verify every archived hash against the corresponding
frozen 05D trajectory. If the server environment differs and produces different floating
point results, inspect the pilot before revising admission explicitly.

Default: /root/VRAC/.venvs/v33/bin/python, /root/VRAC/revisions/VRAC_v37, CUDA:0,
MNIST /root/VRAC/data, existing validated native pyblst 0.3.15, py_ecc, gmpy2, cryptography,
Torch. No new version or third-party service introduced. If native pyblst is missing,
existing install_native.sh can install its pinned same-version wheel; previous
Stage04/05D/05E dependency directories are searched, then existing v37 dependencies.
VRAC_HOME/VRAC_BASE/VRAC_PYTHON environment variables can override the default paths;
frozen asset equality is still verified. If v37 path missing, do not substitute differing
asset versions silently. Existing v37 and 05F locks prevent overlapping experiment processes.

Outputs:
- /root/VRAC/outputs/repro_stage05f/launch_*.log
- /root/VRAC/outputs/repro_stage05f/gate_archives.txt, pilot_iid.txt, pilot_noniid.txt
- /root/VRAC/outputs/repro_stage05f/main_iid.txt, main_noniid.txt
- /root/VRAC/exports/experiment_packages/cui05f_*.zip
Send gate/pilot outputs or failure archives first. For the final report send both 50-round
exports. Use verify_archive.py to verify archive integrity; it is a diagnostic, not audit.

## What was aligned
- Algorithm 3: N2 signatures cover the original set statement only; CO peer verification
  requires 2l+1. RA prepares four parameters before training, releases each CO's shares
  and existing vector proof after its local quorum (step14); CO passes original
  signature/four shares to accepted clients. No N2 extension certificate (05E excluded).
- Algorithm 4: compute Ver_i with ALL auxiliary providers, not threshold-only. At
  L=31 and d2=5, 155 terms healthy; when 10 CO drop, 105 terms. Gamma, key and identity
  recovery still use at least l+1. Peer N2 confirmation is a single quorum decision.
- QUAL: CS proposed set; only false inclusion triggers a signed (complaint, j)
  message, at least 2l+1 receivers verify it; confirmations are the local message
  delivery acknowledgments, not another signed vote. No QU AL vote phase in healthy
  rounds, actual late dropout or early dropout without false inclusion.
- Fig.6: DSC valid share threshold q (choose delta_D = l/L, so q=L-l); complaints no
  longer relay an extra signed bad-share proof, dealer answers are checked against
  received public commitments, D1 agreement and sum only D1. Non-qualified dealer
  can still be a recipient (Fig.6: each party in D0 holds the resulting share).
  Supported logical early CO dropout, late dropout, missing dealer, bad answer,
  reply repair, below threshold. Fixed membership; drops are scheduled emulated
  delivery failures, not real async network failure detection. Late dropout after
  DSC does NOT remove its contribution from U.
- Appendix D/F and IV-F: RA private synthetic enrollment roster, RegisSet, RevokSet,
  I-Pool, II-Pool and complete TSL; revoke performs 2 ES.Dec and publishes paper's
  pseudonym/slot/pk/revocation fields. Client accepted identity renewal uses all 4
  recovered parameters, RA commit rotates eligible CO and reshapes their key shares.
  For dropped CO, new pseudonym follows Fig.7 shorter form; its private key is
  separately issued. Global commitment uses original delta rule.
- Use fresh opaque P+SHA256(Eid) protocol address/round-set tag, rather than C1…C5;
  current-round interpolation positions derived from current roster, no fixed client
  ID in signed training message. Local training seeds and scheduler still use fixed
  physical indices (kept in the test harness and RA). Rotation verified after each round.
- H maps masked gradient bytes to Fp via SHA-512 reduction; client signature includes
  only Eid,w,u,HF,H (no added signed round or stable ID). RA signature binds both
  concrete signing and DH keys as the paper's public-key field. Explicit D1, N2 and
  QUAL signing contents aligned (ordinary envelope metadata still carries round).
- Accounting: same body-byte measurement as 05D; add route-wise totals (sum must equal
  per-direction total). Wall includes required training + DSC (parallel), verification,
  identity preparation/renewal and protocol transport; setup, model test accuracy
  evaluation, independent oracle, archive and RA full recomputation/replay diagnostics
  excluded from wall. Route totals contain actual measured protocol and driver framing.
  Records also include CS actual aggregate computation interval and client compute/
  verification intervals. These are not claimed as exact per-entity CPU times, and
  cannot infer crypto-only makespan by subtracting overlapping local train wall.
  Counts and phases allow later normalization and protocol/control scope review.

## Remaining source ambiguities / adaptation boundaries (must disclose)
1. Cui §II-C uses common symmetric-group notation; original exact author library
   and security parameters unknown. Existing [48] G1 polynomial projection, Type-3
   BLS12-381, Ed25519, ECDH/AES-GCM, SHAKE, field quantization and fixed model/dataset
   are stated concrete instantiations rather than original code or security equivalence.
   Ordinary point-to-point messages retain existing Ed25519 transport envelopes
   (share delivery, DSC deal/complaint/answer, CO result and HF distribution).
   These are engineering authentication overhead, not new quorum certificates or
   a redesign. Their time and bytes are included in current engineering wall/body
   scope; paper-only primitive timing is not fully separated. Do not claim identical
   author timing or raw communication scope.
2. Fig.6 sums qualified dealer inputs; Eq.4 as printed uses D (all original
   coordinator contribution proofs). When DSC really excludes a dealer, its U
   contribution is absent, so using all D in Eq.4 yields a mismatched equality.
   We explicitly interpret Eq.4's proof set as the qualified **contributing** D1
   when D1 differs, while preserving all originally computed masks and separate
   all-available auxiliary-provider interpolation. The D1 subset is carried only
   on the abnormal path, without adding a new certificate. In the normal full
   comparison Eq.4 is literally unchanged. This subset mapping is a disclosed
   algebraic interpretation, not a claim that authors specified the exact D1
   distribution/verification procedure or proved its active security.
3. Original anonymity target concerns verification messages. Test harness/CS
   scheduler knows endpoint-to-alias mapping (test routing is off-clock), and
   endpoints and CO interpolation indices can persist. No anonymity guarantees
   against transport metadata or colluding scheduler; no extra anonymous network
   mechanism introduced. RA enrollment checks a preconfigured synthetic identity
   registry, not real-person authentication. Private RA mappings never in normal
   experimental transcripts, archives expose rotating opaque pseudonyms and counts.
4. Local HTTP shared run token + signed message envelopes simulates isolated
   independent entities only; not hostile network security, private cross-host
   secure channels or full Byzantine/broadcast composition. No general malicious
   DKG/DSC proof. Input clients without uploads stay outside later training;
   no unspecified automatic membership rejoin procedure. Early-dropout test
   omits delivery logically; no extra correctness workaround considered a paper
   mechanism. No public third-party audit or blockchain added. Normal round uses
   CS-supplied accepted count for uniform FedAvg adaptation; no extra authentication
   of count beyond original protocol.
5. No modification of the paper's publicly disclosed tau or other suspected
   security weaknesses; do not silently strengthen paper baseline. Changes are
   original protocol alignment and explicit engineering adaptations, not a
   security certification.
6. **Do not label as author code or complete paper reproduction until native
   acceptance passes and outstanding disclosed gaps are reviewed.** Status scope
   "paper_aligned_full_fl_PENDING_ADMISSION" remains in archives; local evidence
   is "PASS_STATE_ONLY", not a performance measurement. Native acceptance verifies
   real protocol implementation and common workload, not all security properties.

## Timing estimate (not measured for Stage05F)
Previous frozen 05D means: IID 11.262 s/round, Non-IID 11.325 s/round.
100 rounds × ~11.3 s = ~18.8 min pure rounds before setup/evaluation/archives.
New stage changes operations, so reserve 20–35 min for both formal 50-round runs,
plus ~5–15 min for native gates and ~3–6 min for two full pilots with independent
replay. Actual times depend on server CPU/GPU load. Run gates and pilots before
long experiment, not simultaneously.
