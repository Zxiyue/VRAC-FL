# Stage05D — Cui HF reference [48] integration
Stage05C server transcript: all 17 protocol archives PASS and independent 5115-RPC synthetic transport stress PASS. Full 5-round IID/nonIID and 2-round dropout/revocation completed. Logs only; original remote archives not supplied. See stage05c_server_log_results.csv.

## Source interpretation
Cui supplement Appendix A Def.2 Eq.(5) gives HF(m)=g^HF_{υ,ρ}(m), keys randomly chosen in Zp; addition and scalar multiplication. Main Eq.4 needs only one group element, not general degree-2 homomorphic Eval. Fiore/Gennaro/Pastro 2014 full version §4.2 pp.17-19 defines H_{α,β}(μ)=μ(β,α) and a collision-resistant group-valued version with public g^{α^i β^j}, h^{α^i β^j}. Secret field-valued H is explicitly unsuitable for repeated public use.
Cui does not specify gradient-to-bivariate polynomial mapping, exact key provisioning or group type. This version uses a stated injection: d coordinates, w=ceil(d/2), μ(X,Y)=sum_{j=0}^{w-1} v_j X^j + Y sum_{j=0}^{d-w-1} v_{w+j} X^j. The last unused coefficient for odd d is zero. Since degree in Y <=1, use G1 component of the cited public-key construction (G2 component not needed by Cui's Type-3 Eq.4). No claim of reproducing [48] arbitrary quadratic evaluation, its full two-group key or [47]. This is a source-grounded selectable instantiation, not the exact author code. Theorem 3's assumptions do not prove the whole Cui implementation secure.
RA makes fresh nontrivial alpha,beta once per experiment, generates G1 powers, sends signed public key to all five clients after initial context. Clients perform group hash using public points, not secret scalar evaluation. No alpha/beta passed to clients, CS or ECs, not archived. Python object lifetime is not secure erasure. The trusted RA holds keys during generation and existing trust boundary remains. G1 key material 48*d bytes (326112 bytes for d=6794); 5 deliveries 1630560 bytes before framing, signed metadata, acknowledgement. Setup timing and total HTTP setup body count include keygen and delivery. Per-round key reuse does not skip gradient hash computation. All client verify responses carry digest and CS checks it against setup, archive checker checks it.
Other protocol operations, wire implementation, logical faults and model configuration unchanged. Previous HF used independent hash-to-curve bases, not secret polynomial powers. Per-vector hash still performs d scalar multiplications and group additions, not one scalar-exponent shortcut.

## Deploy
```bash
cd /root/VRAC/incoming
unzip VRAC_repro_stage05d.zip
cd VRAC_repro_stage05d
sha256sum -c SHA256SUMS
bash run_hf_check.sh native
bash run_checks.sh native
bash run_stability.sh 5 native
bash run_full_validation.sh
```
All gates must pass before further experiments. Send all four full-model archives and 31-EC recovery fixture archive; send failures too. Expected full-model times not known until measured; Stage05C timings are not Stage05D results. Native package not available in local environment; local reference primitive and protocol fixtures supplied. Output /root/VRAC/outputs/repro_stage05d. For archive checks:
```bash
/root/VRAC/.venvs/v33/bin/python verify_archive.py /root/VRAC/exports/experiment_packages/cui05d_*.zip
```
Do not include diagnostic data as exact-paper or formal performance results. Subsequent 50-round comparison must use a documented accounting boundary, separate setup, and qualify remaining protocol/transport adaptations.

## Previous Stage05B/C limits
## Implemented
- N0 selected, N1 received, N2 individually/batch verified, N3 failed Eq.3. Client pre-upload omission and valid-signed bad identity supported as controlled first-round faults. On batch failure individual proof checks determine N3; malformed signature/digest abort (Algorithm 3). N1-dependent interpolation degree d1-1 uses the corresponding prefix of DSC coefficients (Algorithm 3 step 1). Gamma is computed over N1 minus N2, not forced to zero. N2 threshold is T=1 for this fixture; at least two accepted clients. Mean uses actual N2 count.
- After DSC and N2 confirmation, coordinator(s) marked logically unavailable and no protocol calls to them during recovery; other ECs independently sign QUAL; false inclusion detected by accused coordinator's signed complaint, confirmed by at least 2l+1 signed final QUAL sets. Only agreed QUAL keys released as shares. CS reconstructs with l+1, validates against registered DH public key, regenerates omitted masks; group Ver/Gamma recovered from surviving shares.
- Dropped coordinators logically return after successful reverse verification for RA key/identity renewal (Appendix D), new key-share redistribution, old shares deleted. Key recovery material never written into archive. Next round tests renewed keys and membership.
- A verified-bad DSC share triggers signed complaint with signed dealer evidence; answer is broadcast and checked against original commitment. D1 is signed and cross-checked. Repair path continues; unrepaired error disqualifies the dealer and **aborts / requires restart** rather than quietly changing U while Eq.4 still binds the original D. No autonomous restart or revised membership commitment implemented.
- RA recycles unused pending slots, revokes N3 identities, updates polynomial commitment by delta, checks full recomputation and pool partition invariant. A real local replay check of the revoked uploaded message at each coordinator must reject due to revoked roster. Old dropped coordinator keys are not reused.
- N2 only advances; non-uploading client is omitted from subsequent active training set, retains registry entry; no automatic rejoin/model catchup. N3 removed permanently from RA active registry.
- Real HTTP between independent processes; fault injection is deterministic logical phase omission, not TCP loss, async timeout discovery, hostile network security, complete BFT, or full Byzantine robustness. Signed messages and a trusted local orchestration/RA context are assumed. QUAL correction in gate uses trusted harness availability list and signed votes; independent real-world timeout discovery still absent. DSC tests one recipient/dealer; no malicious equivocation policy, adaptive retry, arbitrary combined faults, pre-DSC EC dropout, or Byzantine share error correction. Key recovery verifies reconstructed key, does not find alternate subsets on corrupted share.
- Stage05D replaces independent bases with the reference [48] G1 projection; exact paper vector embedding and provisioning remain unspecified. Type-3 BLS12-381 adaptation remains. Original public tau concern remains. Transport is loopback HTTP with shared token, not production encrypted/authenticated private transport. All conclusions correctness-only, no malicious-host security claim.
- Full model opt-in still engineering diagnostic; separate archive scope. Control traffic included in body totals, not unified publication metric. Verify hardware quotas and account boundary before comparison.

