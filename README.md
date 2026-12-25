# Zero-Knowledge Proofs: Schnorr Protocol and zk-SNARK Age Proof

SWE-409 Introduction to Cryptology, 2026–2027 Fall, Sakarya University
Project topic 11: Zero-Knowledge Proofs (ZKP)

This project implements and tests two kinds of zero-knowledge proof and compares them experimentally:

| Part | Proof type | Application | Implementation |
| --- | --- | --- | --- |
| **Schnorr protocol** | Interactive Σ-protocol and its non-interactive form (Fiat–Shamir) | Passwordless **authentication**: log in by proving knowledge of a secret key | Written from scratch in Python (no crypto libraries) |
| **zk-SNARK** | Non-interactive succinct proof of an arbitrary computation (Groth16 and PLONK) | **Privacy-preserving identity**: prove "I am 18+" without revealing the birth date | Circuit in circom, proofs with snarkjs |

The full project report, covering design, test procedures, measurements and analysis, is in [docs/project_report.pdf](docs/project_report.pdf).

## Repository layout

```
schnorr/            Schnorr ZKP (Python)
  group.py          RFC 3526 MODP groups (2048/3072/4096-bit) and secp256k1, pure Python
  protocol.py       interactive prover/verifier, Fiat–Shamir NIZK, simulator, extractor, attacks
  auth.py           passwordless login server/client with single-use nonces
  demo.py           command-line walkthrough
  bench.py          benchmarks + soundness experiment -> results/schnorr_bench.json
snark/              zk-SNARK age proof (circom + snarkjs)
  circuits/age_check.circom
  build.mjs         compile, local powers-of-tau ceremony, Groth16 + PLONK setup
  demo.mjs          walkthrough
  bench.mjs         benchmarks -> results/snark_bench.json
  test/             negative and boundary tests
tests/              pytest suite for the Schnorr part
scripts/plot_results.py   figures -> results/figures/
results/            measured results and figures
docs/project_report.pdf   project report
```

## Setup

Requirements: Python 3.10+ and Node.js 18+.

```bash
pip install -r requirements.txt
npm install                 # snarkjs, circomlib, circomlibjs, circom2 (circom compiler as WASM)
```

## Running

```bash
# Schnorr
python -m schnorr.demo                     # secp256k1
python -m schnorr.demo --group modp-2048
python -m pytest -q                        # 69 tests

# zk-SNARK
npm run snark:build                        # once: compile + trusted setup (~1-2 min)
npm run snark:demo
npm run snark:test                         # 17 tests

# Benchmarks and figures
python -m schnorr.bench
npm run snark:bench
python scripts/plot_results.py
```

## Part 1: Schnorr protocol

To prove knowledge of `x` with `y = g^x`, the prover sends `t = g^r`, receives a challenge `c`, and answers `s = r + c·x mod q`. The verifier accepts if `g^s = t · y^c`. With Fiat–Shamir the challenge becomes `c = SHA-256(domain, group, g, y, t, context) mod q`, so the proof `(t, s)` needs no interaction. The `context` binds a proof to one login session.

**Groups.** Three RFC 3526 MODP groups (safe primes `p = 2q + 1`, generator 2) and the secp256k1 elliptic curve. The tests re-verify that every `p` and `q` is prime and that `g` generates the order-`q` subgroup. Public keys and commitments are checked for subgroup membership, so small-subgroup elements are rejected.

**What the tests demonstrate** (`tests/test_schnorr.py`):

| Property | How it is tested |
| --- | --- |
| Completeness | Honest runs always accept, interactive and non-interactive, in all four groups |
| Soundness | A prover with a wrong secret is rejected; a cheater who guesses the challenge wins at rate 2^-k (measured for k = 1…8) |
| Special soundness | Two transcripts with the same `t` and different `c` let the extractor recover `x` |
| Honest-verifier zero knowledge | Simulated transcripts verify without `x`; in a toy group (q = 11) the real and simulated transcript distributions are enumerated and shown to be identical |
| Integrity | Tampered `t` or `s`, a different context or a different public key all fail |
| Nonce reuse attack | Two proofs that reuse the same nonce `r` reveal the secret key (the bug class behind the 2010 PS3 key leak) |
| Authentication | Login works; replayed proofs, proofs for another server, expired nonces and impersonation are rejected |

## Part 2: zk-SNARK age proof

`snark/circuits/age_check.circom` proves:

> I know `birthDate` and `salt` such that `Poseidon(birthDate, salt) = commitment` and `birthDate + minAge·10000 ≤ currentDate`.

Dates are `YYYYMMDD` integers, so the single comparison handles years, months and days. Public inputs are `currentDate`, `minAge` and `commitment`; the birth date and salt stay private. The commitment stands in for a credential issued once by a trusted party. Range checks (`Num2Bits`) keep the comparator sound.

The circuit has **610 constraints** (328 non-linear, 282 linear) on the BN254 curve. The tests (`snark/test/`) cover the exact 18th-birthday boundary, one day short, a wrong salt, a false birth date, out-of-range input, tampered public signals, tampered proofs, and cross-scheme proofs.

> **Trusted setup note:** `build.mjs` runs a single-party powers-of-tau ceremony on the local machine. That is enough for a course demo, but whoever runs it could forge Groth16 proofs. Real deployments use a public multi-party ceremony. PLONK reuses the universal setup and needs no circuit-specific ceremony.

## Results

Measured on a 2-core Intel Xeon @ 2.10 GHz (Python 3.13, Node 22). Median of 20–200 runs.

**Schnorr (pure Python)**

| Group | Security (bits) | Keygen (ms) | Prove (ms) | Verify (ms) | Proof (bytes) |
| --- | --- | --- | --- | --- | --- |
| secp256k1 | 128 | 1.7 | 1.7 | 3.0 | 65 |
| MODP-2048 | 112 | 19.4 | 19.6 | 69.5 | 512 |
| MODP-3072 | 128 | 62.9 | 65.6 | 219.8 | 768 |
| MODP-4096 | ~140 | 150.3 | 145.0 | 495.7 | 1024 |

**zk-SNARK (snarkjs, 610 constraints, 30 runs)**

| Scheme | Prove (ms) | Verify (ms) | Proof (raw bytes) | Proving key | Verification key |
| --- | --- | --- | --- | --- | --- |
| Groth16 | 178.5 | 18.8 | 256 | 295 KB | 3.3 KB |
| PLONK | 853.0 | 12.6 | 768 | 1.9 MB | 2.0 KB |

![Prove and verify time](results/figures/fig1_prove_verify_time.png)
![Proof size](results/figures/fig2_proof_size.png)
![Soundness experiment](results/figures/fig3_soundness.png)

**Observations**

- At equal 128-bit security, elliptic-curve Schnorr is about 40× faster and its proof about 12× smaller than MODP-3072 Schnorr.
- MODP verification is about 3.5× slower than proving because the verifier also checks that `y` and `t` lie in the prime-order subgroup (two extra full exponentiations). Skipping these checks would allow small-subgroup attacks.
- Groth16 gives the smallest SNARK proof (256 bytes, constant regardless of circuit size) but needs a circuit-specific trusted setup. PLONK proofs are 3× larger and proving is about 4.8× slower here, but its setup is universal.
- The cheater's measured acceptance rate follows 2^-k; with full 256-bit challenges it is negligible.
- The two parts are not a like-for-like speed race: Schnorr proves one fixed statement in pure Python, while the SNARK proves an arbitrary circuit in optimised WASM.

## Security disclaimer

This is educational code. The Python big-integer arithmetic is **not constant-time** and is open to timing side-channel attacks. Use audited libraries (e.g. libsecp256k1, or Ed25519 / Schnorr signatures as in BIP-340) for anything real.

## License

MIT, see [LICENSE](LICENSE).
