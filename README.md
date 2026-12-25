# Zero-Knowledge Proofs: Schnorr Protocol and zk-SNARK Age Proof

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?logo=node.js&logoColor=white)
![circom](https://img.shields.io/badge/circom-2.1-6a4c93)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

Two zero-knowledge proof systems, built, tested and measured side by side:

- **Passwordless login with the Schnorr protocol.** The user proves that they know a secret key; the server stores only the public key, so a leaked user table contains nothing that can be used to log in. Implemented from scratch in pure Python, with no cryptographic libraries.
- **Private age verification with a zk-SNARK.** The user proves "I am at least 18" against a committed birth date without revealing the date. Written as a circom circuit and proven with both Groth16 and PLONK through snarkjs.

The repository contains the code, 86 automated tests, the benchmark data and the [project report](docs/project_report.pdf). It was developed as the term project for SWE-409 Introduction to Cryptology at Sakarya University (Fall 2026).

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [What the tests verify](#what-the-tests-verify)
- [Results](#results)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [References](#references)

## How it works

### Schnorr protocol and passwordless login

The prover knows `x` with `y = g^x`. It sends a commitment `t = g^r`, receives a challenge `c`, and answers `s = r + c·x mod q`. The verifier accepts if `g^s = t · y^c`. Two answers to the same commitment reveal `x`, which is why a nonce must never be reused, and transcripts can be simulated without `x`, which is why the verifier learns nothing.

With the Fiat–Shamir transform the challenge becomes a hash, `c = SHA-256(domain, group, g, y, t, context) mod q`, so the whole proof `(t, s)` is computed by the prover alone. The login flow puts the server identity, the user name and a fresh server nonce into `context`:

```mermaid
sequenceDiagram
    participant C as Client (knows x)
    participant S as Server (stores only y = g^x)
    C->>S: request a challenge for alice
    S-->>C: nonce n (128-bit, single use, expires after 60 s)
    Note over C: t = g^r, c = H(..., t, server_id | alice | n), s = r + c·x
    C->>S: proof (t, s)
    Note over S: delete n first, then check g^s = t · y^c
    S-->>C: login accepted or rejected
```

The same code runs on four groups: the RFC 3526 MODP groups of 2048, 3072 and 4096 bits and the secp256k1 elliptic curve, implemented in Jacobian coordinates. Every received group element is checked for membership in the prime-order subgroup, so small-subgroup and invalid-curve inputs are rejected.

### zk-SNARK age check

[`snark/circuits/age_check.circom`](snark/circuits/age_check.circom) proves the statement

> I know `birthDate` and `salt` such that `Poseidon(birthDate, salt) = commitment` and `birthDate + minAge · 10000 ≤ currentDate`.

Dates are `YYYYMMDD` integers, so one comparison covers years, months and days: someone born on 2008-11-21 is 18 on 2026-11-21 because `20081121 + 180000 = 20261121`. `Num2Bits` range checks keep the comparator sound. The compiled circuit has 610 constraints on BN254.

```mermaid
sequenceDiagram
    participant I as Issuer
    participant H as Holder (knows birthDate, salt)
    participant V as Verifier
    I->>H: checks an ID once and issues commitment = Poseidon(birthDate, salt)
    V->>H: asks for proof of age 18+ on currentDate
    Note over H: generate a Groth16 or PLONK proof
    H->>V: proof + public signals (currentDate, minAge, commitment)
    Note over V: verify returns true or false, the birth date is never sent
```

## Quick start

Requirements: Python 3.10+ and Node.js 18+.

```bash
git clone https://github.com/alperenkra/zkp-schnorr-snark.git
cd zkp-schnorr-snark
pip install -r requirements.txt
npm install            # snarkjs, circomlib, circomlibjs and circom2 (the circom compiler as WASM)
```

Schnorr part:

```bash
python -m schnorr.demo                    # secp256k1
python -m schnorr.demo --group modp-2048
python -m pytest -q                       # 69 tests
```

zk-SNARK part:

```bash
npm run snark:build    # once: compile the circuit and run the trusted setup (about 1.5 min)
npm run snark:demo
npm run snark:test     # 17 tests
```

Benchmarks and figures:

```bash
python -m schnorr.bench
npm run snark:bench
python scripts/plot_results.py
```

Shortened demo output:

```text
$ python -m schnorr.demo
-- 2. Non-interactive proof (Fiat-Shamir) --
proof size: 65 bytes
verify(correct context): True
verify(other context)  : False
-- 4. Nonce reuse leaks the key --
recovered x == x ? True
-- 5. Passwordless login --
server stores only y for alice; login ok: True
replay of the same proof    : False
mallory logs in as alice    : False

$ npm run snark:demo
Statement: holder is >= 18 on 20261121  (birth date stays secret)
[groth16] proof 726 B JSON, generated in 338 ms, valid: true
[groth16] public signals seen by verifier: ["20261121","18","962223870632"]
[groth16] same proof with a different date: false
A 16-year-old cannot produce a proof: witness generation fails the constraint check.
```

## What the tests verify

**Schnorr protocol and login** (`tests/`, pytest)

| Property | How it is tested |
| --- | --- |
| Group parameters | Miller–Rabin (40 rounds) confirms that every MODP `p` and `q = (p − 1)/2` is prime and that `g` has order `q`; the secp256k1 generator has order `n` |
| Completeness | Honest interactive runs and Fiat–Shamir proofs always verify, in all four groups |
| Soundness | A prover with the wrong key is rejected; a cheater who guesses the challenge is accepted at about `2^-k` (measured for k = 1…8) |
| Special soundness | Two answers to the same commitment let the extractor recover `x` exactly |
| Zero knowledge | Simulated transcripts verify without `x`; in a toy group (p = 23, q = 11) every real and every simulated transcript is enumerated and the two multisets are identical |
| Proof integrity | Changing `t`, `s`, the context or the public key makes verification fail |
| Invalid inputs | An order-2 public key, `t = 1`, `s ≥ q` and off-curve points are rejected |
| Nonce reuse | Two proofs that share a nonce reveal the secret key, the same mistake behind the 2010 PlayStation 3 key leak |
| Login | Valid logins pass; replayed proofs, burned nonces, proofs for another server, expired nonces, a nonce issued to another user and impersonation are rejected |

**zk-SNARK age check** (`snark/test/`, Node.js test runner, each case for Groth16 and PLONK)

| Case | Expected result |
| --- | --- |
| Adult proves 18+ | Proof verifies; the birth date is not among the public signals |
| 18th birthday exactly on the current date | Proof verifies |
| One day short of 18 | No proof can be generated |
| Wrong salt, or a false birth date under the real commitment | No proof (commitment mismatch) |
| Birth date outside the 25-bit range | No proof (range check) |
| Any public signal changed after proving | Rejected |
| A curve point in the proof changed | Rejected |
| Groth16 proof checked with the PLONK key, and the reverse | Rejected |

## Results

Measured on a 2-core Intel Xeon at 2.10 GHz with Python 3.13, Node.js 22 and snarkjs 0.7.6. Each value is the median of 20 to 200 runs; the raw data, with means and standard deviations, is in [`results/`](results/).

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

<p align="center">
  <img src="results/figures/fig1_prove_verify_time.png" alt="Proving and verification time" width="85%">
</p>
<p align="center">
  <img src="results/figures/fig2_proof_size.png" alt="Proof size" width="85%">
</p>
<p align="center">
  <img src="results/figures/fig3_soundness.png" alt="Soundness experiment" width="70%">
</p>

What the numbers show:

- **For one fixed statement, the specialised protocol wins.** Schnorr on secp256k1 proves about 100 times faster than Groth16, with a smaller proof and no setup.
- **SNARKs pay for generality.** Proving time grows with the circuit, but proof size and verification time stay constant, which is what makes statements like the age check possible at all.
- **The group matters as much as the protocol.** At the same 128-bit security level, secp256k1 is about 40 times faster than MODP-3072 and its proof is 12 times smaller.
- **Subgroup checks have a cost.** MODP verification is 3.4 to 3.5 times slower than proving because the verifier checks that `y` and `t` lie in the prime-order subgroup. Skipping these checks would allow small-subgroup attacks.
- **Groth16 vs PLONK.** Groth16 has the smallest proof but needs a new ceremony for every circuit change; PLONK's proof is 3 times larger and proving is about 4.8 times slower, but its setup is universal.

The two parts do not run on the same stack (pure Python vs optimised WebAssembly), so the comparison shows orders of magnitude, not a direct speed comparison.

## Repository layout

```
schnorr/                  Schnorr protocol (Python)
  group.py                RFC 3526 MODP groups and secp256k1 behind one interface
  protocol.py             interactive prover/verifier, Fiat–Shamir proofs, simulator, extractor, attacks
  auth.py                 passwordless login server and client with single-use nonces
  demo.py                 command-line walkthrough
  bench.py                benchmarks and soundness experiment -> results/schnorr_bench.json
snark/                    zk-SNARK age check (circom + snarkjs)
  circuits/age_check.circom
  build.mjs               compilation, local powers-of-tau ceremony, Groth16 and PLONK setup
  lib.mjs                 shared helpers: commitment, prove, verify
  demo.mjs                command-line walkthrough
  bench.mjs               benchmarks -> results/snark_bench.json
  test/                   boundary and negative tests
tests/                    pytest suite for the Schnorr part
scripts/plot_results.py   figures -> results/figures/
results/                  measured data and figures
docs/project_report.pdf   full project report
```

## Limitations

- **Single-party trusted setup.** `build.mjs` runs the powers-of-tau ceremony on the local machine. That is fine for a demonstration, but whoever runs it could forge Groth16 proofs; a real deployment would use a public multi-party ceremony.
- **Not constant-time.** Python's big-integer arithmetic takes data-dependent time, so the Schnorr code is open to timing side channels. For real use, prefer audited libraries such as libsecp256k1 or Ed25519 / BIP-340 Schnorr implementations.
- **Credential issuance is out of scope.** The age check assumes a trusted issuer created the commitment; a complete system would also need the issuer's signature on it and a way to revoke credentials.
- **Not post-quantum.** Both discrete logarithms and the pairing assumptions behind Groth16 and PLONK fall to Shor's algorithm; hash-based systems such as zk-STARKs avoid this.

## References

1. C. P. Schnorr, "Efficient signature generation by smart cards," *Journal of Cryptology*, 4(3), 1991.
2. A. Fiat and A. Shamir, "How to prove yourself: Practical solutions to identification and signature problems," *CRYPTO '86*, 1987.
3. J. Groth, "On the size of pairing-based non-interactive arguments," *EUROCRYPT 2016*.
4. A. Gabizon, Z. J. Williamson and O. Ciobotaru, "PLONK: Permutations over Lagrange-bases for oecumenical noninteractive arguments of knowledge," Cryptology ePrint Archive 2019/953.
5. L. Grassi et al., "Poseidon: A new hash function for zero-knowledge proof systems," *USENIX Security 2021*.
6. T. Kivinen and M. Kojo, RFC 3526, "More Modular Exponential (MODP) Diffie-Hellman groups," 2003.

The full reference list is in the [project report](docs/project_report.pdf).

## License

MIT, see [LICENSE](LICENSE).
