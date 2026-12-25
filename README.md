# Zero-Knowledge Proofs: Schnorr Protocol and zk-SNARK Age Proof

[![tests](https://github.com/alperenkra/zkp-schnorr-snark/actions/workflows/ci.yml/badge.svg)](https://github.com/alperenkra/zkp-schnorr-snark/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?logo=node.js&logoColor=white)
![circom](https://img.shields.io/badge/circom-2.1-6a4c93)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

Prove a fact without revealing the secret behind it. This repository builds two zero-knowledge proof systems, attacks them, and measures what each one costs:

- **Passwordless login with the Schnorr protocol.** The user proves that they know a secret key. The server stores only the matching public key, so a leaked user table holds nothing an attacker can log in with. Written from scratch in pure Python, without cryptographic libraries.
- **Private age verification with a zk-SNARK.** The user proves "I am at least 18" against a committed birth date, and the verifier never sees the date. Written as a circom circuit and proven with both Groth16 and PLONK.

| | Schnorr (secp256k1) | zk-SNARK (Groth16) | zk-SNARK (PLONK) |
| --- | --- | --- | --- |
| What it proves | Knowledge of a secret key | Any circuit (here: age ≥ 18) | Any circuit (here: age ≥ 18) |
| Proof size | **65 bytes** | 256 bytes | 768 bytes |
| Prove / verify | **1.7 ms** / 3.0 ms | 178.5 ms / 18.8 ms | 853.0 ms / **12.6 ms** |
| Trusted setup | None | Per circuit | Universal |

86 automated tests cover completeness, soundness, zero knowledge and the attacks in the [security analysis](#security-analysis). The full write-up is in the [project report](docs/project_report.pdf).

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Using the code](#using-the-code)
- [What the tests verify](#what-the-tests-verify)
- [Security analysis](#security-analysis)
- [Results](#results)
- [Design decisions](#design-decisions)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [References](#references)

## How it works

### Schnorr protocol and passwordless login

The prover knows `x` with `y = g^x`. It sends a commitment `t = g^r`, receives a challenge `c`, and answers `s = r + c·x mod q`. The verifier accepts if `g^s = t · y^c`.

Three properties follow from this equation, and each one has a test:

- **Completeness:** an honest prover always passes, because `g^(r + c·x) = g^r · (g^x)^c`.
- **Soundness:** two answers to the same `t` give `x = (s₁ − s₂) / (c₁ − c₂) mod q`, so only someone who knows `x` can answer reliably. This is also why a nonce `r` must never be reused.
- **Zero knowledge:** picking `s` and `c` first and setting `t = g^s · y^(−c)` produces transcripts with exactly the right distribution, without knowing `x`.

The Fiat–Shamir transform replaces the verifier's challenge with a hash, `c = SHA-256(domain, group, g, y, t, context) mod q`, so the prover computes the whole proof `(t, s)` alone. In the login flow, `context` binds the proof to one server, one user and one fresh nonce:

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

The same code runs on four groups: the RFC 3526 MODP groups of 2048, 3072 and 4096 bits, and the secp256k1 elliptic curve in Jacobian coordinates.

### zk-SNARK age check

[`snark/circuits/age_check.circom`](snark/circuits/age_check.circom) proves:

> I know `birthDate` and `salt` such that `Poseidon(birthDate, salt) = commitment` and `birthDate + minAge · 10000 ≤ currentDate`.

Dates are `YYYYMMDD` integers, so a single comparison covers years, months and days: someone born on 2008-11-21 is 18 on 2026-11-21 because `20081121 + 180000 = 20261121`. The compiled circuit has 610 constraints on BN254.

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

| Task | Command |
| --- | --- |
| Schnorr walkthrough | `python -m schnorr.demo` (add `--group modp-2048` for another group) |
| Schnorr tests (69) | `python -m pytest -q` |
| Compile the circuit and run the trusted setup (once, about 1.5 min) | `npm run snark:build` |
| zk-SNARK walkthrough | `npm run snark:demo` |
| zk-SNARK tests (17) | `npm run snark:test` |
| Re-run the benchmarks and redraw the figures | `python -m schnorr.bench && npm run snark:bench && python scripts/plot_results.py` |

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

## Using the code

**A non-interactive Schnorr proof**, bound to a context string:

```python
from schnorr import SECP256K1, keygen, prove, verify

kp = keygen(SECP256K1)
proof = prove(SECP256K1, kp.x, kp.y, b"order #42")

verify(SECP256K1, kp.y, proof, b"order #42")   # True
verify(SECP256K1, kp.y, proof, b"order #43")   # False: the proof is bound to its context
len(proof.to_bytes(SECP256K1))                 # 65
```

**Passwordless login:**

```python
from schnorr import SECP256K1
from schnorr.auth import AuthClient, AuthServer

server = AuthServer(SECP256K1)         # keeps only public keys
alice = AuthClient(SECP256K1, "alice")  # generates her key pair locally
alice.sign_up(server)
alice.log_in(server)                    # True: nonce issued, proof checked, nonce burned
```

**An age proof** (after `npm run snark:build`), from a script in the repository root:

```js
import { commit, prove, verify, randomSalt } from "./snark/lib.mjs";

const salt = randomSalt();
const commitment = await commit(20040315, salt);  // issued once by a trusted party

const { proof, publicSignals } = await prove("groth16", {
  birthDate: 20040315, salt, currentDate: 20261226, minAge: 18, commitment,
});
console.log(await verify("groth16", publicSignals, proof));  // true
console.log(publicSignals);  // [currentDate, minAge, commitment]: no birth date
process.exit(0);             // snarkjs keeps worker threads alive otherwise
```

Replace `"groth16"` with `"plonk"` to use the other proof system.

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
| Nonce reuse | Two proofs that share a nonce reveal the secret key |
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

## Security analysis

| Attack | Why it fails | Test |
| --- | --- | --- |
| The server's user table is stolen | It holds only public keys `y = g^x`; recovering `x` is the discrete-logarithm problem | Server-storage test |
| A captured proof is replayed | Each proof is bound to a single-use nonce that expires after 60 s | Replay and burned-nonce tests |
| A malicious server relays the proof to another service | The server identity is part of the hashed context | Wrong-server test |
| Impersonation without the key | It requires guessing a 256-bit challenge | Cheating-prover experiment, wrong-key test |
| Small-subgroup or invalid-curve input | Every received element is checked for membership in the prime-order group | Invalid-element tests |
| Nonce reuse | Two proofs with the same nonce reveal `x`, so nonces come from the OS CSPRNG and are deleted after one use | Nonce-reuse attack, nonce-discipline test |
| The verifier tries to learn the birth date | Only the date, minimum age and a salted Poseidon commitment are public | Public-signal test |
| A minor forges an adult proof | A false birth date breaks the commitment, and the true one breaks the age constraint | Boundary, wrong-salt and false-date tests |
| A proof is reused for another date or age | Public signals are bound into verification | Tampered-signal tests |

The nonce-reuse test reproduces a real failure: in 2010 Sony's PlayStation 3 signing key was recovered because every ECDSA signature used the same nonce. The same algebra applies to Schnorr, and the attack code in [`schnorr/protocol.py`](schnorr/protocol.py) recovers the key from two proofs.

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

**One-time setup:** circuit compilation 1.6 s, powers of tau (2^12, shared by both schemes) 77.1 s, Groth16 circuit-specific setup 0.7 s, PLONK setup 0.3 s.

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
- **Soundness matches theory.** A cheater's acceptance rate follows `2^-k` over 16,000 runs; with the real 256-bit challenge it is negligible.

The two parts run on different stacks (pure Python vs optimised WebAssembly), so the comparison shows orders of magnitude, not a direct speed comparison.

## Design decisions

- **No cryptographic libraries for Schnorr.** Modular and elliptic-curve arithmetic are written out, so every step of the protocol is visible and testable, including the attacks.
- **secp256k1 in Jacobian coordinates.** Affine coordinates need a modular inverse per point addition; Jacobian coordinates avoid it, which keeps the curve-vs-MODP comparison fair inside pure Python.
- **Length-prefixed Fiat–Shamir input.** Every field in the hash is prefixed with its length, so two different transcripts can never encode to the same bytes.
- **The nonce is deleted before the proof is checked.** A failed attempt still burns the nonce, so an attacker gets one try per challenge.
- **`YYYYMMDD` dates.** Age becomes a single integer comparison inside the circuit, with no calendar logic and no extra constraints.
- **A salted commitment.** There are only about 40,000 plausible birth dates; without the salt a verifier could hash each one and match the commitment.
- **Groth16 and PLONK on the same circuit.** Both read the same compiled circuit and the same powers-of-tau file, so the comparison isolates the proof system itself.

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
  lib.mjs                 commitment, prove and verify helpers
  demo.mjs                command-line walkthrough
  bench.mjs               benchmarks -> results/snark_bench.json
  test/                   boundary and negative tests
tests/                    pytest suite for the Schnorr part
scripts/plot_results.py   figures -> results/figures/
results/                  measured data and figures
docs/project_report.pdf   full project report
.github/workflows/ci.yml  runs both test suites on every push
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

The full reference list is in the [project report](docs/project_report.pdf). This was the term project for SWE-409 Introduction to Cryptology at Sakarya University (Fall 2026); its companion literature review on homomorphic encryption is at [alperenkra/homomorphic-encryption-review](https://github.com/alperenkra/homomorphic-encryption-review).

## License

MIT, see [LICENSE](LICENSE).
