"""Benchmarks for the Schnorr implementation.

    python -m schnorr.bench            # writes results/schnorr_bench.json

Measures key generation, NIZK proving and verification per group, proof and
key sizes, and the empirical success rate of a cheating prover as a function of
the challenge length (soundness experiment).
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import time
from pathlib import Path

from . import protocol
from .group import GROUPS, SECP256K1

ITERATIONS = {"secp256k1": 200, "modp-2048": 60, "modp-3072": 30, "modp-4096": 20}
RESULTS = Path(__file__).resolve().parents[1] / "results"


def timed(fn, n: int) -> dict:
    samples = []
    for _ in range(n):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return {
        "n": n,
        "median_ms": round(statistics.median(samples), 3),
        "mean_ms": round(statistics.fmean(samples), 3),
        "stdev_ms": round(statistics.stdev(samples), 3) if n > 1 else 0.0,
        "min_ms": round(min(samples), 3),
    }


def bench_group(group, n: int) -> dict:
    kp = protocol.keygen(group)
    proof = protocol.prove(group, kp.x, kp.y, b"bench")
    return {
        "group": group.name,
        "security_bits": group.security_bits,
        "keygen": timed(lambda: protocol.keygen(group), n),
        "prove": timed(lambda: protocol.prove(group, kp.x, kp.y, b"bench"), n),
        "verify": timed(lambda: protocol.verify(group, kp.y, proof, b"bench"), n),
        "interactive_round": timed(lambda: protocol.run_interactive(group, kp), max(5, n // 4)),
        "public_key_bytes": group.element_size,
        "proof_bytes": len(proof.to_bytes(group)),
    }


def soundness_experiment(trials: int, max_bits: int) -> list[dict]:
    G = SECP256K1
    kp = protocol.keygen(G)
    rows = []
    for bits in range(1, max_bits + 1):
        wins = 0
        for _ in range(trials):
            cheat = protocol.CheatingProver(G, kp.y, challenge_bits=bits)
            ver = protocol.Verifier(G, kp.y, challenge_bits=bits)
            t = cheat.commit()
            wins += ver.verify(cheat.respond(ver.challenge(t)))
        rows.append({"challenge_bits": bits, "trials": trials, "accepted": wins,
                     "empirical": wins / trials, "theoretical": 2.0 ** -bits})
        print(f"  {bits}-bit challenge: cheater accepted {wins}/{trials} ({wins / trials:.4f}, theory {2 ** -bits:.4f})")
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="fewer iterations")
    ap.add_argument("--soundness-trials", type=int, default=2000)
    args = ap.parse_args()

    results = {
        "machine": {"python": platform.python_version(), "platform": platform.platform(),
                    "processor": platform.processor() or platform.machine()},
        "groups": [],
    }
    for name, group in GROUPS.items():
        n = max(5, ITERATIONS[name] // (5 if args.quick else 1))
        row = bench_group(group, n)
        results["groups"].append(row)
        print(f"{name:10s} prove {row['prove']['median_ms']:8.2f} ms   verify {row['verify']['median_ms']:8.2f} ms"
              f"   proof {row['proof_bytes']} B")

    print("Soundness experiment (secp256k1):")
    trials = args.soundness_trials // (10 if args.quick else 1)
    results["soundness"] = soundness_experiment(trials, max_bits=8)

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "schnorr_bench.json"
    out.write_text(json.dumps(results, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
