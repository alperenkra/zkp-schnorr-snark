"""Command-line walkthrough of the Schnorr protocol.

    python -m schnorr.demo                 # secp256k1
    python -m schnorr.demo --group modp-2048
"""

from __future__ import annotations

import argparse

from . import protocol
from .auth import AuthClient, AuthServer
from .group import GROUPS, get_group


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--group", default="secp256k1", choices=sorted(GROUPS))
    args = ap.parse_args()
    G = get_group(args.group)

    print(f"== Group: {G.name} (~{G.security_bits}-bit security) ==\n")
    kp = protocol.keygen(G)
    print(f"secret x  = {hex(kp.x)[:18]}...  (never leaves the prover)")
    print(f"public y  = {G.encode(kp.y).hex()[:16]}...\n")

    print("-- 1. Interactive protocol --")
    P, V = protocol.Prover(G, kp.x), protocol.Verifier(G, kp.y)
    t = P.commit()
    c = V.challenge(t)
    s = P.respond(c)
    print(f"prover   -> t = {G.encode(t).hex()[:16]}...")
    print(f"verifier -> c = {hex(c)[:18]}...")
    print(f"prover   -> s = {hex(s)[:18]}...")
    print(f"verifier: g^s == t*y^c ? {V.verify(s)}\n")

    print("-- 2. Non-interactive proof (Fiat-Shamir) --")
    ctx = b"demo-context"
    proof = protocol.prove(G, kp.x, kp.y, ctx)
    print(f"proof size: {len(proof.to_bytes(G))} bytes")
    print(f"verify(correct context): {protocol.verify(G, kp.y, proof, ctx)}")
    print(f"verify(other context)  : {protocol.verify(G, kp.y, proof, b'other')}\n")

    print("-- 3. Cheating prover (no x), 1-bit challenges, 20 rounds --")
    wins = 0
    for _ in range(20):
        cheat = protocol.CheatingProver(G, kp.y, challenge_bits=1)
        V1 = protocol.Verifier(G, kp.y, challenge_bits=1)
        t1 = cheat.commit()
        wins += V1.verify(cheat.respond(V1.challenge(t1)))
    print(f"accepted {wins}/20 single rounds (~50%); all 20 in a row: probability 2^-20\n")

    print("-- 4. Nonce reuse leaks the key --")
    r = G.random_scalar()
    p1 = protocol.prove(G, kp.x, kp.y, b"msg-1", _nonce=r)
    p2 = protocol.prove(G, kp.x, kp.y, b"msg-2", _nonce=r)
    recovered = protocol.nonce_reuse_attack(G, kp.y, p1, b"msg-1", p2, b"msg-2")
    print(f"recovered x == x ? {recovered == kp.x}\n")

    print("-- 5. Passwordless login --")
    server = AuthServer(G)
    alice = AuthClient(G, "alice")
    alice.sign_up(server)
    print(f"server stores only y for alice; login ok: {alice.log_in(server)}")
    nonce = server.issue_challenge("alice")
    pr = alice.answer(server.server_id, nonce)
    print(f"first use of captured proof : {server.login('alice', nonce, pr)}")
    print(f"replay of the same proof    : {server.login('alice', nonce, pr)}")
    mallory = AuthClient(G, "mallory")  # has her own key, not alice's
    n2 = server.issue_challenge("alice")
    print(f"mallory logs in as alice    : {server.login('alice', n2, mallory.answer(server.server_id, n2))}")


if __name__ == "__main__":
    main()
