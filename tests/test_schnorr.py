"""Experimental evidence for completeness, soundness and zero knowledge."""

from collections import Counter

import pytest

from schnorr import protocol
from schnorr.group import SECP256K1

# ---------------------------------------------------------------- completeness


def test_completeness_interactive(group):
    kp = protocol.keygen(group)
    runs = 50 if group.name == "secp256k1" else 8
    assert all(protocol.run_interactive(group, kp) for _ in range(runs))


def test_completeness_nizk(group):
    kp = protocol.keygen(group)
    for i in range(10):
        ctx = f"session-{i}".encode()
        assert protocol.verify(group, kp.y, protocol.prove(group, kp.x, kp.y, ctx), ctx)


# ---------------------------------------------------------------- soundness


def test_wrong_secret_is_rejected(group):
    kp = protocol.keygen(group)
    wrong = protocol.KeyPair(x=(kp.x + 1) % group.q, y=kp.y)
    assert not protocol.run_interactive(group, wrong)
    assert not protocol.verify(group, kp.y, protocol.prove(group, wrong.x, kp.y, b"c"), b"c")


def _cheating_success_rate(group, bits: int, trials: int) -> float:
    kp = protocol.keygen(group)
    wins = 0
    for _ in range(trials):
        cheat = protocol.CheatingProver(group, kp.y, challenge_bits=bits)
        ver = protocol.Verifier(group, kp.y, challenge_bits=bits)
        t = cheat.commit()
        wins += ver.verify(cheat.respond(ver.challenge(t)))
    return wins / trials


def test_cheater_wins_half_with_1bit_challenge():
    rate = _cheating_success_rate(SECP256K1, bits=1, trials=1500)
    assert 0.44 < rate < 0.56  # theory: 1/2


def test_cheater_wins_rarely_with_8bit_challenge():
    rate = _cheating_success_rate(SECP256K1, bits=8, trials=1500)
    assert rate < 0.02  # theory: 1/256 ~ 0.0039


def test_special_soundness_extracts_secret(group):
    """Rewinding the prover: same t, two challenges => the secret falls out."""
    kp = protocol.keygen(group)
    r = group.random_scalar()
    t = group.exp(group.g, r)
    c1, c2 = 12345, 67890
    s1, s2 = (r + c1 * kp.x) % group.q, (r + c2 * kp.x) % group.q
    assert protocol.check_transcript(group, kp.y, t, c1, s1)
    assert protocol.check_transcript(group, kp.y, t, c2, s2)
    assert protocol.extract(group, c1, s1, c2, s2) == kp.x


# ---------------------------------------------------------------- zero knowledge


def test_simulated_transcripts_verify_without_secret(group):
    kp = protocol.keygen(group)
    for _ in range(5):
        t, c, s = protocol.simulate(group, kp.y)
        assert protocol.check_transcript(group, kp.y, t, c, s)


def test_real_and_simulated_distributions_identical(toy):
    """Exhaustive check in a toy group (q = 11): for every challenge c the set of
    real transcripts {(g^r, c, r + c x)} equals the set of simulated transcripts
    {(g^s y^-c, c, s)}, each transcript appearing exactly once.  Equal
    distributions = the verifier learns nothing from a transcript."""
    G = toy
    for x in range(1, G.q):
        y = G.exp(G.g, x)
        for c in range(G.q):
            real = Counter((G.exp(G.g, r), c, (r + c * x) % G.q) for r in range(G.q))
            sim = Counter((G.mul(G.exp(G.g, s), G.inv(G.exp(y, c))), c, s) for s in range(G.q))
            assert real == sim
            assert set(real.values()) == {1}


def test_transcript_does_not_depend_on_which_secret(toy):
    """Two different secrets produce the same distribution of s values (uniform),
    so s alone carries no information about x."""
    G = toy
    c = 7
    dists = []
    for x in (2, 9):
        dists.append(Counter((r + c * x) % G.q for r in range(G.q)))
    assert dists[0] == dists[1] == Counter(range(G.q))


# ---------------------------------------------------------------- NIZK integrity


def test_tampered_proof_rejected(group):
    kp = protocol.keygen(group)
    ctx = b"ctx"
    proof = protocol.prove(group, kp.x, kp.y, ctx)
    bad_s = protocol.Proof(t=proof.t, s=(proof.s + 1) % group.q)
    bad_t = protocol.Proof(t=group.mul(proof.t, group.g), s=proof.s)
    assert not protocol.verify(group, kp.y, bad_s, ctx)
    assert not protocol.verify(group, kp.y, bad_t, ctx)


def test_proof_bound_to_context_and_key(group):
    kp, other = protocol.keygen(group), protocol.keygen(group)
    proof = protocol.prove(group, kp.x, kp.y, b"login|alice|nonce-1")
    assert not protocol.verify(group, kp.y, proof, b"login|alice|nonce-2")
    assert not protocol.verify(group, other.y, proof, b"login|alice|nonce-1")


def test_invalid_elements_rejected():
    from schnorr.group import MODP_2048 as G

    kp = protocol.keygen(G)
    proof = protocol.prove(G, kp.x, kp.y, b"")
    assert not protocol.verify(G, G.p - 1, proof, b"")  # small-subgroup public key
    assert not protocol.verify(G, kp.y, protocol.Proof(t=1, s=proof.s), b"")
    assert not protocol.verify(G, kp.y, protocol.Proof(t=proof.t, s=G.q + proof.s), b"")


# ---------------------------------------------------------------- attacks


def test_nonce_reuse_leaks_secret_key(group):
    kp = protocol.keygen(group)
    r = group.random_scalar()
    p1 = protocol.prove(group, kp.x, kp.y, b"message A", _nonce=r)
    p2 = protocol.prove(group, kp.x, kp.y, b"message B", _nonce=r)
    assert protocol.nonce_reuse_attack(group, kp.y, p1, b"message A", p2, b"message B") == kp.x


def test_fresh_nonces_differ(group):
    kp = protocol.keygen(group)
    a = protocol.prove(group, kp.x, kp.y, b"m")
    b = protocol.prove(group, kp.x, kp.y, b"m")
    assert a.t != b.t
    with pytest.raises(ValueError):
        protocol.nonce_reuse_attack(group, kp.y, a, b"m", b, b"m")


def test_prover_refuses_to_reuse_interactive_nonce(group):
    prover = protocol.Prover(group, protocol.keygen(group).x)
    prover.commit()
    prover.respond(1)
    with pytest.raises(RuntimeError):
        prover.respond(2)  # answering a second challenge would leak x


def test_proof_sizes(group):
    kp = protocol.keygen(group)
    size = len(protocol.prove(group, kp.x, kp.y).to_bytes(group))
    expected = group.element_size + group.scalar_size()
    assert size == expected
