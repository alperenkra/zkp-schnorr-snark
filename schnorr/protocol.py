"""Schnorr identification protocol and its non-interactive (Fiat-Shamir) form.

Statement: "I know x such that y = g^x" (discrete logarithm of y).

Interactive protocol (Sigma protocol)::

    Prover (knows x)                         Verifier (knows y)
    r <- Z_q random,  t = g^r     --- t --->
                                  <--- c ---  c <- random challenge
    s = r + c*x  (mod q)          --- s --->
                                              accept iff g^s == t * y^c

Properties (demonstrated in tests/):
* Completeness - an honest prover is always accepted, because
  g^s = g^(r + c x) = g^r * (g^x)^c = t * y^c.
* Special soundness - two accepting transcripts (t, c1, s1), (t, c2, s2) with
  the same commitment reveal x = (s1 - s2) / (c1 - c2) mod q, so a prover who
  can answer two challenges must know x.  A cheater without x succeeds only
  by guessing c in advance: probability 1/|challenge space|.
* Honest-verifier zero knowledge - transcripts can be simulated without x:
  pick s and c, set t = g^s * y^(-c).  The simulated distribution equals the
  real one, so a transcript reveals nothing about x.

Fiat-Shamir replaces the verifier's random c with c = H(g, y, t, context),
which yields a non-interactive proof (t, s) that anyone can verify.  The
``context`` binds the proof to a session (e.g. a server nonce) so it cannot be
replayed elsewhere.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

DOMAIN_TAG = b"SWE409-Schnorr-NIZK-v1"


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyPair:
    x: int  # secret
    y: object  # public, y = g^x


def keygen(group) -> KeyPair:
    x = group.random_scalar()
    return KeyPair(x=x, y=group.exp(group.g, x))


# --------------------------------------------------------------------------
# Interactive protocol
# --------------------------------------------------------------------------


class Prover:
    """Honest prover.  Holds the ephemeral nonce r between the two moves."""

    def __init__(self, group, x: int):
        self.group = group
        self.x = x
        self._r: int | None = None

    def commit(self):
        self._r = self.group.random_scalar()
        return self.group.exp(self.group.g, self._r)

    def respond(self, c: int) -> int:
        if self._r is None:
            raise RuntimeError("commit() must be called before respond()")
        s = (self._r + c * self.x) % self.group.q
        self._r = None  # a nonce must never be used twice (see nonce_reuse_attack)
        return s


class Verifier:
    """Honest verifier.  ``challenge_bits`` sets the challenge space 2^bits."""

    def __init__(self, group, y, challenge_bits: int | None = None):
        if not group.is_element(y):
            raise ValueError("public key is not a valid group element")
        self.group = group
        self.y = y
        self.challenge_bits = challenge_bits
        self._t = None
        self._c: int | None = None

    def challenge(self, t) -> int:
        if not self.group.is_element(t):
            raise ValueError("commitment is not a valid group element")
        self._t = t
        if self.challenge_bits is None:
            self._c = secrets.randbelow(self.group.q)
        else:
            self._c = secrets.randbits(self.challenge_bits)
        return self._c

    def verify(self, s: int) -> bool:
        if self._t is None or self._c is None:
            raise RuntimeError("challenge() must be called before verify()")
        ok = check_transcript(self.group, self.y, self._t, self._c, s)
        self._t, self._c = None, None
        return ok


def check_transcript(group, y, t, c: int, s: int) -> bool:
    """Verification equation g^s == t * y^c."""
    if not (group.is_element(y) and group.is_element(t)):
        return False
    if not (0 <= s < group.q):
        return False
    return group.exp(group.g, s) == group.mul(t, group.exp(y, c))


def run_interactive(group, keypair: KeyPair, challenge_bits: int | None = None) -> bool:
    """One full honest run of the interactive protocol."""
    prover = Prover(group, keypair.x)
    verifier = Verifier(group, keypair.y, challenge_bits)
    t = prover.commit()
    c = verifier.challenge(t)
    s = prover.respond(c)
    return verifier.verify(s)


# --------------------------------------------------------------------------
# Non-interactive proofs (Fiat-Shamir)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Proof:
    t: object
    s: int

    def to_bytes(self, group) -> bytes:
        return group.encode(self.t) + self.s.to_bytes(group.scalar_size(), "big")


def fs_challenge(group, y, t, context: bytes = b"") -> int:
    """c = H(domain || group || g || y || t || context) mod q, with SHA-256.

    Every public value is hashed (strong Fiat-Shamir); length prefixes keep the
    encoding unambiguous.
    """
    h = hashlib.sha256()
    for part in (
        DOMAIN_TAG,
        group.name.encode(),
        group.encode(group.g),
        group.encode(y),
        group.encode(t),
        context,
    ):
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    return int.from_bytes(h.digest(), "big") % group.q


def prove(group, x: int, y, context: bytes = b"", *, _nonce: int | None = None) -> Proof:
    """Create a non-interactive proof of knowledge of x = log_g(y).

    ``_nonce`` exists only so tests can reproduce the nonce-reuse attack; real
    callers must leave it unset so a fresh random nonce is drawn every time.
    """
    r = group.random_scalar() if _nonce is None else _nonce
    t = group.exp(group.g, r)
    c = fs_challenge(group, y, t, context)
    s = (r + c * x) % group.q
    return Proof(t=t, s=s)


def verify(group, y, proof: Proof, context: bytes = b"") -> bool:
    if not (group.is_element(y) and group.is_element(proof.t)):
        return False
    if not (0 <= proof.s < group.q):
        return False
    c = fs_challenge(group, y, proof.t, context)
    return group.exp(group.g, proof.s) == group.mul(proof.t, group.exp(y, c))


# --------------------------------------------------------------------------
# Tools that demonstrate the security properties
# --------------------------------------------------------------------------


def simulate(group, y, c: int | None = None):
    """HVZK simulator: an accepting transcript (t, c, s) produced WITHOUT x."""
    if c is None:
        c = secrets.randbelow(group.q)
    s = secrets.randbelow(group.q)
    t = group.mul(group.exp(group.g, s), group.inv(group.exp(y, c)))
    return t, c, s


def extract(group, c1: int, s1: int, c2: int, s2: int) -> int:
    """Knowledge extractor (special soundness): x from two transcripts with the
    same commitment t but different challenges."""
    q = group.q
    if (c1 - c2) % q == 0:
        raise ValueError("challenges must differ")
    return ((s1 - s2) * pow((c1 - c2) % q, -1, q)) % q


def nonce_reuse_attack(group, y, proof1: Proof, ctx1: bytes, proof2: Proof, ctx2: bytes) -> int:
    """Recover the secret key from two NIZK proofs that reused the same nonce.

    Same r => same t, but different contexts => different challenges, which is
    exactly the special-soundness situation.  This is the bug class that leaked
    Sony's PS3 ECDSA signing key in 2010.
    """
    if proof1.t != proof2.t:
        raise ValueError("proofs do not share a commitment; nonce was not reused")
    c1 = fs_challenge(group, y, proof1.t, ctx1)
    c2 = fs_challenge(group, y, proof2.t, ctx2)
    return extract(group, c1, proof1.s, c2, proof2.s)


class CheatingProver:
    """Prover who does NOT know x and bets on the challenge in advance.

    He picks a guess c' and a random s, then sends t = g^s * y^(-c').  If the
    verifier's challenge equals c' the transcript verifies; otherwise he cannot
    produce a valid s without knowing x.  Success probability = 1 / 2^bits.
    """

    def __init__(self, group, y, challenge_bits: int):
        self.group = group
        self.y = y
        self.challenge_bits = challenge_bits
        self._guess: int | None = None
        self._s: int | None = None

    def commit(self):
        self._guess = secrets.randbits(self.challenge_bits)
        t, _, self._s = simulate(self.group, self.y, self._guess)
        return t

    def respond(self, c: int) -> int:
        if c == self._guess:
            return self._s
        return secrets.randbelow(self.group.q)  # best he can do: a random answer
