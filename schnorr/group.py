"""Prime-order groups used by the Schnorr protocol.

Two families are provided behind one interface:

* ``ModPGroup`` - the order-q subgroup of Z_p^* for a safe prime p = 2q + 1.
  The primes are the MODP groups from RFC 3526 (2048, 3072 and 4096 bits),
  with generator g = 2.  Because p = 7 (mod 8), 2 is a quadratic residue and
  therefore generates the subgroup of prime order q = (p - 1) / 2.
* ``EcGroup`` - the elliptic curve secp256k1 (y^2 = x^3 + 7 over F_p), the
  curve used by Bitcoin.  Implemented in pure Python with Jacobian
  coordinates so that the comparison with ModPGroup is fair (no C library).

Both expose: ``q`` (group order), ``g`` (generator), ``exp(base, k)``,
``mul(a, b)``, ``inv(a)``, ``is_element(a)``, ``encode(a)`` and
``element_size`` (bytes of an encoded element).  For the elliptic curve
"exp" means scalar multiplication and "mul" means point addition, so the
Schnorr code is written once in multiplicative notation.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

# --------------------------------------------------------------------------
# RFC 3526 MODP primes (verified as safe primes by tests/test_group.py)
# --------------------------------------------------------------------------

MODP_2048_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
MODP_3072_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
MODP_4096_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8"
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2"
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
)


class Group:
    """Common interface (documentation only; both groups duck-type it)."""

    name: str
    q: int
    g: object
    element_size: int
    security_bits: int

    def random_scalar(self) -> int:
        """Uniform scalar in [1, q-1] from the OS CSPRNG."""
        return secrets.randbelow(self.q - 1) + 1

    def scalar_size(self) -> int:
        return (self.q.bit_length() + 7) // 8


# --------------------------------------------------------------------------
# Multiplicative group mod p
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ModPGroup(Group):
    name: str
    p: int
    q: int
    g: int
    security_bits: int

    @classmethod
    def from_hex(cls, name: str, hex_p: str, security_bits: int) -> "ModPGroup":
        p = int(hex_p, 16)
        return cls(name=name, p=p, q=(p - 1) // 2, g=2, security_bits=security_bits)

    @property
    def element_size(self) -> int:
        return (self.p.bit_length() + 7) // 8

    @property
    def identity(self) -> int:
        return 1

    def exp(self, base: int, k: int) -> int:
        return pow(base, k % self.q, self.p)

    def mul(self, a: int, b: int) -> int:
        return (a * b) % self.p

    def inv(self, a: int) -> int:
        return pow(a, -1, self.p)

    def is_element(self, a: int) -> bool:
        """Membership in the order-q subgroup (rejects small-subgroup elements)."""
        return isinstance(a, int) and 1 < a < self.p - 1 and pow(a, self.q, self.p) == 1

    def encode(self, a: int) -> bytes:
        return a.to_bytes(self.element_size, "big")


# --------------------------------------------------------------------------
# secp256k1
# --------------------------------------------------------------------------

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = tuple[int, int] | None  # affine point, None = point at infinity


def _jac_double(P):
    X, Y, Z = P
    if Y == 0:
        return (0, 1, 0)
    p = _SECP_P
    S = (4 * X * Y * Y) % p
    M = (3 * X * X) % p  # a = 0 for secp256k1
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y**4) % p
    Z3 = (2 * Y * Z) % p
    return (X3, Y3, Z3)


def _jac_add(P, Q):
    if P[2] == 0:
        return Q
    if Q[2] == 0:
        return P
    p = _SECP_P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1 = (Z1 * Z1) % p
    Z2Z2 = (Z2 * Z2) % p
    U1 = (X1 * Z2Z2) % p
    U2 = (X2 * Z1Z1) % p
    S1 = (Y1 * Z2 * Z2Z2) % p
    S2 = (Y2 * Z1 * Z1Z1) % p
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _jac_double(P)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H2 = (H * H) % p
    H3 = (H * H2) % p
    U1H2 = (U1 * H2) % p
    X3 = (R * R - H3 - 2 * U1H2) % p
    Y3 = (R * (U1H2 - X3) - S1 * H3) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _to_jac(P: Point):
    return (0, 1, 0) if P is None else (P[0], P[1], 1)


def _to_affine(J) -> Point:
    X, Y, Z = J
    if Z == 0:
        return None
    p = _SECP_P
    zi = pow(Z, -1, p)
    zi2 = (zi * zi) % p
    return ((X * zi2) % p, (Y * zi2 * zi) % p)


@dataclass(frozen=True)
class EcGroup(Group):
    name: str = "secp256k1"
    q: int = _SECP_N
    g: Point = (_SECP_GX, _SECP_GY)
    security_bits: int = 128

    @property
    def element_size(self) -> int:
        return 33  # SEC1 compressed point

    @property
    def identity(self) -> Point:
        return None

    def exp(self, base: Point, k: int) -> Point:
        k %= self.q
        result = (0, 1, 0)
        addend = _to_jac(base)
        while k:
            if k & 1:
                result = _jac_add(result, addend)
            addend = _jac_double(addend)
            k >>= 1
        return _to_affine(result)

    def mul(self, a: Point, b: Point) -> Point:
        return _to_affine(_jac_add(_to_jac(a), _to_jac(b)))

    def inv(self, a: Point) -> Point:
        return None if a is None else (a[0], (-a[1]) % _SECP_P)

    def is_element(self, a: Point) -> bool:
        if a is None or not isinstance(a, tuple) or len(a) != 2:
            return False
        x, y = a
        if not (0 <= x < _SECP_P and 0 <= y < _SECP_P):
            return False
        return (y * y - x * x * x - 7) % _SECP_P == 0  # cofactor 1: on-curve => in group

    def encode(self, a: Point) -> bytes:
        if a is None:
            return b"\x00"
        x, y = a
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

MODP_2048 = ModPGroup.from_hex("modp-2048", MODP_2048_HEX, security_bits=112)
MODP_3072 = ModPGroup.from_hex("modp-3072", MODP_3072_HEX, security_bits=128)
MODP_4096 = ModPGroup.from_hex("modp-4096", MODP_4096_HEX, security_bits=140)
SECP256K1 = EcGroup()

GROUPS = {grp.name: grp for grp in (MODP_2048, MODP_3072, MODP_4096, SECP256K1)}


def get_group(name: str):
    try:
        return GROUPS[name]
    except KeyError as exc:
        raise ValueError(f"unknown group {name!r}; choose from {sorted(GROUPS)}") from exc
