"""The groups are what the security rests on, so check them, not just trust them."""

import random

import pytest

from schnorr.group import MODP_2048, MODP_3072, MODP_4096, SECP256K1


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.Random(409)
    for _ in range(rounds):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


@pytest.mark.parametrize("grp, bits", [(MODP_2048, 2048), (MODP_3072, 3072), (MODP_4096, 4096)])
def test_modp_is_safe_prime_with_order_q_generator(grp, bits):
    assert grp.p.bit_length() == bits
    assert is_probable_prime(grp.p), "p must be prime"
    assert is_probable_prime(grp.q), "q = (p-1)/2 must be prime (safe prime)"
    assert pow(grp.g, grp.q, grp.p) == 1, "g must generate the order-q subgroup"
    assert grp.g != 1


def test_secp256k1_generator_has_order_n():
    G = SECP256K1
    assert G.is_element(G.g)
    assert is_probable_prime(G.q)
    assert G.exp(G.g, G.q) is None  # n*G = point at infinity
    assert G.exp(G.g, G.q - 1) == G.inv(G.g)


def test_group_law_consistency(group):
    a, b = group.random_scalar(), group.random_scalar()
    ga, gb = group.exp(group.g, a), group.exp(group.g, b)
    assert group.mul(ga, gb) == group.exp(group.g, a + b)
    assert group.exp(ga, b) == group.exp(gb, a)
    assert group.mul(ga, group.inv(ga)) == group.identity


def test_small_subgroup_elements_rejected():
    G = MODP_2048
    assert not G.is_element(1)
    assert not G.is_element(G.p - 1)  # element of order 2
    assert not G.is_element(G.p)
    non_residue = next(a for a in range(3, 100) if pow(a, G.q, G.p) != 1)
    assert not G.is_element(non_residue)  # order 2q, outside the prime-order subgroup


def test_off_curve_point_rejected():
    x, y = SECP256K1.g
    assert not SECP256K1.is_element((x, (y + 1) % (2**256)))
    assert not SECP256K1.is_element(None)
