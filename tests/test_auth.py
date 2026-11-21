import pytest

from schnorr import protocol
from schnorr.auth import AuthClient, AuthServer, login_context
from schnorr.group import SECP256K1


@pytest.fixture
def setup():
    server = AuthServer(SECP256K1)
    alice = AuthClient(SECP256K1, "alice")
    alice.sign_up(server)
    return server, alice


def test_login_succeeds(setup):
    server, alice = setup
    assert alice.log_in(server)


def test_server_never_sees_secret(setup):
    server, alice = setup
    stored = server.users["alice"]
    assert stored == alice.keypair.y
    assert stored != alice.keypair.x


def test_replay_rejected(setup):
    server, alice = setup
    nonce = server.issue_challenge("alice")
    proof = alice.answer(server.server_id, nonce)
    assert server.login("alice", nonce, proof)
    assert not server.login("alice", nonce, proof)


def test_failed_attempt_burns_nonce(setup):
    server, alice = setup
    nonce = server.issue_challenge("alice")
    bad = protocol.Proof(t=SECP256K1.g, s=1)
    assert not server.login("alice", nonce, bad)
    assert not server.login("alice", nonce, alice.answer(server.server_id, nonce))


def test_proof_for_other_server_rejected(setup):
    server, alice = setup
    nonce = server.issue_challenge("alice")
    proof = alice.answer("evil-server", nonce)
    assert not server.login("alice", nonce, proof)


def test_impersonation_rejected(setup):
    server, _ = setup
    mallory = AuthClient(SECP256K1, "mallory")
    nonce = server.issue_challenge("alice")
    assert not server.login("alice", nonce, mallory.answer(server.server_id, nonce))


def test_nonce_issued_for_other_user_rejected(setup):
    server, alice = setup
    bob = AuthClient(SECP256K1, "bob")
    bob.sign_up(server)
    nonce = server.issue_challenge("bob")
    assert not server.login("alice", nonce, alice.answer(server.server_id, nonce))


def test_expired_nonce_rejected():
    server = AuthServer(SECP256K1, nonce_ttl_seconds=-1)
    alice = AuthClient(SECP256K1, "alice")
    alice.sign_up(server)
    assert not alice.log_in(server)


def test_duplicate_and_invalid_registration():
    server = AuthServer(SECP256K1)
    AuthClient(SECP256K1, "alice").sign_up(server)
    with pytest.raises(ValueError):
        AuthClient(SECP256K1, "alice").sign_up(server)
    with pytest.raises(ValueError):
        server.register("eve", (1, 2))


def test_context_encoding():
    assert login_context("s", "alice", b"n") == b"s|alice|n"
