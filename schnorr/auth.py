"""Passwordless authentication built on Schnorr NIZK proofs.

The server stores only each user's PUBLIC key y = g^x.  To log in, the client
asks for a fresh nonce and sends a Fiat-Shamir proof bound to
    context = server_id || username || nonce
The server learns nothing about x (zero knowledge), a stolen database contains
no password hashes to crack, and a captured proof cannot be replayed because
every nonce is single-use and expires.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

from . import protocol


def login_context(server_id: str, username: str, nonce: bytes) -> bytes:
    return b"|".join((server_id.encode(), username.encode(), nonce))


@dataclass
class AuthServer:
    group: object
    server_id: str = "swe409-demo-server"
    nonce_ttl_seconds: float = 60.0
    users: dict = field(default_factory=dict)  # username -> public key y
    _pending: dict = field(default_factory=dict)  # nonce -> (username, issued_at)

    def register(self, username: str, public_key) -> None:
        if username in self.users:
            raise ValueError("username already registered")
        if not self.group.is_element(public_key):
            raise ValueError("invalid public key")
        self.users[username] = public_key

    def issue_challenge(self, username: str) -> bytes:
        if username not in self.users:
            raise KeyError("unknown user")
        nonce = secrets.token_bytes(16)
        self._pending[nonce] = (username, time.monotonic())
        return nonce

    def login(self, username: str, nonce: bytes, proof: protocol.Proof) -> bool:
        entry = self._pending.pop(nonce, None)  # single use: removed even on failure
        if entry is None:
            return False  # unknown or already used nonce (replay)
        nonce_user, issued_at = entry
        if nonce_user != username:
            return False
        if time.monotonic() - issued_at > self.nonce_ttl_seconds:
            return False  # expired
        y = self.users.get(username)
        if y is None:
            return False
        ctx = login_context(self.server_id, username, nonce)
        return protocol.verify(self.group, y, proof, ctx)


@dataclass
class AuthClient:
    group: object
    username: str
    keypair: protocol.KeyPair = None

    def __post_init__(self):
        if self.keypair is None:
            self.keypair = protocol.keygen(self.group)

    def sign_up(self, server: AuthServer) -> None:
        server.register(self.username, self.keypair.y)

    def answer(self, server_id: str, nonce: bytes) -> protocol.Proof:
        ctx = login_context(server_id, self.username, nonce)
        return protocol.prove(self.group, self.keypair.x, self.keypair.y, ctx)

    def log_in(self, server: AuthServer) -> bool:
        nonce = server.issue_challenge(self.username)
        return server.login(self.username, nonce, self.answer(server.server_id, nonce))
