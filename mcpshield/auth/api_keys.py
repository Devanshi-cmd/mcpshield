"""API key generation and verification (keys are stored only as SHA-256 hashes)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcpshield.config import ApiKeyEntry

KEY_PREFIX = "msk_"


def generate_api_key() -> str:
    """Return a new random API key (256 bits of entropy)."""
    return KEY_PREFIX + secrets.token_urlsafe(32)


def hash_api_key(key: str) -> str:
    """Return the hex SHA-256 digest stored in config for ``key``."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def verify_api_key(key: str, expected_sha256: str) -> bool:
    """Constant-time comparison of ``key``'s hash against a stored digest."""
    return hmac.compare_digest(hash_api_key(key), expected_sha256.lower())


class ApiKeyAuthenticator:
    """Maps an ``Authorization: Bearer <key>`` header to a client identity.

    Every configured key is compared (constant time each), so timing does not
    reveal which key, if any, nearly matched. No keys configured means *no*
    HTTP client is accepted: fail closed.
    """

    def __init__(self, entries: Iterable[ApiKeyEntry]) -> None:
        self._entries = tuple(entries)

    def identity_for(self, authorization: str | None) -> str | None:
        if not authorization or not self._entries:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return None
        digest = hash_api_key(token.strip())
        found: str | None = None
        for entry in self._entries:
            if hmac.compare_digest(digest, entry.key_sha256):
                found = entry.identity
        return found
