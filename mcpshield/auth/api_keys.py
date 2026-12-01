"""API key generation and verification (keys are stored only as SHA-256 hashes)."""

from __future__ import annotations

import hashlib
import hmac
import secrets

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
