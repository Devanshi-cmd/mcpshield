"""OAuth 2.1 bearer-token validation for HTTP clients (MCP authorization).

The gateway is an OAuth *resource server* (MCP spec, Authorization):

* it publishes Protected Resource Metadata (RFC 9728) naming its
  authorization server, and answers unauthenticated requests with
  ``401`` + ``WWW-Authenticate: Bearer resource_metadata=...``;
* it accepts only JWT access tokens that are signed by the issuer's keys
  (JWKS), unexpired, issued by the configured issuer, and **issued for this
  gateway** (``aud`` = the configured resource URL, RFC 8707): a token minted
  for another service is rejected;
* missing scopes give ``403 insufficient_scope`` (step-up);
* tokens are never forwarded upstream ("MCP servers MUST NOT ... transit any
  other tokens"): upstream credentials are the gateway's own.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import anyio
import httpx
import jwt

from mcpshield.config import OAuthConfig

JWKS_TTL_S = 600.0


@dataclass
class AuthFailure(Exception):
    status: int  # 401 | 403
    error: str  # invalid_token | insufficient_scope
    description: str


class OAuthVerifier:
    def __init__(
        self,
        cfg: OAuthConfig,
        *,
        jwks: dict[str, Any] | None = None,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        self.cfg = cfg
        self._jwks = jwks
        self._fetched = time.monotonic() if jwks is not None else 0.0
        self._http = http
        self._lock = anyio.Lock()

    # ------------------------------------------------------------------ metadata

    def resource_metadata(self) -> dict[str, Any]:
        md: dict[str, Any] = {
            "resource": self.cfg.audience,
            "authorization_servers": [self.cfg.issuer],
            "bearer_methods_supported": ["header"],
        }
        if self.cfg.required_scopes:
            md["scopes_supported"] = list(self.cfg.required_scopes)
        return md

    def challenge(self, metadata_url: str, failure: AuthFailure | None = None) -> str:
        parts = [f'resource_metadata="{metadata_url}"']
        if self.cfg.required_scopes:
            parts.append(f'scope="{" ".join(self.cfg.required_scopes)}"')
        if failure is not None:
            parts.append(f'error="{failure.error}"')
            parts.append(f'error_description="{failure.description}"')
        return "Bearer " + ", ".join(parts)

    # ------------------------------------------------------------------ keys

    async def _keys(self, force: bool = False) -> dict[str, Any]:
        async with self._lock:
            if (
                self._jwks is not None
                and not force
                and time.monotonic() - self._fetched < JWKS_TTL_S
            ):
                return self._jwks
            client = self._http or httpx.AsyncClient(timeout=10, follow_redirects=False)
            try:
                url = self.cfg.jwks_url or await self._discover(client)
                resp = await client.get(url)
                resp.raise_for_status()
                data = resp.json()
            except (httpx.HTTPError, ValueError) as e:
                if self._jwks is not None:
                    return self._jwks  # keep serving with the last good keys
                raise AuthFailure(
                    401, "invalid_token", f"cannot fetch signing keys ({type(e).__name__})"
                ) from None
            finally:
                if self._http is None:
                    await client.aclose()
            if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
                raise AuthFailure(401, "invalid_token", "issuer published no signing keys")
            self._jwks, self._fetched = data, time.monotonic()
            return data

    async def _discover(self, client: httpx.AsyncClient) -> str:
        base = self.cfg.issuer.rstrip("/")
        for suffix in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            try:
                r = await client.get(base + suffix)
                if r.status_code == 200 and isinstance(r.json().get("jwks_uri"), str):
                    return str(r.json()["jwks_uri"])
            except (httpx.HTTPError, ValueError):
                continue
        raise AuthFailure(401, "invalid_token", "issuer metadata has no jwks_uri")

    # ------------------------------------------------------------------ verify

    async def identity_for(self, token: str) -> str:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError:
            raise AuthFailure(401, "invalid_token", "malformed token") from None
        alg = header.get("alg")
        if alg not in self.cfg.algorithms:  # also rejects "none" and HS* key confusion
            raise AuthFailure(401, "invalid_token", "unsupported token algorithm")
        key = await self._key_for(header.get("kid"))
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=self.cfg.audience,
                issuer=self.cfg.issuer,
                leeway=self.cfg.leeway_s,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError:
            raise AuthFailure(401, "invalid_token", "token expired") from None
        except jwt.InvalidAudienceError:
            raise AuthFailure(
                401, "invalid_token", "token was not issued for this resource"
            ) from None
        except jwt.InvalidTokenError as e:
            raise AuthFailure(401, "invalid_token", f"invalid token ({type(e).__name__})") from None
        scopes = set(str(claims.get("scope", "")).split()) | set(claims.get("scp") or [])
        missing = [s for s in self.cfg.required_scopes if s not in scopes]
        if missing:
            raise AuthFailure(403, "insufficient_scope", f"missing scope(s): {' '.join(missing)}")
        identity = claims.get(self.cfg.identity_claim)
        if not isinstance(identity, str) or not identity:
            raise AuthFailure(
                401, "invalid_token", f"token has no '{self.cfg.identity_claim}' claim"
            )
        return identity

    async def _key_for(self, kid: Any) -> Any:
        for force in (False, True):  # unknown kid: the issuer may have rotated keys
            jwks = await self._keys(force=force)
            for k in jwks["keys"]:
                if kid is None or k.get("kid") == kid:
                    try:
                        return jwt.PyJWK(k).key
                    except jwt.PyJWKError:
                        continue
        raise AuthFailure(401, "invalid_token", "unknown signing key")
