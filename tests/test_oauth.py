"""M11: OAuth 2.1 resource-server auth on the HTTP front-end."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcpshield.proxy.core import Gateway
from mcpshield.proxy.http_server import HttpFrontend
from tests.harness import fixture_upstream, multi_config
from tests.http_helpers import serve_asgi

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


def jwk(key: Any, kid: str) -> dict[str, Any]:
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    d.update(kid=kid, use="sig", alg="RS256")
    return d


def auth_server(issuer_holder: list[str], keys: list[dict[str, Any]]) -> Starlette:
    async def metadata(request: Any) -> JSONResponse:
        return JSONResponse({"issuer": issuer_holder[0], "jwks_uri": issuer_holder[0] + "/jwks"})

    async def jwks(request: Any) -> JSONResponse:
        return JSONResponse({"keys": keys})

    return Starlette(routes=[Route("/.well-known/oauth-authorization-server", metadata), Route("/jwks", jwks)])


@asynccontextmanager
async def setup(scopes: tuple[str, ...] = ("mcp:tools",)) -> AsyncIterator[tuple[str, str, list[dict[str, Any]]]]:
    holder: list[str] = [""]
    keys = [jwk(KEY, "k1")]
    async with serve_asgi(auth_server(holder, keys), "off") as issuer:
        holder[0] = issuer
        audience = "http://127.0.0.1/mcp"
        cfg = multi_config(
            {"alpha": fixture_upstream("legacy", "alpha")},
            downstream={"http": {"enabled": True}},
            auth={"oauth": {"enabled": True, "issuer": issuer, "audience": audience, "required_scopes": list(scopes)}},
        )
        async with Gateway(cfg) as gw, serve_asgi(HttpFrontend(gw, cfg.downstream.http), "off") as base:
            yield base, issuer, keys


def token(issuer: str, *, aud: str = "http://127.0.0.1/mcp", exp: float = 300, scope: str = "mcp:tools", key: Any = KEY, kid: str = "k1", **extra: Any) -> str:
    now = time.time()
    claims = {"iss": issuer, "aud": aud, "sub": "alice@example.com", "iat": now, "exp": now + exp, "scope": scope, **extra}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


async def call(base: str, tok: str | None) -> httpx.Response:
    headers = {"accept": "application/json, text/event-stream", "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/list"}
    if tok is not None:
        headers["authorization"] = f"Bearer {tok}"
    async with httpx.AsyncClient() as h:
        return await h.post(base + "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}}, headers=headers)


async def test_protected_resource_metadata_and_challenge() -> None:
    async with setup() as (base, issuer, _):
        async with httpx.AsyncClient() as h:
            md = (await h.get(base + "/.well-known/oauth-protected-resource/mcp")).json()
        assert md == {
            "resource": "http://127.0.0.1/mcp",
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools"],
        }
        r = await call(base, None)
        assert r.status_code == 401
        www = r.headers["www-authenticate"]
        assert 'resource_metadata="http://127.0.0.1:' in www and "/.well-known/oauth-protected-resource/mcp" in www
        assert 'scope="mcp:tools"' in www


async def test_valid_token_and_rejections() -> None:
    async with setup() as (base, issuer, keys):
        r = await call(base, token(issuer))
        assert r.status_code == 200 and "alpha__echo" in r.text
        cases = {
            "wrong audience": token(issuer, aud="https://other-service.example"),
            "expired": token(issuer, exp=-600),
            "wrong issuer": token("https://evil.example"),
            "forged signature": token(issuer, key=OTHER),
        }
        for name, tok in cases.items():
            r = await call(base, tok)
            assert r.status_code == 401, name
            assert 'error="invalid_token"' in r.headers["www-authenticate"], name
        # alg=none is never accepted
        none_tok = jwt.encode({"iss": issuer, "aud": "http://127.0.0.1/mcp", "sub": "x", "exp": time.time() + 60}, None, algorithm="none")
        assert (await call(base, none_tok)).status_code == 401
        # missing scope -> 403 insufficient_scope (step-up)
        r = await call(base, token(issuer, scope="profile"))
        assert r.status_code == 403 and 'error="insufficient_scope"' in r.headers["www-authenticate"]
        # key rotation: an unknown kid triggers a JWKS refresh
        keys.append(jwk(OTHER, "k2"))
        assert (await call(base, token(issuer, key=OTHER, kid="k2"))).status_code == 200


async def test_identity_comes_from_the_token_and_token_is_not_forwarded() -> None:
    async with setup() as (base, issuer, _):
        tok = token(issuer)
        headers = {"authorization": f"Bearer {tok}", "accept": "application/json, text/event-stream", "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call", "mcp-name": "alpha__env"}
        async with httpx.AsyncClient() as h:
            r = await h.post(base + "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "alpha__env", "arguments": {}, "_meta": META}}, headers=headers)
        env_names = json.loads(r.json()["result"]["content"][0]["text"])
        assert tok not in r.text and not any("AUTH" in n for n in env_names)
