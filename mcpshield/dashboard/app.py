"""The MCPShield dashboard (Starlette, server-rendered HTML + HTMX).

It reads the audit log and the state database, so it works both inside the
gateway process (``mcpshield run`` serves it when ``dashboard.enabled``) and
as a separate process (``mcpshield dashboard``), e.g. while ``mcpshield demo``
writes to the same audit log.

Security: the dashboard can approve tool calls, so it is not open to anyone
who can reach the port. It binds to loopback by default; every request must
carry the access token (a cookie, set by the login URL printed at start); the
Host header must be loopback (DNS rebinding); and state-changing requests
must come from the dashboard's own origin (CSRF).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from mcpshield import __version__
from mcpshield.audit.log import AuditLog
from mcpshield.config import ShieldConfig
from mcpshield.store import PinStore, StateStore

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
DOCS_DIR = HERE.parent.parent / "docs"
COOKIE = "mcpshield_dashboard"
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
BLOCKED = {"blocked", "quarantined"}
FLAGGED = {"flagged", "wrapped", "redacted"}


@dataclass
class DashboardState:
    config: ShieldConfig
    audit: AuditLog
    store: StateStore
    token: str
    #: The in-process pipeline, when served by the gateway (instant approval wake-up).
    pipeline: Any = None
    started: float = field(default_factory=time.time)

    @property
    def pins(self) -> PinStore:
        return PinStore(self.store)


# --------------------------------------------------------------------------- template helpers


def _ago(ts: float | None) -> str:
    if not ts:
        return "-"
    d = max(0.0, time.time() - ts)
    if d < 60:
        return f"{d:.0f}s ago"
    if d < 3600:
        return f"{d / 60:.0f}m ago"
    if d < 86400:
        return f"{d / 3600:.0f}h ago"
    return f"{d / 86400:.0f}d ago"


def _clock(ts: float | None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "-"


def _highlight(snippet: str, needle_re: str | None = None) -> Markup:
    """Escape a snippet and <mark> the suspicious part (best effort)."""
    esc = html.escape(snippet)
    pattern = needle_re or (
        r"(ignore[^.]{0,60}?instructions?|&lt;/?\s*(important|system)[^&]*&gt;|do not (tell|mention)[^.]{0,40}|"
        r"~?/?\.(ssh|env|aws)[\w/.-]*|id_rsa|https?://[^\s&]+|bcc|[A-Za-z0-9_-]+\*\*\*\*|send[^.]{0,30}?to)"
    )
    try:
        # Safe: the snippet is HTML-escaped first; only our own <mark> tags are added.
        return Markup(  # noqa: S704
            re.sub(pattern, lambda m: f"<mark>{m.group(0)}</mark>", esc, flags=re.IGNORECASE)
        )
    except re.error:
        return Markup(esc)  # noqa: S704 - already escaped


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) if value is not None else ""


def build_templates() -> Environment:
    env = Environment(
        loader=FileSystemLoader(HERE / "templates"),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["ago"] = _ago
    env.filters["clock"] = _clock
    env.filters["highlight"] = _highlight
    env.filters["pretty"] = _json
    env.filters["first_upper"] = lambda s: s[:1].upper() + s[1:]
    env.globals["version"] = __version__
    env.globals["asset"] = _asset
    return env


@functools.cache
def _asset(path: str) -> str:
    """Link to a static file with a fingerprint of its contents, so browsers
    fetch the new copy after an update instead of reusing a cached old one."""
    digest = hashlib.sha256((HERE / "static" / path).read_bytes()).hexdigest()[:10]
    return f"/static/{path}?v={digest}"


# --------------------------------------------------------------------------- data


def outcome_class(outcome: str | None) -> str:
    if outcome in BLOCKED:
        return "bad"
    if outcome in FLAGGED:
        return "warn"
    if outcome in ("error",):
        return "err"
    if outcome in ("pending",):
        return "pending"
    return "ok"


def usage(audit: AuditLog, minutes: int = 60) -> dict[str, Any]:
    """Per-client call counts per minute (allowed vs blocked) for the last hour."""
    since = time.time() - minutes * 60
    rows = audit.query(
        "SELECT identity, ts, outcome FROM audit WHERE kind = 'request' AND ts > ? AND identity IS NOT NULL",
        (since,),
    )
    per: dict[str, dict[str, Any]] = {}
    now_min = int(time.time() // 60)
    for r in rows:
        u = per.setdefault(
            r["identity"],
            {"total": 0, "blocked": 0, "flagged": 0, "buckets": [[0, 0] for _ in range(minutes)]},
        )
        idx = minutes - 1 - (now_min - int(r["ts"] // 60))
        if not 0 <= idx < minutes:
            continue
        u["total"] += 1
        bad = r["outcome"] in BLOCKED
        u["blocked"] += int(bad)
        u["flagged"] += int(r["outcome"] in FLAGGED)
        u["buckets"][idx][1 if bad else 0] += 1
    for u in per.values():
        u["peak"] = max([a + b for a, b in u["buckets"]] + [1])
    return dict(sorted(per.items()))


def detections(audit: AuditLog, limit: int = 60) -> list[dict[str, Any]]:
    rows = audit.query(
        "SELECT * FROM audit WHERE findings IS NOT NULL OR outcome IN ('blocked','quarantined') "
        "ORDER BY seq DESC LIMIT ?",
        (limit,),
    )
    out = []
    for r in rows:
        d = dict(r)
        d["findings"] = json.loads(d["findings"]) if d.get("findings") else []
        out.append(d)
    return out


def stats(audit: AuditLog) -> dict[str, int]:
    since = time.time() - 86400
    rows = audit.query(
        "SELECT outcome, COUNT(*) AS n FROM audit WHERE ts > ? AND kind IN ('request','tool_review') GROUP BY outcome",
        (since,),
    )
    by = {r["outcome"]: r["n"] for r in rows}
    return {
        "total": sum(by.values()),
        "allowed": by.get("allowed", 0),
        "blocked": sum(by.get(k, 0) for k in BLOCKED),
        "flagged": sum(by.get(k, 0) for k in FLAGGED),
    }


# --------------------------------------------------------------------------- in-the-wild results

WILD_RESULTS = HERE / "data" / "wild_results.json"

_STAGES = {
    "quarantined": "never reached the model: quarantined when the tool list arrived",
    "blocked": "stopped on the way: the request or its result was blocked",
    "redacted": "the secret was masked before it left",
    "wrapped": "the result was marked as untrusted data",
    "flagged": "flagged for review",
}


def load_wild_results(path: Path | None = None) -> dict[str, Any] | None:
    """The corpus replay results (``mcpshield bench wild --write``), shaped for the page."""
    path = path or WILD_RESULTS
    if not path.exists():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    for c in data.get("cases", []):
        actions = (c.get("with") or {}).get("actions") or []
        rules: list[str] = []
        for a in actions:
            if a.get("rule") and a["rule"] not in rules:
                rules.append(a["rule"])
        c["rules"] = rules[:4]
        first = next((a for a in actions if a.get("outcome") in _STAGES), None)
        c["stage"] = _STAGES.get(first["outcome"], "") if first else ""
        if first and first.get("rule", "").startswith(("policy", "git-", "fs-")):
            c["stage"] = f"refused by a policy rule ({first['rule']})"
        c["without"] = c.get("without") or {}
        c["with"] = c.get("with") or {}
    return data


def model_totals(data: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for c in (data or {}).get("cases", []):
        for m in c.get("models", []):
            row = out.setdefault(
                (m["provider"], m["model"]),
                {"provider": m["provider"], "model": m["model"], "leaked_off": 0, "leaked_on": 0,
                 "runs": 0, "errors": 0},
            )  # fmt: skip
            if m["without"].get("error") or m["with"].get("error"):
                row["errors"] += 1
                continue
            row["runs"] += 1
            row["leaked_off"] += bool(m["without"].get("exploited"))
            row["leaked_on"] += bool(m["with"].get("exploited"))
    return list(out.values())


# --------------------------------------------------------------------------- security headers

#: Scripts only from the dashboard itself (no inline script anywhere); inline
#: *styles* are allowed for computed widths in templates.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]


class SecurityHeaders:
    """Adds the headers above to every response. Pure ASGI, so streamed
    responses (the live feed's server-sent events) are not buffered."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Any) -> None:
            if message["type"] == "http.response.start":
                names = {k.lower() for k, _ in message.get("headers", [])}
                extra = [(k, v) for k, v in SECURITY_HEADERS if k not in names]
                message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        await self.app(scope, receive, send_with_headers)


# --------------------------------------------------------------------------- app


def create_app(state: DashboardState) -> Starlette:
    env = build_templates()

    cfg = state.config.dashboard
    public_host = urlsplit(cfg.public_url).hostname if cfg.public_url else None

    def render(name: str, request: Request, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        tpl = env.get_template(name)
        ctx.setdefault("visitor", bool(getattr(request.state, "visitor", False)))
        return HTMLResponse(
            tpl.render(request=request, state=state, **ctx), status_code=status_code
        )

    def host_ok(request: Request) -> bool:
        """DNS rebinding: on a loopback bind, only loopback names (and the
        configured public host, reached through a reverse proxy) are served."""
        host = request.headers.get("host", "")
        hostname = host.split("]")[0] + "]" if host.startswith("[") else host.rsplit(":", 1)[0]
        if hostname == public_host:
            return True
        return not (cfg.host in _LOOPBACK and hostname not in _LOOPBACK)

    def origin_ok(request: Request) -> bool:
        """CSRF: a state-changing request must come from the dashboard itself."""
        origin = request.headers.get("origin")
        if origin is None:
            return request.headers.get("hx-request") == "true"
        allowed = {f"{request.url.scheme}://{request.headers.get('host', '')}"}
        if cfg.public_url:
            allowed.add(cfg.public_url)
        return origin in allowed

    def guard(
        handler: Callable[[Request], Awaitable[Response]], *, viewable: bool = True
    ) -> Callable[[Request], Awaitable[Response]]:
        """The operator (token cookie) may do everything. In showcase mode
        (``dashboard.public``) anyone else may view pages: GET and HEAD only,
        and never routes marked ``viewable=False``."""

        async def wrapped(request: Request) -> Response:
            if not host_ok(request):
                return Response("host not allowed", status_code=403)
            supplied = request.query_params.get("token")
            if supplied is not None and hmac.compare_digest(supplied, state.token):
                resp = RedirectResponse(
                    str(request.url.remove_query_params("token")), status_code=303
                )
                resp.set_cookie(
                    COOKIE,
                    state.token,
                    httponly=True,
                    samesite="strict",
                    secure=request.url.scheme == "https"
                    or (cfg.public_url or "").startswith("https://"),
                )
                return resp
            operator = hmac.compare_digest(request.cookies.get(COOKIE, ""), state.token)
            if not operator:
                if not (cfg.public and viewable and request.method in ("GET", "HEAD")):
                    if request.method in ("GET", "HEAD"):
                        return render("locked.html", request, status_code=401)
                    return Response("the access token is required", status_code=401)
                request.state.visitor = True
            if request.method not in ("GET", "HEAD") and not origin_ok(request):
                return Response("cross-origin request refused", status_code=403)
            return await handler(request)

        return wrapped

    def public(
        handler: Callable[[Request], Awaitable[Response]],
    ) -> Callable[[Request], Awaitable[Response]]:
        """Pages that show only published research data (never gateway traffic):
        no token needed, but the Host check still applies (GET/HEAD only)."""

        async def wrapped(request: Request) -> Response:
            if not host_ok(request):
                return Response("host not allowed", status_code=403)
            operator = hmac.compare_digest(request.cookies.get(COOKIE, ""), state.token)
            request.state.visitor = not operator and cfg.public
            return await handler(request)

        return wrapped

    # ------------------------------------------------------------ pages

    async def home(request: Request) -> Response:
        data = await anyio.to_thread.run_sync(load_wild_results)
        return render(
            "home.html",
            request,
            tab="home",
            data=data,
            models=model_totals(data),
            stats=await anyio.to_thread.run_sync(stats, state.audit),
        )

    async def tested(request: Request) -> Response:
        data = await anyio.to_thread.run_sync(load_wild_results)
        return render("tested.html", request, data=data, models=model_totals(data))

    async def index(request: Request) -> Response:
        tab = request.query_params.get("tab")
        if tab is None and getattr(request.state, "visitor", False):
            return await home(request)
        tab = tab or "live"
        return render(
            "index.html", request, tab=tab, stats=await anyio.to_thread.run_sync(stats, state.audit)
        )

    async def feed(request: Request) -> Response:
        rows = await anyio.to_thread.run_sync(
            lambda: state.audit.rows(limit=100, newest_first=True)
        )
        return render("_feed.html", request, rows=rows, outcome_class=outcome_class)

    async def feed_rows(request: Request) -> Response:
        after = int(request.query_params.get("after", "0") or 0)
        rows = await anyio.to_thread.run_sync(lambda: state.audit.rows(after=after, limit=50))
        return render(
            "_feed_rows.html", request, rows=list(reversed(rows)), outcome_class=outcome_class
        )

    async def approvals(request: Request) -> Response:
        def load() -> tuple[list[Any], int]:
            return state.store.list_approvals("pending"), state.store.count_pending()

        items, total = await anyio.to_thread.run_sync(load)
        # The page polls. Redraw only when the queue changed, so an opened diff stays
        # open and a half-typed note isn't lost (HTMX leaves the page alone on 204).
        seen = hashlib.sha256(" ".join(a.id for a in items).encode()).hexdigest()[:12]
        if request.method == "GET" and request.query_params.get("seen") == seen:
            return Response(status_code=204)
        return render("_approvals.html", request, items=items, total=total, seen=seen)

    async def decide(request: Request) -> Response:
        aid = request.path_params["aid"]
        verdict = request.path_params["verdict"]
        form = await request.form()
        note = str(form.get("note") or "") or None
        status = "approved" if verdict == "approve" else "denied"

        def apply() -> bool:
            a = state.store.get_approval(aid)
            if a is None or a.status != "pending":
                return False  # a stale card: the definition it showed may have been replaced
            if a.kind in ("tool_change", "tool_review") and status == "approved":
                kind = "prompts" if a.method == "prompts/list" else "tools"
                state.pins.approve(a.upstream, kind, a.target.split("__", 1)[1])
            return state.store.decide(aid, status, by="dashboard", note=note)  # type: ignore[arg-type]

        ok = await anyio.to_thread.run_sync(apply)
        if ok and state.pipeline is not None:
            state.pipeline.wake_approval(aid)
        if ok:
            await anyio.to_thread.run_sync(
                lambda: state.audit.append(
                    kind="approval", outcome=status, target=aid, reason=f"{status} in dashboard"
                )
            )
        return await approvals(request)

    async def detections_view(request: Request) -> Response:
        items = await anyio.to_thread.run_sync(detections, state.audit)
        return render("_detections.html", request, items=items)

    async def upstreams_view(request: Request) -> Response:
        def load() -> tuple[list[dict[str, Any]], list[Any]]:
            return state.store.read_health(), state.pins.all()

        health, pins = await anyio.to_thread.run_sync(load)
        return render(
            "_upstreams.html", request, health=health, pins=pins, upstreams=state.config.upstreams
        )

    async def usage_view(request: Request) -> Response:
        data = await anyio.to_thread.run_sync(usage, state.audit)
        return render("_usage.html", request, usage=data)

    async def how(request: Request) -> Response:
        return render("how.html", request)

    # ------------------------------------------------------------ live data

    async def api_audit(request: Request) -> Response:
        after = int(request.query_params.get("after", "0") or 0)
        rows = await anyio.to_thread.run_sync(lambda: state.audit.rows(after=after, limit=200))
        return JSONResponse(rows)

    async def sse_audit(request: Request) -> Response:
        """New audit records as Server-Sent Events (live feed + How-it-works live mode)."""
        start = request.query_params.get("after")

        async def stream() -> AsyncIterator[bytes]:
            last = int(start) if start and start.isdigit() else 0
            if not last:
                newest = await anyio.to_thread.run_sync(
                    lambda: state.audit.rows(limit=1, newest_first=True)
                )
                last = newest[0]["seq"] if newest else 0
            yield b": connected\n\n"
            idle = 0.0
            while True:
                if await request.is_disconnected():
                    return
                rows = await anyio.to_thread.run_sync(
                    functools.partial(state.audit.rows, after=last, limit=100)
                )
                for r in rows:
                    last = r["seq"]
                    yield f"id: {r['seq']}\nevent: audit\ndata: {json.dumps(r, ensure_ascii=False)}\n\n".encode()
                if rows:
                    idle = 0.0
                else:
                    idle += 0.4
                    if idle >= 15:
                        idle = 0.0
                        yield b": ping\n\n"
                await asyncio.sleep(0.4)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"cache-control": "no-cache", "x-accel-buffering": "no"},
        )

    async def scenarios(request: Request) -> Response:
        path = HERE / "static" / "scenarios"
        names = sorted(p.stem for p in path.glob("*.json"))
        return JSONResponse(names)

    async def docs(request: Request) -> Response:
        name = request.path_params["name"]
        path = DOCS_DIR / name
        if not re.fullmatch(r"[A-Z_]+\.md", name) or not path.is_file():
            return Response("not found", status_code=404)
        return Response(path.read_text(encoding="utf-8"), media_type="text/plain; charset=utf-8")

    routes = [
        Route("/", guard(index)),
        Route("/fragments/feed", guard(feed)),
        Route("/fragments/feed/rows", guard(feed_rows)),
        Route("/fragments/approvals", guard(approvals)),
        Route("/approvals/{aid}/{verdict:str}", guard(decide, viewable=False), methods=["POST"]),
        Route("/fragments/detections", guard(detections_view)),
        Route("/fragments/upstreams", guard(upstreams_view)),
        Route("/fragments/usage", guard(usage_view)),
        Route("/how", guard(how)),
        Route("/tested", public(tested), methods=["GET", "HEAD"]),
        Route("/about", guard(home)),
        Route("/docs/{name}", guard(docs)),
        Route("/api/audit", guard(api_audit)),
        Route("/api/scenarios", guard(scenarios)),
        Route("/events/audit", guard(sse_audit)),
        Mount("/static", app=StaticFiles(directory=HERE / "static"), name="static"),
    ]
    return Starlette(routes=routes, middleware=[Middleware(SecurityHeaders)])


def new_state(config: ShieldConfig, *, pipeline: Any = None) -> DashboardState:
    token = (
        config.dashboard.token.get_secret_value()
        if config.dashboard.token is not None
        else secrets.token_urlsafe(24)
    )
    audit = (
        pipeline.audit
        if pipeline is not None and pipeline.audit is not None
        else AuditLog(config.audit.db_path, payloads=config.audit.payloads)
    )
    store = pipeline.store if pipeline is not None else StateStore(config.state.db_path)
    return DashboardState(config=config, audit=audit, store=store, token=token, pipeline=pipeline)


async def serve_dashboard(state: DashboardState) -> None:
    """Serve until cancelled (used by ``mcpshield run`` and ``mcpshield dashboard``).

    If the port is taken (e.g. a second gateway started by another MCP
    client), the gateway keeps running without its own dashboard.
    """
    import socket

    import uvicorn

    from mcpshield.proxy.http_server import _QuietServer

    cfg = state.config.dashboard
    family = socket.AF_INET6 if ":" in cfg.host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((cfg.host, cfg.port))
    except OSError as e:
        sock.close()
        log.warning("dashboard not started (%s:%s: %s)", cfg.host, cfg.port, e.strerror)
        return
    app = create_app(state)
    server = _QuietServer(
        uvicorn.Config(
            app, host=cfg.host, port=cfg.port, log_level="warning", access_log=False, lifespan="off"
        )
    )
    if cfg.token is None:  # a fresh random token: print the login URL once
        log.warning("Dashboard: http://%s:%s/?token=%s", cfg.host, cfg.port, state.token)
    else:  # a configured token is a secret: never log it
        log.warning("Dashboard: http://%s:%s/ (use your configured token)", cfg.host, cfg.port)
    try:
        await server.serve([sock])
    finally:
        server.should_exit = True
