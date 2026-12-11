"""The public ASGI app: exact-path router in front of FastMCP's Streamable HTTP app.

Only these paths exist; everything else (including FastMCP's own extra routes
such as upstream's /healthz, and any /sse or /messages side door) is 404
before it can reach FastMCP:

- ``/mcp`` (POST only; GET/DELETE -> 405, stateless): Origin allowlist (403),
  per-IP rate limit (429), bearer token
  (401 + ``WWW-Authenticate`` pointing at the resource metadata), then
  FastMCP with DNS-rebinding protection pinned to the public host.
- ``/authorize`` (GET, POST), ``/token`` (POST): the OAuth AS.
- ``/.well-known/oauth-protected-resource[/mcp]``,
  ``/.well-known/oauth-authorization-server``: metadata for discovery.

- ``/`` (exact), ``/favicon.ico``, ``/favicon.svg``, ``/apple-touch-icon.png``,
  ``/icon-192.png``, ``/icon-512.png`` (GET, HEAD): static, unauthenticated
  branding so favicon resolvers (which fetch ``/`` and ``/favicon.ico``) show
  this server's icon instead of the parent domain's. Original artwork, no data.

Every response gets HSTS and loses the ``server`` header. No request path,
query, header or body is ever logged by this module or the server setup.

The secrets (OAuth client secret, admin password hash, origin secret) come from
files (``SecretsSource``). Until all of them are installed every request answers
503, including the metadata document the container healthcheck reads; the
moment the files exist the same request is served, without a restart. Once
ready, a request without the origin header of the front proxy gets 403 before any
route, form or token endpoint can answer.
"""

from __future__ import annotations

import contextlib
import functools
import hmac
import os
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from importlib import resources
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import Icon
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..allowlist import CURRENT_POLICY, DENY_ALL, ClientPolicy
from .config import HttpConfig, Secrets, SecretsSource
from .icons import data_uri_icons
from .oauth import (
    OAuthDeps,
    authorization_server_metadata,
    get_authorize,
    limiter_key,
    post_authorize,
    post_token,
    protected_resource_metadata,
    verify_bearer,
)
from .rate_limit import Clock, FixedWindowLimiter, LoginRateLimiter
from .store import Store

MCP_PATH = "/mcp"
PRM_PATHS = ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp")
ASM_PATH = "/.well-known/oauth-authorization-server"
HSTS = "max-age=31536000; includeSubDomains"

STATIC_CACHE = "public, max-age=86400"
SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'"
LANDING_CSP = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
LANDING_HTML = (
    b'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
    b"<title>Brain MCP</title>"
    b'<meta name="viewport" content="width=device-width,initial-scale=1">'
    b'<link rel="icon" href="/favicon.svg" type="image/svg+xml">'
    b'<link rel="icon" href="/favicon.ico" sizes="any">'
    b'<link rel="apple-touch-icon" href="/apple-touch-icon.png">'
    b"<style>body{font:16px system-ui,sans-serif;margin:3rem auto;max-width:32rem;"
    b"padding:0 1rem}</style></head><body><h1>Brain MCP</h1>"
    b"<p>MCP server for one Obsidian vault. This page has no content for browsers.</p>"
    b"</body></html>\n"
)
# path -> (packaged file, media type)
ICON_FILES = {
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
}

AUTHORIZE_LIMIT_PER_MIN = 30
TOKEN_LIMIT_PER_MIN = 30


def _not_found() -> Response:
    return PlainTextResponse("Not Found", 404)


@functools.cache
def _load_static() -> dict[str, tuple[bytes, str]]:
    """Public static responses: (body, media type) per exact path, read once."""
    root = resources.files("brain_mcp.http") / "static"
    pages = {
        path: ((root / name).read_bytes(), ctype) for path, (name, ctype) in ICON_FILES.items()
    }
    pages["/"] = (LANDING_HTML, "text/html; charset=utf-8")
    return pages


def _static_response(body: bytes, ctype: str, method: str) -> Response:
    headers = {
        "Content-Type": ctype,
        "Content-Length": str(len(body)),
        "Cache-Control": STATIC_CACHE,
        "X-Content-Type-Options": "nosniff",
    }
    if ctype.startswith("image/svg"):
        headers["Content-Security-Policy"] = SVG_CSP
    elif ctype.startswith("text/html"):
        headers["Content-Security-Policy"] = LANDING_CSP
    return Response(b"" if method == "HEAD" else body, 200, headers)


class Gateway:
    def __init__(
        self,
        inner: ASGIApp,
        config: HttpConfig,
        store: Store,
        clock: Clock,
        secrets: SecretsSource,
    ) -> None:
        self.inner = inner
        self.static = _load_static()
        self.config = config
        self.store = store
        self.secrets_source = secrets
        self.deps: OAuthDeps | None = None
        self.login_limiter = LoginRateLimiter(clock)
        self.authorize_limiter = FixedWindowLimiter(AUTHORIZE_LIMIT_PER_MIN, 60, clock)
        self.token_limiter = FixedWindowLimiter(TOKEN_LIMIT_PER_MIN, 60, clock)
        self.client_token_limiter = FixedWindowLimiter(TOKEN_LIMIT_PER_MIN * 2, 60, clock)
        # Unauthenticated traffic is limited per client IP; valid bearers have their own bucket,
        # so a flood of bad requests (even all in one bucket behind a proxy) cannot starve the owner.
        self.mcp_limiter = FixedWindowLimiter(config.mcp_rate_limit_per_min, 60, clock)
        self.authed_limiter = FixedWindowLimiter(config.mcp_rate_limit_per_min * 4, 60, clock)
        self.allowed_origins = frozenset(config.allowed_origins)
        self.resource_metadata_url = f"{config.public_base_url}{PRM_PATHS[1]}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.inner(scope, receive, send)
            return
        if scope["type"] != "http":
            # No websockets. Closing before accept yields a 403 handshake failure.
            await send({"type": "websocket.close", "code": 1008})
            return

        send = _harden_headers(send)
        secrets = self.secrets_source.get()
        if secrets is None:
            # Secret files not installed yet: nothing is served, the healthcheck stays red.
            await PlainTextResponse("Service Unavailable", 503, headers={"Retry-After": "10"})(
                scope, receive, send
            )
            return
        if not self._from_main(scope, secrets):
            # Not via the front proxy (for example straight at the host's public address): refuse
            # everything, before any route, form or token endpoint can answer.
            await PlainTextResponse("Forbidden", 403)(scope, receive, send)
            return
        if self.deps is None or self.deps.secrets is not secrets:
            self.deps = OAuthDeps(
                config=self.config,
                secrets=secrets,
                store=self.store,
                login_limiter=self.login_limiter,
                authorize_limiter=self.authorize_limiter,
                token_limiter=self.token_limiter,
                client_token_limiter=self.client_token_limiter,
            )
        path: str = scope["path"]
        method: str = scope["method"]

        if path == MCP_PATH:
            await self._mcp(scope, receive, send, self.deps)
            return

        response = await self._route(path, method, Request(scope, receive), self.deps)
        await response(scope, receive, send)

    @staticmethod
    def _from_main(scope: Scope, secrets: Secrets) -> bool:
        presented = b""
        for name, value in scope.get("headers", []):
            if name == b"x-main-auth":
                presented = value
                break
        return hmac.compare_digest(presented, secrets.origin_secret.encode())

    async def _route(self, path: str, method: str, request: Request, deps: OAuthDeps) -> Response:
        if path in self.static and method in ("GET", "HEAD"):
            return _static_response(*self.static[path], method)
        if path in PRM_PATHS and method == "GET":
            return protected_resource_metadata(self.config)
        if path == ASM_PATH and method == "GET":
            return authorization_server_metadata(self.config)
        if path == "/authorize" and method == "GET":
            return get_authorize(request, deps)
        if path == "/authorize" and method == "POST":
            return await post_authorize(request, deps)
        if path == "/token" and method == "POST":
            return await post_token(request, deps)
        return _not_found()

    async def _mcp(self, scope: Scope, receive: Receive, send: Send, deps: OAuthDeps) -> None:
        request = Request(scope, receive)
        policy: ClientPolicy | None = None
        response: Response | None = None
        origin = request.headers.get("origin")
        if origin is not None and origin not in self.allowed_origins:
            response = PlainTextResponse("Forbidden: origin not allowed", 403)
        else:
            client, presented = verify_bearer(
                self.store, self.config, deps.secrets, request.headers.get("authorization")
            )
            if client is not None:
                policy = client.policy
                # One bucket per client: a runaway Hermes cannot use up claude.ai's budget.
                if self.authed_limiter.hit(f"authed:{client.client_id}"):
                    response = PlainTextResponse(
                        "Too Many Requests", 429, headers={"Retry-After": "60"}
                    )
            elif self.mcp_limiter.hit(limiter_key(request, self.config)):
                response = PlainTextResponse(
                    "Too Many Requests", 429, headers={"Retry-After": "60"}
                )
            else:
                challenge = f'Bearer resource_metadata="{self.resource_metadata_url}"'
                if presented:
                    challenge = (
                        f'Bearer error="invalid_token", '
                        f'resource_metadata="{self.resource_metadata_url}"'
                    )
                response = PlainTextResponse(
                    "Unauthorized", 401, headers={"WWW-Authenticate": challenge}
                )
        if response is not None:
            await response(scope, receive, send)
            return
        if scope["method"] != "POST":
            # Stateless: there is no server-to-client stream (GET would pin a
            # task per request) and no session to terminate (DELETE). Both are
            # spec-conform 405s; clients fall back to plain POST.
            await PlainTextResponse("Method Not Allowed", 405, headers={"Allow": "POST"})(
                scope, receive, send
            )
            return
        # Authenticated responses tell the owner how many X-Forwarded-For entries arrived and how many
        # proxy hops are trusted (counts only, no addresses): verify-deploy.sh compares them.
        seen = len([p for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()])
        info = f"seen={seen};trusted={self.config.trusted_hops}".encode()

        async def with_hops(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"x-mcp-proxy-hops", info)],
                }
            await send(message)

        # The client's policy (from the token record) is visible to the MCP layer for exactly this
        # request: the task that serves it is started inside this context.
        reset = CURRENT_POLICY.set(policy or DENY_ALL)
        try:
            await self.inner(scope, receive, with_hops)
        finally:
            CURRENT_POLICY.reset(reset)


def _harden_headers(send: Send) -> Send:
    async def wrapped(message: Message) -> None:
        if message["type"] == "http.response.start":
            headers = [
                (k, v)
                for k, v in message.get("headers", [])
                if k.lower() not in (b"server", b"strict-transport-security")
            ]
            headers.append((b"strict-transport-security", HSTS.encode()))
            message = {**message, "headers": headers}
        await send(message)

    return wrapped


def create_gateway(
    fastmcp: FastMCP[Any],
    config: HttpConfig,
    *,
    clock: Clock = time.time,
    secrets: SecretsSource | None = None,
    lifespan: Callable[[Any], AbstractAsyncContextManager[None]] | None = None,
) -> Gateway:
    """Wire FastMCP's Streamable HTTP app behind the gateway.

    Must be called before ``fastmcp.streamable_http_app()`` is used anywhere
    else: the transport security settings are read when the session manager
    is created.
    """
    fastmcp.settings.streamable_http_path = MCP_PATH
    fastmcp.settings.json_response = True
    # Stateless: every request is self-contained, so restarts, redeploys and
    # idle time can never drop a session (tools must never vanish from a
    # client). Any Mcp-Session-Id a client still sends is ignored by the SDK.
    # Never add session_idle_timeout / stateful mode back.
    fastmcp.settings.stateless_http = True
    fastmcp.settings.session_idle_timeout = None
    fastmcp.settings.max_sessions = None
    fastmcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[config.public_host],
        allowed_origins=list(config.allowed_origins),
    )
    # serverInfo.icons: data: URIs first (no external fetch; the form
    # anthropics/claude-ai-mcp#152 proposes; the MCP spec allows URL or data:
    # URI; claude.ai does not render custom connector icons yet), then absolute
    # URLs for clients that fetch them.
    fastmcp._mcp_server.icons = [
        *data_uri_icons(),
        Icon(src=f"{config.public_base_url}/favicon.svg", mimeType="image/svg+xml", sizes=["any"]),
        Icon(src=f"{config.public_base_url}/icon-192.png", mimeType="image/png", sizes=["192x192"]),
    ]
    # auth.db lives in the data volume (the index in it is a cache, auth.db is not).
    os.makedirs(config.data_dir, mode=0o700, exist_ok=True)
    store = Store(os.path.join(config.data_dir, "auth.db"), clock)
    inner = fastmcp.streamable_http_app()
    if lifespan is not None:
        # Run the application lifespan (clone, index, scheduler) inside the ASGI lifespan, around
        # the session manager's own: the server reports ready only after it has started.
        mcp_lifespan = inner.router.lifespan_context

        @contextlib.asynccontextmanager
        async def combined(app: Any) -> AsyncIterator[None]:
            async with lifespan(app), mcp_lifespan(app):
                yield

        inner.router.lifespan_context = combined
    return Gateway(inner, config, store, clock, secrets or SecretsSource(config))
