"""OAuth 2.1 authorization server endpoints: /authorize (GET+POST), /token, metadata.

Single user, single static client, no Dynamic Client Registration. Every
attacker-shaped value is either checked against an allowlist or HTML-escaped
before it reaches a response. Request bodies are capped at 8 KB before
parsing. Secret comparisons run in constant time. Nothing here logs a token,
code, password, secret, verifier or request path.

Ported from an earlier OAuth implementation.
"""

from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

import anyio
import anyio.to_thread
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

from ..allowlist import CLAUDE_POLICY, HERMES_POLICY, NOD_POLICY, ClientPolicy
from .config import HERMES_REDIRECT_URI, HttpConfig, Secrets
from .crypto import (
    CODE_VERIFIER_RE,
    constant_time_equals,
    parse_scrypt_hash,
    verify_password,
    verify_pkce_s256,
)
from .rate_limit import FixedWindowLimiter, LoginRateLimiter
from .store import MAX_STATE_LENGTH, CodeRecord, PendingAuthzCapExceeded, Store, TokenRecord

logger = logging.getLogger("brain_mcp.http")

MAX_BODY_BYTES = 8 * 1024
PASSWORD_CHECKS_AT_ONCE = 2
PASSWORD_SLOT_WAIT_S = 5.0
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


@dataclass(frozen=True)
class OAuthClient:
    """One static OAuth client: its id, secret, own redirect URIs and own policy (ADR 0007)."""

    client_id: str
    secret: str = ""
    redirect_uris: tuple[str, ...] = ()
    policy: ClientPolicy = CLAUDE_POLICY
    #: A public client has no secret: /token takes its client_id alone (ADR 0009).
    public: bool = False


def active_clients(config: HttpConfig, secrets: Secrets) -> tuple[OAuthClient, ...]:
    """The clients that can sign in now: claude.ai always, Hermes only when its id is configured
    AND its secret file is installed, the public client (ADR 0009) when its id is configured."""
    clients = [
        OAuthClient(
            config.client_id, secrets.client_secret, config.allowed_redirect_uris, CLAUDE_POLICY
        )
    ]
    if config.hermes_client_id is not None and secrets.hermes_client_secret is not None:
        clients.append(
            OAuthClient(
                config.hermes_client_id,
                secrets.hermes_client_secret,
                (HERMES_REDIRECT_URI,),
                HERMES_POLICY,
            )
        )
    if config.public_client_id is not None:
        clients.append(
            OAuthClient(
                config.public_client_id,
                redirect_uris=config.public_redirect_uris,
                policy=NOD_POLICY,
                public=True,
            )
        )
    return tuple(clients)


def find_client(config: HttpConfig, secrets: Secrets, client_id: str | None) -> OAuthClient | None:
    for client in active_clients(config, secrets):
        if client_id is not None and constant_time_equals(client_id, client.client_id):
            return client
    return None


@dataclass
class OAuthDeps:
    config: HttpConfig
    secrets: Secrets
    store: Store
    login_limiter: LoginRateLimiter
    authorize_limiter: FixedWindowLimiter
    token_limiter: FixedWindowLimiter
    client_token_limiter: FixedWindowLimiter
    # Each scrypt check holds ~32 MiB; at most PASSWORD_CHECKS_AT_ONCE run at the same time.
    password_slots: anyio.CapacityLimiter = field(
        default_factory=lambda: anyio.CapacityLimiter(PASSWORD_CHECKS_AT_ONCE)
    )


# --- helpers -------------------------------------------------------------------


def client_ip(request: Request, trusted_hops: int) -> str:
    """Client IP from X-Forwarded-For, counted from the RIGHT over ``trusted_hops`` proxies.

    Every trusted proxy appends the address it received the request from, so with N trusted
    hops the client is the Nth entry from the right. Fewer entries than hops means a proxy
    was skipped (or the header is forged): fall back to the socket peer.
    """
    if trusted_hops > 0:
        forwarded = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",")]
        forwarded = [p for p in forwarded if p]
        if len(forwarded) >= trusted_hops:
            return forwarded[-trusted_hops]
    return request.client.host if request.client else "unknown"


def ip_key(ip: str) -> str:
    """IPv4 as-is, IPv4-mapped IPv6 as IPv4, other IPv6 collapsed to its /64."""
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return f"raw:{ip[:64]}"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return f"v4:{addr.ipv4_mapped}"
        net = ipaddress.IPv6Network(f"{addr}/64", strict=False)
        return f"v6:{net.network_address}"
    return f"v4:{addr}"


def limiter_key(request: Request, config: HttpConfig) -> str:
    """Key for every per-client limit: IPv6 clients share one bucket per /64.

    With ``client_ip_header`` set (Cloudflare Tunnel: every peer is cloudflared) a valid address in
    that header is the client. The gateway has already checked the origin secret, so only main's
    proxy chain can have delivered the request; a missing or malformed value falls back to
    X-Forwarded-For / the socket peer.
    """
    if config.client_ip_header:
        value = request.headers.get(config.client_ip_header, "").strip()
        try:
            ipaddress.ip_address(value.split("%")[0])
        except ValueError:
            pass
        else:
            return ip_key(value)
    return ip_key(client_ip(request, config.trusted_hops))


def _form_action_origins(redirect_uris: Sequence[str]) -> str:
    # Chromium enforces form-action on the redirect target of a form POST too,
    # so every allowed redirect origin must be listed or the 303 to claude.ai
    # is silently blocked.
    origins = ["'self'"]
    for uri in redirect_uris:
        parts = urlsplit(uri)
        if parts.scheme and parts.netloc:
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in origins:
                origins.append(origin)
    return " ".join(origins)


def _page_headers(redirect_uris: Sequence[str]) -> dict[str, str]:
    """Headers of a page; ``form-action`` lists only the redirect origins of the client at hand."""
    return {
        "Cache-Control": "no-store",
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'; "
            f"form-action {_form_action_origins(redirect_uris)}; frame-ancestors 'none'"
        ),
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>{html.escape(title)}</title>\n</head>\n<body>\n{body}\n</body>\n</html>"
    )


def _bad_request(config: HttpConfig, message: str) -> HTMLResponse:
    return HTMLResponse(
        _page("Error", f"<p>{html.escape(message)}</p>"),
        400,
        headers=_page_headers(config.allowed_redirect_uris),
    )


_LOGIN_CSS = (
    "body{font-family:sans-serif;max-width:24rem;margin:3rem auto;padding:0 1rem}"
    "label{display:block;margin-top:1rem}input{width:100%;padding:.5rem;font-size:1rem}"
    "button{margin-top:1.5rem;padding:.6rem 1.2rem;font-size:1rem}.error{color:#a00}"
)


def _login_form(
    request_id: str, client_id: str, redirect_uri: str, error: str | None = None
) -> str:
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
    parts = urlsplit(redirect_uri)
    client_html = (
        f"<p>Client <strong>{html.escape(client_id)}</strong> asks for access. After sign-in the "
        f"browser goes to <strong>{html.escape(f'{parts.scheme}://{parts.netloc}')}</strong>.</p>"
    )
    return _page(
        "Sign in",
        f"<style>{_LOGIN_CSS}</style>\n<h1>Brain MCP</h1>\n{client_html}\n{error_html}\n"
        '<form method="post" action="/authorize">\n'
        f'<input type="hidden" name="request_id" value="{html.escape(request_id)}">\n'
        '<label for="password">Password</label>\n'
        '<input id="password" type="password" name="password" '
        'autocomplete="current-password" required>\n'
        '<button type="submit">Continue</button>\n</form>',
    )


def _redirect_with(uri: str, params: dict[str, str | None]) -> str:
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query += [(k, v) for k, v in params.items() if v is not None]
    return urlunsplit(parts._replace(query=urlencode(query)))


async def _read_body_capped(request: Request) -> bytes | None:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_BODY_BYTES:
                return None
        except ValueError:
            return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _form(body: bytes) -> dict[str, str]:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    form: dict[str, str] = {}
    for key, value in parse_qsl(text, keep_blank_values=True):
        form.setdefault(key, value)
    return form


# --- metadata ------------------------------------------------------------------


def protected_resource_metadata(config: HttpConfig) -> JSONResponse:
    return JSONResponse(
        {
            "resource": config.resource,
            "authorization_servers": [config.public_base_url],
            "bearer_methods_supported": ["header"],
        }
    )


def authorization_server_metadata(config: HttpConfig) -> JSONResponse:
    base = config.public_base_url
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
                *(["none"] if config.public_client_id is not None else []),
            ],
            "authorization_response_iss_parameter_supported": True,
        }
    )


# --- /authorize ------------------------------------------------------------------


def get_authorize(request: Request, deps: OAuthDeps) -> Response:
    config = deps.config
    ip = limiter_key(request, config)
    if deps.authorize_limiter.hit(ip):
        return PlainTextResponse(
            "Too Many Requests", 429, headers=_page_headers(config.allowed_redirect_uris)
        )

    q = request.query_params
    redirect_uri = q.get("redirect_uri", "")
    client = find_client(config, deps.secrets, q.get("client_id"))
    if client is None:
        return _bad_request(config, "Unknown client_id.")
    if redirect_uri not in client.redirect_uris:
        return _bad_request(config, "redirect_uri is not registered for this client.")
    state = q.get("state")
    if state is not None and len(state) > MAX_STATE_LENGTH:
        return _bad_request(config, "state is too long.")

    # redirect_uri is trusted from here on: errors go back to the client.
    iss = config.public_base_url

    def error(code: str, description: str | None = None) -> RedirectResponse:
        target = _redirect_with(
            redirect_uri,
            {"error": code, "error_description": description, "iss": iss, "state": state},
        )
        return RedirectResponse(target, 302)

    if q.get("response_type") != "code":
        return error("unsupported_response_type")
    challenge = q.get("code_challenge", "")
    if not challenge:
        return error("invalid_request", "code_challenge is required")
    if q.get("code_challenge_method") != "S256":
        return error("invalid_request", "only code_challenge_method=S256 is supported")
    resource = q.get("resource") or config.resource
    if resource != config.resource:
        return error("invalid_target")

    try:
        request_id = deps.store.create_pending_authz(
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            code_challenge=challenge,
            resource=resource,
            state=state,
            ip_key=ip,
        )
    except PendingAuthzCapExceeded:
        return PlainTextResponse(
            "Service temporarily unavailable, try again shortly.",
            503,
            headers=_page_headers(client.redirect_uris),
        )
    return HTMLResponse(
        _login_form(request_id, client.client_id, redirect_uri),
        200,
        headers=_page_headers(client.redirect_uris),
    )


async def post_authorize(request: Request, deps: OAuthDeps) -> Response:
    config = deps.config
    body = await _read_body_capped(request)
    if body is None:
        return _bad_request(config, "Request body too large.")
    ip = limiter_key(request, config)
    if deps.authorize_limiter.hit(ip):
        return PlainTextResponse(
            "Too Many Requests", 429, headers=_page_headers(config.allowed_redirect_uris)
        )
    # Rate limit BEFORE any scrypt work.
    if deps.login_limiter.is_blocked(ip):
        logger.warning("login blocked by rate limit")
        return PlainTextResponse(
            "Too Many Requests", 429, headers=_page_headers(config.allowed_redirect_uris)
        )

    form = _form(body)
    request_id = form.get("request_id", "")
    password = form.get("password", "")
    pending = deps.store.get_pending_authz(request_id)
    client = None if pending is None else find_client(config, deps.secrets, pending.client_id)
    if pending is None or client is None:
        return _bad_request(config, "This sign-in request has expired. Please try again.")

    # scrypt runs in a worker thread, so it never blocks the event loop. Waiting for a free slot
    # is bounded: a flood gets 429 instead of piling up memory.
    ok = False
    if password:
        try:
            with anyio.fail_after(PASSWORD_SLOT_WAIT_S):
                await deps.password_slots.acquire()
        except TimeoutError:
            logger.warning("login check busy")
            return PlainTextResponse(
                "Too Many Requests", 429, headers=_page_headers(config.allowed_redirect_uris)
            )
        try:
            # A failure that landed while this request waited for its slot holds it here too.
            # No await between this check and the start of the scrypt thread.
            if deps.login_limiter.is_blocked(ip):
                logger.warning("login blocked by rate limit")
                return PlainTextResponse(
                    "Too Many Requests", 429, headers=_page_headers(config.allowed_redirect_uris)
                )
            ok = await anyio.to_thread.run_sync(
                verify_password, password, parse_scrypt_hash(deps.secrets.admin_password_hash)
            )
        finally:
            deps.password_slots.release()
    if not ok:
        deps.login_limiter.record_failure(ip)
        logger.warning("login failed")
        # A wrong password does not consume the pending request.
        return HTMLResponse(
            _login_form(request_id, client.client_id, pending.redirect_uri, "Incorrect password."),
            200,
            headers=_page_headers(client.redirect_uris),
        )

    deps.store.delete_pending_authz(request_id)
    code = deps.store.issue_code(
        CodeRecord(
            pending.client_id, pending.redirect_uri, pending.code_challenge, pending.resource
        )
    )
    logger.info("login succeeded, authorization code issued")
    target = _redirect_with(
        pending.redirect_uri, {"code": code, "iss": config.public_base_url, "state": pending.state}
    )
    return RedirectResponse(target, 303, headers={"Cache-Control": "no-store"})


# --- /token ------------------------------------------------------------------------


def _token_error(status: int, error: str, extra: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"error": error}, status, headers={**_NO_STORE, **(extra or {})})


def _authenticate_client(
    request: Request, form: dict[str, str], config: HttpConfig, secrets: Secrets
) -> tuple[OAuthClient | None, bool]:
    """Returns (the authenticated client or None, used_basic).

    The client is the one whose id AND secret match; the secret of one client never
    authenticates another. The secret is compared even for an unknown id (against the claude.ai
    secret), so the answer time does not tell whether an id exists. The public client is
    identified by its form client_id alone; a non-empty secret or Basic authentication with its id
    is refused.
    """
    header = request.headers.get("authorization", "")
    if header[:6].lower() == "basic ":
        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None, True
        client_id, sep, secret = decoded.partition(":")
        if not sep:
            return None, True
        client_id, secret = unquote(client_id), unquote(secret)
        used_basic = True
    else:
        client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
        used_basic = False
    client = find_client(config, secrets, client_id)
    if client is not None and client.public:
        return (None if used_basic or form.get("client_secret") else client), used_basic
    expected = client.secret if client is not None else secrets.client_secret
    secret_ok = constant_time_equals(secret, expected)
    return (client if secret_ok else None), used_basic


def _holds_own_grant(store: Store, form: dict[str, str], client: OAuthClient) -> bool:
    """Anyone can send the public client_id, so the id is no credential; a live code or refresh
    token of that client is. Only with one does a public request use the client's own bucket, so an
    anonymous flood of the per-IP bucket cannot lock the public client out of its own grants."""
    grant_type = form.get("grant_type", "")
    field = "code" if grant_type == "authorization_code" else "refresh_token"
    return store.grant_owner(grant_type, form.get(field, "")) == client.client_id


def _tokens_response(access: str, refresh: str, expires_in: int) -> JSONResponse:
    return JSONResponse(
        {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": refresh,
        },
        200,
        headers=_NO_STORE,
    )


async def post_token(request: Request, deps: OAuthDeps) -> Response:
    config = deps.config
    body = await _read_body_capped(request)
    if body is None:
        return _token_error(400, "invalid_request")
    form = _form(body)
    # Client authentication (constant-time compare of the static client secret) comes BEFORE the
    # rate limit: requests with valid client credentials use their own bucket, so an anonymous flood
    # (even when every request shares one IP key behind a proxy) cannot block the owner's token refresh.
    client, used_basic = _authenticate_client(request, form, config, deps.secrets)
    if client is not None and (not client.public or _holds_own_grant(deps.store, form, client)):
        if deps.client_token_limiter.hit(client.client_id):
            return _token_error(429, "invalid_request")
    elif deps.token_limiter.hit(limiter_key(request, config)):
        return _token_error(429, "invalid_request")
    if client is None:
        logger.warning("token request with invalid client credentials")
        return _token_error(
            401, "invalid_client", {"WWW-Authenticate": "Basic"} if used_basic else None
        )

    requested = form.get("resource")
    if requested and requested != config.resource:
        return _token_error(400, "invalid_target")

    grant_type = form.get("grant_type")
    if grant_type == "authorization_code":
        # A code of another client is refused without being consumed (store.consume_code).
        record = deps.store.consume_code(form.get("code", ""), client.client_id)
        verifier = form.get("code_verifier", "")
        if (
            record is None
            or record.redirect_uri != form.get("redirect_uri", "")
            or not CODE_VERIFIER_RE.match(verifier)
            or not verify_pkce_s256(verifier, record.code_challenge)
        ):
            return _token_error(400, "invalid_grant")
        issued = deps.store.issue_token_pair(TokenRecord(record.client_id, record.resource))
        logger.info("tokens issued")
        return _tokens_response(issued.access_token, issued.refresh_token, issued.expires_in)

    if grant_type == "refresh_token":
        rotated = deps.store.redeem_refresh_token(form.get("refresh_token", ""), client.client_id)
        if rotated is None:
            logger.warning("refresh token rejected")
            return _token_error(400, "invalid_grant")
        return _tokens_response(rotated.access_token, rotated.refresh_token, rotated.expires_in)

    return _token_error(400, "unsupported_grant_type")


def verify_bearer(
    store: Store, config: HttpConfig, secrets: Secrets, authorization: str | None
) -> tuple[OAuthClient | None, bool]:
    """Returns (the client the token was issued to, token_presented). Scheme is case-insensitive
    (RFC 7235). The client comes from the token record, never from the request; a token of a
    client that is not active (for example Hermes after its secret or id was removed) is invalid."""
    if not authorization:
        return None, False
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None, False
    record = store.verify_access_token(token)
    if record is None or record.resource != config.resource:
        return None, True
    client = find_client(config, secrets, record.client_id)
    return client, True
