"""Shared fixtures: a real uvicorn server on loopback (OAuth gateway + MCP).

There are no unit tests in this repository. Tests drive the real HTTP server,
real SQLite files and the real MCP protocol; external services are replaced by
loopback servers. A socket guard fails any connection that is not loopback, so
no test can reach the network by accident.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import uvicorn

from brain_mcp.http.config import (
    FILE_CLIENT,
    FILE_HASH,
    FILE_ORIGIN,
    HttpConfig,
    SecretsSource,
)
from brain_mcp.http.crypto import hash_password
from brain_mcp.http.gateway import create_gateway
from brain_mcp.server import build_server

from .fakeollama.server import FakeOllama
from .vaultkit import Vault, make_vault

# Low scrypt cost keeps the suite fast; production enforces N >= 32768.
TEST_SCRYPT_N = 1024
ADMIN_PASSWORD = "correct horse battery staple"
CLIENT_ID = "claude-connector"
CLIENT_SECRET = "s" * 24 + secrets.token_urlsafe(24)
REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
PUBLIC_HOST = "brain.test.invalid"
#: Origin secret that the front proxy adds as X-Main-Auth (the test client sends it by default).
ORIGIN_SECRET = "o" * 40
SECRET_POLL_S = "0.2"

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}
_real_connect = socket.socket.connect


def _guarded_connect(self: socket.socket, address: Any) -> Any:
    host = address[0] if isinstance(address, tuple) else address
    if host not in _LOOPBACK:
        raise RuntimeError(f"network access blocked in tests: {host!r}")
    return _real_connect(self, address)


@pytest.fixture(autouse=True)
def _loopback_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


class _LoopProbe:
    """ASGI wrapper that remembers the server's event loop (lifespan runs on it)."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.loop: asyncio.AbstractEventLoop | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if self.loop is None:
            self.loop = asyncio.get_running_loop()
        await self.app(scope, receive, send)

    def task_count(self) -> int:
        async def count() -> int:
            return len(asyncio.all_tasks())

        assert self.loop is not None
        return asyncio.run_coroutine_threadsafe(count(), self.loop).result(5)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@dataclass
class Server:
    base_url: str
    gateway: Any
    config: HttpConfig
    data_dir: str
    secrets_dir: str
    clock: list[float]
    repo_dir: Path
    vault: Any
    stop: Callable[[], None] = lambda: None
    task_count: Callable[[], int] = lambda: 0
    probe: Any = None  # the ASGI wrapper that knows the server's event loop

    def client(self, *, origin: bool = True, **kwargs: Any) -> httpx.Client:
        """HTTP client for this server; ``origin=False`` omits the X-Main-Auth origin header."""
        headers = {"Host": PUBLIC_HOST, **({"X-Main-Auth": ORIGIN_SECRET} if origin else {})}
        headers.update(kwargs.pop("headers", {}))
        return httpx.Client(base_url=self.base_url, headers=headers, timeout=10, **kwargs)


def install_secrets(
    directory: str,
    *,
    mode: int = 0o600,
    only: tuple[str, ...] | None = None,
    content: Mapping[str, str] | None = None,
) -> None:
    """Write the secret files the way brain-mcp-install-secret does (0600, own uid).

    ``content`` overrides the value of files by name.
    """
    os.makedirs(directory, mode=0o700, exist_ok=True)
    values = {
        FILE_CLIENT: CLIENT_SECRET,
        FILE_HASH: hash_password(ADMIN_PASSWORD, n=TEST_SCRYPT_N),
        FILE_ORIGIN: ORIGIN_SECRET,
        **(content or {}),
    }
    for name, value in values.items():
        if only is not None and name not in only:
            continue
        path = os.path.join(directory, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(value + "\n")
        os.chmod(path, mode)


def make_env(data_dir: str, secrets_dir: str, **overrides: str) -> dict[str, str]:
    return {
        "PUBLIC_BASE_URL": f"https://{PUBLIC_HOST}",
        "OAUTH_CLIENT_ID": CLIENT_ID,
        "DATA_DIR": data_dir,
        "BRAIN_MCP_TEST_ALLOW": "1",
        "BRAIN_MCP_TEST_SECRETS_DIR": secrets_dir,
        "BRAIN_MCP_TEST_SECRET_POLL_S": SECRET_POLL_S,
        **overrides,
    }


def make_config(data_dir: str, secrets_dir: str, **overrides: str) -> HttpConfig:
    return HttpConfig.from_env(
        make_env(data_dir, secrets_dir, **overrides), min_scrypt_n=TEST_SCRYPT_N
    )


#: A remote that does not exist: servers of tests that do not care about the vault still start.
NO_REMOTE_URL = "file:///nonexistent/brain-test-remote.git"


@pytest.fixture
def fakeollama() -> Iterator[FakeOllama]:
    """The loopback embedder fixture (tests/fakeollama): deterministic vectors, call counters."""
    fake = FakeOllama()
    fake.start()
    yield fake
    fake.stop()


@pytest.fixture
def server_factory(tmp_path: Any, fakeollama: FakeOllama) -> Iterator[Callable[..., Server]]:
    started: list[tuple[uvicorn.Server, threading.Thread]] = []

    def _start(*, install: bool = True, vault: Vault | None = None, **overrides: str) -> Server:
        """Start a server; ``install=False`` leaves the secrets directory empty (not installed yet).

        ``vault`` is the git vault the server clones (default: a remote that does not exist).
        """
        from brain_mcp.config import VaultConfig
        from brain_mcp.vault import VaultService

        data_dir = tmp_path / f"data{len(started)}"
        data_dir.mkdir()
        secrets_dir = tmp_path / f"secrets{len(started)}"
        if install:
            install_secrets(str(secrets_dir))
        else:
            secrets_dir.mkdir(mode=0o700)
        port = _free_port()
        # "{port}" in an override becomes the port the server will listen on.
        overrides = {k: v.replace("{port}", str(port)) for k, v in overrides.items()}
        repo_dir = Path(overrides.setdefault("REPO_DIR", str(tmp_path / f"repo{len(started)}")))
        overrides.setdefault("REPO_URL", vault.url if vault else NO_REMOTE_URL)
        overrides.setdefault("EMBED_URL", fakeollama.url)
        overrides.setdefault("BRAIN_MCP_TEST_EMBED_RETRY_S", "0.05")
        # The dev container mounts the repository at /app: keep its private vault rules out of tests.
        overrides.setdefault("VAULT_RULES_FILE", "none")
        env = make_env(overrides.pop("DATA_DIR", str(data_dir)), str(secrets_dir), **overrides)
        config = HttpConfig.from_env(env, min_scrypt_n=TEST_SCRYPT_N)
        clock = [time.time()]
        service = VaultService(VaultConfig.from_env(env), clock=lambda: clock[0])
        fastmcp = build_server(host="127.0.0.1", port=0, vault=service)
        gateway = create_gateway(
            fastmcp,
            config,
            clock=lambda: clock[0],
            secrets=SecretsSource(config),
            lifespan=service.lifespan,
        )
        probe = _LoopProbe(gateway)
        uv_config = uvicorn.Config(
            probe,
            host="127.0.0.1",
            port=port,
            access_log=False,
            log_config=None,
            server_header=False,
            proxy_headers=False,
            lifespan="on",
        )
        server = uvicorn.Server(uv_config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.time() + 30
        while not server.started:
            if time.time() > deadline:
                raise RuntimeError("test server did not start")
            time.sleep(0.02)
        started.append((server, thread))

        def stop() -> None:
            server.should_exit = True
            thread.join(timeout=10)

        base_url = f"http://127.0.0.1:{port}"
        return Server(
            base_url,
            gateway,
            config,
            config.data_dir,
            str(secrets_dir),
            clock,
            repo_dir,
            service,
            stop,
            probe.task_count,
            probe,
        )

    yield _start
    for server, thread in started:
        server.should_exit = True
        thread.join(timeout=10)


@pytest.fixture
def server(server_factory: Callable[..., Server]) -> Server:
    return server_factory()


# --- OAuth helpers -----------------------------------------------------------


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge.rstrip(b"=").decode()


def authorize(http: httpx.Client, challenge: str, state: str = "st4te") -> httpx.Response:
    return http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": f"https://{PUBLIC_HOST}/mcp",
        },
    )


def request_id_from(html: str) -> str:
    match = re.search(r'name="request_id" value="([^"]+)"', html)
    assert match, "login form has no request_id"
    return match.group(1)


def login_and_get_code(http: httpx.Client, password: str = ADMIN_PASSWORD) -> tuple[str, str]:
    verifier, challenge = pkce_pair()
    page = authorize(http, challenge)
    assert page.status_code == 200, page.text
    resp = http.post(
        "/authorize",
        data={"request_id": request_id_from(page.text), "password": password},
    )
    assert resp.status_code == 303, resp.text
    query = parse_qs(urlparse(resp.headers["location"]).query)
    return query["code"][0], verifier


def obtain_tokens(http: httpx.Client) -> dict[str, Any]:
    code, verifier = login_and_get_code(http)
    resp = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
    )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def mcp_rpc(
    http: httpx.Client,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
    session_id: str | None = None,
    rpc_id: int = 1,
) -> httpx.Response:
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
    if params is not None:
        body["params"] = params
    return http.post("/mcp", headers=headers, content=json.dumps(body))


def mcp_initialize(http: httpx.Client, token: str) -> dict[str, Any]:
    """The JSON-RPC ``initialize`` response body (instructions, capabilities)."""
    resp = mcp_rpc(
        http,
        token,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0"},
        },
    )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def mcp_session(http: httpx.Client, token: str) -> str:
    """Initialize; returns an empty session id (stateless), kept for call-site symmetry."""
    init = mcp_rpc(
        http,
        token,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0"},
        },
    )
    assert init.status_code == 200, init.text
    # Stateless server: no session id is issued; callers need not send one.
    assert "mcp-session-id" not in init.headers
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    note = http.post(
        "/mcp",
        headers=headers,
        content=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    assert note.status_code == 202, note.text
    return ""


@pytest.fixture
def captured_logs() -> Iterator[list[str]]:
    """Every log record emitted by the production logging config, fully formatted."""
    from brain_mcp.http.server import configure_logging

    configure_logging()
    lines: list[str] = []

    class _Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(self.format(record))

    handler = _Collect(level=logging.NOTSET)
    handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    assert root.level == logging.INFO  # production level, not DEBUG
    try:
        yield lines
    finally:
        root.removeHandler(handler)


class ToolError(Exception):
    """A tool call that came back with ``isError`` (message = the tool's text)."""


def call_tool(
    http: httpx.Client, token: str, name: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Call one tool over the real MCP protocol; returns the decoded JSON payload."""
    resp = mcp_rpc(
        http, token, "tools/call", {"name": name, "arguments": arguments or {}}, rpc_id=77
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    text = result["content"][0]["text"]
    if result.get("isError"):
        raise ToolError(text)
    return dict(json.loads(text))


# --- vault fixtures ----------------------------------------------------------


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    """A seeded bare remote plus a peer clone (tests/vaultkit.py)."""
    return make_vault(tmp_path / "vault")


class Client:
    """An authenticated MCP client of one test server."""

    def __init__(self, server: Server, http: httpx.Client, token: str) -> None:
        self.server = server
        self.http = http
        self.token = token

    def call(self, name: str, **arguments: Any) -> dict[str, Any]:
        return call_tool(self.http, self.token, name, arguments)

    def advance(self, seconds: float) -> None:
        """Move the server's injected clock forward (debounce and backoff run on it)."""
        self.server.clock[0] += seconds


@pytest.fixture
def start_vault_server(
    server_factory: Callable[..., Server], vault: Vault
) -> Iterator[Callable[..., Client]]:
    """Start a server on the seeded vault; returns an authenticated client."""
    clients: list[httpx.Client] = []

    def _start(**overrides: str) -> Client:
        server = server_factory(vault=vault, **overrides)
        http = server.client()
        clients.append(http)
        return Client(server, http, obtain_tokens(http)["access_token"])

    yield _start
    for http in clients:
        http.close()
