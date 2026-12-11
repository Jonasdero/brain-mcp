"""Start the hardened HTTP server (MCP over Streamable HTTP behind OAuth)."""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Callable, Mapping
from contextlib import AbstractAsyncContextManager
from typing import Any

import mcp
import uvicorn
from mcp.server.fastmcp import FastMCP

from .config import HttpConfig, SecretsSource
from .gateway import create_gateway

#: Secrets are files in the secrets volume, never the environment
#: of this long-running process. A secret under one of these names aborts startup.
FORBIDDEN_ENV = frozenset(
    {
        "GIT_SSH_KEY",
        "GIT_SSH_COMMAND",
        "OAUTH_CLIENT_SECRET",
        "HERMES_OAUTH_CLIENT_SECRET",
        "ADMIN_PASSWORD_HASH",
        "BRAIN_MAIN_AUTH",
        "X_MAIN_AUTH",
    }
)

# Libraries that may log URLs, headers, request paths or response bodies at
# INFO/DEBUG. Held at WARNING; uvicorn's access log is disabled outright.
_QUIET_LOGGERS = (
    "httpx",
    "httpcore",
    "urllib3",
    "requests",
    "mcp",
    "sse_starlette",
    "uvicorn",
    "uvicorn.error",
)


def check_forbidden_env(environ: Mapping[str, str] | None = None) -> None:
    env = os.environ if environ is None else environ
    present = sorted(name for name in FORBIDDEN_ENV if env.get(name))
    if present:
        raise SystemExit(
            "Refusing to start: secrets must not be set in the environment "
            f"({', '.join(present)}). Install them as files in the secrets volume instead."
        )


def _mcp_package_dirs() -> tuple[str, ...]:
    """Directories of the installed ``mcp`` package (as imported and resolved)."""
    init = os.path.abspath(mcp.__file__ or "")
    dirs = {os.path.dirname(init), os.path.dirname(os.path.realpath(init))}
    return tuple(d + os.sep for d in sorted(dirs) if d)


class _McpPayloadFilter(logging.Filter):
    """Keep the event, drop the payload of root-logger records raised inside ``mcp``.

    mcp 1.28.1 logs pydantic validation errors (``input_value=...``) and whole
    JSON-RPC messages through the ROOT logger (``mcp/shared/session.py``), so the
    ``mcp`` entry in ``_QUIET_LOGGERS`` does not cover them. Records of other
    modules, including this project, pass unchanged. A filter on a logger only
    sees records logged directly on it, which is exactly how mcp emits these.
    """

    def __init__(self) -> None:
        super().__init__()
        self._dirs = _mcp_package_dirs()

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "root" and record.pathname.startswith(self._dirs):
            kind = "notification" if "notification" in str(record.msg) else "message"
            record.msg, record.args = f"mcp: invalid JSON-RPC {kind} rejected", None
            record.exc_info = record.exc_text = None
        return True


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        # FastMCP() installs its own root handler (RichHandler) when built;
        # force replaces it so there is exactly one stderr handler.
        force=True,
    )
    for name in _QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    # Logs the attacker-controlled Host/Origin header at WARNING on rejection.
    logging.getLogger("mcp.server.transport_security").setLevel(logging.ERROR)
    # Logs the tool name the caller sent ("Tool '<name>' not listed").
    logging.getLogger("mcp.server.lowlevel.server").setLevel(logging.ERROR)
    root = logging.getLogger()
    for existing in [f for f in root.filters if isinstance(f, _McpPayloadFilter)]:
        root.removeFilter(existing)  # configure_logging() may run more than once
    root.addFilter(_McpPayloadFilter())
    access = logging.getLogger("uvicorn.access")
    access.disabled = True
    access.propagate = False


def run(
    fastmcp: FastMCP[Any],
    config: HttpConfig | None = None,
    lifespan: Callable[[Any], AbstractAsyncContextManager[None]] | None = None,
) -> None:
    """Serve ``fastmcp`` behind the OAuth gateway. Blocks until shutdown.

    ``lifespan`` is the application lifespan (clone, index, scheduler): it runs inside the
    ASGI lifespan, so the server is ready only after it has started.
    """
    check_forbidden_env()
    configure_logging()
    if config is None:
        try:
            config = HttpConfig.from_env()
        except ValueError as exc:
            raise SystemExit(f"Invalid configuration: {exc}") from None

    secrets = SecretsSource(config)
    try:
        secrets.check_startup()  # a present but invalid secret file aborts here
    except ValueError as exc:
        raise SystemExit(f"Invalid configuration: {exc}") from None

    gateway = create_gateway(fastmcp, config, secrets=secrets, lifespan=lifespan)
    logging.getLogger("brain_mcp.http").info(
        "serving MCP for %s on %s:%d", config.public_base_url, config.host, config.port
    )
    uvicorn.run(
        gateway,
        host=config.host,
        port=config.port,
        access_log=False,
        log_config=None,
        server_header=False,
        proxy_headers=False,  # client IP comes from our own TRUST_PROXY_HOPS handling
        lifespan="on",
    )
