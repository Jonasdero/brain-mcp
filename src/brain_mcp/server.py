"""Entry point ``brain-mcp-server``.

Builds the FastMCP app with the tool allowlist and serves it behind the OAuth
gateway (``brain_mcp.http``).
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Sequence
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ContentBlock, TextContent
from mcp.types import Tool as MCPTool

from . import allowlist, errors
from .config import VaultConfig
from .http.config import HttpConfig
from .http.icons import data_uri_icons
from .http.server import check_forbidden_env, configure_logging, run
from .instructions import build_instructions
from .stats import UsageStats
from .tools import register_tools
from .vault import VaultService

SERVER_NAME = "brain-mcp"


class PolicyFastMCP(FastMCP[Any]):
    """FastMCP whose tool surface depends on the client of the request (ADR 0007).

    ``tools/list`` shows only the tools the current ``ClientPolicy`` permits, and ``tools/call`` of
    any other tool fails with exactly the error of a tool that does not exist. The policy comes from
    ``allowlist.CURRENT_POLICY`` (set by the gateway from the token's client); without one nothing
    is permitted. The claude.ai policy permits every registered tool, so its surface is unchanged.
    """

    async def list_tools(self) -> list[MCPTool]:
        policy = allowlist.CURRENT_POLICY.get()
        return [tool for tool in await super().list_tools() if policy.permits(tool.name)]

    #: Set by ``build_server``; ``None`` (tests of the surface only) records nothing.
    usage: UsageStats | None = None

    async def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> Sequence[ContentBlock] | dict[str, Any]:
        policy = allowlist.CURRENT_POLICY.get()
        if not policy.permits(name):
            raise ToolError(f"Unknown tool: {name}")
        started = time.perf_counter()
        try:
            result = await super().call_tool(name, arguments)
        except Exception as exc:
            await self._record(name, policy.name, started, error=_error_code(name, exc))
            raise
        await self._record(name, policy.name, started, result=result)
        return result

    async def _record(
        self,
        name: str,
        client: str,
        started: float,
        *,
        error: str | None = None,
        result: Sequence[ContentBlock] | dict[str, Any] | None = None,
    ) -> None:
        """Usage statistics (ADR 0008). Never raises; reads only counts and the note path."""
        if self.usage is None:
            return
        latency_ms = (time.perf_counter() - started) * 1000
        extra: dict[str, Any] = {}
        try:
            if error is None and name in _COUNTED:
                extra = _outcome(name, result)
        except Exception:
            extra = {}
        # In a thread: a locked or slow stats.db must never stall the event loop.
        await asyncio.to_thread(
            self.usage.record, name, client, latency_ms=latency_ms, error=error, **extra
        )


#: Tools whose answer carries a result count or a note path (the rest only get call counters).
_COUNTED = frozenset(
    {"search", "list_notes", "backlinks", "read_note", "append_note", "edit_note", "write_note"}
)
_RESULT_KEY = {"search": "results", "list_notes": "notes", "backlinks": "backlinks"}


def _error_code(name: str, exc: Exception) -> str:
    """The error code of a tool failure (``CODE: text``), else ``OTHER``; never the text."""
    text = str(exc).removeprefix(f"Error executing tool {name}: ")
    code = text.split(":", 1)[0]
    return code if code in errors.CODES else "OTHER"


def _outcome(name: str, result: Sequence[ContentBlock] | dict[str, Any] | None) -> dict[str, Any]:
    """Result count, degraded flag and note path of a finished call, from its JSON answer."""
    block = result[0] if isinstance(result, Sequence) and result else None
    if not isinstance(block, TextContent):
        return {}
    payload = json.loads(block.text)
    out: dict[str, Any] = {}
    if name in _RESULT_KEY:
        out["results"] = len(payload[_RESULT_KEY[name]])
    if name == "search":
        out["degraded"] = "degraded" in payload
    if name in ("read_note", "append_note", "edit_note", "write_note"):
        out["path"] = payload["path"]
        out["path_kind"] = "read" if name == "read_note" else "write"
    return out


def build_server(
    host: str = "127.0.0.1", port: int = 8000, vault: VaultService | None = None
) -> FastMCP[Any]:
    """FastMCP app with exactly the allowlisted tools (checked fail-closed).

    ``vault`` is the service the tools read from; without one (tests of the surface only)
    a tool call fails with ``INTERNAL``.
    """

    def get_vault() -> VaultService:
        if vault is None:
            raise errors.tool_error(errors.INTERNAL, "no vault is configured")
        return vault

    write_enabled = vault is not None and vault.config.write_tools_enabled
    enabled = allowlist.enabled_tools(write_enabled)
    prefixes = vault.config.write_allowed_prefixes if vault is not None else ("",)
    rules = vault.config.vault_rules if vault is not None else ""
    fastmcp = PolicyFastMCP(
        SERVER_NAME, instructions=build_instructions(enabled, prefixes, rules), host=host, port=port
    )
    fastmcp._mcp_server.icons = data_uri_icons()
    if vault is not None:
        fastmcp.usage = vault.stats
    register_tools(fastmcp, get_vault, enable_write=write_enabled)
    allowlist.check_registered({tool.name for tool in fastmcp._tool_manager.list_tools()}, enabled)
    # Every policy names only tools that exist: a typo in a policy aborts startup.
    if not all(
        (policy.tools or frozenset()) <= allowlist.ALL_TOOLS
        for policy in (allowlist.HERMES_POLICY, allowlist.NOD_POLICY)
    ):
        raise RuntimeError("a client policy names tools outside the allowlist")
    return fastmcp


def main() -> None:
    check_forbidden_env()
    configure_logging()
    try:
        http_config = HttpConfig.from_env()
        vault_config = VaultConfig.from_env()
    except ValueError as exc:
        raise SystemExit(f"Invalid configuration: {exc}") from None
    vault = VaultService(vault_config, clock=time.time)
    run(build_server(vault=vault), config=http_config, lifespan=vault.lifespan)


if __name__ == "__main__":
    main()
