"""Tool registration for the public MCP server."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..vault import VaultService
from . import admin, read, write


def register_tools(
    fastmcp: FastMCP[Any], get_vault: Callable[[], VaultService], *, enable_write: bool = False
) -> None:
    """Register exactly the tools of ``allowlist.ALL_TOOLS`` that are enabled."""
    read.register(fastmcp, get_vault)
    admin.register(fastmcp, get_vault)
    if enable_write:
        write.register(fastmcp, get_vault)
