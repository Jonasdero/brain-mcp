"""Maintenance tool ``reindex`` (class LOCAL_WRITE).

It changes only the search index, a cache that can always be rebuilt from git, never the
vault. It is rate-limited (once per 10 minutes) because a full run parses every note again.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from ..allowlist import LOCAL_WRITE_TOOLS
from ..vault import VaultService

_LOCAL_WRITE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


def register(fastmcp: FastMCP[Any], get_vault: Callable[[], VaultService]) -> None:
    def tool(name: str) -> Callable[[Callable[..., Any]], Any]:
        if name not in LOCAL_WRITE_TOOLS:
            raise RuntimeError("tool outside the allowlist")
        return fastmcp.tool(name=name, annotations=_LOCAL_WRITE, structured_output=False)

    @tool("reindex")
    async def reindex(full: bool = False) -> str:
        """Rebuild the search index from the vault in the background (index only, not the vault).

        `full` parses every note again; the embedding cache is kept. Allowed once per 10
        minutes. Watch the progress with get_status.
        """
        payload = await get_vault().reindex(full)
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
