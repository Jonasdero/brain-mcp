"""Write tools (ADR 0004): ``append_note``, ``edit_note``, ``write_note``.

Registered only with ``WRITE_TOOLS_ENABLED=1``. Each call is one commit on the remote with
exactly one changed path (``GitSync.write_transaction``). The paths are checked here against
the writable folders and the agent-file denylist before anything touches git. Error texts and
the answer never contain note content, and the logs only the tool name and the outcome.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

from .. import errors
from ..allowlist import CURRENT_POLICY, WRITE_TOOLS
from ..edits import (
    WriteOp,
    append_op,
    check_text,
    edit_op,
    normalize_hash,
    write_op,
)
from ..paths import PathError, check_write_path
from ..vault import VaultService

logger = logging.getLogger("brain_mcp.write")

_APPEND = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
)
_DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False
)


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def register(fastmcp: FastMCP[Any], get_vault: Callable[[], VaultService]) -> None:
    def tool(name: str, annotations: ToolAnnotations) -> Callable[[Callable[..., Any]], Any]:
        if name not in WRITE_TOOLS:
            raise RuntimeError("tool outside the allowlist")
        return fastmcp.tool(name=name, annotations=annotations, structured_output=False)

    async def run(
        name: str, raw_path: str, build: Callable[[], WriteOp], size: int, *, append_only_ok: bool
    ) -> str:
        vault = get_vault()
        cfg = vault.config
        policy = CURRENT_POLICY.get()
        if not policy.permits(name):  # defence in depth: the MCP layer filters the call first
            raise ToolError(f"Unknown tool: {name}")
        # The folders come from the client policy (none today: Hermes equals claude.ai), else the config.
        prefixes = (
            cfg.write_allowed_prefixes if policy.write_prefixes is None else policy.write_prefixes
        )
        try:
            path = check_write_path(
                raw_path,
                cfg.exclude_globs,
                prefixes,
                append_only_ok=append_only_ok,
                append_only_notes=cfg.append_only_notes,
            )
        except PathError as exc:
            logger.info("write refused: client=%s tool=%s code=%s", policy.name, name, exc.code)
            raise exc.to_tool_error() from None
        try:
            payload = await vault.write(name, path, build(), size, client=policy.name)
        except Exception as exc:
            head = str(exc).split(":", 1)[0]
            logger.info(
                "write failed: client=%s tool=%s code=%s",
                policy.name,
                name,
                head if head in errors.CODES else type(exc).__name__,
            )
            raise
        logger.info(
            "write done: client=%s tool=%s created=%s", policy.name, name, payload["created"]
        )
        return _json(payload)

    @tool("append_note", _APPEND)
    async def append_note(
        path: str, text: str, heading: str | None = None, if_hash: str | None = None
    ) -> str:
        """Add text at the end of a note (or of one section), creating the note if it is new.

        `heading` (for example "Plan" or "## Plan") adds the text at the end of that section;
        a missing heading is NOT_FOUND. `if_hash` (from read_note) makes the call fail with
        HASH_MISMATCH when the note changed. The text goes on its own lines. Use this for
        journal entries and for append-only notes.
        """
        size = len(check_text(text, "text"))
        wanted = normalize_hash(if_hash)
        return await run(
            "append_note",
            path,
            lambda: append_op(text, heading, wanted),
            size,
            append_only_ok=True,
        )

    @tool("edit_note", _DESTRUCTIVE)
    async def edit_note(path: str, old_str: str, new_str: str, if_hash: str) -> str:
        """Replace one exact piece of text in an existing note (it must occur exactly once).

        `if_hash` is the content_sha that read_note returned for the version you edit; a changed
        note gives HASH_MISMATCH. No match is NOT_FOUND, several are NOT_UNIQUE.
        """
        if not old_str:
            raise errors.tool_error(errors.INVALID_ARGUMENT, "old_str is empty")
        check_text(old_str, "old_str")
        size = len(check_text(new_str, "new_str"))
        wanted = normalize_hash(if_hash)
        if wanted is None:  # pragma: no cover - if_hash is a required argument
            raise errors.tool_error(errors.INVALID_ARGUMENT, "if_hash is required")
        return await run(
            "edit_note",
            path,
            lambda: edit_op(old_str, new_str, wanted),
            size,
            append_only_ok=False,
        )

    @tool("write_note", _DESTRUCTIVE)
    async def write_note(path: str, content: str, if_hash: str | None = None) -> str:
        """Create a note, or replace a whole note when `if_hash` is the hash you read.

        Without `if_hash` an existing note is never replaced (HASH_MISMATCH). Prefer
        append_note or edit_note for changes.
        """
        size = len(check_text(content, "content"))
        wanted = normalize_hash(if_hash)
        return await run(
            "write_note",
            path,
            lambda: write_op(content, wanted),
            size,
            append_only_ok=False,
        )
