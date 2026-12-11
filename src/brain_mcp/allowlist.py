"""Tool allowlist of the public server (ADR 0003).

``READ_TOOLS`` only read local state. ``LOCAL_WRITE_TOOLS`` change local, derived
state only (the search index), never the vault. ``WRITE_TOOLS`` commit to the vault
repository; they are registered only when ``WRITE_TOOLS_ENABLED=1`` (release R2,
after ADR 0004 and the security review).

``tools/list`` must equal the union of the enabled classes; a tool outside it, or a
missing one, aborts startup (fail closed). There is no denylist.
"""

from __future__ import annotations

import logging
from contextvars import ContextVar
from dataclasses import dataclass

logger = logging.getLogger("brain_mcp.allowlist")

READ_TOOLS: frozenset[str] = frozenset(
    {
        "search",
        "read_note",
        "list_notes",
        "backlinks",
        "recent_changes",
        "get_status",
        "get_usage_stats",
    }
)

LOCAL_WRITE_TOOLS: frozenset[str] = frozenset({"reindex"})

WRITE_TOOLS: frozenset[str] = frozenset({"append_note", "edit_note", "write_note"})

ALL_TOOLS: frozenset[str] = READ_TOOLS | LOCAL_WRITE_TOOLS | WRITE_TOOLS


def enabled_tools(write_enabled: bool) -> frozenset[str]:
    """The tools a server registers: the write class only with ``WRITE_TOOLS_ENABLED=1``."""
    return ALL_TOOLS if write_enabled else READ_TOOLS | LOCAL_WRITE_TOOLS


def check_registered(registered: set[str], allowed: frozenset[str] = ALL_TOOLS) -> None:
    """Fail closed unless exactly the allowlisted tools are registered."""
    extra = sorted(registered - allowed)
    missing = sorted(allowed - registered)
    if extra:
        raise RuntimeError(f"tools outside the allowlist are registered: {', '.join(extra)}")
    if missing:
        raise RuntimeError(f"allowlisted tools are not registered: {', '.join(missing)}")
    logger.info(
        "Tool allowlist: %d read-only + %d local-write + %d write",
        len(allowed & READ_TOOLS),
        len(allowed & LOCAL_WRITE_TOOLS),
        len(allowed & WRITE_TOOLS),
    )


@dataclass(frozen=True)
class ClientPolicy:
    """What one OAuth client may do (ADR 0007).

    ``tools`` is an allowlist of tool names (``None``: every enabled tool, the claude.ai client).
    ``write_prefixes`` replaces the configured writable folders for this client (``None``: the
    configured ``WRITE_ALLOWED_PREFIXES``). The policy is selected by the ``client_id`` stored with
    the access token, never by anything the caller sends in a request.
    """

    name: str
    tools: frozenset[str] | None
    write_prefixes: tuple[str, ...] | None

    def permits(self, tool: str) -> bool:
        return self.tools is None or tool in self.tools


#: The claude.ai client (and Claude Code): unchanged, every enabled tool, configured write folders.
CLAUDE_POLICY = ClientPolicy("claude", None, None)
#: Hermes: the same rights as the claude.ai client (ADR 0007, amendment): every enabled
#: tool, in the configured ``WRITE_ALLOWED_PREFIXES``. Only the policy selection by the token's
#: ``client_id`` differs; the path protections of ``paths.py`` (agent instruction files, hidden paths)
#: apply to both.
HERMES_POLICY = ClientPolicy("hermes", None, None)
#: The public client for Nod (ADR 0009): the rights of Hermes under its own name, so usage statistics,
#: the write log and the write budget count it on its own.
NOD_POLICY = ClientPolicy("nod", HERMES_POLICY.tools, HERMES_POLICY.write_prefixes)
#: Policy of a request that no gateway authenticated: nothing is permitted (fail closed).
DENY_ALL = ClientPolicy("none", frozenset(), ())

#: The policy of the request being served. The gateway sets it from the token's client before the
#: MCP layer runs; it is copied into the task that serves the request. Unset means ``DENY_ALL``.
CURRENT_POLICY: ContextVar[ClientPolicy] = ContextVar("brain_client_policy", default=DENY_ALL)
