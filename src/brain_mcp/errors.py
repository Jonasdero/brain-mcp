"""Error codes of the tools.

A tool error message is ``CODE: short text``. It never contains note content,
git stderr, paths the caller did not send, or secrets.
"""

from __future__ import annotations

from mcp.server.fastmcp.exceptions import ToolError

NOT_FOUND = "NOT_FOUND"
INVALID_PATH = "INVALID_PATH"
FORBIDDEN_PATH = "FORBIDDEN_PATH"
HASH_MISMATCH = "HASH_MISMATCH"
NOT_UNIQUE = "NOT_UNIQUE"
NO_CHANGE = "NO_CHANGE"
CONFLICT = "CONFLICT"
TOO_LARGE = "TOO_LARGE"
RATE_LIMITED = "RATE_LIMITED"
INDEX_NOT_READY = "INDEX_NOT_READY"
EMBEDDER_DOWN = "EMBEDDER_DOWN"
GIT_UNAVAILABLE = "GIT_UNAVAILABLE"
INTERNAL = "INTERNAL"
INVALID_ARGUMENT = "INVALID_ARGUMENT"
FORBIDDEN_CONTENT = "FORBIDDEN_CONTENT"

CODES = frozenset(
    {
        NOT_FOUND,
        INVALID_PATH,
        FORBIDDEN_PATH,
        HASH_MISMATCH,
        NOT_UNIQUE,
        NO_CHANGE,
        CONFLICT,
        TOO_LARGE,
        RATE_LIMITED,
        INDEX_NOT_READY,
        EMBEDDER_DOWN,
        GIT_UNAVAILABLE,
        INTERNAL,
        INVALID_ARGUMENT,
        FORBIDDEN_CONTENT,
    }
)


def tool_error(code: str, text: str) -> ToolError:
    """The exception a tool raises: FastMCP turns it into an ``isError`` result."""
    if code not in CODES:
        raise ValueError(f"unknown error code: {code}")
    return ToolError(f"{code}: {text}")
