"""Vault paths: one normalization and one set of checks for every tool.

A path that a tool receives becomes NFC, POSIX-relative text or is rejected with
``INVALID_PATH`` (malformed, traversal) or ``FORBIDDEN_PATH`` (well-formed but not readable:
dot folders, excluded folders, non-markdown). ``is_note_path`` is the same rule as a boolean
for paths that come from the git tree, so the index and ``read_note`` can never disagree.

Error texts never repeat the path the caller sent.
"""

from __future__ import annotations

import fnmatch
import unicodedata
from collections.abc import Sequence

from . import errors

#: Instruction and config files of coding agents (ADR 0004, threat T2). A path is refused when
#: ANY segment, file or folder, matches one of these globs (casefolded, NFC).
AGENT_GLOBS = (
    "agents*.md",
    "claude*.md",
    "gemini*.md",
    "memory.md",
    "skill.md",
    "agent.md",
    "qwen.md",
    "warp.md",
    "crush.md",
    "copilot-instructions.md",
    "*.instructions.md",
    "*.prompt.md",
    "*.agent.md",
    "*.chatmode.md",
    ".cursorrules*",
)

MAX_PATH_CHARS = 512
_INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
MAX_SEGMENT_BYTES = 255


class PathError(Exception):
    """A path was rejected; ``code`` is an ``errors`` code."""

    def __init__(self, code: str, text: str) -> None:
        super().__init__(f"{code}: {text}")
        self.code = code
        self.text = text

    def to_tool_error(self) -> Exception:
        return errors.tool_error(self.code, self.text)


def nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _excluded(path: str, globs: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, glob) for glob in globs)


def check_vault_path(raw: str, exclude_globs: Sequence[str]) -> str:
    """Validated NFC path of a markdown note, or ``PathError``."""
    path = nfc(raw)
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise PathError(errors.INVALID_PATH, "path is not valid text") from None
    if not path:
        raise PathError(errors.INVALID_PATH, "path is empty")
    if "\\" in path:
        raise PathError(errors.INVALID_PATH, "backslash is not allowed in a path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise PathError(errors.INVALID_PATH, "control characters are not allowed in a path")
    if len(path) > MAX_PATH_CHARS:
        raise PathError(errors.INVALID_PATH, "path is too long")
    if path.startswith("/"):
        raise PathError(errors.INVALID_PATH, "path must be relative")
    segments = path.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise PathError(errors.INVALID_PATH, "path has an empty, '.' or '..' segment")
        if len(segment.encode("utf-8")) > MAX_SEGMENT_BYTES:
            raise PathError(errors.INVALID_PATH, "a path segment is too long")
    if any(segment.startswith(".") for segment in segments):
        raise PathError(errors.FORBIDDEN_PATH, "hidden files and folders are not available")
    if _excluded(path, exclude_globs):
        raise PathError(errors.FORBIDDEN_PATH, "this folder is not available")
    if not path.endswith(".md"):
        raise PathError(errors.FORBIDDEN_PATH, "only markdown notes are available")
    return path


def check_write_path(
    raw: str,
    exclude_globs: Sequence[str],
    prefixes: Sequence[str],
    *,
    append_only_ok: bool,
    append_only_notes: Sequence[str] = (),
) -> str:
    """Validated NFC path of a note the write tools may change, or ``PathError``.

    The read rules first, then: inside one of ``prefixes`` (an allowlist), not an agent
    instruction file, and an append-only note only when ``append_only_ok`` (``append_note``).
    ``append_only_notes`` (``APPEND_ONLY_NOTES``) are casefolded globs: an entry with a ``/``
    matches the whole path, else the file name. A path equal to an entry is exempt from the agent
    instruction check, so a memory note of an agent such as ``Journal/agent-memory.md`` can be named.
    """
    path = check_vault_path(raw, exclude_globs)
    if any(unicodedata.category(ch) in _INVISIBLE for ch in path):
        raise PathError(errors.INVALID_PATH, "invisible or format characters are not allowed")
    if not any(path.startswith(prefix) for prefix in prefixes):
        raise PathError(errors.FORBIDDEN_PATH, "this folder is not writable")
    folded = path.casefold()
    base = folded.rsplit("/", 1)[-1]
    notes = [nfc(note).casefold() for note in append_only_notes]
    memory = folded in notes
    if not memory and any(
        fnmatch.fnmatchcase(segment.casefold(), glob)
        for segment in path.split("/")
        for glob in AGENT_GLOBS
    ):
        raise PathError(errors.FORBIDDEN_PATH, "instruction files of agents are not writable")
    append_only = memory or any(
        fnmatch.fnmatchcase(folded if "/" in note else base, note) for note in notes
    )
    if append_only and not append_only_ok:
        raise PathError(errors.FORBIDDEN_PATH, "this note accepts append_note only")
    return path


def check_folder(raw: str, exclude_globs: Sequence[str]) -> str:
    """Validated NFC folder prefix (no trailing slash); the empty string is the vault root."""
    folder = nfc(raw).rstrip("/")
    if not folder:
        return ""
    # The same segment rules as for a note, with a placeholder file name appended.
    check_vault_path(f"{folder}/x.md", exclude_globs)
    return folder


def is_note_path(path: str, exclude_globs: Sequence[str]) -> bool:
    """True for a path from the git tree that the server may index and read."""
    try:
        check_vault_path(path, exclude_globs)
    except PathError:
        return False
    return True
