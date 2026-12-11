"""What the write tools do to the bytes of a note (pure functions; no git, no I/O).

Each ``*_op`` builds the ``WriteOp`` that ``GitSync.write_transaction`` runs on the current
bytes of the note, again on a new base after a lost race. The ``if_hash`` check lives in the
operation, so it is repeated against the new base. Errors are tool errors
with a code and a short text, never note content.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from collections.abc import Callable

from . import errors
from .config import MAX_WRITE_BYTES
from .markdown import fence_state

WriteOp = Callable[[bytes | None], bytes]

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
_WANTED_RE = re.compile(r"^(#{1,6})[ \t]+(.+)$")


#: Markers of executable content, searched in normalized text (see ``_normalize``). ``<%`` opens
#: a Templater command. ``$=`` counts only as the start of inline code (after a backtick or the
#: ``>`` of a ``<code>`` tag), so maths such as ``$a$ = $b$`` is not refused.
_ACTIVE_MARKERS = ("dataviewjs", "$=", "<script", "javascript:", "<%")
_INLINE_DATAVIEW_RE = re.compile(r"(?<=[`>])\$=")


def _normalize(data: bytes) -> str:
    """Text as a hostile writer cannot disguise it: entities decoded until stable, NFKC,
    every whitespace and invisible character removed, casefolded."""
    text = data.decode("utf-8", errors="replace")
    for _ in range(10):
        decoded = html.unescape(text)
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text)
    text = "".join(
        ch for ch in text if not ch.isspace() and unicodedata.category(ch) not in ("Cf", "Cc")
    )
    return text.casefold()


def active_marker_counts(data: bytes | None) -> dict[str, int]:
    """How often each marker kind occurs (``dataviewjs``, ``$=``, ``<script``, ``javascript:``, ``<%``)."""
    text = _normalize(data or b"")
    counts = {marker: text.count(marker) for marker in _ACTIVE_MARKERS}
    counts["$="] = len(_INLINE_DATAVIEW_RE.findall(text))
    return counts


def check_no_new_active_content(old: bytes | None, new: bytes) -> None:
    """A write must not add executable content to a note (ADR 0004, threat T9).

    A conservative rule instead of syntax rules (a pattern filter is never complete): every
    marker kind is counted separately in the old and the new bytes, and the write is refused
    when any kind occurs more often. A kind cannot be swapped for another, and a note that has
    such text stays editable as long as it does not get more of it.
    """
    before, after = active_marker_counts(old), active_marker_counts(new)
    for marker in _ACTIVE_MARKERS:
        if after[marker] > before[marker]:
            # the marker is a constant of the server, never note content
            raise errors.tool_error(
                errors.FORBIDDEN_CONTENT,
                f'the text adds "{marker}", which Obsidian may run as code (Dataview JS, script '
                "tags, Templater); spaces and invisible characters are ignored when matching. "
                "Rephrase or remove it",
            )


def content_sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_hash(value: str | None) -> str | None:
    if value is None:
        return None
    clean = value.strip().lower()
    if not _HASH_RE.match(clean):
        raise errors.tool_error(errors.INVALID_ARGUMENT, "if_hash must be a sha256 in hex")
    return clean


def check_text(text: str, what: str) -> bytes:
    """UTF-8 bytes of a text argument: no NUL, not above the size limit."""
    if "\x00" in text:
        raise errors.tool_error(errors.INVALID_ARGUMENT, f"{what} must not contain NUL")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise errors.tool_error(errors.INVALID_ARGUMENT, f"{what} is not valid text") from None
    if len(data) > MAX_WRITE_BYTES:
        raise errors.tool_error(errors.TOO_LARGE, f"{what} is larger than 256 KB")
    return data


def _decode(old: bytes) -> str:
    try:
        return old.decode("utf-8")
    except UnicodeDecodeError:
        raise errors.tool_error(errors.FORBIDDEN_PATH, "the note is not UTF-8 text") from None


def _check_hash(old: bytes | None, if_hash: str | None) -> bytes | None:
    """``old`` if it matches ``if_hash`` (or no hash was given)."""
    if if_hash is None:
        return old
    if old is None:
        raise errors.tool_error(errors.NOT_FOUND, "no such note")
    if content_sha(old) != if_hash:
        raise errors.tool_error(
            errors.HASH_MISMATCH, "the note changed since you read it; read it again"
        )
    return old


def _headings(lines: list[str]) -> list[tuple[int, int, str]]:
    """(line index, level, title) of every heading outside code fences and frontmatter."""
    start = 0
    if lines and lines[0].rstrip("\r\n") == "---":
        for i in range(1, len(lines)):
            if lines[i].rstrip("\r\n") in ("---", "..."):
                start = i + 1
                break
    inside = fence_state(lines)
    found: list[tuple[int, int, str]] = []
    for i in range(start, len(lines)):
        if inside[i]:
            continue
        match = _HEADING_RE.match(lines[i].rstrip("\r\n"))
        if match:
            found.append((i, len(match.group(1)), unicodedata.normalize("NFC", match.group(2))))
    return found


def _insert_in_section(text: str, heading: str, addition: str) -> str:
    wanted = unicodedata.normalize("NFC", heading.strip())
    level: int | None = None
    pinned = _WANTED_RE.match(wanted)
    if pinned:
        level, wanted = len(pinned.group(1)), pinned.group(2).strip()
    lines = text.splitlines(keepends=True)
    headings = _headings(lines)
    matches = [h for h in headings if h[2] == wanted and (level is None or h[1] == level)]
    if not matches:
        raise errors.tool_error(errors.NOT_FOUND, "no such heading in the note")
    if len(matches) > 1:
        raise errors.tool_error(
            errors.NOT_UNIQUE, "several headings have this title; use '## Title' to pin the level"
        )
    index, depth, _title = matches[0]
    end = next((i for i, lvl, _t in headings if i > index and lvl <= depth), len(lines))
    while end > index + 1 and not lines[end - 1].strip():
        end -= 1  # the blank lines before the next heading stay after the new text
    before = lines[:end]
    if before and not before[-1].endswith("\n"):
        before[-1] += "\n"
    return "".join([*before, addition, *lines[end:]])


def append_op(text: str, heading: str | None, if_hash: str | None) -> WriteOp:
    addition = text if not text or text.endswith("\n") else text + "\n"

    def op(old: bytes | None) -> bytes:
        current = _check_hash(old, if_hash)
        if current is None:
            if heading is not None:
                raise errors.tool_error(errors.NOT_FOUND, "no such heading: the note is new")
            if not addition:
                raise errors.tool_error(errors.INVALID_ARGUMENT, "text is empty")
            return addition.encode("utf-8")
        body = _decode(current)
        if heading is not None:
            return _insert_in_section(body, heading, addition).encode("utf-8")
        if body and not body.endswith("\n"):
            body += "\n"
        return (body + addition).encode("utf-8")

    return op


def edit_op(old_str: str, new_str: str, if_hash: str) -> WriteOp:
    def op(old: bytes | None) -> bytes:
        current = _check_hash(old, if_hash)
        if current is None:  # pragma: no cover - _check_hash raised NOT_FOUND
            raise errors.tool_error(errors.NOT_FOUND, "no such note")
        body = _decode(current)
        hits = body.count(old_str)
        if hits == 0:
            raise errors.tool_error(errors.NOT_FOUND, "old_str does not occur in the note")
        if hits > 1:
            raise errors.tool_error(
                errors.NOT_UNIQUE, "old_str occurs more than once; add context to make it unique"
            )
        return body.replace(old_str, new_str, 1).encode("utf-8")

    return op


def write_op(content: str, if_hash: str | None) -> WriteOp:
    data = content.encode("utf-8")

    def op(old: bytes | None) -> bytes:
        if if_hash is None:
            if old is not None:
                raise errors.tool_error(
                    errors.HASH_MISMATCH,
                    "the note exists; pass if_hash of the version you read to replace it",
                )
            return data
        _check_hash(old, if_hash)
        return data

    return op
