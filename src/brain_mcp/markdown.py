"""Parse one Obsidian note: frontmatter, title, tags, wikilinks, chunks.

Everything here is a pure function of the note text. Parsing never raises on odd input: broken
frontmatter makes the note plain text (``fm_error``), never an error.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

import yaml

MAX_FRONTMATTER_BYTES = 64 * 1024
CHUNK_MAX_CHARS = 2400
CHUNK_MIN_CHARS = 200
OVERLAP_MAX_CHARS = 200
MAX_TAG_CHARS = 100

_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_HEADING_OPEN_RE = re.compile(r" {0,3}(#{1,6})[ \t]+")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
# Bounded scheme: an unbounded `\w+://` is quadratic on a long line of word characters (a clipping
# with one huge line must not stall the server).
_URL_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://\S+")
MAX_HEADING_CHARS = 500
_TAG_RE = re.compile(r"(?<!\]\()(?<![\w/#&])#(\w[\w/\-]*)")
_NUMERIC_TAG_RE = re.compile(r"[\d/\-]+")
_WIKILINK_RE = re.compile(r"!?\[\[([^\[\]|#\n]+)(?:#[^\[\]|\n]*)?(?:\|[^\[\]\n]*)?\]\]")


@dataclass(frozen=True)
class Chunk:
    ord: int
    heading: str  # breadcrumb "H1 > H2 > H3" of the first section in the chunk
    text: str


@dataclass(frozen=True)
class ParsedNote:
    title: str
    tags: tuple[str, ...]
    links: tuple[str, ...]
    aliases: tuple[str, ...]
    frontmatter: dict[str, Any] | None
    fm_error: bool
    body: str
    chunks: tuple[Chunk, ...] = field(default_factory=tuple)

    def frontmatter_json(self) -> str | None:
        if self.frontmatter is None:
            return None
        return json.dumps(self.frontmatter, ensure_ascii=False, default=str, sort_keys=True)


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


MAX_FM_NODES = 5000
MAX_FM_DEPTH = 20


class _UnsafeFrontmatter(Exception):
    """The YAML tree is cyclic, too deep or too large to store."""


def _json_safe(value: Any, budget: list[int], path: frozenset[int] = frozenset()) -> Any:
    """Copy of a loaded YAML value that json can always serialize, with bounded work.

    Aliases make YAML values shared references, so a small document can expand to gigabytes
    when serialized: every visited node costs one unit of ``budget``, expanded aliases
    included, and the walk stops with ``_UnsafeFrontmatter`` when it runs out.
    """
    budget[0] -= 1
    if budget[0] < 0 or len(path) > MAX_FM_DEPTH:
        raise _UnsafeFrontmatter
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else str(value)
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        if id(value) in path:
            raise _UnsafeFrontmatter
        inner = path | {id(value)}
        if isinstance(value, dict):
            return {str(k): _json_safe(v, budget, inner) for k, v in value.items()}
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
        return [_json_safe(v, budget, inner) for v in items]
    return str(value)  # dates, bytes and other YAML scalars


def split_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, bool]:
    """(frontmatter, body, fm_error). No frontmatter: (None, text, False)."""
    text = text.removeprefix("\ufeff")  # a byte-order mark before the opening line
    if not (text.startswith("---\n") or text.startswith("---\r\n")):
        return None, text, False
    lines = text.split("\n")
    end = None
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r") in ("---", "..."):
            end = i
            break
    if end is None:
        return None, text, True
    raw = "\n".join(lines[1:end])
    if len(raw.encode("utf-8")) > MAX_FRONTMATTER_BYTES:
        return None, text, True
    try:
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, RecursionError, ValueError):
        return None, text, True
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return None, text, True
    try:
        clean = _json_safe(data, [MAX_FM_NODES])
    except _UnsafeFrontmatter:
        return None, text, True
    return clean, "\n".join(lines[end + 1 :]), False


def _fence_state(lines: list[str]) -> list[bool]:
    """For each line: True if it is inside a code fence or is a fence line itself.

    A fence closes only on a line of the same character, at least as long as the opener, with
    nothing after it (CommonMark), so a short fence nested in a long one stays inside it.
    """
    inside: list[bool] = []
    opener: str | None = None  # the opening run, e.g. "````"
    for line in lines:
        match = _FENCE_RE.match(line)
        if opener is None:
            if match:
                opener = match.group(1)
            inside.append(match is not None)
        else:
            inside.append(True)
            if (
                match
                and match.group(1)[0] == opener[0]
                and len(match.group(1)) >= len(opener)
                and not line.strip().strip(opener[0])
            ):
                opener = None
    return inside


fence_state = _fence_state  # public name for the write tools (heading search)


def _prose_lines(body: str) -> list[str]:
    """Lines outside code fences, inline code removed."""
    lines = body.split("\n")
    inside = _fence_state(lines)
    return [
        _INLINE_CODE_RE.sub(" ", line)
        for line, fenced in zip(lines, inside, strict=True)
        if not fenced
    ]


def _split_tag_text(value: Any) -> list[str]:
    if isinstance(value, str):
        return [t for t in re.split(r"[,\s]+", value) if t]
    if isinstance(value, (list, tuple)):
        return [str(t) for t in value if t is not None]
    return []


def normalize_tag(tag: str) -> str:
    return _nfc(tag.strip().lstrip("#")).lower()[:MAX_TAG_CHARS]


def extract_tags(frontmatter: dict[str, Any] | None, body: str) -> tuple[str, ...]:
    tags: set[str] = set()
    if frontmatter:
        for key in ("tags", "tag"):
            for raw in _split_tag_text(frontmatter.get(key)):
                tag = normalize_tag(raw)
                if tag:
                    tags.add(tag)
    for line in _prose_lines(body):
        line = _URL_RE.sub(" ", line)
        for match in _TAG_RE.finditer(line):
            tag = normalize_tag(match.group(1))
            if tag and not _NUMERIC_TAG_RE.fullmatch(tag):  # "#123" is not a tag
                tags.add(tag)
    return tuple(sorted(tags))


def normalize_link_target(target: str) -> str:
    t = _nfc(target.strip()).rstrip("\\").rstrip()  # [[a\|b]] inside tables escapes the pipe
    if t.lower().endswith(".md"):
        t = t[:-3]
    return t.lower()


def extract_links(body: str) -> tuple[str, ...]:
    links: set[str] = set()
    for line in _prose_lines(body):
        for match in _WIKILINK_RE.finditer(line):
            target = normalize_link_target(match.group(1))
            if target:
                links.add(target)
    return tuple(sorted(links))


def link_keys_for_path(path: str) -> tuple[str, str]:
    """The two link targets that point at ``path``: its name and its path (no ``.md``)."""
    stem = normalize_link_target(path)
    return stem.rsplit("/", 1)[-1], stem


def parse_heading(line: str) -> tuple[int, str] | None:
    """(level, title) of an ATX heading line (up to 3 spaces indent), in linear time.

    A closing ``#`` sequence counts only after a space or tab, or as the whole title (CommonMark).
    """
    match = _HEADING_OPEN_RE.match(line)
    if not match:
        return None
    title = line[match.end() :].rstrip(" \t")
    without = title.rstrip("#")
    if not without or without[-1] in " \t":
        title = without.rstrip(" \t")
    return len(match.group(1)), title


def _index_heading(line: str) -> tuple[int, str] | None:
    """A heading of level 1 to 3 at the line start with a title: the ones the index uses."""
    found = None if line.startswith(" ") or len(line) > MAX_HEADING_CHARS else parse_heading(line)
    if not found or found[0] > 3 or not found[1].strip():
        return None
    return found[0], found[1].strip()


def _title(frontmatter: dict[str, Any] | None, body: str, path: str) -> str:
    if frontmatter:
        raw = frontmatter.get("title")
        if isinstance(raw, (str, int, float)) and str(raw).strip():
            return str(raw).strip()
    lines = body.split("\n")
    inside = _fence_state(lines)
    for line, fenced in zip(lines, inside, strict=True):
        found = None if fenced else _index_heading(line)
        if found and found[0] == 1:
            return found[1]
    name = path.rsplit("/", 1)[-1]
    return name[:-3] if name.endswith(".md") else name


@dataclass
class _Section:
    breadcrumb: str
    lines: list[str]

    @property
    def text(self) -> str:
        return "\n".join(self.lines).strip("\n")


def _sections(body: str) -> list[_Section]:
    lines = body.split("\n")
    inside = _fence_state(lines)
    stack: list[tuple[int, str]] = []
    sections = [_Section("", [])]
    for line, fenced in zip(lines, inside, strict=True):
        found = None if fenced else _index_heading(line)
        if found:
            level, title = found
            stack = [(lv, t) for lv, t in stack if lv < level]
            stack.append((level, title))
            sections.append(_Section(" > ".join(t for _, t in stack), [line]))
        else:
            sections[-1].lines.append(line)
    return [s for s in sections if s.text.strip()]


def _blocks(text: str) -> list[str]:
    """Paragraph blocks (split at blank lines outside fences); a fence is one block."""
    lines = text.split("\n")
    inside = _fence_state(lines)
    blocks: list[str] = []
    current: list[str] = []
    for line, fenced in zip(lines, inside, strict=True):
        if not fenced and not line.strip():
            if current:
                blocks.append("\n".join(current))
                current = []
        else:
            current.append(line)
    if current:
        blocks.append("\n".join(current))
    return blocks


def _hard_split(block: str, limit: int) -> list[str]:
    """Split an oversized block by lines; a single oversized line is cut by characters."""
    parts: list[str] = []
    current = ""
    for line in block.split("\n"):
        while len(line) > limit:
            if current:
                parts.append(current)
                current = ""
            parts.append(line[:limit])
            line = line[limit:]
        if current and len(current) + 1 + len(line) > limit:
            parts.append(current)
            current = line
        else:
            current = f"{current}\n{line}" if current else line
    if current:
        parts.append(current)
    return parts


def _split_section(text: str) -> list[str]:
    """Pieces of one oversized section: paragraphs packed up to CHUNK_MAX_CHARS."""
    pieces: list[str] = []
    current = ""
    last_paragraph = ""
    for block in _blocks(text):
        is_fence = bool(_FENCE_RE.match(block.split("\n", 1)[0]))
        if len(block) > CHUNK_MAX_CHARS and (not is_fence or len(block) > 3 * CHUNK_MAX_CHARS):
            parts = _hard_split(block, CHUNK_MAX_CHARS)
        else:
            parts = [block]
        for part in parts:
            if current and len(current) + 2 + len(part) > CHUNK_MAX_CHARS:
                pieces.append(current)
                overlap = last_paragraph if len(last_paragraph) <= OVERLAP_MAX_CHARS else ""
                current = f"{overlap}\n\n{part}" if overlap else part
            else:
                current = f"{current}\n\n{part}" if current else part
            last_paragraph = part
    if current:
        pieces.append(current)
    return pieces


def chunk_body(body: str, title: str) -> tuple[Chunk, ...]:
    """Chunks of a note body; a note always has at least one chunk."""
    raw: list[tuple[str, str, bool]] = []  # (breadcrumb, text, was_split)
    for section in _sections(body):
        text = section.text
        if len(text) > CHUNK_MAX_CHARS:
            raw.extend((section.breadcrumb, piece, True) for piece in _split_section(text))
        else:
            raw.append((section.breadcrumb, text, False))
    merged: list[tuple[str, str]] = []
    i = 0
    while i < len(raw):
        breadcrumb, text, was_split = raw[i]
        i += 1
        while (
            not was_split
            and len(text) < CHUNK_MIN_CHARS
            and i < len(raw)
            and len(text) + 2 + len(raw[i][1]) <= CHUNK_MAX_CHARS
        ):
            text = f"{text}\n\n{raw[i][1]}"
            i += 1
        merged.append((breadcrumb, text))
    if not merged:
        merged = [("", title)]
    return tuple(Chunk(n, heading, text) for n, (heading, text) in enumerate(merged))


def parse_note(text: str, path: str, *, plain: bool = False) -> ParsedNote:
    """Parse a note; ``plain`` ignores the frontmatter (a last resort for a note that failed)."""
    frontmatter, body, fm_error = (None, text, True) if plain else split_frontmatter(text)
    title = _title(frontmatter, body, path)
    aliases: list[str] = []
    if frontmatter:
        aliases = [
            a.strip() for a in _split_alias(frontmatter.get("aliases", frontmatter.get("alias")))
        ]
    return ParsedNote(
        title=title,
        tags=extract_tags(frontmatter, body),
        links=extract_links(body),
        aliases=tuple(a for a in aliases if a),
        frontmatter=frontmatter,
        fm_error=fm_error,
        body=body,
        chunks=chunk_body(body, title),
    )


def _split_alias(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    return []


def embed_text(title: str, heading: str, tags: tuple[str, ...], chunk_text: str) -> str:
    """The text that gets embedded: no path, so a move or rename re-embeds nothing (K15)."""
    return f"{title} | {heading} | tags: {' '.join(tags)}\n\n{chunk_text}"


def embed_hash(model: str, dim: int, text: str) -> str:
    return hashlib.sha256(f"{model}\0{dim}\0{text}".encode()).hexdigest()
