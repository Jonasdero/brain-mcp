"""Read tools. They only read: the git clone and the index.

Every answer carries ``stale`` (and, when true, ``stale_reason`` and ``error_class``): reads
sync first if due, but a failing or slow remote never blocks them, they answer from the last
state of the clone. Error texts name a code and a short reason, never note content, git
output or the path the caller sent.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .. import errors
from ..allowlist import READ_TOOLS
from ..gitcmd import GitError
from ..gitsync import TreeEntry
from ..markdown import link_keys_for_path, parse_note
from ..paths import PathError, check_folder, check_vault_path, is_note_path
from ..vault import VaultService

_READ = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)

MAX_NOTE_BYTES = 256 * 1024
DEFAULT_LIST_LIMIT = 100
MAX_LIST_LIMIT = 500
DEFAULT_RECENT_LIMIT = 20
MAX_RECENT_LIMIT = 100
MAX_RECENT_PATHS = 50
DEFAULT_SEARCH_LIMIT = 8
MAX_SEARCH_LIMIT = 20
MAX_QUERY_CHARS = 1000
MAX_TAG_CHARS = 100
DEFAULT_STATS_DAYS = 7


def _after_ts(value: str | None) -> int | None:
    """``modified_after`` as epoch seconds (ISO 8601 date or datetime; no zone means UTC)."""
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        raise errors.tool_error(
            errors.INVALID_ARGUMENT, "modified_after must be an ISO 8601 date or time"
        ) from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return int(moment.timestamp())


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


async def _flag_empty_folder(vault: VaultService, prefix: str, payload: dict[str, Any]) -> None:
    """An empty answer for a folder that holds no notes at all says so (a wrong name is not silent)
    and names the folder that differs only in case."""
    if not await asyncio.to_thread(vault.index.list_notes, prefix, 1, None):
        payload["folder_has_notes"] = False
        names = await asyncio.to_thread(vault.index.folders_ignoring_case, prefix)
        if names:
            payload["did_you_mean"] = names


def register(fastmcp: FastMCP[Any], get_vault: Callable[[], VaultService]) -> None:
    def tool(name: str) -> Callable[[Callable[..., Any]], Any]:
        if name not in READ_TOOLS:
            raise RuntimeError("tool outside the allowlist")
        return fastmcp.tool(name=name, annotations=_READ, structured_output=False)

    async def locate(vault: VaultService, head: str, raw_path: str) -> tuple[str, TreeEntry]:
        """Validated path and its tree entry at ``head``; maps failures to tool errors."""
        try:
            path = check_vault_path(raw_path, vault.config.exclude_globs)
        except PathError as exc:
            raise exc.to_tool_error() from None
        try:
            entry = (await vault.sync.tree_map(head)).get(path)
        except GitError:
            raise errors.tool_error(errors.INTERNAL, "cannot read the repository tree") from None
        if entry is None:
            raise errors.tool_error(errors.NOT_FOUND, "no such note")
        if entry.mode not in ("100644", "100755"):
            raise errors.tool_error(errors.FORBIDDEN_PATH, "not a regular note file")
        return path, entry

    @tool("search")
    async def search(
        query: str,
        limit: int = DEFAULT_SEARCH_LIMIT,
        folder: str | None = None,
        tag: str | None = None,
        modified_after: str | None = None,
    ) -> str:
        """Hybrid search (exact words and meaning, many languages) over all notes.

        `query`: words; a phrase in double quotes searches that exact phrase. `limit`: 1 to 20
        (default 8); a result is a section of a note, at most 2 per note. `folder`: a case-sensitive
        path prefix with whole segments, for example `Projects` (not `projects`); when it holds no
        notes the answer has `folder_has_notes: false`. `tag`: without `#`, nested tags included.
        `modified_after`: ISO date. `mtime` and `time` in answers are epoch seconds.
        """
        vault = get_vault()
        if not query.strip() or len(query) > MAX_QUERY_CHARS:
            raise errors.tool_error(
                errors.INVALID_ARGUMENT, f"query must have 1 to {MAX_QUERY_CHARS} characters"
            )
        ctx = await vault.begin_read()
        try:
            prefix = check_folder(folder or "", vault.config.exclude_globs)
        except PathError as exc:
            raise exc.to_tool_error() from None
        wanted_tag = unicodedata.normalize("NFC", (tag or "").strip().lstrip("#")).lower()
        if len(wanted_tag) > MAX_TAG_CHARS:
            raise errors.tool_error(errors.INVALID_ARGUMENT, "tag is too long")
        after = _after_ts(modified_after)
        payload = await vault.search(
            ctx,
            query,
            limit=_clamp(limit, 1, MAX_SEARCH_LIMIT),
            folder=prefix,
            tag=wanted_tag,
            after_ts=after,
        )
        if prefix and not payload["results"]:
            await _flag_empty_folder(vault, prefix, payload)
        return _json(payload)

    @tool("read_note")
    async def read_note(path: str, offset: int = 0, max_chars: int | None = None) -> str:
        """Read one note: text, frontmatter, title, tags and a content hash.

        `offset` and `max_chars` read a part of a long note: `content` is `max_chars` characters
        from character `offset`; `total_chars` is the full length and `next_offset` is where to
        continue (null at the end). `content_sha` is always the hash of the whole note, so
        `edit_note` and `write_note` accept it.
        """
        if offset < 0 or (max_chars is not None and max_chars < 1):
            raise errors.tool_error(
                errors.INVALID_ARGUMENT, "offset must be 0 or more and max_chars 1 or more"
            )
        vault = get_vault()
        ctx = await vault.begin_read()
        path, entry = await locate(vault, ctx.head, path)
        repo = vault.sync.repo
        try:
            if await repo.blob_size(entry.sha) > MAX_NOTE_BYTES:
                raise errors.tool_error(errors.TOO_LARGE, "the note is larger than 256 KB")
            raw = await repo.blob(entry.sha)
            mtime = await repo.path_mtime(ctx.head, entry.path)
        except GitError:
            raise errors.tool_error(errors.INTERNAL, "the note content is not available") from None
        text = raw.decode("utf-8", errors="replace")
        note = parse_note(text, path)
        end = len(text) if max_chars is None else min(len(text), offset + max_chars)
        payload: dict[str, Any] = {
            "path": path,
            "title": note.title,
            "tags": list(note.tags),
            "frontmatter": note.frontmatter,
            "fm_error": note.fm_error,
            "content": text if max_chars is None and offset == 0 else text[offset:end],
            "total_chars": len(text),
            "next_offset": end if end < len(text) else None,
            "content_sha": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
            "mtime": mtime,
        }
        return _json(vault.annotate(payload, ctx))

    @tool("list_notes")
    async def list_notes(
        folder: str | None = None, limit: int = DEFAULT_LIST_LIMIT, cursor: str | None = None
    ) -> str:
        """List notes ordered by path, optionally inside one folder; page with `cursor`.

        `folder`: a case-sensitive path prefix with whole segments, for example `Projects` (not
        `projects`); when it holds no notes the first page has `folder_has_notes: false` and, for a
        name in the wrong case, `did_you_mean` with the real folder names.
        `limit`: 1 to 500 (default 100). `mtime` is epoch seconds.
        """
        vault = get_vault()
        ctx = await vault.begin_read()
        try:
            prefix = check_folder(folder or "", vault.config.exclude_globs)
        except PathError as exc:
            raise exc.to_tool_error() from None
        limit = _clamp(limit, 1, MAX_LIST_LIMIT)
        lagging = await vault.ensure_index(ctx)
        after = unicodedata.normalize("NFC", cursor) if cursor else None
        rows = await asyncio.to_thread(vault.index.list_notes, prefix, limit + 1, after)
        page = rows[:limit]
        payload: dict[str, Any] = {
            "notes": [
                {"path": r.path, "title": r.title, "mtime": r.mtime, "size": r.size} for r in page
            ],
            "next_cursor": page[-1].path if len(rows) > limit else None,
        }
        if prefix and not page and after is None:
            await _flag_empty_folder(vault, prefix, payload)
        return _json(vault.annotate(payload, ctx, lagging))

    @tool("backlinks")
    async def backlinks(path: str) -> str:
        """Notes that link to this note with a wikilink ([[name]], [[path|alias]], [[name#h]])."""
        vault = get_vault()
        ctx = await vault.begin_read()
        path, _entry = await locate(vault, ctx.head, path)
        lagging = await vault.ensure_index(ctx)
        rows = await asyncio.to_thread(vault.index.backlinks, link_keys_for_path(path), path)
        payload: dict[str, Any] = {
            "path": path,
            "backlinks": [{"path": p, "title": t} for p, t in rows],
        }
        return _json(vault.annotate(payload, ctx, lagging))

    @tool("recent_changes")
    async def recent_changes(limit: int = DEFAULT_RECENT_LIMIT) -> str:
        """The latest commits that changed notes, with the changed note paths."""
        vault = get_vault()
        ctx = await vault.begin_read()
        limit = _clamp(limit, 1, MAX_RECENT_LIMIT)
        try:
            log = await vault.sync.repo.recent(ctx.head)
        except GitError:
            raise errors.tool_error(errors.INTERNAL, "cannot read the history") from None
        commits: list[dict[str, Any]] = []
        for commit in log:
            paths = [
                {"status": status, "path": unicodedata.normalize("NFC", path)}
                for status, path in commit.paths
                if is_note_path(path, vault.config.exclude_globs)
            ]
            if not paths:
                continue
            entry: dict[str, Any] = {
                "sha7": commit.sha[:7],
                "time": commit.time,
                "author_name": commit.author_name,
                "subject": commit.subject,
                "paths": paths[:MAX_RECENT_PATHS],
            }
            if len(paths) > MAX_RECENT_PATHS:  # a bulk commit must not flood the context
                entry["paths_total"] = len(paths)
            commits.append(entry)
            if len(commits) == limit:
                break
        return _json(vault.annotate({"commits": commits}, ctx))

    @tool("get_status")
    async def get_status() -> str:
        """State of the server: repository, index, sync health and whether writes are enabled."""
        return _json(await get_vault().status())

    @tool("get_usage_stats")
    async def get_usage_stats(days: int = DEFAULT_STATS_DAYS, top_paths: int = 10) -> str:
        """Tool calls per day, tool and client (errors by code, latency, zero hits) and top note paths."""
        try:
            report = await asyncio.to_thread(get_vault().stats.report, days, top_paths)
        except Exception:
            raise errors.tool_error(errors.INTERNAL, "usage statistics are not available") from None
        return _json(report)
