"""The vault service: sync, index and scheduler behind one object that the tools use.

``VaultService.lifespan`` is the application lifespan: it opens the index, bootstraps the
clone before the server reports ready, starts the scheduler and stops everything on shutdown.
A clone that cannot be made (remote unreachable) is not fatal: reads report ``GIT_UNAVAILABLE``
and the scheduler keeps trying. A clone that belongs to a different remote is fatal.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError

from . import errors
from .config import (
    WRITE_MAX_BYTES_PER_WINDOW,
    WRITE_MAX_COUNT,
    WRITE_WINDOW_S,
    VaultConfig,
)
from .embedder import Embedder, EmbedderError, to_blob
from .gitcmd import GitError
from .gitsync import Freshness, GitSync, RepoMismatch, WriteOp
from .index import Hit, Index
from .indexer import Indexer
from .scheduler import run_scheduler
from .stats import UsageStats

logger = logging.getLogger("brain_mcp.vault")


@dataclass(frozen=True)
class ReadContext:
    """The commit a read answers from, and how fresh it is."""

    head: str
    fresh: Freshness


def _iso(epoch: float | None) -> str | None:
    return (
        None if epoch is None else datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")
    )


class VaultService:
    def __init__(self, config: VaultConfig, clock: Callable[[], float]) -> None:
        self.config = config
        self.sync = GitSync(config, clock)
        self.index = Index(config.index_path, snapshot_gap_s=config.snapshot_gap_s)
        self.embedder = Embedder(
            config.embed_url,
            config.embed_model,
            config.embed_dim,
            config.embed_retry_base_s,
            config.embed_query_timeout_s,
        )
        self.indexer = Indexer(config, self.sync, self.index, self.embedder)
        self.stats = UsageStats(config.stats_path, clock)
        self._scheduler: asyncio.Task[None] | None = None
        self._clock = clock
        self._last_reindex: float | None = None
        #: Rounds of the scheduler that ended in an exception (the loop itself never ends).
        self.scheduler_errors = 0
        #: (time, bytes) of the writes of the last window (rate limit of the write tools).
        # One write budget per client: a runaway client cannot use up another client's budget.
        self._write_logs: dict[str, deque[tuple[float, int]]] = {}

    # --- lifecycle ------------------------------------------------------------------------

    @contextlib.asynccontextmanager
    async def lifespan(self, app: Any = None) -> AsyncIterator[None]:
        await asyncio.to_thread(self.indexer.load)
        self.stats.open()  # never fatal: without it only the statistics are missing
        try:
            await self.sync.bootstrap()
        except RepoMismatch:
            raise SystemExit(
                "Refusing to start: REPO_DIR holds a clone of a different remote."
            ) from None
        except GitError as exc:
            logger.warning("repository not ready at startup: class=%s", exc.kind)
        if self.sync.head is not None:
            self.indexer.schedule(self.sync.head)  # build or catch up without delaying readiness
        self.indexer.kick_embed()  # also finishes vectors that were pending before a restart
        self._scheduler = asyncio.create_task(run_scheduler(self))
        try:
            yield
        finally:
            self._scheduler.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._scheduler
            await self.sync.shutdown()
            await self.indexer.shutdown()
            self.stats.close()

    async def scheduled_round(self) -> None:
        await self.sync.ensure_fresh(force=True)
        head = self.sync.head
        if head is not None and head != self.indexer.indexed_commit:
            self.indexer.schedule(head)
        self.indexer.kick_embed()  # retries pending chunks (the embedder may be back)
        await self.sync.maybe_gc()  # its own timeout; never inside a fetch

    async def reindex(self, full: bool) -> dict[str, Any]:
        """The ``reindex`` tool: sync, then bring the index to HEAD in the background.

        At most once per ``reindex_min_interval_s`` (``RATE_LIMITED`` otherwise). ``full``
        parses every note again; the embedding cache is kept.
        """
        now = self._clock()
        limit = self.config.reindex_min_interval_s
        if self._last_reindex is not None and now - self._last_reindex < limit:
            wait = int(limit - (now - self._last_reindex)) + 1
            raise errors.tool_error(
                errors.RATE_LIMITED,
                f"reindex is allowed once per {int(limit // 60)} minutes, retry in {wait} s",
            )
        if not self.sync.repo_ready:
            raise errors.tool_error(
                errors.GIT_UNAVAILABLE, "the vault repository is not available yet"
            )
        self._last_reindex = now
        fresh = await self.sync.ensure_fresh(force=True)
        head = self.sync.head
        if head is None:  # pragma: no cover - repo_ready implies a head
            raise errors.tool_error(errors.GIT_UNAVAILABLE, "the vault repository has no commit")
        self.indexer.request_reindex(head, full)
        self.indexer.kick_embed()
        return {
            "started": True,
            "full": full,
            "head": head,
            "stale": fresh.stale,
        }

    def _check_write_rate(self, size: int, client: str) -> tuple[float, int]:
        """At most WRITE_MAX_COUNT writes and WRITE_MAX_BYTES_PER_WINDOW bytes per window and client.

        Reserves the slot at once (parallel writes that wait for the git lock must not all pass the
        check, and a cancelled write is still committed, so it stays counted). ``write`` gives the slot
        back only after HASH_MISMATCH or NOT_FOUND (the normal optimistic-concurrency loop).
        """
        now = self._clock()
        log = self._write_logs.setdefault(client, deque())
        while log and now - log[0][0] >= WRITE_WINDOW_S:
            log.popleft()
        if len(log) >= WRITE_MAX_COUNT or sum(b for _t, b in log) + size > (
            WRITE_MAX_BYTES_PER_WINDOW
        ):
            raise errors.tool_error(
                errors.RATE_LIMITED,
                f"too many writes: at most {WRITE_MAX_COUNT} writes or "
                f"{WRITE_MAX_BYTES_PER_WINDOW // (1024 * 1024)} MiB per {int(WRITE_WINDOW_S // 60)}"
                " minutes; stop and tell the user",
            )
        entry = (now, size)
        log.append(entry)
        return entry

    def _release_write(self, entry: tuple[float, int], client: str) -> None:
        with contextlib.suppress(ValueError):
            self._write_logs[client].remove(entry)

    async def write(
        self, tool: str, path: str, op: WriteOp, size: int, *, client: str = "claude"
    ) -> dict[str, Any]:
        """The write tools: one commit on the remote, then index the note at once.

        The transaction raises tool errors. After it, the note is indexed synchronously (text,
        full-text, links); the vector is made in the background, so ``index_pending`` is true
        until it exists (and stays true while the embedder is down). A failing index run never
        undoes the write.
        """
        slot = self._check_write_rate(size, client)
        try:
            done = await self.sync.write_transaction(tool, path, op)
        except ToolError as exc:
            if str(exc).startswith((errors.HASH_MISMATCH, errors.NOT_FOUND)):
                self._release_write(slot, client)
            raise
        head = self.sync.head or done.commit
        lagging = True
        try:
            lagging = await self.indexer.ensure_current(head, wait_s=self.config.read_wait_s)
        except Exception as exc:
            logger.warning("index after write failed: %s", type(exc).__name__)
        self.indexer.kick_embed()
        pending = lagging or await asyncio.to_thread(self.index.note_pending, path)
        return {
            "path": path,
            "created": done.created,
            "commit": done.commit,
            "size": done.size,
            "content_sha": hashlib.sha256(done.content).hexdigest(),
            "index_pending": pending,
        }

    # --- what the tools use ------------------------------------------------------------------

    async def begin_read(self) -> ReadContext:
        """Sync if due (never raises on sync failure) and return the commit to read from."""
        fresh = await self.sync.ensure_fresh()
        head = self.sync.head
        if not self.sync.repo_ready or head is None:
            raise errors.tool_error(
                errors.GIT_UNAVAILABLE, "the vault repository is not available yet"
            )
        return ReadContext(head, fresh)

    async def ensure_index(self, ctx: ReadContext) -> bool:
        """Bring the index to ``ctx.head``; True if it lags. ``INDEX_NOT_READY`` before the first build."""
        lagging = await self.indexer.ensure_current(ctx.head, wait_s=self.config.read_wait_s)
        if self.indexer.indexed_commit is None:
            raise errors.tool_error(
                errors.INDEX_NOT_READY, "the index is being built for the first time, retry soon"
            )
        return lagging

    async def search(
        self,
        ctx: ReadContext,
        query: str,
        *,
        limit: int,
        folder: str,
        tag: str,
        after_ts: int | None,
    ) -> dict[str, Any]:
        """Hybrid search. The embedder being down degrades to full-text only, never an error."""
        lagging = await self.ensure_index(ctx)
        indexed, _embedded, _notes, chunks, pending = await asyncio.to_thread(
            self.index.status_snapshot
        )
        qvec: bytes | None = None
        degraded: str | None = None
        if chunks and pending == chunks:
            degraded = "fts_only"  # no vector exists yet: do not wait for the embedder
        else:
            try:
                qvec = to_blob(await self.embedder.embed_query(query))
            except EmbedderError:
                degraded = "fts_only"
        hits: list[Hit] = await asyncio.to_thread(
            self.index.search,
            query,
            qvec,
            limit=limit,
            folder=folder,
            tag=tag,
            after_ts=after_ts,
        )
        payload: dict[str, Any] = {
            "results": [
                {
                    "path": h.path,
                    "title": h.title,
                    "heading": h.heading,
                    "snippet": h.snippet,
                    "score": h.score,
                    "match": h.match,
                }
                for h in hits
            ],
            "indexed_commit": indexed,
            "embeddings_pending": pending,
        }
        if degraded:
            payload["degraded"] = degraded
        return self.annotate(payload, ctx, lagging)

    @staticmethod
    def annotate(
        payload: dict[str, Any], ctx: ReadContext, lagging: bool | None = None
    ) -> dict[str, Any]:
        """Add the freshness fields every read answer carries."""
        payload["stale"] = ctx.fresh.stale
        if ctx.fresh.stale:
            payload["stale_reason"] = ctx.fresh.reason
            payload["error_class"] = ctx.fresh.error_class
        if lagging is not None:
            payload["index_lagging"] = lagging
        return payload

    async def status(self) -> dict[str, Any]:
        sync, indexer = self.sync, self.indexer
        indexed, embedded, notes, chunks, pending = await asyncio.to_thread(
            self.index.status_snapshot
        )
        fresh = sync.freshness()
        return {
            "repo_ok": sync.repo_ready,
            "head": sync.head,
            # the commit of the last finished run (during a full reindex the older one)
            "indexed_commit": indexed,
            "embedded_commit": embedded,
            "reindexing": indexer.reindexing,
            "last_sync_at": _iso(sync.last_ok),
            "last_attempt_at": _iso(sync.last_attempt),
            "backoff_s": int(sync.backoff_s),
            "last_error_class": sync.last_error_class,
            "stale": fresh.stale or not sync.repo_ready,
            "embedder_ok": self.embedder.ok,
            "model": self.config.embed_model,
            "counters": {k: int(v) for k, v in vars(indexer.counters).items()},
            "scheduler_errors": self.scheduler_errors,
            "stats_errors": self.stats.errors,
            "git_gc_runs": sync.gc_runs,
            "notes": notes,
            "chunks": chunks,
            "embeddings_pending": pending,
            "writes_enabled": self.config.write_tools_enabled,
        }
