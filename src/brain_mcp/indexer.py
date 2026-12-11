"""Reconcile the index with a git commit and embed the chunks.

The input is a commit SHA, never the worktree: the tree of that commit is compared with the
blob SHAs stored in ``notes``; new and changed notes are re-parsed, vanished notes are
removed. One algorithm serves the first full index and every incremental run. Each note is
replaced in one transaction, so a crash never leaves a half-indexed note. ``meta.indexed_commit``
moves only when every note of the commit is in the index.

Embeddings are a second phase that never blocks the first: ``indexed_commit`` (text, FTS,
tags, links) moves as soon as the tree reconcile is committed; ``embedded_commit`` moves only
when no chunk lacks a vector. The embed phase is a background task that fills a content-addressed
cache (``embeddings`` keyed by the hash of model, dimension and embed text) in batches, so a
changed line re-embeds only its chunk and a move re-embeds nothing. A failed batch leaves its
notes ``pending``; the next scheduled round retries.

Counters of each run are numbers only (logged and shown by ``get_status``).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import sqlite3
import time
from dataclasses import asdict, dataclass

from . import markdown
from .config import VaultConfig
from .embedder import Embedder, EmbedderError, to_blob
from .gitsync import GitSync, TreeEntry
from .index import Index
from .paths import is_note_path

logger = logging.getLogger("brain_mcp.indexer")

BATCH_FILES = 100
EMBED_BATCH = 4  # small: a query embedding waits behind at most 4 chunks (about 2 s)
_REGULAR_MODES = frozenset({"100644", "100755"})


@dataclass
class Counters:
    files_seen: int = 0
    files_changed: int = 0
    files_deleted: int = 0
    chunks_total: int = 0
    chunks_reused: int = 0
    chunks_embedded: int = 0
    chunks_deleted: int = 0
    embed_errors: int = 0
    parse_errors: int = 0
    duration_ms: int = 0


@dataclass(frozen=True)
class Plan:
    eligible: dict[str, TreeEntry]  # NFC path -> tree entry of the notes the server may index
    changed: list[str]
    deleted: list[str]


class Indexer:
    def __init__(
        self, config: VaultConfig, sync: GitSync, index: Index, embedder: Embedder
    ) -> None:
        self._cfg = config
        self._sync = sync
        self._index = index
        self.embedder = embedder
        self._lock = asyncio.Lock()
        self._bg: asyncio.Task[None] | None = None
        self._embed_task: asyncio.Task[None] | None = None
        self._embed_rerun = False
        self._reindex_task: asyncio.Task[None] | None = None
        #: ``None`` before the first build, ``""`` while a full reindex is under way (the notes
        #: stay searchable, but no commit counts as indexed), else the commit of the last run.
        self.indexed_commit: str | None = None
        self.counters = Counters()

    def load(self) -> None:
        """Open the index file and restore the state of the last run."""
        self._index.open()
        self._reconcile_embed_meta()
        self._reconcile_exclude_meta()
        self.indexed_commit = self._index.get_meta("indexed_commit")
        if self.indexed_commit and self._index.has_stale_notes():
            self.indexed_commit = ""  # a full reindex was cut short: finish it
        raw = self._index.get_meta("counters")
        if raw:
            with contextlib.suppress(ValueError, TypeError):
                self.counters = Counters(**json.loads(raw))

    def _reconcile_exclude_meta(self) -> None:
        """Exclusion policy changed: purge newly excluded notes and force reconciliation."""
        current = json.dumps(list(self._cfg.exclude_globs))
        if self._index.get_meta("exclude_globs") == current:
            return
        excluded = [
            p for p in self._index.known_notes() if not is_note_path(p, self._cfg.exclude_globs)
        ]
        if excluded:
            self._delete(excluded)
        if self._index.get_meta("indexed_commit") is not None:
            self._index.set_meta(indexed_commit="", exclude_globs=current)
        else:
            self._index.set_meta(exclude_globs=current)

    def _reconcile_embed_meta(self) -> None:
        """Model or dimension changed since the vectors were made: drop them, re-embed.

        The text, FTS, tags and links stay; chunk hashes (they contain model and dimension) are
        recomputed so the cache keys match the new model.
        """
        model, dim = self._cfg.embed_model, str(self._cfg.embed_dim)
        old_model, old_dim = self._index.get_meta("embed_model"), self._index.get_meta("embed_dim")
        if (old_model, old_dim) == (model, dim):
            return
        if old_model is None and old_dim is None:
            self._index.set_meta(embed_model=model, embed_dim=dim)
            return
        logger.info("embedding model or dimension changed, all chunks will be embedded again")
        con = self._index.con
        with self._index.write_lock:
            con.execute("BEGIN")
            con.execute("DELETE FROM embeddings")
            tags: dict[str, list[str]] = {}
            for path, tag in con.execute("SELECT path, tag FROM note_tags ORDER BY path, tag"):
                tags.setdefault(path, []).append(tag)
            for path, title in con.execute("SELECT path, title FROM notes").fetchall():
                rows = con.execute(
                    "SELECT ord, heading, text FROM chunks WHERE path = ? ORDER BY ord", (path,)
                ).fetchall()
                con.execute("DELETE FROM chunks WHERE path = ?", (path,))
                for ord_, heading, text in rows:
                    digest = markdown.embed_hash(
                        self._cfg.embed_model,
                        self._cfg.embed_dim,
                        markdown.embed_text(title, heading, tuple(tags.get(path, ())), text),
                    )
                    con.execute(
                        "INSERT INTO chunks(path, ord, heading, text, embed_hash) "
                        "VALUES(?, ?, ?, ?, ?)",
                        (path, ord_, heading, text, digest),
                    )
            con.execute("UPDATE notes SET embed_state = 'pending'")
            con.execute("DELETE FROM meta WHERE key = 'embedded_commit'")
            con.execute(
                "INSERT INTO meta(key, value) VALUES('embed_model', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (model,),
            )
            con.execute(
                "INSERT INTO meta(key, value) VALUES('embed_dim', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (dim,),
            )
            con.execute("COMMIT")

    @property
    def reindexing(self) -> bool:
        return self.indexed_commit == ""

    def request_reindex(self, commit: str, full: bool) -> None:
        """Start a reindex in the background. ``full`` parses every note again.

        The embedding cache stays, so a full reindex re-embeds nothing that did not change.
        """
        if not full:
            self.schedule(commit)
            return
        if self._reindex_task is None or self._reindex_task.done():
            self._reindex_task = asyncio.create_task(self._reindex_full(commit))

    async def _reindex_full(self, commit: str) -> None:
        try:
            async with self._lock:  # never while a run is writing notes
                await asyncio.to_thread(self._mark_all_stale)
                self.indexed_commit = ""
            head = self._sync.head or commit
            await self._background(head)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("reindex failed")

    def _mark_all_stale(self) -> None:
        with self._index.write_lock:
            self._index.con.execute("UPDATE notes SET blob_sha = ''")

    @property
    def busy(self) -> bool:
        return (self._bg is not None and not self._bg.done()) or self._lock.locked()

    async def shutdown(self) -> None:
        task = self._bg
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        rtask = self._reindex_task
        if rtask is not None and not rtask.done():
            rtask.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await rtask
        etask = self._embed_task
        if etask is not None and not etask.done():
            etask.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await etask
        await self.embedder.aclose()
        self._index.close()

    # --- planning ----------------------------------------------------------------------

    async def _plan(self, commit: str) -> Plan:
        tree = await self._sync.tree_map(commit)
        eligible = {
            path: entry
            for path, entry in tree.items()
            if entry.mode in _REGULAR_MODES and is_note_path(path, self._cfg.exclude_globs)
        }
        known = await asyncio.to_thread(self._index.known_notes)
        changed = sorted(p for p, e in eligible.items() if known.get(p) != e.sha)
        deleted = sorted(p for p in known if p not in eligible)
        return Plan(eligible, changed, deleted)

    # --- entry points ------------------------------------------------------------------

    async def ensure_current(self, commit: str, *, wait_s: float) -> bool:
        """Bring the index to ``commit`` for a read. Returns True if the index still lags.

        Small changes are indexed inline. More than ``inline_index_max_files`` changes run as
        a background job; only while the index has never been built does the caller wait (at
        most ``wait_s``) for it.
        """
        if self.indexed_commit == commit:
            return False
        if self._lock.locked() and self.indexed_commit is not None:
            # A job is running: wait for it a little, never for its whole duration.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wait_idle(), wait_s)
            if self.indexed_commit == commit:
                return False
            if self._lock.locked():
                return True
        plan = await self._plan(commit)
        if len(plan.changed) + len(plan.deleted) <= self._cfg.inline_index_max_files:
            if self._lock.locked() and self.indexed_commit is not None:
                return True
            await self.run(commit)
            return self.indexed_commit != commit
        self.schedule(commit)
        if self.indexed_commit is None and self._bg is not None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(self._bg), wait_s)
        return self.indexed_commit != commit

    async def _wait_idle(self) -> None:
        async with self._lock:
            pass

    def schedule(self, commit: str) -> None:
        """Index ``commit`` (and whatever HEAD is after it) in the background."""
        if self._bg is None or self._bg.done():
            self._bg = asyncio.create_task(self._background(commit))

    async def _background(self, commit: str) -> None:
        while True:
            try:
                await self.run(commit)
            except Exception:
                logger.exception("index run failed")
                return
            head = self._sync.head
            if head is None or head == self.indexed_commit:
                return
            if self.indexed_commit != commit:
                return  # no progress (blobs not local): the scheduler tries again next round
            commit = head

    async def run(self, commit: str) -> None:
        """One reconcile run (serialized); a no-op if the index is already at ``commit``."""
        async with self._lock:
            if self.indexed_commit == commit:
                return
            started = time.monotonic()
            plan = await self._plan(commit)
            counters = Counters(files_seen=len(plan.eligible))
            missing = await self._apply(commit, plan, counters)
            counters.duration_ms = int((time.monotonic() - started) * 1000)
            await asyncio.to_thread(self._finish, commit, counters, missing)
            self.counters = counters
            if missing == 0:
                self.indexed_commit = commit
            self.kick_embed()
            logger.info(
                "index run: %s missing=%d",
                json.dumps(asdict(counters), separators=(",", ":")),
                missing,
            )

    # --- applying ------------------------------------------------------------------------

    async def _apply(self, commit: str, plan: Plan, counters: Counters) -> int:
        repo = self._sync.repo
        missing = 0
        if plan.changed:
            known_before = self.indexed_commit if len(plan.changed) < len(plan.eligible) else None
            mtimes = await repo.mtimes(commit, known_before)
            fallback = await repo.commit_time(commit)
            for start in range(0, len(plan.changed), BATCH_FILES):
                paths = plan.changed[start : start + BATCH_FILES]
                shas = sorted({plan.eligible[p].sha for p in paths})
                blobs = await repo.blobs(shas)
                items: list[tuple[str, str, bytes, int]] = []
                for path in paths:
                    entry = plan.eligible[path]
                    raw = blobs.get(entry.sha)
                    if raw is None:
                        missing += 1
                        continue
                    items.append((path, entry.sha, raw, mtimes.get(path, fallback)))
                missing += await asyncio.to_thread(self._write_notes, items, counters)
        # Deletions come last: a moved note is written under its new path first, so the
        # vectors it shares with the old path are never unreferenced while the embed pass
        # (which garbage-collects them) runs beside this reconcile.
        if plan.deleted:
            counters.files_deleted = len(plan.deleted)
            counters.chunks_deleted += await asyncio.to_thread(self._delete, plan.deleted)
        return missing

    def _delete(self, paths: list[str]) -> int:
        con = self._index.con
        removed = 0
        with self._index.write_lock:
            con.execute("BEGIN")
            for path in paths:
                removed += con.execute("DELETE FROM chunks WHERE path = ?", (path,)).rowcount
                con.execute("DELETE FROM notes WHERE path = ?", (path,))  # tags, links cascade
            con.execute("COMMIT")
        return removed

    def _write_notes(self, items: list[tuple[str, str, bytes, int]], counters: Counters) -> int:
        """Write the notes; returns how many were skipped (they keep the run incomplete)."""
        skipped = 0
        model, dim = self._cfg.embed_model, self._cfg.embed_dim
        for path, blob_sha, raw, mtime in items:
            if self._cfg.index_delay_s:
                time.sleep(self._cfg.index_delay_s)
            # The write lock covers the retry and the rollbacks too: the embed thread shares
            # the connection and must never see (or roll back) a half-done transaction.
            with self._index.write_lock:
                skipped += self._write_item(path, blob_sha, raw, mtime, counters, model, dim)
        return skipped

    def _write_item(
        self,
        path: str,
        blob_sha: str,
        raw: bytes,
        mtime: int,
        counters: Counters,
        model: str,
        dim: int,
    ) -> int:
        con = self._index.con
        try:
            self._write_one(con, path, blob_sha, raw, mtime, counters, model, dim, False)
            return 0
        except sqlite3.Error:
            # A database failure (disk full, I/O, schema) is not the note's fault: fail the
            # run so indexed_commit does not move and the whole commit is retried.
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        except Exception:
            # One bad note never blocks the index: retry it as plain text (frontmatter
            # ignored), and if that fails too, leave it out and count it.
            if con.in_transaction:
                con.execute("ROLLBACK")
            counters.parse_errors += 1
            logger.warning("a note could not be parsed, indexing it as plain text")
            try:
                self._write_one(con, path, blob_sha, raw, mtime, counters, model, dim, True)
                return 0
            except sqlite3.Error:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
            except Exception:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                logger.warning("a note could not be indexed and was skipped")
                return 1
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise

    @staticmethod
    def _write_one(
        con: sqlite3.Connection,
        path: str,
        blob_sha: str,
        raw: bytes,
        mtime: int,
        counters: Counters,
        model: str,
        dim: int,
        plain: bool,
    ) -> None:
        text = raw.decode("utf-8", errors="replace")
        note = markdown.parse_note(text, path, plain=plain)
        folder = path.rsplit("/", 1)[0] if "/" in path else ""
        con.execute("BEGIN")
        counters.chunks_deleted += con.execute(
            "DELETE FROM chunks WHERE path = ?", (path,)
        ).rowcount
        con.execute("DELETE FROM note_tags WHERE path = ?", (path,))
        con.execute("DELETE FROM links WHERE src = ?", (path,))
        con.execute(
            "INSERT INTO notes(path, blob_sha, content_sha, title, aliases, folder, frontmatter, "
            "fm_error, mtime, size, embed_state) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending') "
            "ON CONFLICT(path) DO UPDATE SET blob_sha = excluded.blob_sha, "
            "content_sha = excluded.content_sha, title = excluded.title, "
            "aliases = excluded.aliases, "
            "folder = excluded.folder, frontmatter = excluded.frontmatter, "
            "fm_error = excluded.fm_error, mtime = excluded.mtime, size = excluded.size, "
            "embed_state = 'pending'",
            (
                path,
                blob_sha,
                hashlib.sha256(raw).hexdigest(),
                note.title,
                " ".join(note.aliases),
                folder,
                note.frontmatter_json(),
                int(note.fm_error),
                mtime,
                len(raw),
            ),
        )
        con.executemany(
            "INSERT INTO note_tags(path, tag) VALUES(?, ?)", [(path, t) for t in note.tags]
        )
        con.executemany(
            "INSERT INTO links(src, target) VALUES(?, ?)", [(path, t) for t in note.links]
        )
        all_reused = True
        for chunk in note.chunks:
            digest = markdown.embed_hash(
                model,
                dim,
                markdown.embed_text(note.title, chunk.heading, note.tags, chunk.text),
            )
            reused = con.execute("SELECT 1 FROM embeddings WHERE hash = ?", (digest,)).fetchone()
            counters.chunks_reused += 1 if reused else 0
            all_reused = all_reused and bool(reused)
            con.execute(
                "INSERT INTO chunks(path, ord, heading, text, embed_hash) VALUES(?, ?, ?, ?, ?)",
                (path, chunk.ord, chunk.heading, chunk.text, digest),
            )
        if all_reused:
            con.execute("UPDATE notes SET embed_state = 'ok' WHERE path = ?", (path,))
        con.execute("COMMIT")
        counters.files_changed += 1

    def _finish(self, commit: str, counters: Counters, missing: int) -> None:
        con = self._index.con
        with self._index.write_lock:
            self._gc_embeddings()
            counters.chunks_total = int(con.execute("SELECT count(*) FROM chunks").fetchone()[0])
        values = {"counters": json.dumps(asdict(counters), separators=(",", ":"))}
        if missing == 0:
            values["indexed_commit"] = commit
            values["indexed_at"] = str(int(time.time()))
            # embed_model / embed_dim belong to the embed phase, never written here
        self._index.set_meta(**values)

    def _gc_embeddings(self) -> None:
        """Forget vectors no chunk refers to any more (the caller holds the write lock)."""
        self._index.con.execute(
            "DELETE FROM embeddings WHERE hash NOT IN (SELECT embed_hash FROM chunks)"
        )

    # --- embedding phase ---------------------------------------------------------------------

    def kick_embed(self) -> None:
        """Make sure an embed pass runs (or runs once more) for what is pending now."""
        if self._embed_task is None or self._embed_task.done():
            self._embed_task = asyncio.create_task(self._embed_loop())
        else:
            self._embed_rerun = True

    async def _embed_loop(self) -> None:
        while True:
            self._embed_rerun = False
            try:
                await self._embed_pass()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("embed pass failed: %s", type(exc).__name__)
            if not self._embed_rerun:
                return

    def _missing(self) -> list[tuple[str, str]]:
        """(hash, embed text) of every chunk without a vector, one entry per hash."""
        with self._index.reader() as con:
            tags: dict[str, list[str]] = {}
            for path, tag in con.execute("SELECT path, tag FROM note_tags ORDER BY path, tag"):
                tags.setdefault(path, []).append(tag)
            rows = con.execute(
                "SELECT c.embed_hash, c.path, c.heading, c.text, n.title FROM chunks c "
                "JOIN notes n ON n.path = c.path LEFT JOIN embeddings e ON e.hash = c.embed_hash "
                "WHERE e.hash IS NULL ORDER BY c.path, c.ord"
            ).fetchall()
        seen: dict[str, str] = {}
        for digest, path, heading, text, title in rows:
            if digest not in seen:
                seen[digest] = markdown.embed_text(title, heading, tuple(tags.get(path, ())), text)
        return list(seen.items())

    def _store(self, items: list[tuple[str, list[float]]]) -> None:
        con = self._index.con
        with self._index.write_lock:
            con.execute("BEGIN")
            con.executemany(
                "INSERT OR REPLACE INTO embeddings(hash, vec) VALUES(?, ?)",
                [(h, to_blob(v)) for h, v in items],
            )
            con.execute(
                "UPDATE notes SET embed_state = 'ok' WHERE embed_state = 'pending' AND NOT EXISTS ("
                "SELECT 1 FROM chunks c LEFT JOIN embeddings e ON e.hash = c.embed_hash "
                "WHERE c.path = notes.path AND e.hash IS NULL)"
            )
            con.execute("COMMIT")

    def _finish_embedding(self) -> None:
        """Drop unused vectors; ``embedded_commit`` follows ``indexed_commit`` once none is missing."""
        con = self._index.con
        with self._index.write_lock:
            self._gc_embeddings()
            missing = con.execute(
                "SELECT count(*) FROM chunks c LEFT JOIN embeddings e ON e.hash = c.embed_hash "
                "WHERE e.hash IS NULL"
            ).fetchone()[0]
            values = {"counters": json.dumps(asdict(self.counters), separators=(",", ":"))}
            if missing == 0 and self.indexed_commit:
                values["embedded_commit"] = self.indexed_commit
            self._index.set_meta(**values)

    async def _embed_pass(self) -> None:
        up = await self.embedder.check()
        todo = await asyncio.to_thread(self._missing)
        if not todo:
            await asyncio.to_thread(self._finish_embedding)
            return
        if not up:
            logger.warning("embedder not available, %d chunks stay pending", len(todo))
            return
        started = time.monotonic()
        embedded = 0
        for start in range(0, len(todo), EMBED_BATCH):
            batch = todo[start : start + EMBED_BATCH]
            done = await self._embed_batch(batch)
            if done is None:
                break  # the embedder is unavailable: the scheduler retries next round
            embedded += len(done)
            if done:
                await asyncio.to_thread(self._store, done)
            self.counters.chunks_embedded += len(done)
        await asyncio.to_thread(self._finish_embedding)
        logger.info(
            "embed pass: embedded=%d of=%d duration_ms=%d",
            embedded,
            len(todo),
            int((time.monotonic() - started) * 1000),
        )

    async def _embed_batch(
        self, batch: list[tuple[str, str]]
    ) -> list[tuple[str, list[float]]] | None:
        """Vectors of a batch; None if the embedder is unavailable (stop the pass).

        A batch the embedder rejects is retried item by item, so one bad text cannot block the
        rest; an item that is still rejected stays pending.
        """
        texts = [t for _, t in batch]
        try:
            vectors = await self.embedder.embed_with_retry(texts)
            return [(h, v) for (h, _), v in zip(batch, vectors, strict=True)]
        except EmbedderError as exc:
            self.counters.embed_errors += 1
            if exc.kind != "rejected":
                logger.warning("embedding stopped: kind=%s", exc.kind)
                return None
        out: list[tuple[str, list[float]]] = []
        for digest, text in batch:
            try:
                out.append((digest, (await self.embedder.embed([text], 60.0))[0]))
            except EmbedderError as exc:
                self.counters.embed_errors += 1
                if exc.kind != "rejected":
                    return None
        return out
