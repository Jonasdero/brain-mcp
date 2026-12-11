"""The SQLite index (``/data/index.db``): notes, tags, links, chunks, FTS5, embedding cache.

The index is a cache of the git tree: a file with an unknown schema version or a damaged file
is deleted and rebuilt. ``auth.db`` is a different file and never touched here. One writer
connection (used by the indexer, one job at a time) and one short-lived read-only connection
per tool call; WAL lets them run side by side.

Index schema. ``chunks`` rows are immutable (an UPDATE trigger aborts), and a
trigger pair keeps ``chunks_fts`` (a normal FTS5 table with its own text copy) in step with
inserts and deletes of ``chunks``.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import sqlite_vec

logger = logging.getLogger("brain_mcp.index")

SCHEMA_VERSION = 2  # 2: notes.aliases (an index of version 1 is rebuilt)

_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE notes(
  path TEXT PRIMARY KEY, blob_sha TEXT NOT NULL, content_sha TEXT NOT NULL,
  title TEXT NOT NULL, aliases TEXT NOT NULL DEFAULT '', folder TEXT NOT NULL, frontmatter TEXT, fm_error INTEGER NOT NULL DEFAULT 0,
  mtime INTEGER NOT NULL, size INTEGER NOT NULL,
  embed_state TEXT NOT NULL CHECK (embed_state IN ('ok','pending')));
CREATE TABLE note_tags(
  path TEXT NOT NULL REFERENCES notes(path) ON DELETE CASCADE, tag TEXT NOT NULL,
  PRIMARY KEY(path, tag));
CREATE INDEX note_tags_tag ON note_tags(tag);
CREATE TABLE links(
  src TEXT NOT NULL REFERENCES notes(path) ON DELETE CASCADE, target TEXT NOT NULL,
  PRIMARY KEY(src, target));
CREATE INDEX links_target ON links(target);
CREATE TABLE chunks(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL REFERENCES notes(path) ON DELETE CASCADE,
  ord INTEGER NOT NULL, heading TEXT NOT NULL, text TEXT NOT NULL, embed_hash TEXT NOT NULL,
  UNIQUE(path, ord));
CREATE INDEX chunks_hash ON chunks(embed_hash);
CREATE TABLE embeddings(hash TEXT PRIMARY KEY, vec BLOB NOT NULL);
CREATE VIRTUAL TABLE chunks_fts USING fts5(title, heading, text, path,
  tokenize = "unicode61 remove_diacritics 2", prefix = '2 3');
CREATE TRIGGER chunks_ai AFTER INSERT ON chunks BEGIN
  INSERT INTO chunks_fts(rowid, title, heading, text, path)
  VALUES (new.id, (SELECT trim(title || ' ' || aliases) FROM notes WHERE path = new.path),
          new.heading, new.text,
          new.path);
END;
CREATE TRIGGER chunks_ad AFTER DELETE ON chunks BEGIN
  DELETE FROM chunks_fts WHERE rowid = old.id;
END;
CREATE TRIGGER chunks_bu BEFORE UPDATE ON chunks BEGIN
  SELECT RAISE(ABORT, 'chunks are immutable');
END;
"""


class _Rebuild(Exception):
    """The index file has to be recreated."""


@dataclass(frozen=True)
class NoteRow:
    path: str
    title: str
    mtime: int
    size: int


def _files(path: str) -> list[str]:
    return [path, f"{path}-wal", f"{path}-shm"]


class Index:
    def __init__(self, path: str, *, snapshot_gap_s: float = 0.0) -> None:
        self.path = path
        self._snapshot_gap_s = snapshot_gap_s  # test switch: widens the window of status_snapshot
        self.writer: sqlite3.Connection | None = None
        #: One transaction at a time on the writer connection (indexer thread and embed thread).
        self.write_lock = threading.RLock()

    # --- open / rebuild -------------------------------------------------------------

    def open(self) -> None:
        """Open the writer connection; create the schema, or rebuild a file that is unusable."""
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        for attempt in (0, 1):
            try:
                self.writer = self._open_checked()
                return
            except (sqlite3.DatabaseError, _Rebuild):
                if attempt:
                    raise
                logger.warning("index file unusable, rebuilding it from the repository")
                self.close()
                for name in _files(self.path):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(name)
        raise AssertionError("unreachable")

    def _open_checked(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA busy_timeout=5000")
            version = int(con.execute("PRAGMA user_version").fetchone()[0])
            tables = con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
            if version == 0 and tables == 0:
                con.execute("BEGIN")
                for statement in _statements(_SCHEMA):
                    con.execute(statement)
                con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                con.execute("COMMIT")
            elif version != SCHEMA_VERSION:
                raise _Rebuild
            if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise _Rebuild
        except BaseException:
            con.close()
            raise
        return con

    def close(self) -> None:
        # A cancelled asyncio task does not stop its worker thread: wait for the item it is writing,
        # or closing the connection under it crashes the process (segfault at shutdown).
        with self.write_lock:
            if self.writer is not None:
                with contextlib.suppress(sqlite3.Error):
                    self.writer.close()
                self.writer = None

    @contextlib.contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        con = sqlite3.connect(f"{Path(self.path).as_uri()}?mode=ro", uri=True, timeout=5)
        con.row_factory = sqlite3.Row
        try:
            yield con
        finally:
            con.close()

    # --- meta -------------------------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        with self.reader() as con:
            row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row[0])

    @property
    def con(self) -> sqlite3.Connection:
        """The writer connection (one job at a time)."""
        if self.writer is None:
            raise RuntimeError("index is not open")
        return self.writer

    def set_meta(self, **values: str) -> None:
        con = self.con
        with self.write_lock:
            con.execute("BEGIN")
            for key, value in values.items():
                con.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, value),
                )
            con.execute("COMMIT")

    # --- reads --------------------------------------------------------------------------

    @staticmethod
    def _counts(con: sqlite3.Connection) -> tuple[int, int, int]:
        notes = con.execute("SELECT count(*) FROM notes").fetchone()[0]
        chunks = con.execute("SELECT count(*) FROM chunks").fetchone()[0]
        pending = con.execute(
            "SELECT count(*) FROM chunks c LEFT JOIN embeddings e ON e.hash = c.embed_hash "
            "WHERE e.hash IS NULL"
        ).fetchone()[0]
        return int(notes), int(chunks), int(pending)

    def counts(self) -> tuple[int, int, int]:
        """(notes, chunks, chunks without an embedding), read in one snapshot."""
        with self.reader() as con:
            con.execute("BEGIN")
            return self._counts(con)

    def status_snapshot(self) -> tuple[str | None, str | None, int, int, int]:
        """(indexed_commit, embedded_commit, notes, chunks, pending) from ONE read transaction.

        Separate reads could see a commit mark newer than the counts (a run commits one note per
        transaction and sets the mark last), which made the numbers contradict the commit.
        """
        with self.reader() as con:
            con.execute("BEGIN")
            marks = dict(
                con.execute(
                    "SELECT key, value FROM meta WHERE key IN ('indexed_commit', 'embedded_commit')"
                ).fetchall()
            )
            if self._snapshot_gap_s:
                time.sleep(self._snapshot_gap_s)
            notes, chunks, pending = self._counts(con)
        return marks.get("indexed_commit"), marks.get("embedded_commit"), notes, chunks, pending

    def note_pending(self, path: str) -> bool:
        """True if a chunk of ``path`` has no embedding yet (or the note is not indexed)."""
        with self.reader() as con:
            known = con.execute("SELECT 1 FROM notes WHERE path = ?", (path,)).fetchone()
            missing = con.execute(
                "SELECT 1 FROM chunks c LEFT JOIN embeddings e ON e.hash = c.embed_hash "
                "WHERE c.path = ? AND e.hash IS NULL LIMIT 1",
                (path,),
            ).fetchone()
        return known is None or missing is not None

    def has_stale_notes(self) -> bool:
        """True while a full reindex has not yet parsed every note again (blob sha cleared)."""
        with self.reader() as con:
            return (
                con.execute("SELECT 1 FROM notes WHERE blob_sha = '' LIMIT 1").fetchone()
                is not None
            )

    def known_notes(self) -> dict[str, str]:
        """path -> blob sha of every indexed note."""
        with self.reader() as con:
            return {
                r["path"]: r["blob_sha"] for r in con.execute("SELECT path, blob_sha FROM notes")
            }

    def list_notes(self, folder: str, limit: int, cursor: str | None) -> list[NoteRow]:
        """Notes ordered by path, ``limit`` rows after ``cursor``; ``folder`` is a path prefix
        (whole segments, exact case, no wildcards)."""
        sql = "SELECT path, title, mtime, size FROM notes WHERE 1 = 1"
        args: list[object] = []
        if folder:
            sql += " AND substr(path, 1, length(?) + 1) = ? || '/'"
            args += [folder, folder]
        if cursor:
            sql += " AND path > ?"
            args.append(cursor)
        sql += " ORDER BY path LIMIT ?"
        args.append(limit)
        with self.reader() as con:
            return [NoteRow(r[0], r[1], r[2], r[3]) for r in con.execute(sql, args)]

    def folders_ignoring_case(self, folder: str) -> list[str]:
        """Folders with notes whose name equals ``folder`` when case is ignored, without ``folder``."""
        depth = folder.count("/") + 1
        want = folder.casefold()
        with self.reader() as con:
            found = {
                "/".join(parts[:depth])
                for (path,) in con.execute("SELECT path FROM notes")
                if len(parts := path.split("/")) > depth
            }
        return sorted(f for f in found if f != folder and f.casefold() == want)

    def search(
        self,
        query: str,
        qvec: bytes | None,
        *,
        limit: int,
        folder: str,
        tag: str,
        after_ts: int | None,
    ) -> list[Hit]:
        """FTS (bm25) and vector (exact cosine) candidates, filtered first, fused with RRF.

        Every stored vector and the query vector are L2-normalised (embedder.py), so the L2
        distance ranks exactly like the cosine distance and costs about half the CPU.
        """
        where, args = _filter_sql(folder, tag, after_ts)
        match = fts_expression(query)
        fts_rows: list[tuple[int, str, str, str, str]] = []
        vec_rows: list[tuple[int, str, str, str, str]] = []
        with self.reader() as con:
            if match is not None:
                rows = con.execute(
                    "SELECT c.id, n.path, n.title, c.heading, "
                    "snippet(chunks_fts, 2, '', '', ' ... ', 40) FROM chunks_fts "
                    "JOIN chunks c ON c.id = chunks_fts.rowid JOIN notes n ON n.path = c.path "
                    f"WHERE chunks_fts MATCH :m{where} "
                    "ORDER BY bm25(chunks_fts, 5.0, 3.0, 1.0, 2.0) LIMIT :n",
                    {**args, "m": match, "n": FTS_SCAN_ROWS},
                )
                # At most MAX_CHUNKS_PER_NOTE chunks per note become candidates, so one long note
                # (every chunk carries the title) cannot fill all CANDIDATES places.
                per_note: dict[str, int] = {}
                for r in rows:
                    if per_note.get(r[1], 0) >= MAX_CHUNKS_PER_NOTE:
                        continue
                    per_note[r[1]] = per_note.get(r[1], 0) + 1
                    fts_rows.append((r[0], r[1], r[2], r[3], _squash(r[4])))
                    if len(fts_rows) == CANDIDATES:
                        break
                rows.close()  # a half-read statement must not stay open on this connection
            if qvec is not None:
                con.enable_load_extension(True)
                sqlite_vec.load(con)
                con.enable_load_extension(False)
                rows = con.execute(
                    "SELECT c.id, n.path, n.title, c.heading, c.text FROM chunks c "
                    "JOIN embeddings e ON e.hash = c.embed_hash JOIN notes n ON n.path = c.path "
                    f"WHERE 1 = 1{where} "
                    "ORDER BY vec_distance_l2(e.vec, :q), c.id LIMIT :n",
                    {**args, "q": qvec, "n": CANDIDATES},
                )
                vec_rows = [(r[0], r[1], r[2], r[3], _squash(r[4])) for r in rows]
        return rrf(fts_rows, vec_rows, limit)

    def backlinks(self, keys: tuple[str, str], own_path: str) -> list[tuple[str, str]]:
        """(path, title) of notes that link to one of ``keys``, excluding ``own_path``."""
        with self.reader() as con:
            rows = con.execute(
                "SELECT DISTINCT n.path, n.title FROM links l JOIN notes n ON n.path = l.src "
                "WHERE l.target IN (?, ?) AND l.src <> ? ORDER BY n.path",
                (keys[0], keys[1], own_path),
            ).fetchall()
        return [(r[0], r[1]) for r in rows]


# --- hybrid search -----------------------------------------------

CANDIDATES = 50
#: Upper bound of full-text rows read to find CANDIDATES rows after the per-note cap.
FTS_SCAN_ROWS = 1000
RRF_K = 60
MAX_CHUNKS_PER_NOTE = 2
SNIPPET_CHARS = 300
MAX_QUERY_TOKENS = 16
_TOKEN_RE = re.compile(r"\w+", re.UNICODE)


@dataclass(frozen=True)
class Hit:
    path: str
    title: str
    heading: str
    snippet: str
    score: float
    match: str  # fts | vector | both


def fts_expression(query: str) -> str | None:
    """A safe FTS5 MATCH expression for free text; never raw user text in MATCH.

    Words (2+ characters, at most 16) become quoted terms joined with OR, the last one also as a
    prefix term; a query wrapped in double quotes becomes one phrase.
    """
    stripped = query.strip()
    tokens = [t for t in _TOKEN_RE.findall(stripped) if len(t) >= 2][:MAX_QUERY_TOKENS]
    if not tokens:
        return None
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return '"' + " ".join(tokens) + '"'
    terms = [f'"{t}"' for t in tokens]
    terms.append(f'"{tokens[-1]}"*')
    return " OR ".join(terms)


def _filter_sql(folder: str, tag: str, after_ts: int | None) -> tuple[str, dict[str, object]]:
    """Filters on the note (alias ``n``), shared by both searches, applied before any cut.

    No LIKE: ``_`` and ``%`` in a folder name must not act as wildcards, and the match is
    case-sensitive on whole path segments.
    """
    sql = ""
    args: dict[str, object] = {}
    if folder:
        sql += " AND substr(n.path, 1, length(:folder) + 1) = :folder || '/'"
        args["folder"] = folder
    if tag:
        sql += (
            " AND EXISTS (SELECT 1 FROM note_tags t WHERE t.path = n.path AND "
            "(t.tag = :tag OR substr(t.tag, 1, length(:tag) + 1) = :tag || '/'))"
        )
        args["tag"] = tag
    if after_ts is not None:
        sql += " AND n.mtime >= :after"
        args["after"] = after_ts
    return sql, args


def _squash(text: str) -> str:
    return " ".join(text.split())[:SNIPPET_CHARS]


def rrf(
    fts: list[tuple[int, str, str, str, str]],
    vec: list[tuple[int, str, str, str, str]],
    limit: int,
) -> list[Hit]:
    """Reciprocal rank fusion of two ranked chunk lists (id, path, title, heading, snippet)."""
    scores: dict[int, float] = {}
    info: dict[int, tuple[str, str, str, str]] = {}
    sources: dict[int, set[str]] = {}
    for name, ranked in (("fts", fts), ("vector", vec)):
        for rank, (cid, path, title, heading, snippet) in enumerate(ranked, start=1):
            scores[cid] = scores.get(cid, 0.0) + 1.0 / (RRF_K + rank)
            info.setdefault(cid, (path, title, heading, snippet))
            sources.setdefault(cid, set()).add(name)
    hits: list[Hit] = []
    per_note: dict[str, int] = {}
    for cid in sorted(scores, key=lambda c: (-scores[c], c)):
        path, title, heading, snippet = info[cid]
        if per_note.get(path, 0) >= MAX_CHUNKS_PER_NOTE:
            continue
        per_note[path] = per_note.get(path, 0) + 1
        found = sources[cid]
        match = "both" if len(found) == 2 else next(iter(found))
        hits.append(Hit(path, title, heading, snippet, round(scores[cid], 4), match))
        if len(hits) == limit:
            break
    return hits


def _statements(script: str) -> list[str]:
    """Split the schema script into statements (triggers contain semicolons inside BEGIN..END)."""
    statements: list[str] = []
    buffer = ""
    for line in script.splitlines():
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            statements.append(buffer.strip())
            buffer = ""
    return statements
