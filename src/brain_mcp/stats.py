"""Usage statistics (ADR 0008): aggregated counters in ``stats.db``, next to ``index.db``.

Per UTC day, tool and client: calls, errors by code, latency, result counts, zero-hit and
degraded searches. Per UTC day, kind (read or write) and note path: a count. Never a query
text, never note content, never a log line. Everything older than ``RETENTION_DAYS`` is
deleted (once per day and process, on the first record of the day).

Recording must never fail or slow a tool call: ``record`` swallows every error and only counts
it (``errors``, shown by ``get_status``). The file is a separate database because ``index.db``
is a cache that is deleted and rebuilt.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

logger = logging.getLogger("brain_mcp.stats")

RETENTION_DAYS = 30
MAX_TOP_PATHS = 50

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS usage_daily(
  day TEXT NOT NULL, tool TEXT NOT NULL, client TEXT NOT NULL,
  calls INTEGER NOT NULL, errors INTEGER NOT NULL, latency_sum_ms INTEGER NOT NULL,
  latency_max_ms INTEGER NOT NULL, results INTEGER NOT NULL, zero_hits INTEGER NOT NULL,
  degraded INTEGER NOT NULL, PRIMARY KEY(day, tool, client))""",
    """CREATE TABLE IF NOT EXISTS usage_errors(
  day TEXT NOT NULL, tool TEXT NOT NULL, client TEXT NOT NULL, code TEXT NOT NULL,
  count INTEGER NOT NULL, PRIMARY KEY(day, tool, client, code))""",
    """CREATE TABLE IF NOT EXISTS usage_paths(
  day TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('read','write')), path TEXT NOT NULL,
  count INTEGER NOT NULL, PRIMARY KEY(day, kind, path))""",
)


class UsageStats:
    def __init__(self, path: str, clock: Callable[[], float]) -> None:
        self.path = path
        self._clock = clock
        self._con: sqlite3.Connection | None = None
        self._lock = threading.Lock()
        self._pruned_day = ""
        #: Recordings or opens that failed (never raised to the caller).
        self.errors = 0

    def open(self) -> None:
        try:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))  # never wider than 0600
            con = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            con.execute("PRAGMA busy_timeout=2000")
            for statement in _SCHEMA:
                con.execute(statement)
            self._con = con
            for suffix in ("-wal", "-shm"):
                with contextlib.suppress(FileNotFoundError):
                    os.chmod(self.path + suffix, 0o600)
        except (sqlite3.Error, OSError) as exc:
            self._failed(exc)

    def close(self) -> None:
        with self._lock:
            if self._con is not None:
                self._con.close()
                self._con = None

    def _failed(self, exc: Exception) -> None:
        self.errors += 1
        if self.errors == 1:  # one line per process; the class only, never a message
            logger.warning("usage stats failed: %s", type(exc).__name__)

    def _day(self) -> str:
        return datetime.fromtimestamp(self._clock(), UTC).date().isoformat()

    def record(
        self,
        tool: str,
        client: str,
        *,
        latency_ms: float,
        error: str | None = None,
        results: int | None = None,
        degraded: bool = False,
        path: str | None = None,
        path_kind: str = "read",
    ) -> None:
        """Count one finished tool call. Never raises."""
        try:
            self._record(tool, client, latency_ms, error, results, degraded, path, path_kind)
        except Exception as exc:
            self._failed(exc)

    def _record(
        self,
        tool: str,
        client: str,
        latency_ms: float,
        error: str | None,
        results: int | None,
        degraded: bool,
        path: str | None,
        path_kind: str,
    ) -> None:
        day = self._day()
        ms = max(0, round(latency_ms))
        with self._lock:
            con = self._con
            if con is None:
                return
            con.execute("BEGIN IMMEDIATE")
            try:
                pruned = False
                if day != self._pruned_day:
                    pruned = self._prune(con, day)
                con.execute(
                    "INSERT INTO usage_daily VALUES(?,?,?,1,?,?,?,?,?,?) "
                    "ON CONFLICT(day, tool, client) DO UPDATE SET calls=calls+1, "
                    "errors=errors+excluded.errors, latency_sum_ms=latency_sum_ms+excluded.latency_sum_ms, "
                    "latency_max_ms=max(latency_max_ms, excluded.latency_max_ms), "
                    "results=results+excluded.results, zero_hits=zero_hits+excluded.zero_hits, "
                    "degraded=degraded+excluded.degraded",
                    (
                        day,
                        tool,
                        client,
                        int(error is not None),
                        ms,
                        ms,
                        results or 0,
                        int(results == 0),
                        int(degraded),
                    ),
                )
                if error is not None:
                    con.execute(
                        "INSERT INTO usage_errors VALUES(?,?,?,?,1) "
                        "ON CONFLICT(day, tool, client, code) DO UPDATE SET count=count+1",
                        (day, tool, client, error),
                    )
                if path is not None:
                    con.execute(
                        "INSERT INTO usage_paths VALUES(?,?,?,1) "
                        "ON CONFLICT(day, kind, path) DO UPDATE SET count=count+1",
                        (day, path_kind, path),
                    )
                con.execute("COMMIT")
                if pruned:
                    self._pruned_day = day  # only after the deletes are committed
            except BaseException:
                con.execute("ROLLBACK")
                raise

    def _prune(self, con: sqlite3.Connection, day: str) -> bool:
        keep_from = (datetime.fromisoformat(day) - timedelta(days=RETENTION_DAYS - 1)).date()
        for table in ("usage_daily", "usage_errors", "usage_paths"):
            con.execute(f"DELETE FROM {table} WHERE day < ?", (keep_from.isoformat(),))
        return True

    def report(self, days: int, top_paths: int) -> dict[str, Any]:
        """Totals per day, tool and client plus the most used paths. A failure is counted, then raised."""
        try:
            return self._report(days, top_paths)
        except Exception as exc:
            self._failed(exc)
            raise

    def _report(self, days: int, top_paths: int) -> dict[str, Any]:
        """Totals per day, tool and client plus the most used paths of the last ``days`` days."""
        days = max(1, min(RETENTION_DAYS, days))
        top = max(0, min(MAX_TOP_PATHS, top_paths))
        today = self._day()
        since = (datetime.fromisoformat(today) - timedelta(days=days - 1)).date().isoformat()
        with self._lock:
            con = self._con
            if con is None:
                raise sqlite3.OperationalError("stats store is not open")
            daily = con.execute(
                "SELECT day, tool, client, calls, errors, latency_sum_ms, latency_max_ms, "
                "results, zero_hits, degraded FROM usage_daily WHERE day >= ? "
                "ORDER BY day DESC, tool, client",
                (since,),
            ).fetchall()
            codes = con.execute(
                "SELECT day, tool, client, code, count FROM usage_errors WHERE day >= ?", (since,)
            ).fetchall()
            paths = {
                kind: con.execute(
                    "SELECT path, sum(count) AS n FROM usage_paths WHERE day >= ? AND kind = ? "
                    "GROUP BY path ORDER BY n DESC, path LIMIT ?",
                    (since, kind, top),
                ).fetchall()
                for kind in ("read", "write")
            }
        by_key: dict[tuple[str, str, str], dict[str, int]] = {}
        for day, tool, client, code, count in codes:
            by_key.setdefault((day, tool, client), {})[code] = count
        return {
            "days": days,
            "since": since,
            "tools": [
                {
                    "day": day,
                    "tool": tool,
                    "client": client,
                    "calls": calls,
                    "errors": by_key.get((day, tool, client), {}),
                    "avg_ms": round(lat_sum / calls),
                    "max_ms": lat_max,
                    "results": results,
                    "zero_hits": zero,
                    "degraded": degraded,
                }
                for day, tool, client, calls, _err, lat_sum, lat_max, results, zero, degraded in daily
            ],
            "top_paths": {
                kind: [{"path": p, "count": n} for p, n in rows] for kind, rows in paths.items()
            },
        }
