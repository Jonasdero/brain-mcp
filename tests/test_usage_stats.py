"""ADR 0008: usage statistics, end to end.

Real server, real OAuth and MCP protocol (both clients), real git vault, real SQLite
(``stats.db`` in the data directory). Questions: counters per client, errors by code,
zero-hit and degraded searches, top paths, retention, the tool for both clients, a broken
store, and that no query text or path ever reaches the logs, and no query text the database.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from typing import Any

from .conftest import Client, Server, ToolError
from .fakeollama.server import FakeOllama
from .test_hermes_client import claude_client, hermes_client, start
from .test_search import wait_embedded
from .vaultkit import Vault

ServerFactory = Callable[..., Server]
ALPHA = "Projects/Alpha.md"
BETA = "Projects/Beta.md"
DAY_S = 86400


def stats(client: Client, **arguments: Any) -> dict[str, Any]:
    return dict(client.call("get_usage_stats", **arguments))


def row(report: dict[str, Any], tool: str, client: str) -> dict[str, Any]:
    rows = [r for r in report["tools"] if r["tool"] == tool and r["client"] == client]
    assert len(rows) == 1, (tool, client, report["tools"])
    return dict(rows[0])


def fail_code(client: Client, name: str, **arguments: Any) -> None:
    try:
        client.call(name, **arguments)
    except ToolError:
        return
    raise AssertionError(f"{name} did not fail")


def db_dump(server: Server) -> str:
    con = sqlite3.connect(f"{server.data_dir}/stats.db")
    try:
        return "\n".join(con.iterdump())
    finally:
        con.close()


def test_counters_per_client_and_the_tool_is_visible_to_both(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="")
    claude, hermes = claude_client(server), hermes_client(server)
    wait_embedded(claude)
    for _ in range(2):
        claude.call("search", query="zebra")
    claude.call("read_note", path=ALPHA)
    hermes.call("search", query="zebra")
    report = stats(claude)
    assert row(report, "search", "claude")["calls"] == 2
    assert row(report, "search", "hermes")["calls"] == 1
    assert row(report, "read_note", "claude")["calls"] == 1
    assert row(report, "search", "claude")["results"] > 0
    assert row(report, "search", "claude")["errors"] == {}
    entry = row(report, "search", "claude")
    assert entry["max_ms"] >= entry["avg_ms"] >= 0
    # hermes sees the same report (same tool rights, ADR 0007 amendment), including its own call
    again = stats(hermes)
    assert row(again, "get_usage_stats", "claude")["calls"] == 1
    assert row(again, "search", "hermes")["calls"] == 1


def test_errors_are_counted_by_code_and_still_count_as_calls(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    fail_code(claude, "read_note", path="Projects/Nope.md")
    fail_code(claude, "read_note", path="Projects/Nope2.md")
    fail_code(claude, "read_note", path="../x.md")
    assert claude.call("read_note", path=ALPHA)["path"] == ALPHA
    entry = row(stats(claude), "read_note", "claude")
    assert entry["calls"] == 4
    assert entry["errors"] == {"NOT_FOUND": 2, "INVALID_PATH": 1}


def test_zero_hit_and_degraded_searches_are_counted(
    server_factory: ServerFactory, vault: Vault, fakeollama: FakeOllama
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    wait_embedded(claude)
    assert claude.call("search", query="zebra", tag="no-such-tag")["results"] == []
    assert claude.call("search", query="zebra")["results"]
    fakeollama.down = True
    assert claude.call("search", query="zebra")["degraded"] == "fts_only"
    entry = row(stats(claude), "search", "claude")
    assert entry["calls"] == 3
    assert entry["zero_hits"] == 1
    assert entry["degraded"] == 1


def test_top_paths_count_reads_and_writes_not_failures(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="")
    claude, hermes = claude_client(server), hermes_client(server)
    for _ in range(3):
        claude.call("read_note", path=ALPHA)
    hermes.call("read_note", path=ALPHA)
    claude.call("read_note", path=BETA)
    fail_code(claude, "read_note", path="Projects/Ghost.md")
    claude.call("write_note", path="Neu/Note.md", content="# n\n")
    claude.call("append_note", path="Neu/Note.md", text="more")
    report = stats(claude, top_paths=5)
    assert report["top_paths"]["read"] == [
        {"path": ALPHA, "count": 4},
        {"path": BETA, "count": 1},
    ]
    assert report["top_paths"]["write"] == [{"path": "Neu/Note.md", "count": 2}]
    assert len(stats(claude, top_paths=1)["top_paths"]["read"]) == 1


def test_retention_prunes_rows_older_than_30_days(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    claude.call("read_note", path=ALPHA)
    assert ALPHA in db_dump(server)
    claude.advance(29 * DAY_S)
    claude = claude_client(server)  # the access token expired on the moved clock
    claude.call("read_note", path=BETA)
    assert ALPHA in db_dump(server)  # still inside the window
    claude.advance(2 * DAY_S)
    claude = claude_client(server)
    claude.call("get_status")  # any call triggers the daily prune
    dump = db_dump(server)
    assert ALPHA not in dump and BETA in dump
    report = stats(claude, days=999)
    assert report["days"] == 30  # capped
    assert row(report, "read_note", "claude")["calls"] == 1
    assert [p["path"] for p in report["top_paths"]["read"]] == [BETA]


def test_days_window_selects_recent_rows(server_factory: ServerFactory, vault: Vault) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    claude.call("get_status")
    claude.advance(3 * DAY_S)
    claude = claude_client(server)
    claude.call("get_status")
    week = [r for r in stats(claude, days=7)["tools"] if r["tool"] == "get_status"]
    assert sorted(r["calls"] for r in week) == [1, 1] and len({r["day"] for r in week}) == 2
    today = [r for r in stats(claude, days=1)["tools"] if r["tool"] == "get_status"]
    assert len(today) == 1 and today[0]["calls"] == 1


def test_no_query_text_or_path_in_the_database_or_the_logs(
    server_factory: ServerFactory, vault: Vault, captured_logs: list[str]
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    marker = "Zebrafink-Marker-4711"
    claude.call("search", query=marker)
    claude.call("search", query=marker, folder="Projects", tag="secret-tag-9")
    claude.call("read_note", path=ALPHA)
    fail_code(claude, "read_note", path="Projects/Ghost-Marker.md")
    report = stats(claude)
    dump = db_dump(server) + str(report)
    assert marker not in dump and "secret-tag-9" not in dump and "Ghost-Marker" not in dump
    blob = "\n".join(captured_logs)
    for secret in (marker, "secret-tag-9", "Ghost-Marker", ALPHA):
        assert secret not in blob, f"log leaked {secret!r}"


def test_a_broken_stats_store_never_fails_a_tool_call(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    claude.call("get_status")
    con = sqlite3.connect(f"{server.data_dir}/stats.db")
    con.execute("DROP TABLE usage_daily")
    con.commit()
    con.close()
    assert claude.call("read_note", path=ALPHA)["path"] == ALPHA
    assert claude.call("search", query="zebra")["results"]
    assert claude.call("get_status")["stats_errors"] >= 2
    fail_code(claude, "get_usage_stats")  # the report itself says INTERNAL; other calls work
    assert claude.call("get_status")["repo_ok"] is True


def test_a_failed_record_does_not_mark_the_day_as_pruned(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    claude = claude_client(server)
    claude.call("read_note", path=ALPHA)
    claude.advance(31 * DAY_S)
    claude = claude_client(server)
    con = sqlite3.connect(f"{server.data_dir}/stats.db", isolation_level=None)
    # The prune deletes succeed, then the insert of the call fails and the transaction rolls back.
    con.execute(
        "CREATE TRIGGER block BEFORE INSERT ON usage_daily BEGIN SELECT RAISE(ABORT, 'x'); END"
    )
    claude.call("get_status")
    assert ALPHA in db_dump(server)  # the rollback kept the old rows
    con.execute("DROP TRIGGER block")
    con.close()
    claude.call("get_status")  # the next record must prune again
    assert ALPHA not in db_dump(server)
