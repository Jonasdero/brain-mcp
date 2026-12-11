"""Review P2 findings: hostile frontmatter, fences, aliases, index backoff, lock waits, kills."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path

from .conftest import Client
from .vaultkit import Vault, install_upload_pack_wrapper, process_alive

Start = Callable[..., Client]


def index_ok(client: Client) -> bool:
    """list_notes answers and the index reached HEAD (no INDEX_NOT_READY, not lagging)."""
    page = client.call("list_notes", limit=500)
    status = client.call("get_status")
    return page["index_lagging"] is False and status["indexed_commit"] == status["head"]


def test_note_with_hostile_frontmatter_does_not_break_the_vault(
    start_vault_server: Start, vault: Vault
) -> None:
    anchor = "---\na: &a [x, *a]\ntags: &t [y, *t]\n---\nBody of the anchor note.\n"
    dated = "---\nlog:\n  2024-01-01: started\ntitle: Dated\n---\nBody with a date key.\n"
    deep = "---\nx: " + "[" * 5000 + "]" * 5000 + "\n---\nBody of the deep note.\n"
    vault.peer.commit_files(
        {
            "Resources/anchor.md": anchor,
            "Resources/dated.md": dated,
            "Resources/deep.md": deep,
        }
    )
    client = start_vault_server()
    assert index_ok(client)
    bad = client.call("read_note", path="Resources/anchor.md")
    assert bad["fm_error"] is True
    assert bad["frontmatter"] is None
    assert bad["content"] == anchor
    assert client.call("read_note", path="Resources/deep.md")["fm_error"] is True
    ok = client.call("read_note", path="Resources/dated.md")
    assert ok["fm_error"] is False
    assert ok["title"] == "Dated"
    assert ok["frontmatter"]["log"] == {"2024-01-01": "started"}
    paths = {n["path"] for n in client.call("list_notes", limit=500)["notes"]}
    assert {"Resources/anchor.md", "Resources/dated.md", "Resources/deep.md"} <= paths
    client.call("backlinks", path="Projects/Alpha.md")


def test_yaml_alias_bomb_is_bounded(start_vault_server: Start, vault: Vault) -> None:
    lines = ["l0: &l0 [a, a, a, a, a, a, a, a, a, a]"]
    for level in range(1, 10):
        refs = ", ".join([f"*l{level - 1}"] * 10)
        lines.append(f"l{level}: &l{level} [{refs}]")
    bomb = "---\n" + "\n".join(lines) + "\n---\nBomb body.\n"
    assert len(bomb) < 1500
    vault.peer.commit_and_push("Resources/bomb.md", bomb)
    client = start_vault_server()
    started = time.monotonic()
    note = client.call("read_note", path="Resources/bomb.md")
    assert index_ok(client)
    assert time.monotonic() - started < 10
    assert note["fm_error"] is True
    assert len(json.dumps(note)) < 100_000


def test_nested_fences_keep_the_rest_of_the_note_visible(
    start_vault_server: Start, vault: Vault
) -> None:
    text = (
        "# T\n\n````md\n```python\nx = 1 [[InCode]] #incode\n```\n````\n\n"
        "## After\n\nSee [[Alpha]] and #tagafter.\n"
    )
    vault.peer.commit_and_push("Resources/nested.md", text)
    client = start_vault_server()
    note = client.call("read_note", path="Resources/nested.md")
    assert note["tags"] == ["tagafter"]
    back = client.call("backlinks", path="Projects/Alpha.md")["backlinks"]
    assert "Resources/nested.md" in {b["path"] for b in back}


def test_frontmatter_aliases_are_searchable_in_the_title_column(start_vault_server: Start) -> None:
    client = start_vault_server()
    assert index_ok(client)
    con = sqlite3.connect(f"{client.server.data_dir}/index.db")
    try:
        rows = con.execute(
            "SELECT path FROM chunks_fts WHERE chunks_fts MATCH 'title:altstadt'"
        ).fetchall()
    finally:
        con.close()
    assert {r[0] for r in rows} == {"Journal/2026-10-01.md"}


def test_unreachable_blobs_do_not_make_the_background_indexer_spin(
    start_vault_server: Start, vault: Vault, captured_logs: list[str]
) -> None:
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    assert index_ok(client)
    sparse = client.server.repo_dir / ".git/info/sparse-checkout"
    sparse.write_text(sparse.read_text() + "!/Missing/**\n")  # that folder's blobs stay remote
    vault.peer.commit_and_push("Missing/x.md", "# Missing\n\nNot downloaded.\n")
    deadline = time.monotonic() + 15
    while client.call("get_status")["head"] != vault.peer.head():
        assert time.monotonic() < deadline, "no sync"
        time.sleep(0.2)
    time.sleep(3)
    runs = [line for line in captured_logs if "index run:" in line and "missing=1" in line]
    assert 1 <= len(runs) <= 6, len(runs)  # a tight loop would log hundreds
    assert client.call("get_status")["indexed_commit"] != vault.peer.head()  # honest: not complete


def test_read_does_not_wait_for_a_busy_index_job(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(READ_WAIT_S="1")
    assert index_ok(client)
    server = client.server
    loop = server.probe.loop
    lock = server.vault.indexer._lock
    asyncio.run_coroutine_threadsafe(lock.acquire(), loop).result(5)  # a long index job
    try:
        vault.peer.commit_and_push("Resources/late.md", "# Late\n\nNew note.\n")
        client.advance(31)
        started = time.monotonic()
        page = client.call("list_notes", limit=500)
        assert time.monotonic() - started < 4
        assert page["index_lagging"] is True
        assert "Resources/late.md" not in {n["path"] for n in page["notes"]}
    finally:
        loop.call_soon_threadsafe(lock.release)
    time.sleep(0.2)
    after = client.call("list_notes", limit=500)
    assert after["index_lagging"] is False
    assert "Resources/late.md" in {n["path"] for n in after["notes"]}


def test_timeout_kills_the_whole_process_group(start_vault_server: Start, tmp_path: Path) -> None:
    client = start_vault_server(BRAIN_MCP_TEST_GIT_TIMEOUT_S="2", READ_WAIT_S="6")
    client.call("read_note", path="Projects/Alpha.md")
    pid_file = tmp_path / "sleep.pid"
    install_upload_pack_wrapper(
        client.server.repo_dir, tmp_path / "hang.log", sleep_s=60, pid_file=pid_file
    )
    client.advance(31)
    assert client.call("read_note", path="Projects/Alpha.md")["error_class"] == "timeout"
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 3
    while process_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not process_alive(pid), "the grandchild of git survived the timeout"


def test_markdown_edge_cases_bom_markdown_links_and_escaped_pipes(
    start_vault_server: Start, vault: Vault
) -> None:
    vault.peer.commit_files(
        {
            "Resources/bom.md": "﻿---\ntitle: Bom Title\n---\nSee [x](#section) and #real.\n",
            "Resources/table.md": "| a |\n|---|\n| [[Alpha\\|the alpha]] |\n",
        }
    )
    client = start_vault_server()
    bom = client.call("read_note", path="Resources/bom.md")
    assert bom["title"] == "Bom Title"
    assert bom["fm_error"] is False
    assert bom["tags"] == ["real"]  # `](#section)` is a link, not a tag
    back = client.call("backlinks", path="Projects/Alpha.md")["backlinks"]
    assert "Resources/table.md" in {b["path"] for b in back}


def test_database_error_during_indexing_is_retried_not_skipped(
    start_vault_server: Start, vault: Vault
) -> None:
    first = start_vault_server()
    assert index_ok(first)
    data_dir = first.server.data_dir
    first.server.stop()
    db = f"{data_dir}/index.db"
    con = sqlite3.connect(db)
    con.execute(
        "CREATE TRIGGER sim_io BEFORE INSERT ON notes WHEN new.path = 'Resources/trig.md' "
        "BEGIN SELECT RAISE(ABORT, 'simulated io error'); END"
    )
    con.commit()
    con.close()
    vault.peer.commit_and_push("Resources/trig.md", "# Trig\n\nA new note.\n")
    second = start_vault_server(DATA_DIR=data_dir)
    time.sleep(1)  # the startup index run fails
    assert second.call("get_status")["indexed_commit"] != vault.peer.head()
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER sim_io")  # the "disk" recovers
    con.commit()
    con.close()
    deadline = time.monotonic() + 10
    while True:
        try:
            page = second.call("list_notes", limit=500)
            if page["index_lagging"] is False:
                break
        except Exception:  # noqa: S110  (a tool error while the failure persists)
            pass
        assert time.monotonic() < deadline
        time.sleep(0.3)
    assert "Resources/trig.md" in {n["path"] for n in page["notes"]}
    assert second.call("get_status")["indexed_commit"] == vault.peer.head()


def test_index_of_an_older_schema_version_is_rebuilt(start_vault_server: Start) -> None:
    first = start_vault_server()
    assert index_ok(first)
    data_dir = first.server.data_dir
    first.server.stop()
    con = sqlite3.connect(f"{data_dir}/index.db")
    con.execute("INSERT INTO meta(key, value) VALUES('marker', 'old file')")
    con.execute("PRAGMA user_version=1")
    con.commit()
    con.close()
    second = start_vault_server(DATA_DIR=data_dir)
    assert index_ok(second)
    con = sqlite3.connect(f"{data_dir}/index.db")
    try:
        assert con.execute("SELECT 1 FROM meta WHERE key = 'marker'").fetchone() is None
    finally:
        con.close()
