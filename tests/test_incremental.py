"""P4: incremental indexing, embedder outages, background indexing, numbers-only counters.

Everything goes through the real server, the real MCP protocol, real git (a local bare
remote), real SQLite, and the loopback embedder fixture (tests/fakeollama).
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import Callable
from typing import Any

import pytest

from .conftest import Client
from .fakeollama.server import FakeOllama
from .test_search import paths_of, wait_embedded
from .vaultkit import Vault

Start = Callable[..., Client]

SECTIONS = "".join(
    f"## Part {i}\n\n" + (f"Distinct words of part number {i} stay here. " * 8) + "\n\n"
    for i in range(3)
)


def db_rows(client: Client, sql: str) -> list[tuple[Any, ...]]:
    con = sqlite3.connect(f"{client.server.data_dir}/index.db", timeout=30)
    try:
        return [tuple(r) for r in con.execute(sql).fetchall()]
    finally:
        con.close()


def count(client: Client, table: str) -> int:
    return int(db_rows(client, f"SELECT count(*) FROM {table}")[0][0])


def sync_and_read(client: Client) -> None:
    client.advance(31)
    client.call("list_notes")  # a read syncs and indexes


def test_one_line_change_embeds_only_changed_chunks(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    vault.peer.commit_and_push("Resources/multi.md", f"# Multi\n\n{SECTIONS}")
    client = start_vault_server()
    wait_embedded(client)
    before_total = fakeollama.inputs_total
    before_hashes = set(fakeollama.inputs_by_hash)
    edited = SECTIONS.replace("Distinct words of part number 1", "Changed words of part number 1")
    head = vault.peer.commit_and_push("Resources/multi.md", f"# Multi\n\n{edited}")
    sync_and_read(client)
    status = wait_embedded(client, head=head, interval=0.5)
    assert fakeollama.inputs_total - before_total == 1  # exactly the one changed chunk
    assert len(set(fakeollama.inputs_by_hash) - before_hashes) == 1
    counters = status["counters"]
    assert counters["files_changed"] == 1  # the other notes were not even parsed again
    assert counters["chunks_embedded"] == 1
    assert counters["chunks_reused"] == 2  # the two unchanged chunks of the changed note
    assert paths_of(client.call("search", query="Changed words"))[0] == "Resources/multi.md"


def test_delete_removes_note_chunks_fts_and_gcs_embeddings(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    doomed = "Resources/doomed.md"
    vault.peer.commit_and_push(doomed, "# Doomed\n\nThe quokka sanctuary of Rottnest island.\n")
    client = start_vault_server()
    wait_embedded(client)
    vectors_before = count(client, "embeddings")
    chunks_before = count(client, "chunks")
    doomed_chunks = int(
        db_rows(client, f"SELECT count(*) FROM chunks WHERE path = '{doomed}'")[0][0]
    )
    assert doomed_chunks >= 1
    assert paths_of(client.call("search", query="quokka"))[0] == doomed
    head = vault.peer.remove_and_push(doomed)
    sync_and_read(client)
    status = wait_embedded(client, head=head, interval=0.5)
    assert status["counters"]["files_deleted"] == 1
    assert status["counters"]["chunks_deleted"] == doomed_chunks
    assert count(client, "chunks") == chunks_before - doomed_chunks
    assert count(client, "chunks_fts") == count(client, "chunks")
    assert count(client, "embeddings") == vectors_before - doomed_chunks  # unique text: GC'd
    assert db_rows(client, f"SELECT 1 FROM notes WHERE path = '{doomed}'") == []
    assert db_rows(client, "SELECT 1 FROM chunks_fts WHERE chunks_fts MATCH 'quokka'") == []
    assert (
        db_rows(
            client,
            "SELECT count(*) FROM embeddings WHERE hash NOT IN (SELECT embed_hash FROM chunks)",
        )[0][0]
        == 0
    )
    assert doomed not in paths_of(client.call("search", query="quokka"))


@pytest.mark.parametrize("outage", ["down", "fail_n"])
def test_embedder_down_marks_pending_then_recovers(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault, outage: str
) -> None:
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    first = wait_embedded(client)
    if outage == "down":
        fakeollama.down = True
    else:
        fakeollama.fail_n = 10_000  # every embed call fails, the model list still answers
    head = vault.peer.commit_and_push("Resources/pend.md", "# Pend\n\nThe narwhal observatory.\n")
    deadline = time.monotonic() + 30
    while True:
        status = client.call("get_status")
        if status["indexed_commit"] == head:
            break
        assert time.monotonic() < deadline, f"not indexed: {status}"
        time.sleep(0.5)
    time.sleep(1.5)  # at least one scheduled round runs against the broken embedder
    status = client.call("get_status")
    assert status["indexed_commit"] == head  # text is indexed ...
    assert status["embedded_commit"] == first["head"]  # ... vectors are not (F4)
    assert status["embeddings_pending"] >= 1
    if outage == "fail_n":
        assert status["counters"]["embed_errors"] >= 1
    result = client.call("search", query="narwhal")
    assert paths_of(result)[0] == "Resources/pend.md"  # served from full text
    assert result["degraded"] == "fts_only" or result["embeddings_pending"] >= 1
    fakeollama.down = False
    fakeollama.fail_n = 0
    final = wait_embedded(client, head=head, timeout=60, interval=0.5)
    assert final["embeddings_pending"] == 0
    assert final["embedded_commit"] == head
    assert "degraded" not in client.call("search", query="narwhal")


def test_large_remote_change_indexes_in_background_with_lagging_flag(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(READ_WAIT_S="0.2", BRAIN_MCP_TEST_INDEX_DELAY_S="0.05")
    wait_embedded(client, interval=0.5)
    bulk: dict[str, str | bytes] = {
        f"Bulk/b{i}.md": f"# Bulk {i}\n\nbulk note number {i}\n" for i in range(60)
    }
    head = vault.peer.commit_files(bulk, "peer: 60 files")
    client.advance(31)
    started = time.monotonic()
    page = client.call("list_notes", limit=500)
    assert time.monotonic() - started < 2.5  # 60 notes take about 3 s: the read did not wait
    assert page["index_lagging"] is True
    assert not any(n["path"].startswith("Bulk/") for n in page["notes"])
    assert client.call("get_status")["indexed_commit"] != head
    deadline = time.monotonic() + 30
    while client.call("get_status")["indexed_commit"] != head:
        assert time.monotonic() < deadline, "the background job did not finish"
        time.sleep(0.5)
    done = client.call("list_notes", folder="Bulk", limit=500)
    assert done["index_lagging"] is False
    assert len(done["notes"]) == 60
    # A small change is still indexed inline: the very next read already shows it.
    vault.peer.commit_and_push("Bulk/extra.md", "# Extra\n\none more note\n")
    client.advance(31)
    small = client.call("list_notes", folder="Bulk", limit=500)
    assert small["index_lagging"] is False
    assert "Bulk/extra.md" in {n["path"] for n in small["notes"]}


def test_counters_in_get_status_and_logs_are_numbers_only(
    start_vault_server: Start, vault: Vault, captured_logs: list[str]
) -> None:
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    wait_embedded(client)
    head = vault.peer.commit_and_push(
        "Secret Folder/Needle Title.md", "# Needle Title\n\nneedle-body-text-xyz\n"
    )
    status = wait_embedded(client, head=head, timeout=60, interval=1.0)
    counters = status["counters"]
    assert counters
    for key, value in counters.items():
        assert type(value) is int, key
    for key in ("backoff_s", "notes", "chunks", "embeddings_pending", "scheduler_errors"):
        assert type(status[key]) is int, key
    runs = [line for line in captured_logs if "index run:" in line]
    assert runs, "expected index run log lines"
    for line in runs:
        match = re.search(r"index run: (\{.*\}) missing=(\d+)$", line)
        assert match, line
        logged = json.loads(match.group(1))
        assert set(logged) == set(counters)
        assert all(type(v) is int for v in logged.values())
    passes = [line for line in captured_logs if "embed pass:" in line]
    assert passes
    for line in passes:
        assert re.search(r"embed pass: embedded=\d+ of=\d+ duration_ms=\d+$", line), line
    text = "\n".join(captured_logs)
    for marker in ("Needle", "needle-body", "Secret Folder", "Journal", "Projects"):
        assert marker not in text, marker


def test_tightening_exclude_globs_purges_indexed_notes_without_new_commit(
    start_vault_server: Start, vault: Vault
) -> None:
    secret = "Private/secret.md"
    vault.peer.commit_and_push(secret, "# Secret\n\nThe axolotl vault passcode.\n")
    first = start_vault_server()
    wait_embedded(first)
    assert secret in paths_of(first.call("search", query="axolotl"))
    data_dir = str(first.server.data_dir)
    repo_dir = str(first.server.repo_dir)
    # Restart against the exact same data/repo dirs and unchanged Git HEAD, but exclude Private/**.
    second = start_vault_server(
        DATA_DIR=data_dir,
        REPO_DIR=repo_dir,
        EXCLUDE_GLOBS="Private/**",
    )
    assert secret not in paths_of(second.call("search", query="axolotl"))
    assert secret not in {n["path"] for n in second.call("list_notes", limit=500)["notes"]}
