"""P4: reindex tool, scheduler, damaged index, empty repo volume, scheduled git gc."""

from __future__ import annotations

import re
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from .conftest import Client
from .fakeollama.server import FakeOllama
from .test_search import paths_of, wait_embedded
from .test_vault_read import error_of
from .vaultkit import Vault

Start = Callable[..., Client]
ALPHA = "Projects/Alpha.md"


def set_title(client: Client, path: str, title: str) -> None:
    con = sqlite3.connect(f"{client.server.data_dir}/index.db", timeout=30)
    try:
        con.execute("UPDATE notes SET title = ? WHERE path = ?", (title, path))
        con.commit()
    finally:
        con.close()


def title_of(client: Client, path: str) -> str:
    page = client.call("list_notes", limit=500)
    return str(next(n["title"] for n in page["notes"] if n["path"] == path))


def wait_for(check: Callable[[], bool], what: str, timeout: float = 30, step: float = 0.5) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, what
        time.sleep(step)


# --- reindex ------------------------------------------------------------------------------


def test_reindex_full_parses_every_note_again_without_embedding(
    start_vault_server: Start, fakeollama: FakeOllama
) -> None:
    client = start_vault_server()
    wait_embedded(client)
    embedded = fakeollama.inputs_total
    set_title(client, ALPHA, "tampered")  # the index no longer matches the notes
    assert client.call("reindex")["started"] is True  # not full: nothing changed in git
    time.sleep(1.5)
    assert title_of(client, ALPHA) == "tampered"
    client.advance(601)
    assert client.call("reindex", full=True)["started"] is True
    wait_for(lambda: title_of(client, ALPHA) == "Alpha", "full reindex did not repair the title")
    wait_embedded(client, interval=0.5)
    assert fakeollama.inputs_total == embedded  # the embedding cache made it free
    assert paths_of(client.call("search", query="zebra"))[0] == ALPHA


def test_reindex_rate_limited(start_vault_server: Start) -> None:
    client = start_vault_server()
    wait_embedded(client)
    assert client.call("reindex")["started"] is True
    assert error_of(client, "reindex").startswith("RATE_LIMITED:")
    assert error_of(client, "reindex", full=True).startswith("RATE_LIMITED:")
    client.advance(599)
    assert error_of(client, "reindex").startswith("RATE_LIMITED:")
    client.advance(2)  # 601 s after the first call
    assert client.call("reindex", full=True)["started"] is True
    assert error_of(client, "reindex").startswith("RATE_LIMITED:")


def test_reindex_survives_a_restart_in_the_middle(start_vault_server: Start, vault: Vault) -> None:
    last = "Templates/t.md"  # notes are processed in path order: this one comes last
    client = start_vault_server(BRAIN_MCP_TEST_INDEX_DELAY_S="0.6", READ_WAIT_S="0.3")
    first = wait_embedded(client, interval=0.5)
    data_dir = client.server.data_dir
    set_title(client, last, "tampered")
    assert client.call("reindex", full=True)["started"] is True
    wait_for(lambda: client.call("get_status")["reindexing"] is True, "no reindex under way")
    status = client.call("get_status")
    assert status["indexed_commit"] == first["head"]  # the last finished commit, not ""
    assert client.call("search", query="zebra")["results"]  # still searchable meanwhile
    time.sleep(1.0)  # the run takes about 7 s
    assert title_of(client, last) == "tampered"  # the run is not through
    client.server.stop()  # killed in the middle of the full reindex
    second = start_vault_server(DATA_DIR=data_dir)
    wait_for(lambda: title_of(second, last) == "Template", "the restart did not finish the reindex")
    wait_for(lambda: second.call("get_status")["reindexing"] is False, "still reindexing")
    assert second.call("get_status")["indexed_commit"] == vault.peer.head()


# --- scheduler ----------------------------------------------------------------------------


def test_scheduler_survives_exceptions_and_keeps_running(
    start_vault_server: Start, vault: Vault, captured_logs: list[str]
) -> None:
    """Real fault: the remote is gone for several rounds, then it returns with a new commit.

    No read happens in between, so only the scheduler can bring the server to the new head.
    """
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    wait_embedded(client, interval=0.5)
    vault.hide_remote()

    def failed_rounds() -> int:
        return sum("sync failed:" in line for line in captured_logs)

    wait_for(lambda: failed_rounds() >= 3, "fewer than 3 failed rounds seen")
    status = client.call("get_status")
    assert status["last_error_class"] is not None
    assert status["stale"] is True
    vault.restore_remote()
    head = vault.peer.commit_and_push("Resources/after-outage.md", "# After\n\nStill alive.\n")
    wait_for(lambda: client.call("get_status")["indexed_commit"] == head, "scheduler stopped")
    after = client.call("get_status")
    assert after["head"] == head
    assert after["last_error_class"] is None
    assert after["stale"] is False


# --- damaged index, empty volume ------------------------------------------------------------


@pytest.mark.parametrize("damage", ["garbage", "truncated", "flipped"])
def test_corrupt_index_db_is_rebuilt_on_start(
    start_vault_server: Start, captured_logs: list[str], damage: str
) -> None:
    first = start_vault_server()
    before = wait_embedded(first)
    data_dir = first.server.data_dir
    first.server.stop()
    db = Path(data_dir) / "index.db"
    raw = db.read_bytes()
    if damage == "garbage":
        db.write_bytes(b"this is not a database file\n" * 200)
    elif damage == "truncated":
        db.write_bytes(raw[: (len(raw) // 2 // 4096) * 4096])
    else:
        page = (len(raw) // 4096 // 2) * 4096
        db.write_bytes(raw[:page] + b"\xff" * 4096 + raw[page + 4096 :])
    second = start_vault_server(DATA_DIR=data_dir)
    after = wait_embedded(second, interval=0.5)
    assert any("index file unusable" in line for line in captured_logs)
    assert after["notes"] == before["notes"]
    assert after["chunks"] == before["chunks"]
    assert paths_of(second.call("search", query="zebra"))[0] == ALPHA
    con = sqlite3.connect(f"{data_dir}/index.db")
    try:
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        con.close()


def test_empty_repo_volume_reclones_on_start(start_vault_server: Start, vault: Vault) -> None:
    first = start_vault_server()
    wait_embedded(first)
    data_dir, repo = first.server.data_dir, first.server.repo_dir
    first.server.stop()
    shutil.rmtree(repo)
    repo.mkdir()  # a fresh, empty volume
    head = vault.peer.commit_and_push("Resources/while-away.md", "# Away\n\nWritten meanwhile.\n")
    second = start_vault_server(REPO_DIR=str(repo), DATA_DIR=data_dir)
    status = wait_embedded(second, head=head, interval=0.5)
    assert status["repo_ok"] is True
    assert (repo / ".git").is_dir()
    assert (repo / ALPHA).is_file()
    assert (
        "Written meanwhile" in second.call("read_note", path="Resources/while-away.md")["content"]
    )


def test_empty_volume_and_unreachable_remote_recovers_when_the_remote_returns(
    start_vault_server: Start, vault: Vault
) -> None:
    vault.hide_remote()
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    assert client.call("get_status")["repo_ok"] is False
    assert error_of(client, "read_note", path=ALPHA).startswith("GIT_UNAVAILABLE:")
    vault.restore_remote()
    wait_for(lambda: client.call("get_status")["repo_ok"] is True, "the scheduler did not clone")
    wait_embedded(client, interval=0.5)
    assert paths_of(client.call("search", query="zebra"))[0] == ALPHA


# --- scheduled git gc -----------------------------------------------------------------------


def packs(repo: Path) -> int:
    out = subprocess.run(
        ["git", "-C", str(repo), "count-objects", "-v"],
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": "/usr/bin:/usr/local/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null"},
    ).stdout
    match = re.search(r"^packs: (\d+)$", out, re.MULTILINE)
    assert match
    return int(match.group(1))


def test_git_gc_runs_on_schedule_not_inside_a_fetch(
    start_vault_server: Start, vault: Vault
) -> None:
    first = start_vault_server()
    wait_embedded(first, interval=0.5)
    repo, data_dir = first.server.repo_dir, first.server.data_dir
    for i in range(5):  # every fetch leaves one more pack in a partial clone
        vault.peer.commit_and_push(f"Gc/n{i}.md", f"# Gc {i}\n\nnote {i}\n")
        first.advance(31)
        first.call("list_notes")
    assert packs(repo) >= 5
    assert first.call("get_status")["git_gc_runs"] == 0  # the default interval is a day
    first.server.stop()
    second = start_vault_server(
        REPO_DIR=str(repo),
        DATA_DIR=data_dir,
        SYNC_INTERVAL_SEC="1",
        BRAIN_MCP_TEST_GC_INTERVAL_S="2",
    )
    wait_for(lambda: packs(repo) <= 2, "no scheduled gc consolidated the packs")
    wait_for(lambda: second.call("get_status")["git_gc_runs"] >= 1, "gc run not counted")
    head = vault.peer.commit_and_push("Gc/after.md", "# After gc\n\nstill syncs\n")
    wait_for(lambda: second.call("get_status")["head"] == head, "sync broke after gc")
    assert "Gc/after.md" in {n["path"] for n in second.call("list_notes", limit=500)["notes"]}


def test_fetch_never_runs_git_auto_gc(start_vault_server: Start, vault: Vault) -> None:
    """Auto gc would run in the foreground of a fetch, inside its 30 s budget (P2 review).

    The clone is set up so that git *wants* to auto-gc after every fetch (a pre-auto-gc hook
    records the attempt); the server must keep it off.
    """
    client = start_vault_server()
    wait_embedded(client, interval=0.5)
    repo = client.server.repo_dir
    seen = repo.parent / "auto-gc-seen"
    hook = repo / ".git" / "hooks" / "pre-auto-gc"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\necho attempt >> '{seen}'\nexit 1\n")
    hook.chmod(0o755)
    for key, value in (("gc.auto", "1"), ("gc.autoPackLimit", "2"), ("maintenance.auto", "true")):
        subprocess.run(
            ["git", "-C", str(repo), "config", key, value],
            check=True,
            env={"PATH": "/usr/bin:/usr/local/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null"},
        )
    for i in range(5):
        head = vault.peer.commit_and_push(f"Gc/a{i}.md", f"# A{i}\n\nnote {i}\n")
        client.advance(31)
        client.call("list_notes")
        assert client.call("get_status")["head"] == head
    assert packs(repo) >= 5
    assert not seen.exists()
