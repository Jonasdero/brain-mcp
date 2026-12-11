"""Git sync: freshness, debounce, single flight, backoff, timeouts, recovery.

The server clones a real bare remote. Time-dependent behavior runs on the injected
clock (``Client.advance``). Fetches are counted exactly with a wrapper around
git-upload-pack that the clone's ``origin`` points to (tests/vaultkit.py).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .conftest import Client
from .vaultkit import (
    SEED,
    Vault,
    count_runs,
    git,
    git_rc,
    install_upload_pack_wrapper,
    remove_upload_pack_wrapper,
)

Start = Callable[..., Client]
ALPHA = "Projects/Alpha.md"
NEW_ALPHA = "# Alpha\n\nChanged on the peer clone.\n"


def alpha_text(client: Client) -> str:
    return str(client.call("read_note", path=ALPHA)["content"])


def test_remote_change_visible_after_debounce(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server()
    assert alpha_text(client) == SEED[ALPHA]
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    assert alpha_text(client) == SEED[ALPHA]  # inside the debounce window: no fetch
    client.advance(31)
    note = client.call("read_note", path=ALPHA)
    assert note["content"] == NEW_ALPHA
    assert note["stale"] is False
    assert client.call("get_status")["head"] == vault.peer.head()


def test_reads_within_debounce_do_not_fetch(start_vault_server: Start, tmp_path: Path) -> None:
    client = start_vault_server()
    log = tmp_path / "fetches.log"
    install_upload_pack_wrapper(client.server.repo_dir, log)
    for _ in range(3):
        alpha_text(client)
        client.call("list_notes")
    assert count_runs(log) == 0
    client.advance(31)
    alpha_text(client)
    assert count_runs(log) == 1  # the wrapper is really in the path, so 0 above means no fetch
    alpha_text(client)
    assert count_runs(log) == 1


def test_concurrent_reads_trigger_single_fetch(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server()
    log = tmp_path / "fetches.log"
    install_upload_pack_wrapper(client.server.repo_dir, log, sleep_s=1)
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    client.advance(31)
    with ThreadPoolExecutor(20) as pool:
        results = list(pool.map(lambda _: alpha_text(client), range(20)))
    # Every caller waited for the one shared sync, so every caller sees the new commit.
    assert results == [NEW_ALPHA] * 20
    # One sync contacts the remote at most twice: the fetch, and the download of the one new
    # blob when the fast-forward checks it out. Twenty separate syncs would be 20 to 40 runs.
    assert 1 <= count_runs(log) <= 2


def test_remote_unreachable_reports_stale_with_class(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server()
    alpha_text(client)
    vault.hide_remote()
    client.advance(31)
    first = client.call("read_note", path=ALPHA)
    assert first["content"] == SEED[ALPHA]  # served from the local clone
    assert first["stale"] is True
    assert first["error_class"] == "network"
    status = client.call("get_status")
    assert status["stale"] is True
    assert status["last_error_class"] == "network"
    assert status["backoff_s"] == 30
    # A second read inside the debounce window answers at once, still stale.
    started = time.monotonic()
    again = client.call("read_note", path=ALPHA)
    assert time.monotonic() - started < 1
    assert again["stale"] is True
    # A second failure doubles the backoff (60 s). The remote comes back, but reads inside the
    # backoff window must not try it (F10); the first read after the window sees the new commit.
    client.advance(31)
    assert client.call("read_note", path=ALPHA)["stale"] is True
    assert client.call("get_status")["backoff_s"] == 60
    vault.restore_remote()
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    client.advance(31)  # debounce passed, backoff not
    inside = client.call("read_note", path=ALPHA)
    assert inside["stale"] is True
    assert inside["content"] == SEED[ALPHA]
    client.advance(31)
    after = client.call("read_note", path=ALPHA)
    assert after["stale"] is False
    assert after["content"] == NEW_ALPHA
    assert client.call("get_status")["backoff_s"] == 0


def test_remote_offline_after_sync_reads_answer_within_2s(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server()
    alpha_text(client)
    client.call("list_notes")
    vault.hide_remote()
    client.advance(31)
    for name, args in (
        ("read_note", {"path": ALPHA}),
        ("list_notes", {}),
        ("recent_changes", {"limit": 5}),
        ("read_note", {"path": "Projects/Beta.md"}),
    ):
        started = time.monotonic()
        result = client.call(name, **args)
        assert time.monotonic() - started < 2, name
        assert result["stale"] is True, name
    assert client.call("recent_changes", limit=1)["commits"][0]["subject"].startswith("peer:")


def test_new_md_blob_after_ff_is_present_locally(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server()
    alpha_text(client)
    vault.peer.commit_and_push("Projects/New.md", "# New\n\nFresh note.\n")
    client.advance(31)
    assert client.call("read_note", path="Projects/New.md")["content"] == "# New\n\nFresh note.\n"
    repo = client.server.repo_dir
    assert (repo / "Projects/New.md").read_text() == "# New\n\nFresh note.\n"
    sha = git(repo, "rev-parse", "HEAD:Projects/New.md")
    # present without a lazy fetch: the server never needs the remote to read it again
    git(repo, "cat-file", "-e", sha, extra_env={"GIT_NO_LAZY_FETCH": "1"})


def test_hanging_remote_times_out_and_releases_lock(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server(BRAIN_MCP_TEST_GIT_TIMEOUT_S="2", READ_WAIT_S="6")
    alpha_text(client)
    repo = client.server.repo_dir
    install_upload_pack_wrapper(repo, tmp_path / "hang.log", sleep_s=60)
    client.advance(31)
    started = time.monotonic()
    hung = client.call("read_note", path=ALPHA)
    assert time.monotonic() - started < 5
    assert hung["stale"] is True
    assert hung["error_class"] == "timeout"
    assert hung["content"] == SEED[ALPHA]
    # The lock is free again: with a healthy remote the next attempt after the backoff works.
    remove_upload_pack_wrapper(repo)
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    client.advance(61)
    after = client.call("read_note", path=ALPHA)
    assert after["stale"] is False
    assert after["content"] == NEW_ALPHA


def test_stale_git_lock_at_runtime_is_cleaned_and_sync_recovers(
    start_vault_server: Start, vault: Vault
) -> None:
    """A SIGKILLed git leaves index.lock behind: reads must not stay stale until a restart."""
    client = start_vault_server()
    alpha_text(client)
    repo = client.server.repo_dir
    (repo / ".git" / "index.lock").write_text("")
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    client.advance(31)
    failed = client.call("read_note", path=ALPHA)
    assert failed["stale"] is True and failed["error_class"] == "other"
    client.advance(31)  # backoff over: the next attempt removes the lock first
    after = client.call("read_note", path=ALPHA)
    assert after["stale"] is False and after["content"] == NEW_ALPHA
    assert not (repo / ".git" / "index.lock").exists()


def test_slow_sync_answers_stale_sync_slow_and_finishes_in_background(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server(READ_WAIT_S="1")
    alpha_text(client)
    repo = client.server.repo_dir
    install_upload_pack_wrapper(repo, tmp_path / "slow.log", sleep_s=3)
    vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    client.advance(31)
    started = time.monotonic()
    slow = client.call("read_note", path=ALPHA)
    assert time.monotonic() - started < 2.5
    assert slow["stale"] is True
    assert slow["stale_reason"] == "sync_slow"
    assert slow["content"] == SEED[ALPHA]
    deadline = time.monotonic() + 10
    while client.call("get_status")["head"] != vault.peer.head():
        assert time.monotonic() < deadline, "background sync did not finish"
        time.sleep(0.2)
    assert alpha_text(client) == NEW_ALPHA


def test_remote_rewritten_history_resets_cleanly(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server()
    alpha_text(client)
    new_head = vault.peer.force_rewrite()
    client.advance(31)
    assert client.call("read_note", path="Projects/Beta.md")["content"].endswith("Rewritten.\n")
    repo = client.server.repo_dir
    assert git(repo, "rev-parse", "HEAD") == new_head
    assert git(repo, "status", "--porcelain") == ""
    assert client.call("get_status")["stale"] is False


def test_dirty_worktree_after_crash_recovered_on_start(
    start_vault_server: Start, tmp_path: Path
) -> None:
    first = start_vault_server()
    alpha_text(first)
    repo = first.server.repo_dir
    data_dir = first.server.data_dir
    first.server.stop()
    (repo / ALPHA).write_text("half-written garbage\n")
    (repo / "junk.md").write_text("untracked\n")
    (repo / "Projects/staged.md").write_text("staged\n")
    git(repo, "add", "--", "Projects/staged.md")
    second = start_vault_server(REPO_DIR=str(repo), DATA_DIR=data_dir)
    assert (repo / ALPHA).read_text() == SEED[ALPHA]
    assert not (repo / "junk.md").exists()
    assert not (repo / "Projects/staged.md").exists()
    assert git(repo, "status", "--porcelain") == ""
    assert alpha_text(second) == SEED[ALPHA]


def test_unpushed_commit_after_crash_is_dropped_on_start(
    start_vault_server: Start, vault: Vault
) -> None:
    first = start_vault_server()
    alpha_text(first)
    repo = first.server.repo_dir
    data_dir = first.server.data_dir
    first.server.stop()
    (repo / ALPHA).write_text("committed but never pushed\n")
    git(repo, "add", "--", ALPHA)
    git(repo, "commit", "-q", "-m", "local crash commit")
    assert git(repo, "rev-parse", "HEAD") != vault.peer.head()
    second = start_vault_server(REPO_DIR=str(repo), DATA_DIR=data_dir)
    assert git(repo, "rev-parse", "HEAD") == vault.peer.head()
    assert alpha_text(second) == SEED[ALPHA]
    assert git(repo, "status", "--porcelain") == ""


def test_clone_is_created_on_start_from_the_configured_remote(
    start_vault_server: Start, vault: Vault
) -> None:
    first = start_vault_server()
    repo = first.server.repo_dir
    assert (repo / ".git").exists()
    assert git(repo, "config", "--get", "remote.origin.url") == vault.url


def test_sparse_clone_has_no_binaries_and_no_dot_dirs(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server()
    repo = client.server.repo_dir
    assert (repo / ALPHA).is_file()
    assert (repo / "AGENTS.md").is_file()
    assert not (repo / "bin.png").exists()
    assert not (repo / ".obsidian").exists()
    assert not (repo / ".claude").exists()
    blob = git(repo, "rev-parse", "HEAD:bin.png")
    # not a local object: the binary was never downloaded, and no lazy fetch is allowed
    assert git_rc(repo, "cat-file", "-e", blob, extra_env={"GIT_NO_LAZY_FETCH": "1"}) != 0
    # The server still lists exactly the allowed notes.
    assert "bin.png" not in {n["path"] for n in client.call("list_notes", limit=500)["notes"]}


def test_scheduler_syncs_without_reads(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    head = vault.peer.commit_and_push(ALPHA, NEW_ALPHA)
    deadline = time.monotonic() + 15
    while client.call("get_status")["head"] != head:
        assert time.monotonic() < deadline, "the scheduler did not sync"
        time.sleep(0.3)
    while client.call("get_status")["indexed_commit"] != head:
        assert time.monotonic() < deadline, "the scheduler did not index"
        time.sleep(0.3)


def test_sync_logs_have_no_paths_or_content(
    start_vault_server: Start, vault: Vault, captured_logs: list[str], tmp_path: Path
) -> None:
    client = start_vault_server()
    alpha_text(client)
    client.call("list_notes")
    vault.hide_remote()
    client.advance(31)
    client.call("read_note", path=ALPHA)
    vault.restore_remote()
    vault.peer.commit_and_push(ALPHA, "# Alpha\n\nsecret-marker-text\n")
    client.advance(120)
    client.call("read_note", path=ALPHA)
    text = "\n".join(captured_logs)
    assert text, "expected sync log lines"
    for marker in ("remote.git", "Alpha", "zebra", "secret-marker-text", str(tmp_path), "Projects"):
        assert marker not in text, marker


def test_history_reads_never_lazy_fetch_blobs(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    """F1: a rename with edits in a dot folder needs blobs that the sparse clone never downloaded.

    Rename detection in ``git log`` would fetch them from the remote; the server must not.
    """
    client = start_vault_server()
    alpha_text(client)
    plugin = "\n".join(f"line {n} of the plugin readme" for n in range(40)) + "\n"
    vault.peer.commit_and_push(".obsidian/plugins/readme.md", plugin)
    vault.peer.git("mv", ".obsidian/plugins/readme.md", ".obsidian/plugins/readme-new.md")
    vault.peer.write(".obsidian/plugins/readme-new.md", plugin + "one more line\n")
    vault.peer.git("add", "--", ".obsidian/plugins/readme-new.md")
    vault.peer.git("commit", "-q", "-m", "peer: rename with edit")
    vault.peer.git("push", "-q", "origin", "HEAD:main")
    log = tmp_path / "fetches.log"
    install_upload_pack_wrapper(client.server.repo_dir, log)
    client.advance(31)
    changes = client.call("recent_changes", limit=5)  # one sync, then history reads
    client.call("list_notes", limit=500)  # indexing reads the history for modification times
    assert changes["commits"][0]["subject"] == "peer: Journal/2026-10-02.md"
    assert count_runs(log) == 1  # the sync's own fetch; no blob was fetched on the side


def test_sync_age_check_fails_after_30_minutes_without_a_good_sync_but_liveness_stays_green(
    start_vault_server: Start, vault: Vault
) -> None:
    """A long sync failure fails only the separate sync-age check; the container healthcheck stays live."""
    import os

    from brain_mcp import healthcheck
    from brain_mcp.config import SYNC_MARKER

    from .conftest import make_env

    client = start_vault_server()
    alpha_text(client)  # a sync worked: the marker is fresh
    srv = client.server
    env = make_env(srv.data_dir, srv.secrets_dir)
    env["BRAIN_MCP_PORT"] = srv.base_url.rsplit(":", 1)[1]
    assert healthcheck.check(env) is True
    assert healthcheck.sync_age_ok(env) is True
    marker = os.path.join(srv.data_dir, SYNC_MARKER)
    old = os.stat(marker).st_mtime - 3600  # the last good sync is an hour old
    os.utime(marker, (old, old))
    assert healthcheck.sync_age_ok(env) is False
    assert healthcheck.check(env) is True  # liveness: the proxy must keep serving stale reads
    vault.hide_remote()
    client.advance(31)
    assert client.call("read_note", path=ALPHA)["stale"] is True  # failures do not refresh it
    assert healthcheck.sync_age_ok(env) is False
    assert healthcheck.check(env) is True
    vault.restore_remote()
    client.advance(61)
    assert client.call("read_note", path=ALPHA)["stale"] is False  # a success does
    assert healthcheck.sync_age_ok(env) is True
