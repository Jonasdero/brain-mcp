"""P6: the write tools, end to end.

Real server, real OAuth and MCP protocol, real git: the vault is a bare remote with a "peer"
clone (tests/vaultkit.py). A concurrent push of the peer clone, a rejecting remote and a slow remote
are simulated with server-side hooks of the bare remote and a wrapper around git-upload-pack,
never by changing the code under test.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from brain_mcp.allowlist import ALL_TOOLS, LOCAL_WRITE_TOOLS, READ_TOOLS, WRITE_TOOLS

from .conftest import Client, Server, ToolError, mcp_initialize, mcp_rpc, obtain_tokens
from .fakeollama.server import FakeOllama
from .test_search import paths_of, wait_embedded
from .vaultkit import SEED, Vault, git, git_rc, install_upload_pack_wrapper

Start = Callable[..., Client]
ENABLED = {
    "WRITE_TOOLS_ENABLED": "1",
    "GIT_AUTHOR_EMAIL": "brain-bot@example.invalid",
}
ALPHA = "Projects/Alpha.md"
BETA = "Projects/Beta.md"
MEMORY = "Journal/claude-notes.md"
REPO_ROOT = Path(__file__).resolve().parent.parent


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def code_of(client: Client, name: str, **arguments: Any) -> str:
    """The error text of a write call that must fail (starts with the error code)."""
    try:
        client.call(name, **arguments)
    except ToolError as caught:
        text = str(caught)
    else:
        pytest.fail(f"{name} did not fail: {sorted(arguments)}")
    return text.removeprefix(f"Error executing tool {name}: ")


def remote_head(vault: Vault) -> str:
    return git(vault.remote_dir, "rev-parse", "main")


def remote_count(vault: Vault) -> int:
    return int(git(vault.remote_dir, "rev-list", "--count", "main"))


def remote_file(vault: Vault, path: str) -> str:
    return git(vault.remote_dir, "show", f"main:{path}") + "\n"


def remote_raw(vault: Vault, path: str) -> str:
    done = subprocess.run(
        ["git", "show", f"main:{path}"],
        cwd=vault.remote_dir,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return done.stdout.decode()


def assert_clean_clone(client: Client) -> None:
    """INV: the server clone is clean and HEAD equals origin/main."""
    repo = client.server.repo_dir
    assert git(repo, "status", "--porcelain") == ""
    assert git(repo, "rev-parse", "HEAD") == git(repo, "rev-parse", "origin/main")
    assert git(repo, "rev-list", "--count", "origin/main..HEAD") == "0"


def install_hook(
    vault: Vault,
    log: Path,
    *,
    peer_pushes: int = 0,
    peer_file: str = BETA,
    sleep_s: float = 0,
    reject: bool = False,
    peer_line: str = "concurrent peer line %s",
) -> None:
    """A pre-receive hook in the bare remote.

    Every push of the server appends a line to ``log``. The first ``peer_pushes`` times the hook
    makes the peer clone commit and push a change of ``peer_file`` while the server's push is still
    running, so the server's own update of ``main`` then fails. ``reject`` refuses every push.
    The peer's own (nested) pushes pass without any action.
    """
    peer = vault.peer.path
    script = f"""#!/bin/sh
[ -n "$BRAIN_HOOK_NESTED" ] && exit 0
echo run >> '{log}'
n=$(wc -l < '{log}')
{f"sleep {sleep_s}" if sleep_s else ""}
{"exit 1" if reject else ""}
if [ "$n" -le {peer_pushes} ]; then
  env -i PATH="$PATH" HOME=/tmp BRAIN_HOOK_NESTED=1 GIT_CONFIG_GLOBAL=/dev/null \\
    GIT_AUTHOR_NAME=Peer GIT_AUTHOR_EMAIL=peer@example.invalid \\
    GIT_COMMITTER_NAME=Peer GIT_COMMITTER_EMAIL=peer@example.invalid sh -c '
    cd "{peer}" &&
    printf "{peer_line}\\n" "$0" >> "{peer_file}" &&
    git add -- "{peer_file}" && git commit -q -m "peer: concurrent $0" &&
    git push -q origin HEAD:main' "$n" || exit 1
fi
exit 0
"""
    hook = vault.remote_dir / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(script)
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR)


def pushes(log: Path) -> int:
    return len(log.read_text().splitlines()) if log.exists() else 0


# --- creating and appending -------------------------------------------------------------


def test_append_creates_one_commit_with_prefix_and_author_visible_in_peer_clone(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    before = remote_count(vault)
    path = "Journal/2026-10-11.md"
    result = client.call("append_note", path=path, text="- first entry")
    assert result["created"] is True
    assert result["path"] == path
    assert remote_count(vault) == before + 1  # exactly one commit
    vault.peer.git("pull", "-q", "--ff-only", "origin", "main")
    fmt = "%an|%ae|%cn|%s"
    assert vault.peer.git("log", "-1", f"--format={fmt}") == (
        f"Brain MCP Bot|brain-bot@example.invalid|brain-mcp|mcp: append_note {path}"
    )
    assert vault.peer.git("log", "-1", "--format=%H") == result["commit"]
    assert (vault.peer.path / path).read_text() == "- first entry\n"
    assert result["content_sha"] == sha("- first entry\n")
    assert_clean_clone(client)
    # the second append adds a line to the existing note, in a second commit
    again = client.call("append_note", path=path, text="- second entry\n")
    assert again["created"] is False
    assert remote_count(vault) == before + 2
    assert remote_raw(vault, path) == "- first entry\n- second entry\n"
    assert again["content_sha"] == sha("- first entry\n- second entry\n")
    assert_clean_clone(client)


def test_append_under_heading_and_missing_heading_not_found(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    original = remote_raw(vault, ALPHA)
    client.call("append_note", path=ALPHA, text="Added line.", heading="Plan")
    new = remote_raw(vault, ALPHA)
    # at the end of the "Plan" section (after its code fence), before "## Notes"
    assert new == original.replace("print('x')\n```\n\n", "print('x')\n```\nAdded line.\n\n")
    assert new.index("Added line.") < new.index("## Notes")
    before = remote_count(vault)
    for heading in ("No such heading", "not a heading"):  # the second one is inside a code fence
        assert code_of(client, "append_note", path=ALPHA, text="x", heading=heading).startswith(
            "NOT_FOUND"
        )
    assert remote_count(vault) == before
    # two headings of one name are ambiguous
    vault.peer.git("pull", "-q", "--ff-only", "origin", "main")
    vault.peer.commit_and_push("Resources/dup.md", "## Dup\n\nA\n\n## Dup\n\nB\n")
    client.advance(31)
    assert code_of(
        client, "append_note", path="Resources/dup.md", text="x", heading="Dup"
    ).startswith("NOT_UNIQUE")
    assert remote_count(vault) == before + 1  # only the peer's commit


# --- edit and hash ----------------------------------------------------------------------


def test_edit_requires_unique_match_not_found_not_unique(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    text = remote_raw(vault, ALPHA)
    h = sha(text)
    before = remote_count(vault)
    assert code_of(
        client, "edit_note", path=ALPHA, old_str="no such text", new_str="x", if_hash=h
    ).startswith("NOT_FOUND")
    assert code_of(client, "edit_note", path=ALPHA, old_str="#", new_str="x", if_hash=h).startswith(
        "NOT_UNIQUE"
    )
    assert code_of(client, "edit_note", path=ALPHA, old_str="", new_str="x", if_hash=h).startswith(
        "INVALID_ARGUMENT"
    )
    assert code_of(
        client, "edit_note", path="Projects/Missing.md", old_str="a", new_str="b", if_hash=h
    ).startswith("NOT_FOUND")
    assert remote_count(vault) == before
    result = client.call(
        "edit_note", path=ALPHA, old_str="zebra team", new_str="giraffe team", if_hash=h
    )
    assert remote_count(vault) == before + 1
    assert remote_raw(vault, ALPHA) == text.replace("zebra team", "giraffe team")
    assert result["content_sha"] == sha(text.replace("zebra team", "giraffe team"))
    assert git(vault.remote_dir, "log", "-1", "--format=%s", "main") == f"mcp: edit_note {ALPHA}"
    assert_clean_clone(client)


def test_edit_hash_mismatch_no_commit(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    read = client.call("read_note", path=BETA)
    stale = read["content_sha"]
    vault.peer.commit_and_push(BETA, read["content"] + "Peer added this.\n")
    before = remote_count(vault)
    head = remote_head(vault)
    # the server syncs first and sees that the note is no longer the version the caller read
    assert code_of(
        client, "edit_note", path=BETA, old_str="See", new_str="Look at", if_hash=stale
    ).startswith("HASH_MISMATCH")
    assert code_of(
        client, "edit_note", path=BETA, old_str="See", new_str="Look at", if_hash="0" * 64
    ).startswith("HASH_MISMATCH")
    assert remote_count(vault) == before
    assert remote_head(vault) == head
    assert_clean_clone(client)


def test_write_without_hash_only_creates(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    path = "Resources/new-note.md"
    assert client.call("write_note", path=path, content="# New\n\nbody\n")["created"] is True
    before = remote_count(vault)
    # without if_hash an existing note is never replaced
    assert code_of(client, "write_note", path=path, content="# Other\n").startswith("HASH_MISMATCH")
    assert code_of(client, "write_note", path=ALPHA, content="# Other\n").startswith(
        "HASH_MISMATCH"
    )
    assert code_of(
        client, "write_note", path=path, content="# Other\n", if_hash="1" * 64
    ).startswith("HASH_MISMATCH")
    assert remote_count(vault) == before
    assert remote_raw(vault, path) == "# New\n\nbody\n"
    # with the hash of the current version it replaces
    done = client.call(
        "write_note", path=path, content="# Replaced\n", if_hash=sha("# New\n\nbody\n")
    )
    assert done["created"] is False
    assert remote_raw(vault, path) == "# Replaced\n"
    assert remote_count(vault) == before + 1
    # a hash for a note that does not exist is NOT_FOUND
    assert code_of(
        client, "write_note", path="Resources/ghost.md", content="x", if_hash=sha("x")
    ).startswith("NOT_FOUND")


# --- concurrency with the peer clone -----------------------------------------------------------


def test_concurrent_remote_commit_reapplies_on_new_base(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server(**ENABLED)
    log = tmp_path / "pushes.log"
    # the peer clone pushes a change of the same note while the server's push is running
    install_hook(vault, log, peer_pushes=1, peer_file=BETA)
    before = remote_count(vault)
    result = client.call("append_note", path=BETA, text="Server line.")
    assert pushes(log) == 2  # the rejected push and the one on the new base
    assert remote_count(vault) == before + 2  # the peer's commit and exactly one of ours
    final = remote_raw(vault, BETA)
    assert final.count("concurrent peer line") == 1
    assert final.count("Server line.") == 1
    assert final.endswith("concurrent peer line 1\nServer line.\n")
    assert git(vault.remote_dir, "rev-list", "--merges", "--count", "main") == "0"
    assert result["commit"] == remote_head(vault)
    assert result["content_sha"] == sha(final)
    assert_clean_clone(client)
    assert git(client.server.repo_dir, "rev-parse", "origin/main") == remote_head(vault)


def test_push_that_arrived_but_looks_failed_counts_as_success(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    # The remote takes the push, then the connection "breaks" (exit 1) after the peer clone pushed
    # another change of the same note on top. The server must find its commit by identity on
    # the remote: success, and no second append of the same text.
    client = start_vault_server(**ENABLED)
    peer = vault.peer.path
    wrapper = tmp_path / "receive-pack-lost-answer.sh"
    wrapper.write_text(
        "#!/bin/sh\n"
        'git-receive-pack "$@" || exit 1\n'
        'env -i PATH="$PATH" HOME=/tmp GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=Peer '
        "GIT_AUTHOR_EMAIL=peer@example.invalid GIT_COMMITTER_NAME=Peer "
        "GIT_COMMITTER_EMAIL=peer@example.invalid sh -c '\n"
        f'  cd "{peer}" && git pull -q --ff-only origin main &&\n'
        f'  printf "peer after server\\n" >> "{BETA}" &&\n'
        f'  git add -- "{BETA}" && git commit -q -m "peer: after" &&\n'
        "  git push -q origin HEAD:main' || exit 1\n"
        "exit 1\n"
    )
    wrapper.chmod(0o755)
    git(client.server.repo_dir, "config", "remote.origin.receivepack", str(wrapper))
    before = remote_count(vault)
    result = client.call("append_note", path=BETA, text="Server line.")
    assert remote_count(vault) == before + 2  # ours and the peer's, no duplicate of ours
    assert remote_raw(vault, BETA).count("Server line.") == 1
    assert remote_raw(vault, BETA).endswith("Server line.\npeer after server\n")
    assert result["commit"] != remote_head(vault)
    assert git_rc(vault.remote_dir, "merge-base", "--is-ancestor", result["commit"], "main") == 0
    assert_clean_clone(client)


def test_push_rejected_by_hook_without_remote_move_gives_unknown_outcome(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server(**ENABLED)
    log = tmp_path / "pushes.log"
    install_hook(vault, log, reject=True)
    before, head = remote_count(vault), remote_head(vault)
    text = code_of(client, "append_note", path=BETA, text="Never lands.")
    assert text.startswith("GIT_UNAVAILABLE")
    assert "unknown" in text and "read_note" in text
    assert pushes(log) == 1  # the transaction does not retry when the remote did not move
    assert remote_count(vault) == before and remote_head(vault) == head
    assert_clean_clone(client)
    # nothing is stuck: after the hook is gone the same write works
    (vault.remote_dir / "hooks" / "pre-receive").unlink()
    client.call("append_note", path=BETA, text="Lands now.")
    assert remote_raw(vault, BETA).endswith("Lands now.\n")
    assert "Never lands." not in remote_raw(vault, BETA)
    assert_clean_clone(client)


@pytest.mark.parametrize("scenario", ["edit_with_hash", "append_every_time"])
def test_conflicting_remote_edit_gives_hash_mismatch_or_conflict_and_clean_clone(
    start_vault_server: Start, vault: Vault, tmp_path: Path, scenario: str
) -> None:
    client = start_vault_server(**ENABLED)
    log = tmp_path / "pushes.log"
    before = remote_count(vault)
    if scenario == "edit_with_hash":
        # the peer clone changes the note between the caller's read and the push: on the new base the
        # hash no longer matches, so the edit must not be applied
        install_hook(vault, log, peer_pushes=1, peer_file=BETA)
        h = client.call("read_note", path=BETA)["content_sha"]
        text = code_of(client, "edit_note", path=BETA, old_str="See", new_str="Look", if_hash=h)
        assert text.startswith("HASH_MISMATCH")
        assert pushes(log) == 1
        assert remote_count(vault) == before + 1  # only the peer's commit
        assert "Look" not in remote_raw(vault, BETA)
    else:
        # the peer clone wins the race twice: one retry only, then CONFLICT
        install_hook(vault, log, peer_pushes=5, peer_file=BETA)
        text = code_of(client, "append_note", path=BETA, text="Server line.")
        assert text.startswith("CONFLICT")
        assert pushes(log) == 2
        assert remote_count(vault) == before + 2  # the peer's two commits
        assert "Server line." not in remote_raw(vault, BETA)
    assert_clean_clone(client)
    assert git(client.server.repo_dir, "rev-parse", "origin/main") == remote_head(vault)


@pytest.mark.parametrize("failure", ["push_url_broken", "remote_gone"])
def test_push_network_failure_leaves_clean_clone_and_unknown_outcome(
    start_vault_server: Start, vault: Vault, failure: str
) -> None:
    client = start_vault_server(**ENABLED)
    repo = client.server.repo_dir
    before, head = remote_count(vault), remote_head(vault)
    if failure == "push_url_broken":
        git(repo, "config", "remote.origin.pushurl", "file:///nonexistent/brain-push.git")
        text = code_of(client, "append_note", path=BETA, text="Lost.")
        assert text.startswith("GIT_UNAVAILABLE")
        assert "unknown" in text  # the fetch worked, origin did not move: outcome is unknown
        git(repo, "config", "--unset", "remote.origin.pushurl")
    else:
        vault.hide_remote()
        text = code_of(client, "append_note", path=BETA, text="Lost.")
        assert text.startswith("GIT_UNAVAILABLE")
        assert "unknown" not in text  # nothing was tried: the base could not be refreshed
        vault.restore_remote()
    assert remote_count(vault) == before and remote_head(vault) == head
    assert_clean_clone(client)
    client.call("append_note", path=BETA, text="Found.")
    assert remote_raw(vault, BETA).endswith("Found.\n")
    assert "Lost." not in remote_raw(vault, BETA)
    assert_clean_clone(client)


def test_concurrent_reads_during_write_all_finish_exactly_one_push(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    client = start_vault_server(**ENABLED)
    log = tmp_path / "pushes.log"
    install_hook(vault, log, sleep_s=1.5)  # the write holds the git lock for a while
    client.advance(31)  # every read wants a sync
    client.http.timeout = 60
    with ThreadPoolExecutor(max_workers=21) as pool:
        write = pool.submit(client.call, "append_note", path=BETA, text="Under load.")
        time.sleep(0.4)
        reads = [pool.submit(client.call, "read_note", path=ALPHA) for _ in range(20)]
        outcomes = [r.result(timeout=60) for r in reads]
        written = write.result(timeout=60)
    assert all(o["path"] == ALPHA and o["content"] for o in outcomes)
    assert pushes(log) == 1
    assert written["created"] is False
    assert remote_raw(vault, BETA).endswith("Under load.\n")
    assert_clean_clone(client)


def test_write_budget_allows_full_retry(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    # Every network operation takes about 1 s and may take 2.5 s. A write that needs a fetch,
    # a rejected push, a fetch with a lazy blob download and a second push takes far longer than
    # one operation's timeout, but stays inside the total budget (5 x the operation timeout).
    client = start_vault_server(BRAIN_MCP_TEST_GIT_TIMEOUT_S="2.5", **ENABLED)
    client.http.timeout = 60
    install_upload_pack_wrapper(client.server.repo_dir, tmp_path / "fetches.log", sleep_s=1)
    log = tmp_path / "pushes.log"
    install_hook(vault, log, peer_pushes=1, peer_file=BETA, sleep_s=1)
    started = time.monotonic()
    client.call("append_note", path=BETA, text="Slow but done.")
    elapsed = time.monotonic() - started
    assert pushes(log) == 2
    assert 2.5 < elapsed < 12.5, elapsed
    assert remote_raw(vault, BETA).endswith("concurrent peer line 1\nSlow but done.\n")
    assert_clean_clone(client)


def test_parallel_writes_serialized_both_committed(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    client.http.timeout = 60
    before = remote_count(vault)
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [
            pool.submit(client.call, "append_note", path="Journal/par-a.md", text="a1"),
            pool.submit(client.call, "append_note", path="Journal/par-b.md", text="b1"),
            pool.submit(client.call, "append_note", path=BETA, text="beta one"),
            pool.submit(client.call, "append_note", path=BETA, text="beta two"),
        ]
        results = [j.result(timeout=60) for j in jobs]
    assert len({r["commit"] for r in results}) == 4
    assert remote_count(vault) == before + 4
    assert git(vault.remote_dir, "rev-list", "--merges", "--count", "main") == "0"
    assert remote_raw(vault, "Journal/par-a.md") == "a1\n"
    assert remote_raw(vault, "Journal/par-b.md") == "b1\n"
    beta = remote_raw(vault, BETA)
    assert "beta one\n" in beta and "beta two\n" in beta  # both appends, none lost
    assert_clean_clone(client)


def slow_gc_shim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a ``git`` first on PATH that sleeps 20 s for ``gc`` and runs the real git otherwise."""
    shim = tmp_path / "shim"
    shim.mkdir()
    started = tmp_path / "gc-started"
    wrapper = shim / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do\n'
        f'  if [ "$a" = gc ]; then touch "{started}"; sleep 20; exit 0; fi\n'
        "done\n"
        f'exec "{shutil.which("git")}" "$@"\n'
    )
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}:{os.environ['PATH']}")
    return started


def test_scheduled_gc_does_not_starve_a_write(
    start_vault_server: Start,
    vault: Vault,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A git wrapper makes `git gc` last 20 s (everything else runs the real git). The
    # scheduler starts it at once; a write must not wait for it.
    started = slow_gc_shim(tmp_path, monkeypatch)
    client = start_vault_server(BRAIN_MCP_TEST_GC_INTERVAL_S="1", SYNC_INTERVAL_SEC="1", **ENABLED)
    client.http.timeout = 60
    deadline = time.monotonic() + 20
    while not started.exists():
        assert time.monotonic() < deadline, "the scheduled gc never started"
        time.sleep(0.1)
    began = time.monotonic()
    client.call("append_note", path=BETA, text="During gc.")
    assert time.monotonic() - began < 8  # not behind a 20 s gc
    assert remote_raw(vault, BETA).endswith("During gc.\n")
    assert_clean_clone(client)


# --- what may be written ----------------------------------------------------------------

FORBIDDEN = [
    ("AGENTS.md", "FORBIDDEN_PATH"),
    ("x/CLAUDE.md", "FORBIDDEN_PATH"),
    ("Projects/CLAUDE.md", "FORBIDDEN_PATH"),
    ("Projects/sub/agents.md", "FORBIDDEN_PATH"),
    ("Areas/MEMORY.md", "FORBIDDEN_PATH"),
    ("Resources/Gemini.md", "FORBIDDEN_PATH"),
    (".github/w.md", "FORBIDDEN_PATH"),
    (".obsidian/x.md", "FORBIDDEN_PATH"),
    ("Journal/.hidden.md", "FORBIDDEN_PATH"),
    ("projects/lower.md", "FORBIDDEN_PATH"),
    ("Journal/a.txt", "FORBIDDEN_PATH"),
    ("Projects/link.md", "FORBIDDEN_PATH"),  # a symlink in the repository
    ("Projects/d.md/x.md", "FORBIDDEN_PATH"),  # a symlink on the way (not the last segment)
    ("Projects/X/CLAUDE.local.md", "FORBIDDEN_PATH"),
    ("Projects/X/AGENTS.override.md", "FORBIDDEN_PATH"),
    ("Projects/X/gemini-notes.md", "FORBIDDEN_PATH"),
    ("Projects/X/team.instructions.md", "FORBIDDEN_PATH"),
    ("Projects/X/SKILL.md", "FORBIDDEN_PATH"),
    ("Projects/X/AGENT.md", "FORBIDDEN_PATH"),
    ("Projects/X/QWEN.md", "FORBIDDEN_PATH"),
    ("Projects/X/WARP.md", "FORBIDDEN_PATH"),
    ("Journal/CRUSH.md/x.md", "FORBIDDEN_PATH"),
    ("Journal/CLAUDE.md/x.md", "FORBIDDEN_PATH"),  # a FOLDER named like an agent file
    ("Journal/AGENTS\u200b.md", "INVALID_PATH"),  # zero-width space
    ("Journal/\u202eolleh.md", "INVALID_PATH"),  # bidi override
    ("Journal/\x85x.md", "INVALID_PATH"),  # C1 control
    ("Journal/\u2028x.md", "INVALID_PATH"),  # line separator
    ("Journal/\ud800.md", "INVALID_PATH"),  # lone surrogate
    ("Projects/sub/x.md", "FORBIDDEN_PATH"),  # case twin of the folder Projects/Sub
    ("../Journal/x.md", "INVALID_PATH"),
    ("Journal/../Projects/x.md", "INVALID_PATH"),
    ("/Journal/x.md", "INVALID_PATH"),
    ("Journal\\x.md", "INVALID_PATH"),
    ("Journal//x.md", "INVALID_PATH"),
    ("", "INVALID_PATH"),
    ("Projects/alpha.md", "INVALID_PATH"),  # case-insensitive twin of Alpha.md
    ("Projects/x\x00.md", "INVALID_PATH"),
]


def test_forbidden_targets_rejected(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.symlink_and_push("Projects/link.md", "Alpha.md")
    vault.peer.symlink_and_push("Projects/d.md", "../Archive")
    vault.peer.commit_and_push("Projects/Sub/y.md", "# y\n")
    client = start_vault_server(**ENABLED)
    before, head = remote_count(vault), remote_head(vault)
    for path, expected in FORBIDDEN:
        for name, args in (
            ("append_note", {"text": "x"}),
            ("write_note", {"content": "x"}),
            ("edit_note", {"old_str": "a", "new_str": "b", "if_hash": "0" * 64}),
        ):
            text = code_of(client, name, path=path, **args)
            assert text.startswith(expected), (path, name, text)
            assert not path or path not in text, "the error repeats the path"
            assert "\ud800" not in text and "Traceback" not in text
    assert remote_count(vault) == before and remote_head(vault) == head
    assert_clean_clone(client)
    # allowed folders work
    for path in ("Journal/ok.md", "Projects/ok.md", "Areas/ok.md", "Resources/ok.md"):
        client.call("write_note", path=path, content="ok\n")
    client.call("write_note", path="Sources/ok.md", content="ok\n")
    client.call("write_note", path="Wiki/Topics/ok.md", content="ok\n")
    client.call("write_note", path="Wiki/Queries/ok.md", content="ok\n")
    # the whole vault is writable by default
    for path in ("Archive/a.md", "Dashboards/d.md", "Wiki/Schema/x.md", "Root.md"):
        client.call("write_note", path=path, content="ok\n")
    assert remote_count(vault) == before + 11


MEMORY_NOTES = {"APPEND_ONLY_NOTES": f"{MEMORY}, memory log.md,* memory log.md"}


def test_session_memory_note_accepts_append_only(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED, **MEMORY_NOTES)
    client.call("append_note", path=MEMORY, text="- 2026-10-11: first session learned A")
    client.call("append_note", path=MEMORY, text="- 2026-10-12: second session learned B")
    before, head = remote_count(vault), remote_head(vault)
    content = remote_raw(vault, MEMORY)
    assert content == (
        "- 2026-10-11: first session learned A\n- 2026-10-12: second session learned B\n"
    )
    h = sha(content)
    for path in (MEMORY, "Journal/Claude-Notes.md"):
        assert code_of(client, "write_note", path=path, content="x", if_hash=h).startswith(
            "FORBIDDEN_PATH"
        )
        assert code_of(client, "write_note", path=path, content="wiped").startswith(
            "FORBIDDEN_PATH"
        )
        assert code_of(
            client, "edit_note", path=path, old_str="first", new_str="third", if_hash=h
        ).startswith("FORBIDDEN_PATH")
    assert remote_count(vault) == before and remote_head(vault) == head
    assert remote_raw(vault, MEMORY) == content  # earlier sessions' text is untouched
    # file-name globs of APPEND_ONLY_NOTES are append-only, too
    for memo in ("Projects/X/Memory Log.md", "Projects/X/Foo Memory Log.md"):
        client.call("append_note", path=memo, text="- 2026-10-12: a bullet")
        h2 = sha("- 2026-10-12: a bullet\n")
        assert code_of(client, "write_note", path=memo, content="x", if_hash=h2).startswith(
            "FORBIDDEN_PATH"
        )
        assert code_of(
            client, "edit_note", path=memo, old_str="bullet", new_str="b", if_hash=h2
        ).startswith("FORBIDDEN_PATH")
        assert remote_raw(vault, memo) == "- 2026-10-12: a bullet\n"
    # a case variant is still the same file for the peer clone: no new file next to it
    assert code_of(client, "append_note", path="Journal/CLAUDE-NOTES.md", text="x").startswith(
        "INVALID_PATH"
    )


def test_no_append_only_notes_by_default(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    # without APPEND_ONLY_NOTES the memory note is an agent instruction file like any other
    assert code_of(client, "append_note", path=MEMORY, text="x").startswith("FORBIDDEN_PATH")
    memo = "Projects/X/Memory Log.md"
    client.call("append_note", path=memo, text="a")
    client.call("write_note", path=memo, content="b\n", if_hash=sha("a\n"))
    assert remote_raw(vault, memo) == "b\n"


def test_too_large_rejected(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    client.http.timeout = 60
    limit = 256 * 1024  # the limit of read_note: a written note can always be edited
    line = "line of text\n"
    body = ("UNIQUE-MARK\n" + line * (limit // len(line) + 1))[:limit]
    before = remote_count(vault)
    assert code_of(client, "write_note", path="Resources/huge.md", content=body + "x").startswith(
        "TOO_LARGE"
    )
    assert code_of(client, "append_note", path="Resources/huge.md", text=body + "x").startswith(
        "TOO_LARGE"
    )
    assert remote_count(vault) == before
    done = client.call("write_note", path="Resources/huge.md", content=body)  # exactly 256 KB
    assert done["size"] == limit
    assert remote_count(vault) == before + 1
    # an append that would grow the note beyond the limit is refused
    assert code_of(client, "append_note", path="Resources/huge.md", text="more").startswith(
        "TOO_LARGE"
    )
    assert code_of(
        client,
        "edit_note",
        path="Resources/huge.md",
        old_str="UNIQUE-MARK",
        new_str="UNIQUE-MARK-and-more",
        if_hash=sha(body),
    ).startswith("TOO_LARGE")
    assert remote_count(vault) == before + 1


def test_no_change_no_commit(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    text = remote_raw(vault, ALPHA)
    before, head = remote_count(vault), remote_head(vault)
    assert code_of(
        client, "edit_note", path=ALPHA, old_str="zebra", new_str="zebra", if_hash=sha(text)
    ).startswith("NO_CHANGE")
    assert code_of(client, "write_note", path=ALPHA, content=text, if_hash=sha(text)).startswith(
        "NO_CHANGE"
    )
    assert code_of(client, "append_note", path=ALPHA, text="").startswith("NO_CHANGE")
    assert remote_count(vault) == before and remote_head(vault) == head
    assert_clean_clone(client)


def test_commit_touches_exactly_one_path(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    repo = client.server.repo_dir
    base = remote_head(vault)
    # something else is staged in the clone (it should never be): it must not be committed
    (repo / "Journal").mkdir(exist_ok=True)
    (repo / "Journal" / "stray.md").write_text("stray\n")
    git(repo, "add", "--", "Journal/stray.md")
    steps = [
        ("append_note", "Journal/one.md", {"text": "one"}),
        ("write_note", "Resources/two.md", {"content": "two\n"}),
        ("edit_note", ALPHA, {"old_str": "zebra", "new_str": "okapi", "if_hash": sha(SEED[ALPHA])}),  # type: ignore[arg-type]
    ]
    for name, path, args in steps:
        client.call(name, path=path, **args)
    commits = git(vault.remote_dir, "rev-list", "--reverse", f"{base}..main").split()
    assert len(commits) == 3
    for commit, (name, path, _args) in zip(commits, steps, strict=True):
        changed = git(vault.remote_dir, "diff-tree", "--no-commit-id", "--name-only", "-r", commit)
        assert changed.splitlines() == [path]
        assert git(vault.remote_dir, "log", "-1", "--format=%s", commit) == f"mcp: {name} {path}"
    assert git_rc(vault.remote_dir, "cat-file", "-e", "main:Journal/stray.md") != 0


# --- search, index and surface ----------------------------------------------------------


def test_written_note_searchable_immediately(
    start_vault_server: Start, vault: Vault, fakeollama: FakeOllama
) -> None:
    client = start_vault_server(**ENABLED)
    wait_embedded(client)
    fakeollama.down = True  # the embedder is down: the write must still succeed
    result = client.call(
        "write_note", path="Resources/xylo.md", content="# Xylo\n\nThe zzxylophone expedition.\n"
    )
    assert result["index_pending"] is True
    # indexed synchronously: before any read had the chance to index it
    status = client.call("get_status")
    assert status["head"] == result["commit"] == status["indexed_commit"]
    hits = client.call("search", query="zzxylophone")
    assert paths_of(hits)[0] == "Resources/xylo.md"
    assert hits["degraded"] == "fts_only"
    fakeollama.down = False
    client.call("append_note", path="Resources/xylo.md", text="Und der Hund bellt.")
    wait_embedded(client, head=remote_head(vault), interval=0.3)
    assert "Resources/xylo.md" in paths_of(client.call("search", query="dog"))  # by meaning


def test_write_tools_absent_when_disabled(server: Server, start_vault_server: Start) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        tools = mcp_rpc(http, token, "tools/list", {}, rpc_id=2).json()["result"]["tools"]
        text = mcp_initialize(http, token)["result"]["instructions"]
        raw = mcp_rpc(
            http,
            token,
            "tools/call",
            {"name": "append_note", "arguments": {"path": "Journal/x.md", "text": "x"}},
        )
    assert {t["name"] for t in tools} == set(READ_TOOLS | LOCAL_WRITE_TOOLS)
    assert not ({t["name"] for t in tools} & WRITE_TOOLS)
    assert raw.json()["result"]["isError"] is True
    assert "append_note" not in text and "claude-notes" not in text
    assert "## Vault rules" not in text  # no rules file configured
    # enabled: exactly the three write tools more
    client = start_vault_server(**ENABLED)
    tools = mcp_rpc(client.http, client.token, "tools/list", {}, rpc_id=3).json()["result"]["tools"]
    assert {t["name"] for t in tools} == set(ALL_TOOLS)
    assert {"append_note", "edit_note", "write_note"} == WRITE_TOOLS
    by_name = {t["name"]: t["annotations"] for t in tools}
    assert by_name["append_note"]["destructiveHint"] is False
    assert by_name["edit_note"]["destructiveHint"] is True
    assert by_name["write_note"]["destructiveHint"] is True
    for name in WRITE_TOOLS:
        assert by_name[name]["readOnlyHint"] is False
        assert by_name[name]["openWorldHint"] is False
    assert by_name["append_note"]["idempotentHint"] is False
    assert client.call("get_status")["writes_enabled"] is True
    enabled_text = mcp_initialize(client.http, client.token)["result"]["instructions"]
    listed = {line.split("**")[1] for line in enabled_text.splitlines() if line.startswith("- **")}
    assert listed == set(ALL_TOOLS)
    assert MEMORY not in enabled_text


def test_write_scope_in_the_instructions_follows_the_configuration(
    start_vault_server: Start,
) -> None:
    whole = start_vault_server(**ENABLED)
    text = mcp_initialize(whole.http, whole.token)["result"]["instructions"]
    assert "archives, templates" not in text and "every folder of the vault" in text
    limited = start_vault_server(WRITE_ALLOWED_PREFIXES="Journal/,Resources/", **ENABLED)
    text = mcp_initialize(limited.http, limited.token)["result"]["instructions"]
    assert "`Journal/`" in text and "`Resources/`" in text
    assert "every folder of the vault" not in text


def test_vault_rules_file_ends_the_instructions(start_vault_server: Start, tmp_path: Path) -> None:
    rules = tmp_path / "vault-rules.md"
    rules.write_text(
        "- Read the main note of a project first.\n- Keep the umlauts ä, ö, ü, ß in titles.\n"
    )
    # Read-only servers must not emit write-oriented vault rules.
    ro_client = start_vault_server(VAULT_RULES_FILE=str(rules))
    ro_text = mcp_initialize(ro_client.http, ro_client.token)["result"]["instructions"]
    assert "## Vault rules" not in ro_text
    # Write-enabled servers append the configured vault rules.
    rw_client = start_vault_server(VAULT_RULES_FILE=str(rules), **ENABLED)
    rw_text = mcp_initialize(rw_client.http, rw_client.token)["result"]["instructions"]
    assert rw_text.endswith(
        "## Vault rules\n- Read the main note of a project first.\n- Keep the umlauts ä, ö, ü, ß in titles.\n"
    )


def test_vault_rules_file_rejects_secrets_symlinks_and_non_regular(tmp_path: Path) -> None:
    from brain_mcp.config import VaultConfig

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    secret_file = secrets / "deploy_key"
    secret_file.write_text("PRIVATE KEY MATERIAL\n")
    real_rules = tmp_path / "rules.md"
    real_rules.write_text("- ok\n")
    symlink_rules = tmp_path / "rules-link.md"
    symlink_rules.symlink_to(real_rules)

    base = {
        "REPO_URL": "git@github.com:org/vault.git",
        "DATA_DIR": str(tmp_path / "data"),
        "REPO_DIR": str(tmp_path / "repo"),
        "BRAIN_MCP_TEST_ALLOW": "1",
        "BRAIN_MCP_TEST_SECRETS_DIR": str(secrets),
    }
    with pytest.raises(ValueError, match="forbidden directory"):
        VaultConfig.from_env({**base, "VAULT_RULES_FILE": str(secret_file)})
    with pytest.raises(ValueError, match="VAULT_RULES_FILE"):
        VaultConfig.from_env({**base, "VAULT_RULES_FILE": str(symlink_rules)})
    with pytest.raises(ValueError, match="regular file"):
        VaultConfig.from_env({**base, "VAULT_RULES_FILE": os.devnull})
    with pytest.raises(ValueError, match="APPEND_ONLY_NOTES"):
        VaultConfig.from_env({**base, "APPEND_ONLY_NOTES": "/abs/note.md"})


def test_never_force_push(start_vault_server: Start, vault: Vault, tmp_path: Path) -> None:
    pattern = re.compile(
        r"--force|push -f|\+refs/|\+HEAD|--mirror|git clean -f[dx]* *$|add -A|add \."
    )
    for source in (REPO_ROOT / "src").rglob("*.py"):
        for number, line in enumerate(source.read_text().splitlines(), 1):
            assert not pattern.search(line), f"{source.name}:{number}: {line.strip()}"
    # every update of main on the remote is a fast-forward, also with a lost race in between
    git(vault.remote_dir, "config", "core.logAllRefUpdates", "always")
    client = start_vault_server(**ENABLED)
    client.call("append_note", path="Journal/ff-1.md", text="one")
    vault.peer.git("pull", "-q", "--ff-only", "origin", "main")  # the peer clone is up to date
    install_hook(vault, tmp_path / "pushes.log", peer_pushes=1, peer_file=BETA)
    client.call("append_note", path="Journal/ff-2.md", text="two")
    (vault.remote_dir / "hooks" / "pre-receive").unlink()
    client.call("append_note", path="Journal/ff-3.md", text="three")
    updates = git(
        vault.remote_dir, "reflog", "show", "--format=%H", "refs/heads/main"
    ).splitlines()  # newest first
    assert len(updates) >= 4  # three writes and the peer's concurrent commit
    for newer, older in pairwise(updates):
        assert git_rc(vault.remote_dir, "merge-base", "--is-ancestor", older, newer) == 0


# --- the review round (P6 security review) ----------------------------------------------


def test_gc_queued_behind_a_sync_does_not_hold_up_a_write(
    start_vault_server: Start, vault: Vault, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A sync holds the lock (slow remote); the scheduler does not wait for it (READ_WAIT_S) and
    # queues a gc; then a write queues behind that gc. The gc must give way: no 20 s gc, no
    # "busy" error for the write.
    started = slow_gc_shim(tmp_path, monkeypatch)
    client = start_vault_server(
        BRAIN_MCP_TEST_GC_INTERVAL_S="1",
        SYNC_INTERVAL_SEC="1",
        READ_WAIT_S="0.3",
        BRAIN_MCP_TEST_GIT_TIMEOUT_S="5",
        **ENABLED,
    )
    client.http.timeout = 60
    # the first rounds (gc runs once, at once) are over when a write has preempted it
    deadline = time.monotonic() + 20
    while not started.exists():
        assert time.monotonic() < deadline
        time.sleep(0.1)
    client.call("append_note", path=BETA, text="Warm-up.")
    started.unlink()
    fetches = tmp_path / "fetches.log"
    install_upload_pack_wrapper(client.server.repo_dir, fetches, sleep_s=2)
    seen = 0
    deadline = time.monotonic() + 30
    while True:  # wait for the start of a scheduled sync (a fetch of 2 s)
        runs = len(fetches.read_text().splitlines()) if fetches.exists() else 0
        if runs > seen and seen:
            break
        seen = runs
        assert time.monotonic() < deadline
        time.sleep(0.05)
    time.sleep(0.8)  # the scheduler has queued its gc behind the sync by now
    began = time.monotonic()
    client.call("append_note", path=BETA, text="Behind the gc.")
    assert time.monotonic() - began < 10
    assert remote_raw(vault, BETA).endswith("Behind the gc.\n")
    assert_clean_clone(client)


def test_write_gives_up_with_busy_when_the_lock_is_held_too_long(
    start_vault_server: Start, vault: Vault, tmp_path: Path
) -> None:
    # A read-triggered sync that has to download a blob needs two slow remote calls (about
    # 2 x 2.4 s) and so holds the lock longer than a write waits for it (1.5 x 2.5 s).
    client = start_vault_server(BRAIN_MCP_TEST_GIT_TIMEOUT_S="2.5", **ENABLED)
    client.http.timeout = 60
    vault.peer.commit_and_push(BETA, remote_raw(vault, BETA) + "Peer news.\n")
    install_upload_pack_wrapper(client.server.repo_dir, tmp_path / "f.log", sleep_s=2.4)  # type: ignore[arg-type]
    client.advance(31)
    before = remote_count(vault)
    with ThreadPoolExecutor(max_workers=2) as pool:
        read = pool.submit(client.call, "read_note", path=ALPHA)
        time.sleep(0.5)
        text = code_of(client, "append_note", path=BETA, text="Too late.")
        read.result(timeout=60)
    assert text.startswith("GIT_UNAVAILABLE")
    assert "nothing was written" in text and "unknown" not in text
    assert remote_count(vault) == before
    time.sleep(1)
    client.call("append_note", path=BETA, text="Now it works.")  # no lock is stuck
    assert remote_raw(vault, BETA).endswith("Now it works.\n")
    assert_clean_clone(client)


@pytest.mark.parametrize("lock", [".git/index.lock", ".git/refs/heads/main.lock"])
def test_failed_commit_restores_the_clone_and_the_next_write_repairs_leftovers(
    start_vault_server: Start, vault: Vault, lock: str
) -> None:
    client = start_vault_server(**ENABLED)
    repo = client.server.repo_dir
    (repo / lock).write_text("")  # git cannot take the lock: the write fails after the file exists
    before = remote_count(vault)
    text = code_of(client, "append_note", path="Journal/doomed.md", text="x")
    assert text.startswith("INTERNAL")
    assert remote_count(vault) == before
    (repo / lock).unlink()
    # whatever the failed write left in the clone (a file, an index entry) is gone after the
    # next write at the latest; the doomed note never reaches the remote
    client.call("append_note", path="Journal/fine.md", text="y")
    assert git(repo, "status", "--porcelain") == ""
    assert not (repo / "Journal" / "doomed.md").exists()
    assert remote_count(vault) == before + 1
    assert git_rc(vault.remote_dir, "cat-file", "-e", "main:Journal/doomed.md") != 0
    assert_clean_clone(client)


def test_failed_commit_leaves_no_file_behind_when_git_can_reset(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    repo = client.server.repo_dir
    (repo / ".git" / "refs" / "heads" / "main.lock").write_text("")
    text = code_of(client, "append_note", path="Journal/doomed2.md", text="x")
    assert text.startswith("INTERNAL")
    (repo / ".git" / "refs" / "heads" / "main.lock").unlink()
    assert git(repo, "status", "--porcelain") == ""  # restored at once, not only by the next write
    assert not (repo / "Journal" / "doomed2.md").exists()


def test_write_rate_limit_by_count(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    client.http.timeout = 60
    before = remote_count(vault)
    for i in range(30):
        client.call("append_note", path="Journal/rate.md", text=f"line {i}")
    assert code_of(client, "append_note", path="Journal/rate.md", text="one more").startswith(
        "RATE_LIMITED"
    )
    assert remote_count(vault) == before + 30
    client.advance(601)  # a new window
    client.call("append_note", path="Journal/rate.md", text="again")
    assert remote_count(vault) == before + 31


def test_parallel_writes_cannot_exceed_the_write_budget(
    start_vault_server: Start, vault: Vault
) -> None:
    """The slot is taken before the write waits for the git lock: 40 at once give exactly 30."""
    client = start_vault_server(**ENABLED)
    client.http.timeout = 120
    before = remote_count(vault)

    def attempt(i: int) -> str:
        try:
            client.call("append_note", path="Journal/burst.md", text=f"line {i}")
        except ToolError as caught:
            return str(caught).removeprefix("Error executing tool append_note: ")
        return "OK"

    with ThreadPoolExecutor(max_workers=40) as pool:
        outcomes = [f.result(timeout=120) for f in [pool.submit(attempt, i) for i in range(40)]]
    assert outcomes.count("OK") == 30
    assert sum(o.startswith("RATE_LIMITED") for o in outcomes) == 10
    assert remote_count(vault) == before + 30


def test_failed_optimistic_writes_do_not_use_up_the_write_budget(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    client.http.timeout = 60
    stale = "0" * 64
    for _ in range(31):  # more than the 30 per window
        assert code_of(client, "write_note", path=ALPHA, content="# x\n", if_hash=stale).startswith(
            "HASH_MISMATCH"
        )
        assert code_of(
            client, "edit_note", path="Resources/none.md", old_str="a", new_str="b", if_hash=stale
        ).startswith("NOT_FOUND")
    before = remote_count(vault)
    client.call("append_note", path="Journal/budget.md", text="still allowed")
    assert remote_count(vault) == before + 1


def test_write_rate_limit_by_bytes(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(**ENABLED)
    client.http.timeout = 60
    before = remote_count(vault)
    chunk = "a line of padding text\n" * 10_000  # 230 KB, below the note limit
    for i in range(9):
        client.call("write_note", path=f"Resources/vol-{i}.md", content=chunk)
    assert code_of(client, "write_note", path="Resources/vol-9.md", content=chunk).startswith(
        "RATE_LIMITED"
    )
    assert remote_count(vault) == before + 9
    assert code_of(client, "append_note", path=BETA, text="x\n" * 15_000).startswith(
        "RATE_LIMITED"
    )  # 30 KB would pass the 2 MiB mark; a small one still fits
    client.call("append_note", path=BETA, text="small")
    client.advance(601)
    client.call("append_note", path=BETA, text="x\n" * 15_000)


ACTIVE = [
    "```dataviewjs\ndv.paragraph(1)\n```\n",
    "> [!note]\n> ```DataViewJS\n> dv.view('x')\n> ```\n",
    "~~~ dataviewjs\nx\n~~~\n",
    "- ```dataviewjs\n  x\n  ```\n",  # fence in a list item
    "1. ```dataviewjs\n   x\n   ```\n",
    "``` dataviewjs\nx\n```\n",
    "```\u00a0dataviewjs\nx\n```\n",  # no-break space after the marker
    "```data\u200bviewjs\nx\n```\n",  # zero-width space inside the word
    "inline `$= dv.pages().length` here\n",
    "inline `\u00a0$= x` here\n",  # no-break space (JS trim removes it)
    "inline `\n$= x` here\n",  # newline after the backtick
    "<code>$= x</code>\n",
    "<code>&#36;= x</code>\n",  # entity forms
    "<code>&#x24;= x</code>\n",
    "<code>&dollar;= x</code>\n",
    "<code>&amp;#36;= x</code>\n",  # double encoding
    "<script>alert(1)</script>\n",
    "< SCRIPT src=x>\n",
    "[x](javascript:alert(1))\n",
    "[x](java\u200bscript:alert(1))\n",
    "<%* tR += tp.system.exec('x') %>\n",  # Templater
    "< %= x %>\n",
    # Dataview reads the rendered text of a <code> element: escapes, tags and markup vanish
    "<code>\\$= dv.pages()</code>\n",
    "<code>$<b></b>= dv.pages()</code>\n",
    "<code>**$= x**</code>\n",
    "<code>_$= x_</code>\n",
    "<code>==$= x==</code>\n",
    "<code>$<!-- -->= x</code>\n",
    "<code>$\\= x</code>\n",
    "[x](javascript\\:alert(1))\n",
    # Dataview also reads the <code> of a code block: its text starts at a line start
    "~~~\n$= dv.pages()\n~~~\n",
    "```js\n$= dv.pages()\n```\n",
    "Text.\n\n    $= dv.pages()\n",  # indented code block
    "-     $= dv.pages()\n",  # indented code block in a list item
    "Text.\r\r    $= dv.pages()\r",
    pytest.param("&#" + "1" * 5_000 + ";\n", id="entity-of-5000-digits"),  # refused, no crash
]


@pytest.mark.parametrize("payload", ACTIVE)
def test_new_executable_content_is_refused_by_every_write_tool(
    start_vault_server: Start, vault: Vault, payload: str
) -> None:
    client = start_vault_server(**ENABLED)
    text = remote_raw(vault, ALPHA)
    before, head = remote_count(vault), remote_head(vault)
    attempts = (
        ("append_note", {"path": ALPHA, "text": payload}),
        ("append_note", {"path": "Journal/new-active.md", "text": payload}),
        ("write_note", {"path": "Resources/new-active.md", "content": payload}),
        (
            "edit_note",
            {"path": ALPHA, "old_str": "zebra", "new_str": f"\n{payload}", "if_hash": sha(text)},
        ),
    )
    for name, args in attempts:
        assert code_of(client, name, **args).startswith("FORBIDDEN_CONTENT"), (name, payload)
    assert remote_count(vault) == before and remote_head(vault) == head


def test_refusal_names_the_marker_and_plain_math_prose_passes(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server(**ENABLED)
    text = code_of(client, "append_note", path=BETA, text="run <%* x %> now")
    assert text.startswith("FORBIDDEN_CONTENT") and '"<%"' in text
    before = remote_count(vault)
    client.call("append_note", path=BETA, text="Maths: $a$ = $b$, $c$= $d$, and 100 $ = 92 EUR.")
    assert remote_count(vault) == before + 1


def test_every_write_to_a_note_with_executable_content_is_refused(
    start_vault_server: Start, vault: Vault
) -> None:
    # without a parser even a plain append can land inside an open block and become code
    notes = {
        "Resources/fence.md": "# Dash\n\n```dataviewjs\ndv.paragraph(1)\n```\n\nPlain text.\n",
        "Resources/open-fence.md": "# Dash\n\n```dataviewjs\nlet a=1\n",
        "Resources/inline.md": "# Dash\n\nOpen: `$= dv.x`\n",
        "Resources/script.md": "# Dash\n\n<script>let a = 1</script>\n",
        "Resources/templater.md": "# Dash\n\nDate: <% tp.date.now() %>\n",
        "Resources/link.md": "# Dash\n\n[x](javascript:y)\n",
        "Resources/mention.md": "# Dash\n\n- fixed the dataviewjs table\n",
    }
    vault.peer.commit_files({**notes})
    client = start_vault_server(**ENABLED)
    before, head = remote_count(vault), remote_head(vault)
    for path, old in notes.items():
        attempts = (
            ("append_note", {"path": path, "text": "require('child_process')"}),
            ("append_note", {"path": path, "text": "- plain", "heading": "Dash"}),
            (
                "edit_note",
                {"path": path, "old_str": "# Dash", "new_str": "# Board", "if_hash": sha(old)},
            ),
            ("write_note", {"path": path, "content": "# Dash\n\nPlain.\n", "if_hash": sha(old)}),
        )
        for name, args in attempts:
            text = code_of(client, name, **args)
            assert text.startswith("FORBIDDEN_CONTENT") and "Obsidian" in text, (name, path)
    assert remote_count(vault) == before and remote_head(vault) == head


def test_notes_without_executable_content_stay_fully_editable(
    start_vault_server: Start, vault: Vault
) -> None:
    path = "Resources/plain.md"
    vault.peer.commit_and_push(path, "# Plan\n\nText.\n\n# Next\n")
    client = start_vault_server(**ENABLED)
    before = remote_count(vault)
    client.call("append_note", path=path, text="- one")
    client.call("append_note", path=path, text="- two", heading="Plan")
    now = remote_raw(vault, path)
    client.call("edit_note", path=path, old_str="Text.", new_str="Words.", if_hash=sha(now))
    assert remote_raw(vault, path) == "# Plan\n\nWords.\n- two\n\n# Next\n- one\n"
    now = remote_raw(vault, path)
    client.call("write_note", path=path, content="# Plan\n\nNew.\n", if_hash=sha(now))
    assert remote_raw(vault, path) == "# Plan\n\nNew.\n"
    assert remote_count(vault) == before + 4


def test_nul_in_text_and_heading_inside_frontmatter(
    start_vault_server: Start, vault: Vault
) -> None:
    vault.peer.commit_and_push("Resources/fm.md", "---\n# Plan\ntitle: x\n---\nbody\n")
    client = start_vault_server(**ENABLED)
    before = remote_count(vault)
    assert code_of(client, "append_note", path="Resources/fm.md", text="a\x00b").startswith(
        "INVALID_ARGUMENT"
    )
    assert code_of(client, "write_note", path="Resources/nul.md", content="a\x00b").startswith(
        "INVALID_ARGUMENT"
    )
    assert code_of(
        client, "append_note", path="Resources/fm.md", text="x", heading="Plan"
    ).startswith("NOT_FOUND")  # the "# Plan" line is YAML, not a heading
    assert remote_count(vault) == before


def test_configured_prefixes_limit_where_writes_go(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server(WRITE_ALLOWED_PREFIXES="Journal/", **ENABLED)
    before = remote_count(vault)
    assert code_of(client, "write_note", path="Projects/x.md", content="x").startswith(
        "FORBIDDEN_PATH"
    )
    client.call("write_note", path="Journal/x.md", content="x\n")
    assert remote_count(vault) == before + 1


def test_heading_lines_with_long_space_runs_are_parsed_in_linear_time(
    start_vault_server: Start, vault: Vault
) -> None:
    # each line made the old heading patterns backtrack in cubic time
    padded = "## a" + " " * 480 + "b\n"  # just under the 500-character limit of the index parser
    note = "# Log\n\n" + padded * 100 + "# a" + " " * 2000 + "b\n" + "# c" + " " * 200_000 + "d\n"
    vault.peer.commit_and_push("Resources/slow.md", note)
    client = start_vault_server(**ENABLED)
    started = time.monotonic()
    assert client.call("read_note", path="Resources/slow.md")["title"] == "Log"
    assert time.monotonic() - started < 2
    started = time.monotonic()
    client.call("append_note", path="Resources/slow.md", text="x", heading="Log")
    assert time.monotonic() - started < 2
    assert remote_raw(vault, "Resources/slow.md").startswith("# Log\n\n" + padded)
    started = time.monotonic()  # the heading argument itself
    assert code_of(
        client,
        "append_note",
        path="Resources/slow.md",
        text="x",
        heading="#" + " " * 60_000 + "\nX",
    ).startswith("NOT_FOUND")
    assert time.monotonic() - started < 1


def test_the_executable_content_check_is_fast_on_large_notes(
    start_vault_server: Start, vault: Vault
) -> None:
    notes = {  # about 250 KB each
        "Resources/fences.md": "```dataviewjs\n" * 18_000,
        "Resources/templater.md": "<%" * 125_000 + "\n",
        "Resources/links.md": "javascript:" * 20_000 + "\n",
        "Resources/quotes.md": "> " * 125_000 + "```dataviewjs\n",
        "Resources/entities.md": "&amp;" * 50_000 + "lt;%\n",  # decodes to "<%" in two rounds
    }
    vault.peer.commit_files({**notes})
    client = start_vault_server(**ENABLED)
    for path, content in notes.items():
        for name, args in (
            ("append_note", {"path": path, "text": "x"}),
            ("write_note", {"path": path.replace(".md", "-copy.md"), "content": content}),
        ):
            started = time.monotonic()
            assert code_of(client, name, **args).startswith("FORBIDDEN_CONTENT"), (name, path)
            assert time.monotonic() - started < 1, (name, path)
