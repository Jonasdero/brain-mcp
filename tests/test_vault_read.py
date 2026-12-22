"""The read path through the real MCP protocol: read_note, path rules, get_status."""

from __future__ import annotations

import hashlib
import time
import unicodedata
from collections.abc import Callable
from typing import Any

import pytest

from .conftest import Client, ToolError
from .vaultkit import NFD_NAME, SEED, Vault, git

Start = Callable[..., Client]
JOURNAL = "Journal/2026-10-01.md"


def error_of(client: Client, name: str, **arguments: Any) -> str:
    """The error text of a tool call that must fail."""
    with pytest.raises(ToolError) as caught:
        client.call(name, **arguments)
    text = str(caught.value)
    prefix = f"Error executing tool {name}: "  # added by FastMCP; the tool's own text follows
    return text.removeprefix(prefix)


def test_read_note_returns_content_frontmatter_and_sha(start_vault_server: Start) -> None:
    client = start_vault_server()
    note = client.call("read_note", path=JOURNAL)
    text = SEED[JOURNAL]
    assert isinstance(text, str)
    raw = text.encode()
    assert note["path"] == JOURNAL
    assert note["content"] == text
    assert note["content_sha"] == hashlib.sha256(raw).hexdigest()
    assert note["size"] == len(raw)
    assert note["title"] == "Stadtführer Altstadt"
    assert note["frontmatter"]["aliases"] == ["Altstadt"]
    assert set(note["tags"]) == {"reise", "projekt/alpha", "arbeit"}
    assert isinstance(note["mtime"], int)
    assert note["stale"] is False


def test_read_note_partial_read_keeps_the_hash_of_the_whole_note(
    start_vault_server: Start,
) -> None:
    client = start_vault_server()
    text = SEED[JOURNAL]
    assert isinstance(text, str)
    whole = client.call("read_note", path=JOURNAL)
    assert whole["total_chars"] == len(text) and whole["next_offset"] is None
    part = client.call("read_note", path=JOURNAL, offset=5, max_chars=20)
    assert part["content"] == text[5:25]
    assert part["total_chars"] == len(text) and part["next_offset"] == 25
    assert part["content_sha"] == whole["content_sha"]  # edit_note still works with this hash
    tail = client.call("read_note", path=JOURNAL, offset=25, max_chars=100_000)
    assert tail["content"] == text[25:] and tail["next_offset"] is None
    assert error_of(client, "read_note", path=JOURNAL, offset=-1).startswith("INVALID_ARGUMENT")
    assert error_of(client, "read_note", path=JOURNAL, max_chars=0).startswith("INVALID_ARGUMENT")


@pytest.mark.parametrize(
    ("bad", "code"),
    [
        ("../x.md", "INVALID_PATH"),
        ("/etc/passwd", "INVALID_PATH"),
        ("a/../../b.md", "INVALID_PATH"),
        ("a\\b.md", "INVALID_PATH"),
        ("a\x00b.md", "INVALID_PATH"),
        ("", "INVALID_PATH"),
        ("a/./b.md", "INVALID_PATH"),
        pytest.param("x/" * 300 + "a.md", "INVALID_PATH", id="too-long"),
        (".obsidian/a.md", "FORBIDDEN_PATH"),
        (".git/config", "FORBIDDEN_PATH"),
        (".obsidian/plugins/readme.md", "FORBIDDEN_PATH"),
        (".claude/notes.md", "FORBIDDEN_PATH"),
        ("Projects/.hidden/a.md", "FORBIDDEN_PATH"),
        ("bin.png", "FORBIDDEN_PATH"),
        ("notes.txt", "FORBIDDEN_PATH"),
        ("does/not/exist.md", "NOT_FOUND"),
    ],
)
def test_traversal_absolute_dot_and_excluded_paths_rejected(
    start_vault_server: Start, bad: str, code: str
) -> None:
    client = start_vault_server()
    assert error_of(client, "read_note", path=bad).startswith(f"{code}:")
    assert error_of(client, "backlinks", path=bad).startswith(f"{code}:")


def test_exclude_globs_from_the_environment_hide_a_folder(start_vault_server: Start) -> None:
    client = start_vault_server(EXCLUDE_GLOBS=".obsidian/**,Templates/**")
    assert error_of(client, "read_note", path="Templates/t.md").startswith("FORBIDDEN_PATH:")
    assert "Templates/t.md" not in {n["path"] for n in client.call("list_notes")["notes"]}


def test_exclude_globs_hide_a_folder_in_every_written_form(
    start_vault_server: Start, vault: Vault
) -> None:
    # a bare folder name, a trailing slash, "**/X/**" at the top level, an NFD umlaut pattern,
    # "**/X", a character class, "?", "./X", "*/X" and names with brackets
    hidden = ["Private/a.md", "Archiv/b.md", "Geheim/c.md", "Sub/Geheim/d.md", "Ärger/e.md"]
    hidden += ["A1/a.md", "B2/a.md", "C3/a.md", "D4/a.md", "Sub/E5/a.md"]
    hidden += ["Notes [old]/a.md", "F [x]/a.md"]
    visible = ["Privates/f.md", "Sub/Archiv/g.md"]
    vault.peer.commit_files({p: "# x\n" for p in [*hidden, *visible]})
    umlaut = unicodedata.normalize("NFD", "Ärger")
    client = start_vault_server(
        EXCLUDE_GLOBS=f"Private,Archiv/,**/Geheim/**,{umlaut}/**,**/A1,[Bb]2,C?,./D4,*/E5,"
        "Notes [old],F [x]/"
    )
    listed = {n["path"] for n in client.call("list_notes")["notes"]}
    for path in hidden:
        assert error_of(client, "read_note", path=path).startswith("FORBIDDEN_PATH:"), path
        assert path not in listed, path
    for path in visible:
        assert client.call("read_note", path=path)["path"] == path
        assert path in listed


@pytest.mark.parametrize(
    ("pattern", "hidden"),
    [
        ("Notes [old]/**", "Notes [old]/a.md"),  # "[" also as a plain character
        ("Notes [old]/*", "Notes [old]/a.md"),
        ("**/Notes [old]", "Notes [old]/a.md"),
        ("**/Notes [old]/**", "Notes [old]/a.md"),
        ("*/", "Notes [old]/a.md"),  # every folder, not every note
        ("Areas/**/Private/**", "Areas/Private/a.md"),  # "/**/" also stands for "/"
        ("Areas/**/Private", "Areas/Private/a.md"),
        ("**/Sub/**/Private/**", "Sub/Private/a.md"),
        ("Private/**/*.md", "Private/a.md"),
        ("Private/**/*", "Private/a.md"),
    ],
)
def test_exclude_globs_hide_what_each_pattern_names(
    start_vault_server: Start, vault: Vault, pattern: str, hidden: str
) -> None:
    vault.peer.commit_files({hidden: "# x\n", "Top-level.md": "# x\n"})
    client = start_vault_server(EXCLUDE_GLOBS=pattern)
    assert error_of(client, "read_note", path=hidden).startswith("FORBIDDEN_PATH:")
    assert client.call("read_note", path="Top-level.md")["path"] == "Top-level.md"


@pytest.mark.parametrize(
    ("pattern", "hidden", "visible"),
    [
        ("*/**", "Sub/a.md", "Top.md"),
        ("Kunden/*/**", "Kunden/A/a.md", "Kunden/index.md"),
        ("Notes*/**", "Notes 2026/a.md", "Notes 2026.md"),
    ],
)
def test_a_trailing_globstar_hides_only_what_is_below(
    start_vault_server: Start, vault: Vault, pattern: str, hidden: str, visible: str
) -> None:
    vault.peer.commit_files({hidden: "# x\n", visible: "# x\n"})
    client = start_vault_server(EXCLUDE_GLOBS=pattern)
    assert error_of(client, "read_note", path=hidden).startswith("FORBIDDEN_PATH:")
    assert client.call("read_note", path=visible)["path"] == visible


@pytest.mark.parametrize(
    "pattern",
    ["Private//Sub", "Private/./Sub", "../Private", "Private/..", "**/a/**/b/**/c/**/d/**"],
)
def test_exclude_globs_that_match_nothing_as_written_stop_the_start(
    start_vault_server: Start, pattern: str
) -> None:
    with pytest.raises(ValueError, match="EXCLUDE_GLOBS"):
        start_vault_server(EXCLUDE_GLOBS=pattern)


def test_umlaut_path_nfc_nfd_both_resolve(start_vault_server: Start) -> None:
    client = start_vault_server()
    nfc = unicodedata.normalize("NFC", f"Areas/{NFD_NAME}.md")
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd
    a = client.call("read_note", path=nfc)
    b = client.call("read_note", path=nfd)
    assert a["content_sha"] == b["content_sha"]
    assert a["path"] == b["path"] == nfc
    assert nfc in {n["path"] for n in client.call("list_notes")["notes"]}


def test_symlink_in_tree_is_forbidden(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.symlink_and_push("link.md", "Projects/Alpha.md")
    client = start_vault_server()
    assert error_of(client, "read_note", path="link.md").startswith("FORBIDDEN_PATH:")
    assert "link.md" not in {n["path"] for n in client.call("list_notes")["notes"]}


def test_broken_frontmatter_note_still_readable(start_vault_server: Start) -> None:
    client = start_vault_server()
    note = client.call("read_note", path="Resources/broken.md")
    assert note["content"] == SEED["Resources/broken.md"]
    assert note["frontmatter"] is None
    assert note["fm_error"] is True
    assert note["title"] == "broken"  # file name, because the frontmatter is not valid
    listed = {n["path"] for n in client.call("list_notes")["notes"]}
    assert "Resources/broken.md" in listed


def test_note_over_256_kb_is_too_large(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.commit_and_push("Sources/huge.md", "# Huge\n\n" + "x" * 300_000 + "\n")
    client = start_vault_server()
    assert error_of(client, "read_note", path="Sources/huge.md").startswith("TOO_LARGE:")


def test_get_status_reports_repo_head_and_index(start_vault_server: Start, vault: Vault) -> None:
    client = start_vault_server()
    listed = client.call("list_notes", limit=500)["notes"]
    status = client.call("get_status")
    assert status["repo_ok"] is True
    assert status["head"] == vault.peer.head()
    assert status["indexed_commit"] == status["head"]
    assert status["notes"] == len(listed)
    assert status["chunks"] >= status["notes"]
    deadline = time.monotonic() + 10  # the vectors are made in the background
    while status["embeddings_pending"] and time.monotonic() < deadline:
        time.sleep(0.1)
        status = client.call("get_status")
    assert status["embeddings_pending"] == 0
    assert status["embedded_commit"] == status["head"]
    assert status["embedder_ok"] is True
    assert status["writes_enabled"] is False
    assert status["stale"] is False
    assert status["last_error_class"] is None
    assert status["backoff_s"] == 0
    assert isinstance(status["last_sync_at"], str)
    counters = status["counters"]
    assert counters["files_changed"] == len(listed)
    assert all(isinstance(v, int) for v in counters.values())
    assert isinstance(status["last_attempt_at"], str)


def test_tools_have_no_side_effects_on_the_clone(start_vault_server: Start) -> None:
    client = start_vault_server()
    repo = client.server.repo_dir
    for _ in range(3):
        client.call("read_note", path=JOURNAL)
        client.call("list_notes")
    assert git(repo, "status", "--porcelain") == ""
