"""Notes/links index and the list tools: backlinks, list_notes, recent_changes, FTS integrity."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

from .conftest import Client
from .vaultkit import ALLOWED_SEED_PATHS, Vault

Start = Callable[..., Client]
EXPECTED_PATHS = sorted([*ALLOWED_SEED_PATHS, "Journal/2026-10-02.md"])


def test_backlinks_resolve_basename_and_alias_heading_forms(start_vault_server: Start) -> None:
    client = start_vault_server()
    alpha = client.call("backlinks", path="Projects/Alpha.md")
    assert alpha["path"] == "Projects/Alpha.md"
    # [[Alpha]] and ![[Alpha]] (Beta), [[Projects/Alpha#Plan|alias]] (Journal),
    # [[alpha|alias]] and [[Alpha.md]] (ref). Not: [[Alphabet]], not a link inside a code fence.
    assert sorted(b["path"] for b in alpha["backlinks"]) == [
        "Journal/2026-10-01.md",
        "Projects/Beta.md",
        "Resources/ref.md",
    ]
    beta = client.call("backlinks", path="Projects/Beta.md")
    assert sorted(b["path"] for b in beta["backlinks"]) == [
        "Journal/2026-10-01.md",
        "Projects/Alpha.md",
    ]
    assert all(isinstance(b["title"], str) for b in beta["backlinks"])
    assert client.call("backlinks", path="Areas/Größe Übersicht.md")["backlinks"] == []


def test_list_notes_pagination_stable(start_vault_server: Start) -> None:
    client = start_vault_server()

    def walk(limit: int) -> list[str]:
        paths: list[str] = []
        cursor: str | None = None
        for _ in range(100):
            args: dict[str, object] = {"limit": limit}
            if cursor:
                args["cursor"] = cursor
            page = client.call("list_notes", **args)
            assert len(page["notes"]) <= limit
            paths += [n["path"] for n in page["notes"]]
            cursor = page["next_cursor"]
            if cursor is None:
                return paths
        raise AssertionError("pagination does not end")

    assert walk(3) == EXPECTED_PATHS
    assert walk(1) == EXPECTED_PATHS
    assert walk(500) == EXPECTED_PATHS
    only = client.call("list_notes", folder="Projects")["notes"]
    assert [n["path"] for n in only] == ["Projects/Alpha.md", "Projects/Beta.md"]
    assert {"title", "mtime", "size"} <= set(only[0])
    assert client.call("list_notes", folder="projects")["notes"] == []  # case sensitive, no LIKE
    assert client.call("list_notes", folder="1 Proj")["notes"] == []  # whole segments only


def test_recent_changes_lists_only_allowed_md(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.commit_files({".obsidian/workspace.json": '{"a": 2}\n'}, "peer: workspace")
    vault.peer.commit_files({"bin.png": b"\x89PNG-x"}, "peer: png")
    vault.peer.commit_files(
        {"Projects/Beta.md": "# Beta\n\nNew.\n", ".obsidian/workspace.json": '{"a": 3}\n'},
        "peer: mixed",
    )
    client = start_vault_server()
    result = client.call("recent_changes", limit=5)
    commits = result["commits"]
    assert [c["subject"] for c in commits] == [
        "peer: mixed",
        "peer: Journal/2026-10-02.md",
        "peer: seed vault",
    ]
    assert commits[0]["paths"] == [{"status": "M", "path": "Projects/Beta.md"}]
    seed_paths = [p["path"] for p in commits[2]["paths"]]
    assert "Projects/Alpha.md" in seed_paths
    assert all(p.endswith(".md") and not p.startswith(".") for p in seed_paths)
    assert "bin.png" not in seed_paths
    first = commits[0]
    assert len(first["sha7"]) == 7
    assert first["author_name"] == "Peer"
    assert isinstance(first["time"], int)
    assert len(client.call("recent_changes", limit=1)["commits"]) == 1


def test_recent_changes_caps_the_paths_of_a_bulk_commit(
    start_vault_server: Start, vault: Vault
) -> None:
    vault.peer.commit_files(
        {f"Sources/bulk-{i:03}.md": f"# B{i}\n" for i in range(120)}, "peer: bulk"
    )
    vault.peer.commit_files({"Sources/one.md": "# One\n"}, "peer: one")
    client = start_vault_server()
    commits = {c["subject"]: c for c in client.call("recent_changes", limit=5)["commits"]}
    assert len(commits["peer: bulk"]["paths"]) == 50 and commits["peer: bulk"]["paths_total"] == 120
    assert "paths_total" not in commits["peer: one"]


def test_an_unknown_folder_is_reported_not_silently_empty(start_vault_server: Start) -> None:
    client = start_vault_server()
    wrong = client.call("list_notes", folder="projects")
    assert wrong["notes"] == [] and wrong["folder_has_notes"] is False
    assert "folder_has_notes" not in client.call("list_notes", folder="Projects")
    assert "folder_has_notes" not in client.call("list_notes")
    searched = client.call("search", query="zebra", folder="Projekte")
    assert searched["results"] == [] and searched["folder_has_notes"] is False
    assert "folder_has_notes" not in client.call("search", query="zebra", folder="Projects")


def test_a_folder_in_the_wrong_case_gets_the_real_name(start_vault_server: Start) -> None:
    client = start_vault_server()
    assert client.call("list_notes", folder="projects")["did_you_mean"] == ["Projects"]
    assert client.call("search", query="zebra", folder="PROJECTS")["did_you_mean"] == ["Projects"]
    assert "did_you_mean" not in client.call("list_notes", folder="Nowhere")
    assert "did_you_mean" not in client.call("list_notes", folder="Projects")


def test_fts_integrity_check_ok_after_delete_and_change(
    start_vault_server: Start, vault: Vault
) -> None:
    client = start_vault_server()
    client.call("list_notes")
    vault.peer.remove_and_push("Resources/code.md")
    vault.peer.commit_and_push(
        "Projects/Alpha.md",
        "# Alpha\n\nA giraffe walks past. Link to [[Beta]].\n",
    )
    client.advance(31)
    listed = {n["path"] for n in client.call("list_notes", limit=500)["notes"]}
    assert "Resources/code.md" not in listed
    con = sqlite3.connect(f"{client.server.data_dir}/index.db")
    try:
        # raises sqlite3.DatabaseError when the FTS index is out of step with its content
        con.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check')")

        def hits(term: str) -> int:
            row = con.execute(
                "SELECT count(*) FROM chunks_fts WHERE chunks_fts MATCH ?", (f'"{term}"',)
            ).fetchone()
            return int(row[0])

        assert hits("giraffe") == 1
        assert hits("zebra") == 0  # old text of the changed note is gone
        assert (
            con.execute("SELECT count(*) FROM chunks_fts").fetchone()[0]
            == (con.execute("SELECT count(*) FROM chunks").fetchone()[0])
        )
        assert (
            con.execute("SELECT 1 FROM notes WHERE path = 'Resources/code.md'").fetchone() is None
        )
        links = con.execute("SELECT target FROM links WHERE src = 'Projects/Alpha.md'").fetchall()
        assert links == [("beta",)]
    finally:
        con.close()
