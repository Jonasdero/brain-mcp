"""ADR 0007: the second OAuth client ``hermes`` and its policy, end to end.

Real uvicorn server, real OAuth flow and MCP protocol, real git (a bare remote plus a "peer"
clone, tests/vaultkit.py). Nothing of the code under test is mocked. The questions:

* the claude.ai client is unchanged by the existence of the Hermes client;
* Hermes sees exactly the read tools plus ``append_note``, and can write only below
  ``Inbox/Hermes/`` (path tricks, case, symlinks, unicode);
* a token, a code, a refresh token or a client secret of one client is useless for the other;
* the Hermes secret is a 0600 file in the secrets directory, never an environment variable.
"""

from __future__ import annotations

import json
import os
import secrets as secrets_module
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from brain_mcp.allowlist import ALL_TOOLS
from brain_mcp.http.config import FILE_HERMES

from .conftest import (
    ADMIN_PASSWORD,
    CLIENT_ID,
    CLIENT_SECRET,
    PUBLIC_HOST,
    REDIRECT_URI,
    Client,
    Server,
    ToolError,
    install_secrets,
    mcp_initialize,
    mcp_rpc,
    pkce_pair,
    request_id_from,
)
from .test_write import code_of, remote_count, remote_file, remote_head, remote_raw, sha
from .vaultkit import Vault, git

HERMES_ID = "hermes-agent"
HERMES_SECRET = "h" * 24 + secrets_module.token_urlsafe(24)
HERMES_REDIRECT = "http://localhost:47813/callback"
RESOURCE = f"https://{PUBLIC_HOST}/mcp"
WRITES = {
    "WRITE_TOOLS_ENABLED": "1",
    "GIT_AUTHOR_EMAIL": "brain-bot@example.invalid",
}
ServerFactory = Callable[..., Server]


# --- helpers ---------------------------------------------------------------------------------


def start(
    factory: ServerFactory, vault: Vault, *, hermes: bool = True, secret: bool = True, **env: str
) -> Server:
    """A server on the vault with writes on; with ``hermes`` the second client is configured and,
    with ``secret``, its secret file is installed (as install-secrets.sh --hermes does)."""
    # Default for the path-trick tests below: a narrowed list. Tests of the whole-vault default pass
    # ``WRITE_ALLOWED_PREFIXES=""`` (unset = the whole vault).
    overrides = {**WRITES, "WRITE_ALLOWED_PREFIXES": "Inbox/Hermes/", **env}
    if overrides["WRITE_ALLOWED_PREFIXES"] == "":
        del overrides["WRITE_ALLOWED_PREFIXES"]
    if hermes:
        overrides["HERMES_OAUTH_CLIENT_ID"] = HERMES_ID
    server = factory(vault=vault, **overrides)
    if hermes and secret:
        install_hermes_secret(server)
    return server


def install_hermes_secret(server: Server, value: str = HERMES_SECRET) -> None:
    install_secrets(server.secrets_dir, only=(FILE_HERMES,), content={FILE_HERMES: value})


def sign_in(http: httpx.Client, client_id: str, redirect: str) -> tuple[str, str]:
    """The browser part of the flow: authorize page, password. Returns (code, verifier)."""
    verifier, challenge = pkce_pair()
    page = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st",
            "resource": RESOURCE,
        },
    )
    assert page.status_code == 200, page.text
    done = http.post(
        "/authorize", data={"request_id": request_id_from(page.text), "password": ADMIN_PASSWORD}
    )
    assert done.status_code == 303, done.text
    location = done.headers["location"]
    assert location.startswith(redirect + "?")
    return parse_qs(urlparse(location).query)["code"][0], verifier


def exchange(
    http: httpx.Client,
    client_id: str,
    secret: str,
    code: str,
    verifier: str,
    redirect: str,
    *,
    basic: bool = False,
) -> httpx.Response:
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect,
        "code_verifier": verifier,
    }
    if basic:
        return http.post("/token", data=data, auth=(client_id, secret))
    return http.post("/token", data={**data, "client_id": client_id, "client_secret": secret})


def refresh(http: httpx.Client, client_id: str, secret: str, token: str) -> httpx.Response:
    return http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": token,
            "client_id": client_id,
            "client_secret": secret,
        },
    )


def tokens_for(http: httpx.Client, client_id: str, secret: str, redirect: str) -> dict[str, Any]:
    code, verifier = sign_in(http, client_id, redirect)
    resp = exchange(http, client_id, secret, code, verifier, redirect)
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def claude_tokens(http: httpx.Client) -> dict[str, Any]:
    return tokens_for(http, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI)


def hermes_tokens(http: httpx.Client) -> dict[str, Any]:
    return tokens_for(http, HERMES_ID, HERMES_SECRET, HERMES_REDIRECT)


def tool_names(http: httpx.Client, token: str) -> set[str]:
    resp = mcp_rpc(http, token, "tools/list", {})
    assert resp.status_code == 200, resp.text
    return {tool["name"] for tool in resp.json()["result"]["tools"]}


def tools_json(http: httpx.Client, token: str) -> str:
    resp = mcp_rpc(http, token, "tools/list", {})
    assert resp.status_code == 200, resp.text
    return json.dumps(resp.json()["result"], sort_keys=True)


def call_raw(http: httpx.Client, token: str, name: str, **arguments: Any) -> dict[str, Any]:
    """The whole ``result`` object of a tools/call (also when it is an error)."""
    resp = mcp_rpc(http, token, "tools/call", {"name": name, "arguments": arguments}, rpc_id=9)
    assert resp.status_code == 200, resp.text
    return dict(resp.json()["result"])


def hermes_client(server: Server) -> Client:
    http = server.client()
    return Client(server, http, hermes_tokens(http)["access_token"])


def claude_client(server: Server) -> Client:
    http = server.client()
    return Client(server, http, claude_tokens(http)["access_token"])


def tree(vault: Vault) -> list[str]:
    return git(vault.remote_dir, "ls-tree", "-r", "--name-only", "main").splitlines()


# --- the claude.ai client is unchanged ------------------------------------------------------


def test_claude_client_sees_the_same_server_with_and_without_the_hermes_client(
    server_factory: ServerFactory, vault: Vault
) -> None:
    plain = start(server_factory, vault, hermes=False)
    both = start(server_factory, vault)
    with plain.client() as p, both.client() as b:
        plain_token = claude_tokens(p)["access_token"]
        both_token = claude_tokens(b)["access_token"]
        assert tool_names(b, both_token) == ALL_TOOLS
        # Byte-identical tool surface (names, descriptions, schemas, annotations) ...
        assert tools_json(b, both_token) == tools_json(p, plain_token)
        # ... and identical instructions and server info.
        assert mcp_initialize(b, both_token)["result"] == mcp_initialize(p, plain_token)["result"]
        # The claude.ai login page lets the form go to claude.ai only, never to the Hermes callback.
        verifier, challenge = pkce_pair()
        del verifier
        page = b.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        csp = page.headers["content-security-policy"]
        assert "https://claude.ai" in csp and "47813" not in csp


def test_claude_client_writes_only_its_configured_folders(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="Projects/")
    claude = claude_client(server)
    created = claude.call("write_note", path="Projects/FromClaude.md", content="# c\n")
    assert created["created"] is True
    before = remote_head(vault)
    assert code_of(claude, "append_note", path="Inbox/Hermes/x.md", text="t").startswith(
        "FORBIDDEN_PATH"
    )
    assert remote_head(vault) == before


# --- Hermes: tool surface -----------------------------------------------------------------


def test_hermes_has_the_same_tools_as_claude_and_reads_the_whole_vault(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    claude = claude_client(server)
    names = tool_names(hermes.http, hermes.token)
    assert names == ALL_TOOLS == tool_names(claude.http, claude.token)
    assert tools_json(hermes.http, hermes.token) == tools_json(claude.http, claude.token)
    note = hermes.call("read_note", path="Projects/Alpha.md")
    assert "zebra" in note["content"]
    assert hermes.call("list_notes", folder="Journal")["notes"]
    assert hermes.call("get_status")


def test_hermes_unknown_tool_error_is_the_normal_one(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    before = remote_head(vault)
    for name in ("APPEND_NOTE", "append_note ", "no_such_tool_xyz"):
        res = call_raw(hermes.http, hermes.token, name, path="Inbox/Hermes/t.md", text="x")
        assert res["isError"] is True and "Unknown tool" in res["content"][0]["text"]
    assert remote_head(vault) == before


def test_hermes_can_write_and_edit_notes_in_any_configured_folder(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="Areas/,Inbox/Hermes/")
    hermes = hermes_client(server)
    path = "Areas/Cooking/Recipe.md"
    created = hermes.call("write_note", path=path, content="# Recipe\n\nPlan.\n")
    assert created["created"] is True
    assert "Plan." in remote_file(vault, path)
    edited = hermes.call(
        "edit_note",
        path=path,
        old_str="Plan.",
        new_str="Plan: 3 Äpfel.",
        if_hash=sha(remote_raw(vault, path)),
    )
    assert edited["path"] == path
    assert "Plan: 3 Äpfel." in remote_file(vault, path)
    assert git(vault.remote_dir, "log", "-1", "--format=%s", "main").startswith("mcp: edit_note")
    # Outside the configured folders it is refused, like for claude.ai.
    head = remote_head(vault)
    assert code_of(hermes, "write_note", path="Projects/New.md", content="x").startswith(
        "FORBIDDEN_PATH"
    )
    assert remote_head(vault) == head


def test_whole_vault_is_writable_by_default_for_both_clients_but_protections_stay(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="")
    hermes, claude = hermes_client(server), claude_client(server)
    hermes.call("write_note", path="Beliebiger Ordner/Neu/Note.md", content="# h\n")
    claude.call("write_note", path="Root Note.md", content="# c\n")
    assert "Beliebiger Ordner/Neu/Note.md" in tree(vault) and "Root Note.md" in tree(vault)
    head = remote_head(vault)
    for client in (hermes, claude):
        for raw, expected in (
            ("Beliebiger Ordner/CLAUDE.md", "FORBIDDEN_PATH"),
            ("AGENTS.md", "FORBIDDEN_PATH"),
            (".obsidian/x.md", "FORBIDDEN_PATH"),
            (".git/x.md", "FORBIDDEN_PATH"),
            ("A/.trash/x.md", "FORBIDDEN_PATH"),
            ("A/x.txt", "FORBIDDEN_PATH"),
            ("A/../B/x.md", "INVALID_PATH"),
        ):
            assert code_of(client, "write_note", path=raw, content="x").startswith(expected), raw
    assert remote_head(vault) == head


# --- Hermes: where it may write ------------------------------------------------------------


def test_hermes_append_note_creates_one_commit_below_inbox_hermes(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    count = remote_count(vault)
    done = hermes.call("append_note", path="Inbox/Hermes/t.md", text="first line")
    assert done["created"] is True and done["path"] == "Inbox/Hermes/t.md"
    assert remote_count(vault) == count + 1
    assert remote_file(vault, "Inbox/Hermes/t.md").strip().endswith("first line")
    assert git(vault.remote_dir, "log", "-1", "--format=%s", "main") == (
        "mcp: append_note Inbox/Hermes/t.md"
    )
    assert git(vault.remote_dir, "diff", "--name-only", "main~1", "main") == "Inbox/Hermes/t.md"
    # A second call appends; sub folders of the inbox are inside the prefix; NFD becomes NFC.
    hermes.call("append_note", path="Inbox/Hermes/t.md", text="second line")
    assert remote_file(vault, "Inbox/Hermes/t.md").splitlines()[-2:] == [
        "first line",
        "second line",
    ]
    hermes.call("append_note", path="Inbox/Hermes/2026/Küche.md", text="x")
    assert "Inbox/Hermes/2026/Küche.md" in tree(vault)
    # Hermes reads its own notes back, and the claude.ai client sees them too.
    assert "second line" in hermes.call("read_note", path="Inbox/Hermes/t.md")["content"]
    assert (
        "first line" in claude_client(server).call("read_note", path="Inbox/Hermes/t.md")["content"]
    )


FORBIDDEN = [
    # outside the inbox
    ("Journal/t.md", "FORBIDDEN_PATH"),
    ("Projects/Alpha.md", "FORBIDDEN_PATH"),
    ("Journal/claude-notes.md", "FORBIDDEN_PATH"),
    ("Inbox/t.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes.md", "FORBIDDEN_PATH"),
    ("Inbox/HermesX/t.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes", "FORBIDDEN_PATH"),
    ("Inbox/", "INVALID_PATH"),
    ("", "INVALID_PATH"),
    # case
    ("inbox/hermes/t.md", "FORBIDDEN_PATH"),
    ("INBOX/HERMES/T.md", "FORBIDDEN_PATH"),
    ("Inbox/hermes/t.md", "FORBIDDEN_PATH"),
    ("inbox/Hermes/t.md", "FORBIDDEN_PATH"),
    # traversal and path syntax
    ("Inbox/Hermes/../Journal/t.md", "INVALID_PATH"),
    ("Inbox/Hermes/../../x.md", "INVALID_PATH"),
    ("../Inbox/Hermes/t.md", "INVALID_PATH"),
    ("/Inbox/Hermes/t.md", "INVALID_PATH"),
    ("Inbox\\Hermes\\t.md", "INVALID_PATH"),
    ("Inbox/Hermes\\..\\..\\Journal\\t.md", "INVALID_PATH"),
    ("Inbox//Hermes/t.md", "INVALID_PATH"),
    ("Inbox/Hermes//t.md", "INVALID_PATH"),
    ("./Inbox/Hermes/t.md", "INVALID_PATH"),
    ("Inbox/./Hermes/t.md", "INVALID_PATH"),
    ("Inbox/Hermes/./t.md", "INVALID_PATH"),
    ("Inbox/Hermes/t.md/..", "INVALID_PATH"),
    ("Inbox/Hermes/" + "a" * 300 + ".md", "INVALID_PATH"),
    # unicode tricks
    ("Ｉnbox/Hermes/t.md", "FORBIDDEN_PATH"),  # fullwidth I  # noqa: RUF001
    ("Inbox/Hermes​/t.md", "INVALID_PATH"),  # zero-width space
    ("Inbox/Her­mes/t.md", "INVALID_PATH"),  # soft hyphen
    ("Inbox/Hermes/t‮.md", "INVALID_PATH"),  # right-to-left override
    ("Inbox/Hermes∕t.md", "FORBIDDEN_PATH"),  # division slash is not a separator  # noqa: RUF001
    ("Inbox/Hermes/\x00.md", "INVALID_PATH"),  # NUL
    ("Inbox/Hermes/a\nb.md", "INVALID_PATH"),  # newline
    ("Inbox/Hermes/\ud800.md", "INVALID_PATH"),  # lone surrogate
    # hidden files and agent instruction files inside the inbox
    ("Inbox/Hermes/.hidden.md", "FORBIDDEN_PATH"),
    ("Inbox/.Hermes/t.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/.obsidian/x.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/AGENTS.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/agents.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/sub/CLAUDE.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/CLAUDE.md/x.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/SKILL.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/memory.md", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/x.txt", "FORBIDDEN_PATH"),
    ("Inbox/Hermes/x.md.png", "FORBIDDEN_PATH"),
]


def test_hermes_cannot_write_outside_configured_folder_whatever_the_path_looks_like(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head, files = remote_head(vault), tree(vault)
    wrong: list[str] = []
    for raw, expected in FORBIDDEN:
        try:
            hermes.call("append_note", path=raw, text="planted")
        except ToolError as caught:
            text = str(caught).removeprefix("Error executing tool append_note: ")
            if not text.startswith(expected):
                wrong.append(f"{raw!r}: {text[:60]}")
            if len(raw) > 12 and raw in text:
                wrong.append(f"{raw!r}: the error repeats the path")
        else:
            wrong.append(f"{raw!r}: was written")
    assert wrong == []
    assert remote_head(vault) == head and tree(vault) == files


def test_hermes_cannot_create_a_note_that_differs_only_in_case_from_an_existing_one(
    server_factory: ServerFactory, vault: Vault
) -> None:
    vault.peer.commit_files({"Inbox/Hermes/Note.md": "# Note\n"})
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    assert code_of(hermes, "append_note", path="Inbox/Hermes/note.md", text="x").startswith(
        "INVALID_PATH"
    )
    assert code_of(hermes, "append_note", path="Inbox/Hermes/NOTE.MD", text="x").startswith(
        "FORBIDDEN_PATH"  # not .md: refused earlier
    )
    assert remote_head(vault) == head
    # The existing note itself is still appendable (same case).
    hermes.call("append_note", path="Inbox/Hermes/Note.md", text="more")


def test_hermes_cannot_use_a_folder_that_differs_only_in_case_from_an_existing_one(
    server_factory: ServerFactory, vault: Vault
) -> None:
    vault.peer.commit_files({"inbox/hermes/old.md": "# old\n"})
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    assert code_of(hermes, "append_note", path="Inbox/Hermes/new.md", text="x").startswith(
        "FORBIDDEN_PATH"
    )
    assert remote_head(vault) == head and "Inbox/Hermes/new.md" not in tree(vault)


def test_review_m6_f1_a_case_twin_symlink_folder_is_refused(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """A checkout on a case-insensitive file system: a symlink ``Inbox/hermes`` would catch ``Inbox/Hermes/x.md``."""
    vault.peer.symlink_and_push("Inbox/hermes", "../Journal")
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    assert code_of(hermes, "append_note", path="Inbox/Hermes/x.md", text="planted").startswith(
        "FORBIDDEN_PATH"
    )
    assert remote_head(vault) == head and "Inbox/Hermes/x.md" not in tree(vault)


def test_review_m6_f1_an_nfd_named_symlink_folder_is_refused_for_the_nfc_path(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """Some file systems treat NFC and NFD spellings as one name: ``Cafe`` + U+0301 is ``Caf\u00e9``."""
    vault.peer.symlink_and_push("Inbox/Hermes/Cafe\u0301", "../../Journal")
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    assert code_of(
        hermes, "append_note", path="Inbox/Hermes/Caf\u00e9/x.md", text="planted"
    ).startswith("FORBIDDEN_PATH")
    assert remote_head(vault) == head and "Inbox/Hermes/Caf\u00e9/x.md" not in tree(vault)


def test_review_m6_f1_a_case_twin_folder_without_notes_is_refused(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """``INBOX/`` holds only a picture (no ``.md``), so the note index never sees it."""
    vault.peer.commit_files({"INBOX/pic.png": b"\x89PNG\r\n\x1a\n"})
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    assert code_of(hermes, "append_note", path="Inbox/Hermes/y.md", text="x").startswith(
        "FORBIDDEN_PATH"
    )
    assert remote_head(vault) == head and "Inbox/Hermes/y.md" not in tree(vault)


def test_review_m6_f1_a_deep_path_costs_one_listing_per_parent(
    server_factory: ServerFactory, vault: Vault
) -> None:
    deep = "Inbox/Hermes/" + "/".join(f"d{i}" for i in range(40)) + "/n.md"
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    started = time.time()
    hermes.call("append_note", path=deep, text="deep")
    assert time.time() - started < 10
    assert "deep" in remote_file(vault, deep)


def test_a_symlink_in_place_of_the_inbox_folder_does_not_lead_hermes_into_other_folders(
    server_factory: ServerFactory, vault: Vault
) -> None:
    vault.peer.symlink_and_push("Inbox/Hermes", "../Journal")
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    for raw in ("Inbox/Hermes/t.md", "Inbox/Hermes/2026-10-01.md"):
        assert code_of(hermes, "append_note", path=raw, text="planted").startswith("FORBIDDEN_PATH")
    assert remote_head(vault) == head
    assert "Journal/t.md" not in tree(vault)
    assert "planted" not in remote_file(vault, "Journal/2026-10-01.md")


def test_a_symlinked_note_in_the_inbox_is_never_followed_out_of_it(
    server_factory: ServerFactory, vault: Vault
) -> None:
    vault.peer.symlink_and_push("Inbox/Hermes/link.md", "../../Projects/Alpha.md")
    vault.peer.symlink_and_push("Inbox/Hermes/up.md", "../../../etc/passwd")
    server = start(server_factory, vault)
    hermes = hermes_client(server)
    head = remote_head(vault)
    alpha = remote_file(vault, "Projects/Alpha.md")
    for raw in ("Inbox/Hermes/link.md", "Inbox/Hermes/up.md"):
        assert code_of(hermes, "append_note", path=raw, text="planted").startswith("FORBIDDEN_PATH")
    assert remote_head(vault) == head
    assert remote_file(vault, "Projects/Alpha.md") == alpha


def test_hermes_write_budget_is_its_own(server_factory: ServerFactory, vault: Vault) -> None:
    """A runaway Hermes uses up its own write budget, not claude.ai's."""
    server = start(server_factory, vault, WRITE_ALLOWED_PREFIXES="Inbox/Hermes/,Journal/")
    hermes, claude = hermes_client(server), claude_client(server)
    for i in range(30):
        hermes.call("append_note", path=f"Inbox/Hermes/n{i % 3}.md", text=f"line {i}")
    assert code_of(hermes, "append_note", path="Inbox/Hermes/n0.md", text="31st").startswith(
        "RATE_LIMITED"
    )
    claude.call("append_note", path="Journal/2026-10-02.md", text="claude still writes")


# --- OAuth: the clients are separate -------------------------------------------------------


def test_each_client_has_its_own_redirect_uri_and_nothing_else_is_accepted(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    _, challenge = pkce_pair()

    def authorize_status(client_id: str, redirect: str) -> int:
        with server.client() as http:
            return http.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": RESOURCE,
                },
            ).status_code

    assert authorize_status(HERMES_ID, HERMES_REDIRECT) == 200
    assert authorize_status(CLIENT_ID, REDIRECT_URI) == 200
    # Hermes with claude.ai's redirect URI, claude.ai with Hermes's: both refused (400).
    assert authorize_status(HERMES_ID, REDIRECT_URI) == 400
    assert authorize_status(CLIENT_ID, HERMES_REDIRECT) == 400
    for other in (
        "http://localhost:47814/callback",
        "http://localhost:47813/other",
        "http://localhost:47813/callback/",
        "http://localhost:47813/callback?x=1",
        "http://127.0.0.1:47813/callback",
        "https://localhost:47813/callback",
        "http://localhost:47813@evil.example/callback",
        "http://evil.example/callback",
    ):
        assert authorize_status(HERMES_ID, other) == 400, other
    for other_id in ("hermes", "Hermes-Agent", HERMES_ID + " ", "", CLIENT_ID + "x"):
        assert authorize_status(other_id, HERMES_REDIRECT) == 400, other_id
    # The Hermes login page lets the form go to the Hermes callback only.
    with server.client() as http:
        page = http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": HERMES_ID,
                "redirect_uri": HERMES_REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
    csp = page.headers["content-security-policy"]
    assert "http://localhost:47813" in csp and "claude.ai" not in csp


def test_an_authorization_code_works_only_for_the_client_and_redirect_it_was_issued_to(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    with server.client() as http:

        def redeem(
            issued_to: tuple[str, str],
            presenting: tuple[str, str],
            redirect: str | None = None,
            *,
            basic: bool = False,
        ) -> httpx.Response:
            redirect_of = {CLIENT_ID: REDIRECT_URI, HERMES_ID: HERMES_REDIRECT}
            code, verifier = sign_in(http, issued_to[0], redirect_of[issued_to[0]])
            return exchange(
                http, *presenting, code, verifier,
                redirect or redirect_of[issued_to[0]], basic=basic,
            )  # fmt: skip

        claude, hermes = (CLIENT_ID, CLIENT_SECRET), (HERMES_ID, HERMES_SECRET)
        # a code of one client with the (valid) credentials of the other: invalid_grant
        for basic in (False, True):
            assert redeem(hermes, claude, basic=basic).status_code == 400
            assert redeem(claude, hermes, basic=basic).status_code == 400
        assert redeem(hermes, claude).json() == {"error": "invalid_grant"}
        # a code redeemed with the other client's redirect URI: 400, even with the right credentials
        assert redeem(hermes, hermes, REDIRECT_URI).status_code == 400
        assert redeem(claude, claude, HERMES_REDIRECT).status_code == 400
        # one client's id with the other's secret: invalid_client
        assert redeem(hermes, (HERMES_ID, CLIENT_SECRET)).status_code == 401
        assert redeem(claude, (CLIENT_ID, HERMES_SECRET)).status_code == 401
        assert redeem(hermes, (HERMES_ID, CLIENT_SECRET), basic=True).status_code == 401
        # an unknown id never authenticates, with either secret
        for secret in (CLIENT_SECRET, HERMES_SECRET):
            assert redeem(hermes, ("someone-else", secret)).status_code == 401
        # controls: both clients can sign in with their own credentials
        assert redeem(hermes, hermes).status_code == 200
        assert redeem(claude, claude).status_code == 200


def test_a_token_belongs_to_one_client_and_so_does_its_refresh_token(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    with server.client() as http:
        claude, hermes = claude_tokens(http), hermes_tokens(http)
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS
        assert tool_names(http, hermes["access_token"]) == ALL_TOOLS
        # A refresh token of one client with the credentials of the other: refused, and nothing
        # happens to it (it is neither consumed nor revoked).
        assert refresh(http, CLIENT_ID, CLIENT_SECRET, hermes["refresh_token"]).status_code == 400
        assert refresh(http, HERMES_ID, HERMES_SECRET, claude["refresh_token"]).status_code == 400
        # The owners still refresh, and the new tokens keep their client's tool surface.
        new_hermes = refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"])
        new_claude = refresh(http, CLIENT_ID, CLIENT_SECRET, claude["refresh_token"])
        assert new_hermes.status_code == 200 and new_claude.status_code == 200
        assert tool_names(http, new_hermes.json()["access_token"]) == ALL_TOOLS
        assert tool_names(http, new_claude.json()["access_token"]) == ALL_TOOLS
        # The old Hermes access token still works (it is only a token of its own client).
        ok = call_raw(
            http, hermes["access_token"], "write_note", path="Inbox/Hermes/x.md", content="x"
        )
        assert not ok.get("isError")


def test_hermes_tokens_stop_working_when_the_client_is_removed_and_claude_tokens_do_not(
    server_factory: ServerFactory, vault: Vault, tmp_path: Path
) -> None:
    data_dir = str(tmp_path / "shared-data")
    first = start(server_factory, vault, DATA_DIR=data_dir)
    with first.client() as http:
        claude, hermes = claude_tokens(http), hermes_tokens(http)
    first.stop()
    # The same auth.db, but the Hermes client is not configured (rollback of the deploy).
    removed = start(server_factory, vault, hermes=False, DATA_DIR=data_dir)
    with removed.client() as http:
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS  # a restart changes nothing
        assert mcp_rpc(http, hermes["access_token"], "tools/list", {}).status_code == 401
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code == 401
    removed.stop()
    # Configured again: its tokens are valid again (they were never deleted).
    again = start(server_factory, vault, DATA_DIR=data_dir)
    with again.client() as http:
        assert tool_names(http, hermes["access_token"]) == ALL_TOOLS


def test_review_m6_f2_removing_the_hermes_secret_file_revokes_hermes_without_restart(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    with server.client() as http:
        claude, hermes = claude_tokens(http), hermes_tokens(http)
        assert tool_names(http, hermes["access_token"]) == ALL_TOOLS
        (Path(server.secrets_dir) / FILE_HERMES).unlink()
        deadline = time.time() + 10
        status = 200
        while status != 401 and time.time() < deadline:
            time.sleep(0.3)
            status = mcp_rpc(http, hermes["access_token"], "tools/list", {}).status_code
        assert status == 401, "Hermes token still works after its secret file was removed"
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code == 401
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS  # claude.ai unaffected
        # The file comes back: the same token works again, still without a restart.
        install_hermes_secret(server)
        deadline = time.time() + 10
        status = 401
        while status != 200 and time.time() < deadline:
            time.sleep(0.3)
            status = mcp_rpc(http, hermes["access_token"], "tools/list", {}).status_code
        assert status == 200


# --- the Hermes secret: a file, optional, hot-loaded ----------------------------------------


def test_without_the_hermes_client_configured_the_server_knows_no_such_client(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, hermes=False)
    install_hermes_secret(server)  # a leftover file alone does not switch anything on
    _, challenge = pkce_pair()
    with server.client() as http:
        page = http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": HERMES_ID,
                "redirect_uri": HERMES_REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert page.status_code == 400
        resp = http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": "x",
                "client_id": HERMES_ID,
                "client_secret": HERMES_SECRET,
            },
        )
        assert resp.status_code == 401
        assert tool_names(http, claude_tokens(http)["access_token"]) == ALL_TOOLS


def test_a_missing_hermes_secret_file_keeps_claude_working_and_is_picked_up_without_restart(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, secret=False)
    _, challenge = pkce_pair()
    params = {
        "response_type": "code",
        "client_id": HERMES_ID,
        "redirect_uri": HERMES_REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    with server.client() as http:
        claude = claude_tokens(http)
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS
        assert http.get("/authorize", params=params).status_code == 400  # client is off
        install_hermes_secret(server)
        deadline = time.time() + 10
        status = 400
        while status != 200 and time.time() < deadline:
            time.sleep(0.3)
            status = http.get("/authorize", params=params).status_code
        assert status == 200, "the Hermes client did not come up after its secret was installed"
        assert tool_names(http, hermes_tokens(http)["access_token"]) == ALL_TOOLS
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS  # untouched all along


def test_hermes_flow_and_a_refused_write_leave_no_secret_token_or_path_in_the_logs(
    server_factory: ServerFactory, vault: Vault, captured_logs: list[str]
) -> None:
    server = start(server_factory, vault)
    with server.client() as http:
        code, verifier = sign_in(http, HERMES_ID, HERMES_REDIRECT)
        tokens = dict(
            exchange(http, HERMES_ID, HERMES_SECRET, code, verifier, HERMES_REDIRECT).json()
        )
        exchange(http, HERMES_ID, CLIENT_SECRET, "bad", verifier, HERMES_REDIRECT)
        hermes = Client(server, http, tokens["access_token"])
        hermes.call("append_note", path="Inbox/Hermes/secret-title-abc.md", text="body-marker-abc")
        with pytest.raises(ToolError):
            hermes.call("append_note", path="Journal/forbidden-title-abc.md", text="x")
        call_raw(
            http,
            tokens["access_token"],
            "edit_note",
            path="a.md",
            old_str="o",
            new_str="n",
            if_hash="0",
        )
    blob = "\n".join(captured_logs)
    for value in (
        HERMES_SECRET,
        tokens["access_token"],
        tokens["refresh_token"],
        code,
        "secret-title-abc",
        "forbidden-title-abc",
        "body-marker-abc",
    ):
        assert value not in blob, f"log leaked: {value[:12]}..."
    assert "client=hermes" in blob  # the kind of client is logged, nothing else about the call


def test_hermes_secret_file_is_ignored_while_the_client_is_not_configured_even_if_invalid(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, hermes=False)
    install_secrets(
        server.secrets_dir, only=(FILE_HERMES,), content={FILE_HERMES: "short"}, mode=0o644
    )
    with server.client() as http:
        assert tool_names(http, claude_tokens(http)["access_token"]) == ALL_TOOLS


# --- review F3: suspend is not revocation; revoke --client hermes and --rotate hermes ------

OPS = Path(__file__).resolve().parent.parent / "scripts" / "ops"
#: The operator scripts are private: the public export has no scripts/ops (docs/SELF_HOSTING.md).
needs_ops = pytest.mark.skipif(not OPS.is_dir(), reason="scripts/ops is not in this tree")


def _ops_env(tmp: Path, server: Server) -> dict[str, str]:
    """A `docker` stub that answers `ps`, routes `exec ... brain-mcp-revoke-tokens` and
    `run ... brain-mcp-install-secret` to the real CLIs of this checkout (real store, real files)."""
    bindir = tmp / "bin"
    bindir.mkdir()
    stub = bindir / "docker"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        'case "$1" in\n'
        "  ps) echo brain-mcp-stub-container ;;\n"
        '  exec) shift; if [ "$1" = -i ]; then shift; fi; shift;\n'
        '    if [ "$1" = /app/.venv/bin/brain-mcp-revoke-tokens ]; then shift;\n'
        f'      DATA_DIR="{server.data_dir}" exec "{sys.executable}" -m brain_mcp.http.revoke "$@"; fi ;;\n'
        '  run) shift; while [ "$1" != --entrypoint ]; do shift; done; shift;\n'
        '    if [ "$1" = /app/.venv/bin/brain-mcp-install-secret ]; then shift; shift;\n'
        f'      exec "{sys.executable}" -m brain_mcp.http.install_secret --allow-root '
        f'--dir "{server.secrets_dir}" "$@"; fi ;;\n'
        '  *) echo "unexpected docker call: $*" >&2; exit 9 ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    return {
        "PATH": f"{bindir}:{os.environ.get('PATH', '')}",
        "BRAIN_MCP_SSH": "",
        "BRAIN_MCP_IMAGE": "stub-image",
        "BRAIN_MCP_SECRETS_VOLUME": "stub-volume",
        "HERMES_OAUTH_CLIENT_ID": HERMES_ID,
    }


def _ops(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, env={**os.environ, **env}, capture_output=True, text=True, timeout=120, check=False
    )


def _wait_status(http: httpx.Client, token: str, want: int) -> int:
    deadline = time.time() + 10
    status = -1
    while status != want and time.time() < deadline:
        time.sleep(0.3)
        status = mcp_rpc(http, token, "tools/list", {}).status_code
    return status


@needs_ops
def test_review_m6_f3_revoke_client_hermes_deletes_hermes_tokens_and_keeps_claude_signed_in(
    server_factory: ServerFactory, vault: Vault, tmp_path: Path
) -> None:
    server = start(server_factory, vault)
    env = _ops_env(tmp_path, server)
    with server.client() as http:
        claude, hermes = claude_tokens(http), hermes_tokens(http)
        pending_code, verifier = sign_in(http, HERMES_ID, HERMES_REDIRECT)  # a code not yet used
        refused = _ops([str(OPS / "revoke-tokens.sh")], env)
        assert refused.returncode == 2 and "--client hermes" in refused.stderr
        done = _ops([str(OPS / "revoke-tokens.sh"), "--client", "hermes"], env)
        assert done.returncode == 0, done.stdout + done.stderr
        assert "Revoked" in done.stdout and "hermes client" in done.stdout
        for secret in (HERMES_SECRET, hermes["access_token"], hermes["refresh_token"]):
            assert secret not in done.stdout + done.stderr
        assert mcp_rpc(http, hermes["access_token"], "tools/list", {}).status_code == 401
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code in (
            400,
            401,
        )
        assert (
            exchange(http, HERMES_ID, HERMES_SECRET, pending_code, verifier, HERMES_REDIRECT)
        ).status_code in (400, 401)
        # claude.ai: the access token works and its refresh token still rotates.
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS
        assert refresh(http, CLIENT_ID, CLIENT_SECRET, claude["refresh_token"]).status_code == 200
        # The Hermes client itself is still on: a new sign-in works (its secret was not rotated).
        assert tool_names(http, hermes_tokens(http)["access_token"]) == ALL_TOOLS


def test_review_m6_f3_suspend_and_reinstall_without_revoke_revives_the_old_hermes_tokens(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """Documented behavior: removing the secret file only suspends the client."""
    server = start(server_factory, vault)
    with server.client() as http:
        hermes = hermes_tokens(http)
        (Path(server.secrets_dir) / FILE_HERMES).unlink()
        assert _wait_status(http, hermes["access_token"], 401) == 401
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code == 401
        install_hermes_secret(server)  # re-install with the same secret, no revoke
        assert _wait_status(http, hermes["access_token"], 200) == 200
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code == 200


@needs_ops
def test_review_m6_f3_rotate_hermes_replaces_the_secret_file_and_prints_nothing(
    server_factory: ServerFactory, vault: Vault, tmp_path: Path
) -> None:
    server = start(server_factory, vault)
    env = _ops_env(tmp_path, server)
    creds = tmp_path / "creds.txt"
    creds.write_text(
        f"OAUTH_CLIENT_SECRET={CLIENT_SECRET}\nHERMES_OAUTH_CLIENT_ID={HERMES_ID}\n"
        f"HERMES_OAUTH_CLIENT_SECRET={HERMES_SECRET}\nBRAIN_MAIN_AUTH=keep-me\n"
    )
    creds.chmod(0o600)
    script = str(OPS / "install-secrets.sh")
    with server.client() as http:
        old = hermes_tokens(http)
        done = _ops([script, "--credentials", str(creds), "--rotate", "hermes", "--apply"], env)
        out = done.stdout + done.stderr
        assert done.returncode == 0, out
        lines = dict(line.split("=", 1) for line in creds.read_text().splitlines())
        new_secret = lines["HERMES_OAUTH_CLIENT_SECRET"]
        assert new_secret != HERMES_SECRET and len(new_secret) >= 48
        assert (
            lines["BRAIN_MAIN_AUTH"] == "keep-me" and lines["OAUTH_CLIENT_SECRET"] == CLIENT_SECRET
        )
        assert stat.S_IMODE(creds.stat().st_mode) == 0o600
        assert not (tmp_path / "creds.txt.new").exists()
        assert (Path(server.secrets_dir) / FILE_HERMES).read_text().strip() == new_secret
        for secret in (new_secret, HERMES_SECRET):
            assert secret not in out
        assert "revoke-tokens.sh --client hermes" in out
        # The server loads the new file without a restart: the old secret is dead, the new works.
        deadline = time.time() + 10
        status = 200
        while status != 401 and time.time() < deadline:
            time.sleep(0.3)
            status = refresh(http, HERMES_ID, HERMES_SECRET, old["refresh_token"]).status_code
        assert status == 401
        assert (
            tool_names(
                http, tokens_for(http, HERMES_ID, new_secret, HERMES_REDIRECT)["access_token"]
            )
            == ALL_TOOLS
        )
    # Without credentials entry the script refuses and changes nothing.
    bare = tmp_path / "bare.txt"
    bare.write_text("OAUTH_CLIENT_SECRET=x\n")
    bare.chmod(0o600)
    refused = _ops([script, "--credentials", str(bare), "--rotate", "hermes", "--apply"], env)
    assert refused.returncode != 0 and bare.read_text() == "OAUTH_CLIENT_SECRET=x\n"
