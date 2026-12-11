"""ADR 0009: the optional public OAuth client (Nod), end to end.

Real uvicorn server, real OAuth flow and MCP protocol. The questions:

* the public client signs in and refreshes with its client_id alone, PKCE S256 stays mandatory;
* it never accepts a client secret or HTTP Basic authentication;
* its redirect URIs are exact and its own; codes and refresh tokens never cross to another client;
* it is off (an unknown client) without ``PUBLIC_OAUTH_CLIENT_ID``, and the metadata says ``none``
  only while it is on;
* ``revoke-tokens.sh --client public`` signs it out and keeps the other clients signed in.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from brain_mcp.allowlist import ALL_TOOLS

from .conftest import (
    ADMIN_PASSWORD,
    CLIENT_ID,
    CLIENT_SECRET,
    REDIRECT_URI,
    Client,
    Server,
    mcp_rpc,
    pkce_pair,
    request_id_from,
)
from .test_hermes_client import (
    HERMES_ID,
    HERMES_REDIRECT,
    HERMES_SECRET,
    OPS,
    RESOURCE,
    _ops,
    _ops_env,
    claude_tokens,
    exchange,
    hermes_client,
    hermes_tokens,
    needs_ops,
    refresh,
    sign_in,
    start,
    tool_names,
)
from .test_write import code_of
from .vaultkit import Vault

NOD_ID = "nod-agent"
NOD_REDIRECT = "http://localhost:4310/api/apps/callback"
# Servers below: start(..., PUBLIC_OAUTH_CLIENT_ID=NOD_ID) has the claude.ai, Hermes and public clients on.
ServerFactory = Callable[..., Server]


def nod_exchange(
    http: httpx.Client, code: str, verifier: str, redirect: str = NOD_REDIRECT, **extra: str
) -> httpx.Response:
    return http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "code_verifier": verifier,
            "client_id": NOD_ID,
            **extra,
        },
    )


def nod_refresh(http: httpx.Client, token: str, **extra: str) -> httpx.Response:
    return http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": token,
            "client_id": NOD_ID,
            **extra,
        },
    )


def nod_tokens(http: httpx.Client) -> dict[str, Any]:
    code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
    resp = nod_exchange(http, code, verifier)
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def authorize(http: httpx.Client, client_id: str, redirect: str, **params: str) -> httpx.Response:
    _, challenge = pkce_pair()
    query = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": RESOURCE,
        **params,
    }
    return http.get("/authorize", params={k: v for k, v in query.items() if v != ""})


# --- the flow without a secret ---------------------------------------------------------------


def test_public_client_signs_in_and_refreshes_without_a_secret(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        tokens = nod_tokens(http)
        assert tokens["token_type"] == "Bearer" and tokens["refresh_token"]
        assert tool_names(http, tokens["access_token"]) == ALL_TOOLS
        rotated = nod_refresh(http, tokens["refresh_token"])
        assert rotated.status_code == 200, rotated.text
        new = rotated.json()
        assert new["refresh_token"] != tokens["refresh_token"]
        assert tool_names(http, new["access_token"]) == ALL_TOOLS
        # The rotated refresh token rotates again: the client can stay signed in.
        assert nod_refresh(http, new["refresh_token"]).status_code == 200


def test_public_client_with_a_secret_or_basic_auth_is_refused(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
        for secret in ("anything", CLIENT_SECRET, HERMES_SECRET):
            resp = nod_exchange(http, code, verifier, client_secret=secret)
            assert resp.status_code == 401, secret
            assert resp.json() == {"error": "invalid_client"}
        for secret in ("", CLIENT_SECRET):
            basic = exchange(http, NOD_ID, secret, code, verifier, NOD_REDIRECT, basic=True)
            assert basic.status_code == 401
        # A refused request does not consume the code: the client redeems it without a secret.
        ok = nod_exchange(http, code, verifier)
        assert ok.status_code == 200, ok.text
        token = ok.json()["refresh_token"]
        assert nod_refresh(http, token, client_secret="x").status_code == 401
        assert refresh(http, NOD_ID, CLIENT_SECRET, token).status_code == 401
        assert nod_refresh(http, token).status_code == 200


def test_public_client_with_an_empty_client_secret_field_is_accepted(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """Some public clients send ``client_secret=`` with no value: that is no secret."""
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
        ok = nod_exchange(http, code, verifier, client_secret="")
        assert ok.status_code == 200, ok.text
        rotated = nod_refresh(http, ok.json()["refresh_token"], client_secret="")
        assert rotated.status_code == 200, rotated.text
        assert tool_names(http, rotated.json()["access_token"]) == ALL_TOOLS


def test_public_flow_after_a_wrong_password_and_the_consent_page_names_the_client(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        verifier, challenge = pkce_pair()
        page = authorize(http, NOD_ID, NOD_REDIRECT, code_challenge=challenge)
        assert page.status_code == 200
        assert NOD_ID in page.text and "http://localhost:4310" in page.text
        request_id = request_id_from(page.text)
        wrong = http.post("/authorize", data={"request_id": request_id, "password": "wrong"})
        assert wrong.status_code == 200 and "Incorrect password" in wrong.text
        # The error page still names the client and lets the form go to the Nod callback.
        assert NOD_ID in wrong.text and "http://localhost:4310" in wrong.text
        csp = wrong.headers["content-security-policy"]
        assert "form-action 'self' http://localhost:4310;" in csp
        server.clock[0] += 2.1  # the short login backoff after a failure
        done = http.post("/authorize", data={"request_id": request_id, "password": ADMIN_PASSWORD})
        assert done.status_code == 303 and done.headers["location"].startswith(NOD_REDIRECT + "?")
        code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
        ok = nod_exchange(http, code, verifier)
        assert ok.status_code == 200, ok.text
        assert tool_names(http, ok.json()["access_token"]) == ALL_TOOLS


def test_consent_page_escapes_the_client_id_and_shows_the_redirect_origin(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """The claude.ai client id is free text in the env: the page must escape it."""
    odd_id = 'claude<i>&"x'
    server = start(server_factory, vault, hermes=False, OAUTH_CLIENT_ID=odd_id)
    with server.client() as http:
        page = authorize(http, odd_id, REDIRECT_URI)
        assert page.status_code == 200
        assert "claude&lt;i&gt;&amp;&quot;x" in page.text and odd_id not in page.text
        assert "https://claude.ai" in page.text


def test_an_anonymous_flood_does_not_lock_the_public_client_out_of_its_own_grants(
    server_factory: ServerFactory, vault: Vault
) -> None:
    """The public id is no credential, a live code or refresh token of that client is: with one the
    request uses the client's own bucket; without one it counts against the per-IP bucket."""
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        claude, nod = claude_tokens(http), nod_tokens(http)
        code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
        anonymous = {"grant_type": "refresh_token", "refresh_token": "x", "client_id": "nobody"}
        statuses = [http.post("/token", data=anonymous).status_code for _ in range(40)]
        assert statuses[-1] == 429
        # Junk with the public id (no live grant of that client) is anonymous: still limited.
        assert nod_refresh(http, "x").status_code == 429
        assert nod_refresh(http, claude["refresh_token"]).status_code == 429
        # The public client's own refresh token and code still work while the IP bucket is full.
        assert nod_refresh(http, nod["refresh_token"]).status_code == 200
        assert nod_exchange(http, code, verifier).status_code == 200
        # The owner's confidential client keeps its own bucket.
        assert refresh(http, CLIENT_ID, CLIENT_SECRET, claude["refresh_token"]).status_code == 200


# --- redirect URI and PKCE -------------------------------------------------------------------


def test_public_client_accepts_only_its_own_exact_redirect_uri(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        assert authorize(http, NOD_ID, NOD_REDIRECT).status_code == 200
        for other in (
            REDIRECT_URI,
            HERMES_REDIRECT,
            "http://localhost:4311/api/apps/callback",
            "http://localhost:4310/api/apps/callback/",
            "http://localhost:4310/api/apps/callback?x=1",
            "http://127.0.0.1:4310/api/apps/callback",
            "https://localhost:4310/api/apps/callback",
            "http://localhost:4310@evil.example/api/apps/callback",
        ):
            assert authorize(http, NOD_ID, other).status_code == 400, other
        # The other clients never accept the public client's redirect URI.
        assert authorize(http, CLIENT_ID, NOD_REDIRECT).status_code == 400
        assert authorize(http, HERMES_ID, NOD_REDIRECT).status_code == 400
        # The login form may go to the Nod callback only.
        csp = authorize(http, NOD_ID, NOD_REDIRECT).headers["content-security-policy"]
        assert "http://localhost:4310" in csp
        assert "claude.ai" not in csp and "47813" not in csp
        # A code redeemed with another redirect URI than it was issued for: invalid_grant.
        code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
        assert nod_exchange(http, code, verifier, REDIRECT_URI).json() == {"error": "invalid_grant"}


def test_public_client_redirect_uris_come_from_the_env(
    server_factory: ServerFactory, vault: Vault
) -> None:
    other = "http://localhost:4999/cb"
    server = start(
        server_factory,
        vault,
        PUBLIC_OAUTH_CLIENT_ID=NOD_ID,
        PUBLIC_REDIRECT_URIS=f"{other}, {NOD_REDIRECT}",
    )
    with server.client() as http:
        assert authorize(http, NOD_ID, other).status_code == 200
        assert authorize(http, NOD_ID, NOD_REDIRECT).status_code == 200
    only = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID, PUBLIC_REDIRECT_URIS=other)
    with only.client() as http:
        assert authorize(http, NOD_ID, NOD_REDIRECT).status_code == 400


def test_public_client_needs_pkce_s256(server_factory: ServerFactory, vault: Vault) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        for params in ({"code_challenge": ""}, {"code_challenge_method": "plain"}):
            resp = authorize(http, NOD_ID, NOD_REDIRECT, **params)
            assert resp.status_code == 302, params
            query = parse_qs(urlparse(resp.headers["location"]).query)
            assert query["error"] == ["invalid_request"]
            assert "code" not in query
        other_verifier, _ = pkce_pair()
        for bad in ("", "short", other_verifier, None):
            code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
            if bad is None:  # the right verifier with its last character changed
                bad = verifier[:-1] + ("A" if verifier[-1] != "A" else "B")
            resp = nod_exchange(http, code, bad)
            assert resp.status_code == 400 and resp.json() == {"error": "invalid_grant"}, bad
            # A failed PKCE check consumes the code: no second try with the right verifier.
            assert nod_exchange(http, code, verifier).status_code == 400


# --- no crossing between clients -------------------------------------------------------------


def test_codes_and_refresh_tokens_never_cross_between_the_public_and_the_other_clients(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    with server.client() as http:
        # A Nod code presented by a confidential client, with that client's valid credentials.
        # The refused attempt does not burn the code: Nod still redeems it.
        for client_id, secret in ((CLIENT_ID, CLIENT_SECRET), (HERMES_ID, HERMES_SECRET)):
            code, verifier = sign_in(http, NOD_ID, NOD_REDIRECT)
            resp = exchange(http, client_id, secret, code, verifier, NOD_REDIRECT)
            assert resp.status_code == 400 and resp.json() == {"error": "invalid_grant"}
            assert nod_exchange(http, code, verifier).status_code == 200
        # A code of a confidential client presented by the public client (without a secret).
        # Anyone can send the public id, so this must not burn the owner's code either.
        owners = (
            (CLIENT_ID, CLIENT_SECRET, REDIRECT_URI),
            (HERMES_ID, HERMES_SECRET, HERMES_REDIRECT),
        )
        for client_id, secret, redirect in owners:
            code, verifier = sign_in(http, client_id, redirect)
            resp = nod_exchange(http, code, verifier, redirect)
            assert resp.status_code == 400 and resp.json() == {"error": "invalid_grant"}
            owner = exchange(http, client_id, secret, code, verifier, redirect)
            assert owner.status_code == 200, owner.text
        # Refresh tokens: the same in both directions; a refused refresh leaves the token usable.
        claude, hermes, nod = claude_tokens(http), hermes_tokens(http), nod_tokens(http)
        assert nod_refresh(http, claude["refresh_token"]).status_code == 400
        assert nod_refresh(http, hermes["refresh_token"]).status_code == 400
        assert refresh(http, CLIENT_ID, CLIENT_SECRET, nod["refresh_token"]).status_code == 400
        assert refresh(http, HERMES_ID, HERMES_SECRET, nod["refresh_token"]).status_code == 400
        assert nod_refresh(http, nod["refresh_token"]).status_code == 200
        assert refresh(http, CLIENT_ID, CLIENT_SECRET, claude["refresh_token"]).status_code == 200
        assert refresh(http, HERMES_ID, HERMES_SECRET, hermes["refresh_token"]).status_code == 200


# --- on and off ------------------------------------------------------------------------------


def test_without_public_oauth_client_id_the_public_client_is_unknown(
    server_factory: ServerFactory, vault: Vault
) -> None:
    server = start(server_factory, vault)
    with server.client() as http:
        assert authorize(http, NOD_ID, NOD_REDIRECT).status_code == 400
        resp = nod_refresh(http, "x")
        assert resp.status_code == 401 and resp.json() == {"error": "invalid_client"}
        meta = http.get("/.well-known/oauth-authorization-server").json()
        assert meta["token_endpoint_auth_methods_supported"] == [
            "client_secret_post",
            "client_secret_basic",
        ]
        assert tool_names(http, claude_tokens(http)["access_token"]) == ALL_TOOLS


def test_metadata_offers_auth_method_none_only_while_the_public_client_is_on(
    server_factory: ServerFactory, vault: Vault, tmp_path: Path
) -> None:
    data_dir = str(tmp_path / "shared-data")
    on = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID, DATA_DIR=data_dir)
    with on.client() as http:
        meta = http.get("/.well-known/oauth-authorization-server").json()
        assert meta["token_endpoint_auth_methods_supported"] == [
            "client_secret_post",
            "client_secret_basic",
            "none",
        ]
        assert meta["code_challenge_methods_supported"] == ["S256"]
        nod = nod_tokens(http)
    on.stop()
    # The same auth.db with the env unset: the Nod tokens are dead, the metadata drops "none".
    off = start(server_factory, vault, DATA_DIR=data_dir)
    with off.client() as http:
        meta = http.get("/.well-known/oauth-authorization-server").json()
        assert "none" not in meta["token_endpoint_auth_methods_supported"]
        assert mcp_rpc(http, nod["access_token"], "tools/list", {}).status_code == 401
        assert nod_refresh(http, nod["refresh_token"]).status_code == 401


@needs_ops
def test_revoke_client_public_signs_out_only_the_public_client(
    server_factory: ServerFactory, vault: Vault, tmp_path: Path
) -> None:
    server = start(server_factory, vault, PUBLIC_OAUTH_CLIENT_ID=NOD_ID)
    env = {**_ops_env(tmp_path, server), "PUBLIC_OAUTH_CLIENT_ID": NOD_ID}
    with server.client() as http:
        claude, hermes, nod = claude_tokens(http), hermes_tokens(http), nod_tokens(http)
        done = _ops([str(OPS / "revoke-tokens.sh"), "--client", "public"], env)
        assert done.returncode == 0, done.stdout + done.stderr
        assert "Revoked" in done.stdout and "public client" in done.stdout
        for token in (nod["access_token"], nod["refresh_token"]):
            assert token not in done.stdout + done.stderr
        assert mcp_rpc(http, nod["access_token"], "tools/list", {}).status_code == 401
        assert nod_refresh(http, nod["refresh_token"]).status_code == 400
        assert tool_names(http, claude["access_token"]) == ALL_TOOLS
        assert tool_names(http, hermes["access_token"]) == ALL_TOOLS
        # Without the env the CLI refuses: it never guesses a client id.
        unset = {**env, "PUBLIC_OAUTH_CLIENT_ID": ""}
        refused = _ops([str(OPS / "revoke-tokens.sh"), "--client", "public"], unset)
        assert refused.returncode != 0 and "PUBLIC_OAUTH_CLIENT_ID" in refused.stderr


# --- its own policy name: the same rights as Hermes, counted on its own -----------------------


def test_public_client_has_hermes_rights_but_its_own_name_in_stats_logs_and_write_budget(
    server_factory: ServerFactory, vault: Vault, captured_logs: list[str]
) -> None:
    server = start(
        server_factory,
        vault,
        PUBLIC_OAUTH_CLIENT_ID=NOD_ID,
        WRITE_ALLOWED_PREFIXES="Inbox/Hermes/,Inbox/Nod/",
    )
    http = server.client()
    nod = Client(server, http, nod_tokens(http)["access_token"])
    hermes = hermes_client(server)
    assert tool_names(nod.http, nod.token) == ALL_TOOLS == tool_names(hermes.http, hermes.token)
    # The same writable folders as Hermes: inside them a write works, outside it is refused.
    nod.call("append_note", path="Inbox/Hermes/shared.md", text="from nod")
    assert code_of(nod, "append_note", path="Journal/x.md", text="t").startswith("FORBIDDEN_PATH")
    # Its own write budget: a runaway Nod does not use up the Hermes budget.
    for i in range(29):
        nod.call("append_note", path=f"Inbox/Nod/n{i % 3}.md", text=f"line {i}")
    assert code_of(nod, "append_note", path="Inbox/Nod/n0.md", text="31st").startswith(
        "RATE_LIMITED"
    )
    hermes.call("append_note", path="Inbox/Hermes/h.md", text="hermes still writes")
    # Its own name in the usage statistics (refused calls count too) and in the write log.
    report = nod.call("get_usage_stats")
    calls = {(r["tool"], r["client"]): r["calls"] for r in report["tools"]}
    assert calls[("append_note", "nod")] == 32
    assert calls[("append_note", "hermes")] == 1
    assert "client=nod" in "\n".join(captured_logs)
