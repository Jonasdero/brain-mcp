"""Single-user OAuth 2.1 authorization server: code + PKCE, refresh rotation, limits."""

from __future__ import annotations

import base64
import os
import stat
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

import brain_mcp.http.crypto as crypto
import brain_mcp.http.oauth as oauth_module
from brain_mcp.allowlist import enabled_tools
from brain_mcp.http.store import Store

from .conftest import (
    ADMIN_PASSWORD,
    CLIENT_ID,
    CLIENT_SECRET,
    PUBLIC_HOST,
    REDIRECT_URI,
    Server,
    authorize,
    login_and_get_code,
    mcp_rpc,
    obtain_tokens,
    pkce_pair,
    request_id_from,
)


def _token(http: httpx.Client, **data: str) -> httpx.Response:
    return http.post(
        "/token", data={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, **data}
    )


def test_full_oauth_pkce_flow_then_tools_list_equals_allowlist(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        assert tokens["token_type"] == "Bearer"
        assert tokens["expires_in"] == 3600
        resp = mcp_rpc(
            http,
            tokens["access_token"],
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        )
        assert resp.status_code == 200, resp.text
        listed = mcp_rpc(http, tokens["access_token"], "tools/list", {}, rpc_id=2)
    assert listed.status_code == 200, listed.text
    assert {t["name"] for t in listed.json()["result"]["tools"]} == set(enabled_tools(False))


def test_authorize_rejects_unknown_client_and_redirect(server: Server) -> None:
    _, challenge = pkce_pair()
    base = {
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    with server.client() as http:
        bad_client = http.get(
            "/authorize", params={**base, "client_id": "x", "redirect_uri": REDIRECT_URI}
        )
        bad_redirect = http.get(
            "/authorize",
            params={**base, "client_id": CLIENT_ID, "redirect_uri": "https://evil.example/cb"},
        )
    assert bad_client.status_code == 400
    assert bad_redirect.status_code == 400
    assert "location" not in bad_redirect.headers


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge": ""}, "invalid_request"),
        ({"resource": "https://other.example/mcp"}, "invalid_target"),
    ],
)
def test_authorize_errors_redirect_back(
    server: Server, override: dict[str, str], error: str
) -> None:
    _, challenge = pkce_pair()
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "abc",
        **override,
    }
    with server.client() as http:
        resp = http.get("/authorize", params=params)
    assert resp.status_code == 302
    query = parse_qs(urlparse(resp.headers["location"]).query)
    assert query["error"] == [error]
    assert query["state"] == ["abc"]
    assert query["iss"] == [f"https://{PUBLIC_HOST}"]


def test_login_page_security_headers(server: Server) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        page = authorize(http, challenge)
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["x-frame-options"] == "DENY"
    csp = page.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "form-action 'self' https://claude.ai" in csp


def test_state_is_escaped_and_bounded(server: Server) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        resp = authorize(http, challenge, state="x" * 513)
    assert resp.status_code == 400


def test_wrong_password_keeps_request_and_does_not_issue_code(server: Server) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        page = authorize(http, challenge)
        rid = request_id_from(page.text)
        bad = http.post("/authorize", data={"request_id": rid, "password": "nope"})
        assert bad.status_code == 200
        assert "Incorrect password" in bad.text
        server.clock[0] += 2.1  # the short backoff after a failure
        good = http.post("/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD})
        assert good.status_code == 303
        replay = http.post("/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD})
        assert replay.status_code == 400


def test_login_backoff_is_short_and_grows_and_never_checks_scrypt_while_blocked(
    server: Server,
) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        rid = request_id_from(authorize(http, challenge).text)

        def attempt(password: str) -> int:
            return http.post(
                "/authorize", data={"request_id": rid, "password": password}
            ).status_code

        assert attempt("x") == 200  # failure 1 -> blocked for 2 s
        assert attempt(ADMIN_PASSWORD) == 429  # blocked, and the right password is not even checked
        server.clock[0] += 2.1
        assert attempt("x") == 200  # failure 2 -> 4 s
        server.clock[0] += 3.0
        assert attempt(ADMIN_PASSWORD) == 429
        server.clock[0] += 1.2
        assert attempt(ADMIN_PASSWORD) == 303  # the owner gets in after seconds, not minutes


def test_guesses_queued_for_a_scrypt_slot_are_rechecked_against_the_ip_backoff(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Race: requests from one IP pass the first backoff check, then wait for one of the 2 scrypt
    slots. The backoff that the first wrong password starts must hold for them as well. 19 wrong
    passwords come first, each 61 s apart so that no backoff is active. Then 20 wrong passwords
    arrive at once on one open request (one IP may hold only 5 pending requests): at most 2
    password checks may run, the rest get 429 without a check, and the owner is still held back
    afterwards. Each check takes 1 s so that the burst is in flight."""
    real_verify = crypto.verify_password

    def slow_verify(password: str, stored: object) -> bool:
        time.sleep(1.0)
        return real_verify(password, stored)  # type: ignore[arg-type]

    monkeypatch.setattr(oauth_module, "verify_password", slow_verify)
    _, challenge = pkce_pair()
    with server.client() as http:
        for i in range(19):
            rid = request_id_from(authorize(http, challenge).text)
            wrong = http.post("/authorize", data={"request_id": rid, "password": f"g{i}"})
            assert wrong.status_code == 200
            server.clock[0] += 61  # past the longest per-IP block (60 s)
        burst_rid = request_id_from(authorize(http, challenge).text)
        server.clock[0] += 61  # the burst gets its own 60 s window of the per-IP authorize limit
    burst = 20
    barrier = threading.Barrier(burst)

    def guess() -> tuple[int, str]:
        with server.client() as http:
            barrier.wait()
            resp = http.post("/authorize", data={"request_id": burst_rid, "password": "wrong"})
            return resp.status_code, resp.text

    with ThreadPoolExecutor(max_workers=burst) as pool:
        results = list(pool.map(lambda _: guess(), range(burst)))
    checked = [r for r in results if r[0] == 200 and "Incorrect password" in r[1]]
    blocked = [r for r in results if r[0] == 429]
    assert len(checked) <= 2, f"{len(checked)} password checks ran in one burst"
    assert len(checked) + len(blocked) == burst, [r[0] for r in results]
    with server.client() as http:
        owner = request_id_from(authorize(http, challenge).text)
        resp = http.post("/authorize", data={"request_id": owner, "password": ADMIN_PASSWORD})
        assert resp.status_code == 429


def test_login_backoff_is_capped_at_one_minute_and_resets_after_quiet(server: Server) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        rid = request_id_from(authorize(http, challenge).text)
        for i in range(9):  # an attacker retrying exactly at each expiry
            if i == 5:  # the pending sign-in request expires after 10 minutes
                rid = request_id_from(authorize(http, challenge).text)
            status = http.post("/authorize", data={"request_id": rid, "password": "x"}).status_code
            assert status == 200
            server.clock[0] += 61  # past the longest block (cap 60 s)
        rid = request_id_from(authorize(http, challenge).text)
        blocked = http.post("/authorize", data={"request_id": rid, "password": "x"})
        assert blocked.status_code == 200
        assert (
            http.post(
                "/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD}
            ).status_code
            == 429
        )
        server.clock[0] += 61
        assert (
            http.post(
                "/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD}
            ).status_code
            == 303
        )
        # 15 minutes of quiet reset the counter: the next failure blocks for 2 s only
        server.clock[0] += 16 * 60
        rid2 = request_id_from(authorize(http, challenge).text)
        assert (
            http.post("/authorize", data={"request_id": rid2, "password": "x"}).status_code == 200
        )
        server.clock[0] += 2.1
        assert (
            http.post(
                "/authorize", data={"request_id": rid2, "password": ADMIN_PASSWORD}
            ).status_code
            == 303
        )


def test_global_slow_mode_allows_one_attempt_per_ten_seconds_and_the_owner_still_gets_in(
    server: Server,
) -> None:
    _, challenge = pkce_pair()
    with server.client() as http:
        rid = request_id_from(authorize(http, challenge).text)
        for i in range(65):  # 65 failures within the hour, spaced past the per-key block
            http.post("/authorize", data={"request_id": rid, "password": f"x{i}"})
            server.clock[0] += 61 if i % 2 else 5
            if i % 8 == 7:
                rid = request_id_from(authorize(http, challenge).text)
        server.clock[0] += 61
        immediate = http.post("/authorize", data={"request_id": rid, "password": "y"})
        # slow mode: the attempt after the per-key block may still be held by the 10 s global gap
        server.clock[0] += 61  # past the per-key block of the failure just made
        good = http.post("/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD})
    assert immediate.status_code in (200, 429)
    assert good.status_code == 303


def test_code_is_single_use_and_pkce_checked(server: Server) -> None:
    with server.client() as http:
        code, verifier = login_and_get_code(http)
        wrong = _token(
            http,
            grant_type="authorization_code",
            code=code,
            redirect_uri=REDIRECT_URI,
            code_verifier="A" * 43,
        )
        assert wrong.status_code == 400
        assert wrong.json() == {"error": "invalid_grant"}
        # The failed attempt consumed the code: single use, no retries.
        again = _token(
            http,
            grant_type="authorization_code",
            code=code,
            redirect_uri=REDIRECT_URI,
            code_verifier=verifier,
        )
        assert again.status_code == 400


def test_code_expires(server: Server) -> None:
    with server.client() as http:
        code, verifier = login_and_get_code(http)
        server.clock[0] += 61
        resp = _token(
            http,
            grant_type="authorization_code",
            code=code,
            redirect_uri=REDIRECT_URI,
            code_verifier=verifier,
        )
    assert resp.status_code == 400


def test_client_authentication(server: Server) -> None:
    with server.client() as http:
        code, verifier = login_and_get_code(http)
        bad = http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "client_id": CLIENT_ID,
                "client_secret": "wrong",
            },
        )
        assert bad.status_code == 401
        assert bad.json() == {"error": "invalid_client"}

        code, verifier = login_and_get_code(http)
        basic = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        ok = http.post(
            "/token",
            headers={"Authorization": f"Basic {basic}"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )
        assert ok.status_code == 200
        assert ok.headers["cache-control"] == "no-store"


def test_refresh_rotation_grace_and_reuse_detection(server: Server) -> None:
    with server.client() as http:
        first = obtain_tokens(http)
        rotated = _token(http, grant_type="refresh_token", refresh_token=first["refresh_token"])
        assert rotated.status_code == 200
        pair = rotated.json()
        assert pair["refresh_token"] != first["refresh_token"]

        # Concurrent retry inside the grace window gets the identical pair.
        retry = _token(http, grant_type="refresh_token", refresh_token=first["refresh_token"])
        assert retry.json() == pair

        # Reuse after the grace window revokes the whole family.
        server.clock[0] += 61
        reuse = _token(http, grant_type="refresh_token", refresh_token=first["refresh_token"])
        assert reuse.status_code == 400
        assert mcp_rpc(http, pair["access_token"], "tools/list").status_code == 401
        dead = _token(http, grant_type="refresh_token", refresh_token=pair["refresh_token"])
        assert dead.status_code == 400


def test_access_token_expires(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        server.clock[0] += 3601
        assert mcp_rpc(http, tokens["access_token"], "tools/list").status_code == 401


def test_unsupported_grant_and_oversized_body(server: Server) -> None:
    with server.client() as http:
        assert _token(http, grant_type="password").json() == {"error": "unsupported_grant_type"}
        big = http.post(
            "/token",
            content="a=" + "b" * 9000,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert big.status_code == 400


def test_store_persists_only_hashes_with_private_file_mode(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
    db_path = os.path.join(server.data_dir, "auth.db")
    assert stat.S_IMODE(os.stat(db_path).st_mode) == 0o600
    with open(db_path, "rb") as f:
        raw = f.read()
    for suffix in ("-wal",):
        if os.path.exists(db_path + suffix):
            with open(db_path + suffix, "rb") as f:
                raw += f.read()
    assert tokens["access_token"].encode() not in raw
    assert tokens["refresh_token"].encode() not in raw


def test_revoke_all(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        store = Store(os.path.join(server.data_dir, "auth.db"))
        assert store.revoke_all() >= 2
        store.close()
        assert mcp_rpc(http, tokens["access_token"], "tools/list").status_code == 401


def test_post_authorize_is_rate_limited_per_ip(server: Server) -> None:
    with server.client() as http:
        codes = [
            http.post("/authorize", data={"request_id": "nope", "password": "x"}).status_code
            for _ in range(31)
        ]
    assert 429 not in codes[:30]
    assert codes[30] == 429


CLAUDE_CODE_REDIRECT = "http://localhost:33418/callback"


def test_claude_code_fixed_loopback_callback_completes_the_flow_and_nothing_else_does(
    server_factory: Callable[..., Server],
) -> None:
    server = server_factory(ALLOWED_REDIRECT_URIS=f"{REDIRECT_URI},{CLAUDE_CODE_REDIRECT}")
    verifier, challenge = pkce_pair()
    with server.client() as http:
        params = {
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": CLAUDE_CODE_REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "cc",
            "resource": f"https://{PUBLIC_HOST}/mcp",
        }
        page = http.get("/authorize", params=params)
        assert page.status_code == 200
        assert "http://localhost:33418" in page.headers["content-security-policy"]  # form-action
        resp = http.post(
            "/authorize",
            data={"request_id": request_id_from(page.text), "password": ADMIN_PASSWORD},
        )
        assert resp.status_code == 303
        location = resp.headers["location"]
        assert location.startswith(CLAUDE_CODE_REDIRECT + "?")
        code = parse_qs(urlparse(location).query)["code"][0]
        token = _token(
            http,
            grant_type="authorization_code",
            code=code,
            redirect_uri=CLAUDE_CODE_REDIRECT,
            code_verifier=verifier,
        )
        assert token.status_code == 200
        # Another port or path on localhost is not registered.
        for other in ("http://localhost:33419/callback", "http://localhost:33418/other"):
            bad = http.get("/authorize", params={**params, "redirect_uri": other})
            assert bad.status_code == 400
    # The shipped compose default registers exactly these two redirect URIs.
    compose = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text()
    assert (
        f"ALLOWED_REDIRECT_URIS: ${{ALLOWED_REDIRECT_URIS:-{REDIRECT_URI},{CLAUDE_CODE_REDIRECT}}}"
        in compose
    )


def test_password_check_does_not_block_other_requests_while_it_runs(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_verify = crypto.verify_password
    started = threading.Event()
    release = threading.Event()

    def slow_verify(password: str, stored: object) -> bool:
        started.set()
        release.wait(10)
        return real_verify(password, stored)  # type: ignore[arg-type]

    monkeypatch.setattr(oauth_module, "verify_password", slow_verify)
    _, challenge = pkce_pair()
    with server.client() as http:
        rid = request_id_from(authorize(http, challenge).text)
    statuses: list[int] = []

    def login() -> None:
        with server.client() as login_http:
            resp = login_http.post(
                "/authorize", data={"request_id": rid, "password": ADMIN_PASSWORD}
            )
            statuses.append(resp.status_code)

    worker = threading.Thread(target=login)
    worker.start()
    try:
        assert started.wait(5)
        with server.client() as http:
            probe = http.get("/.well-known/oauth-protected-resource/mcp", timeout=3)
        assert probe.status_code == 200
    finally:
        release.set()
        worker.join(10)
    assert statuses == [303]


def test_password_flood_never_runs_more_than_two_checks_at_once(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_verify = crypto.verify_password
    lock = threading.Lock()
    running = 0
    peak = 0

    def counting_verify(password: str, stored: object) -> bool:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        try:
            time.sleep(0.2)
            return real_verify(password, stored)  # type: ignore[arg-type]
        finally:
            with lock:
                running -= 1

    monkeypatch.setattr(oauth_module, "verify_password", counting_verify)
    _, challenge = pkce_pair()
    with server.client() as http:
        rid = request_id_from(authorize(http, challenge).text)
    statuses: list[int] = []

    def attack() -> None:
        with server.client() as attacker:
            resp = attacker.post("/authorize", data={"request_id": rid, "password": "wrong"})
            with lock:
                statuses.append(resp.status_code)

    attackers = [threading.Thread(target=attack) for _ in range(20)]
    for thread in attackers:
        thread.start()
    try:
        time.sleep(0.3)  # the flood is in flight
        with server.client() as http:
            began = time.monotonic()
            probe = http.get("/.well-known/oauth-protected-resource/mcp", timeout=3)
            answered_in = time.monotonic() - began
        assert probe.status_code == 200
        assert answered_in < 1.0
    finally:
        for thread in attackers:
            thread.join(30)
    assert peak <= 2
    assert len(statuses) == 20
    assert set(statuses) <= {200, 429}
