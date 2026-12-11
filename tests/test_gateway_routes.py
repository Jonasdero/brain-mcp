"""Path allowlist, auth gate and header hardening of the HTTP gateway."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from .conftest import MCP_HEADERS, ORIGIN_SECRET, PUBLIC_HOST, Server, mcp_rpc, obtain_tokens

UNKNOWN_PATHS = [
    "/healthz",
    "/health",
    "/ready",
    "/ping",
    "/sse",
    "/messages/",
    "/messages/?session_id=x",
    "/register",
    "/mcp/",
    "/MCP",
    "/mcp%2F",
    "/authorize/",
    "/.well-known/",
    "/.well-known/openid-configuration",
    "/docs",
    "/favicon.png",
    "/static/favicon.svg",
    "/favicon.ico/",
    "/Favicon.ico",
    "/icon-256.png",
    "/favicon-32.png",
]


@pytest.mark.parametrize("path", UNKNOWN_PATHS)
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_unknown_paths_and_healthz_are_404(server: Server, path: str, method: str) -> None:
    with server.client() as http:
        resp = http.request(method, path)
    assert resp.status_code == 404
    assert resp.text == "Not Found"
    # Nothing in a 404 hints at what does exist.
    assert "www-authenticate" not in resp.headers


def test_mcp_without_token_is_401_with_resource_metadata(server: Server) -> None:
    with server.client() as http:
        resp = http.post("/mcp", headers=MCP_HEADERS, content="{}")
    assert resp.status_code == 401
    challenge = resp.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert "error=" not in challenge
    assert (
        f'resource_metadata="https://{PUBLIC_HOST}/.well-known/oauth-protected-resource/mcp"'
        in challenge
    )


@pytest.mark.parametrize(
    "auth",
    ["Bearer wrong-token", "Bearer", "Basic Zm9vOmJhcg==", "bearer x", "Bearer " + "a" * 5000],
)
def test_mcp_with_bad_token_is_401(server: Server, auth: str) -> None:
    with server.client() as http:
        resp = http.post("/mcp", headers={**MCP_HEADERS, "Authorization": auth}, content="{}")
    assert resp.status_code == 401


def test_mcp_get_and_delete_need_auth_too(server: Server) -> None:
    with server.client() as http:
        assert http.get("/mcp").status_code == 401
        assert http.delete("/mcp").status_code == 401


def test_disallowed_origin_is_403(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        resp = http.post(
            "/mcp",
            headers={
                **MCP_HEADERS,
                "Authorization": f"Bearer {tokens['access_token']}",
                "Origin": "https://evil.example",
            },
            content="{}",
        )
    assert resp.status_code == 403


def test_wrong_host_header_is_rejected_on_mcp(server: Server) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        resp = mcp_rpc(
            server.client(headers={"Host": "attacker.example"}),
            tokens["access_token"],
            "tools/list",
        )
    assert resp.status_code == 421


def test_metadata_documents(server: Server) -> None:
    base = f"https://{PUBLIC_HOST}"
    with server.client() as http:
        prm = http.get("/.well-known/oauth-protected-resource/mcp")
        prm_root = http.get("/.well-known/oauth-protected-resource")
        asm = http.get("/.well-known/oauth-authorization-server")
    assert prm.status_code == 200
    assert prm.json() == prm_root.json()
    assert prm.json()["resource"] == f"{base}/mcp"
    assert prm.json()["authorization_servers"] == [base]
    meta = asm.json()
    assert meta["issuer"] == base
    assert meta["authorization_endpoint"] == f"{base}/authorize"
    assert meta["token_endpoint"] == f"{base}/token"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert "registration_endpoint" not in meta


def test_every_response_has_hsts_and_no_server_banner(server: Server) -> None:
    with server.client() as http:
        for resp in (
            http.get("/nope"),
            http.post("/mcp", headers=MCP_HEADERS, content="{}"),
            http.get("/.well-known/oauth-authorization-server"),
        ):
            assert resp.headers["strict-transport-security"].startswith("max-age=")
            assert "server" not in resp.headers


def test_mcp_rate_limit(server_factory: Callable[..., Server]) -> None:
    srv = server_factory(MCP_RATE_LIMIT_PER_MIN="5")
    with srv.client() as http:
        codes = [http.post("/mcp", headers=MCP_HEADERS, content="{}").status_code for _ in range(7)]
    assert codes[:5] == [401] * 5
    assert codes[5:] == [429, 429]


def test_websocket_upgrade_is_never_accepted(server: Server) -> None:
    headers = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",  # gitleaks:allow (RFC 6455 sample nonce)
    }
    with server.client() as http:
        for path in ("/mcp", "/authorize", "/nope"):
            resp = http.get(path, headers=headers)
            assert resp.status_code in {400, 401, 403, 404, 426}
            assert resp.status_code != 101


def test_wrong_host_does_not_log_the_attacker_value(
    server: Server, captured_logs: list[str]
) -> None:
    with server.client() as http:
        tokens = obtain_tokens(http)
        resp = mcp_rpc(
            server.client(headers={"Host": "attacker.example"}),
            tokens["access_token"],
            "tools/list",
        )
    assert resp.status_code == 421
    assert "attacker.example" not in "\n".join(captured_logs)


def test_missing_origin_secret_is_403_before_routing(server: Server) -> None:
    with server.client(origin=False) as http:
        for method, path in [
            ("GET", "/"),
            ("GET", "/authorize"),
            ("POST", "/token"),
            ("POST", "/mcp"),
            ("GET", "/.well-known/oauth-protected-resource/mcp"),
            ("GET", "/favicon.ico"),
            ("GET", "/nope"),
        ]:
            assert http.request(method, path).status_code == 403, path
        for wrong in ("guess", ORIGIN_SECRET[:-1], ORIGIN_SECRET + "x", ""):
            resp = http.get("/", headers={"X-Main-Auth": wrong})
            assert resp.status_code == 403 and resp.text == "Forbidden"
        ok = http.get(
            "/.well-known/oauth-protected-resource/mcp", headers={"X-Main-Auth": ORIGIN_SECRET}
        )
        assert ok.status_code == 200 and "strict-transport-security" in ok.headers
        # with the header the normal 401 challenge of /mcp is back
        assert (
            http.post(
                "/mcp", headers={**MCP_HEADERS, "X-Main-Auth": ORIGIN_SECRET}, content="{}"
            ).status_code
            == 401
        )


def test_origin_secret_full_oauth_flow_works_when_the_proxy_adds_the_header(
    server: Server,
) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        assert mcp_rpc(http, token, "tools/list", {}).status_code == 200
    with server.client(origin=False) as http:  # a valid token alone is not enough without it
        assert mcp_rpc(http, token, "tools/list", {}).status_code == 403
