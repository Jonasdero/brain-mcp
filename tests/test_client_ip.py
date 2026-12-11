"""Client IP derivation through the real server: X-Forwarded-For only behind the proxy."""

from __future__ import annotations

from collections.abc import Callable

from .conftest import MCP_HEADERS, Server


def _hit(srv: Server, xff: str) -> int:
    with srv.client() as http:
        resp = http.post("/mcp", headers={**MCP_HEADERS, "X-Forwarded-For": xff}, content="{}")
    return resp.status_code


def test_trusted_proxy_buckets_by_forwarded_ip(
    server_factory: Callable[..., Server],
) -> None:
    srv = server_factory(TRUST_PROXY_HOPS="1", MCP_RATE_LIMIT_PER_MIN="2")
    assert [_hit(srv, "198.51.100.1") for _ in range(3)] == [401, 401, 429]
    # A different forwarded client has its own bucket.
    assert _hit(srv, "198.51.100.2") == 401


def test_untrusted_proxy_ignores_forwarded_header(
    server_factory: Callable[..., Server],
) -> None:
    srv = server_factory(MCP_RATE_LIMIT_PER_MIN="2")
    codes = [_hit(srv, f"198.51.100.{i}") for i in range(1, 4)]
    assert codes == [401, 401, 429]


def test_ipv6_clients_share_one_bucket_per_slash64(
    server_factory: Callable[..., Server],
) -> None:
    srv = server_factory(TRUST_PROXY_HOPS="1", MCP_RATE_LIMIT_PER_MIN="2")
    # Same /64, rotating interface identifier: one bucket.
    codes = [_hit(srv, f"2001:db8:1:2::{i:x}") for i in range(1, 4)]
    assert codes == [401, 401, 429]
    # A different /64 is a different client.
    assert _hit(srv, "2001:db8:1:3::1") == 401


def test_login_backoff_cannot_be_dodged_inside_a_slash64(
    server_factory: Callable[..., Server],
) -> None:
    from .conftest import authorize, pkce_pair, request_id_from

    srv = server_factory(TRUST_PROXY_HOPS="1")
    with srv.client() as http:
        _, challenge = pkce_pair()
        rid = request_id_from(authorize(http, challenge).text)
        codes = []
        for i in range(3):  # rotating interface identifiers inside one /64 are ONE key
            resp = http.post(
                "/authorize",
                data={"request_id": rid, "password": "x"},
                headers={"X-Forwarded-For": f"2001:db8:9:9::{i + 1:x}"},
            )
            codes.append(resp.status_code)
    assert codes == [200, 429, 429]


def test_two_trusted_hops_use_the_client_entry_not_the_proxy_address(
    server_factory: Callable[..., Server],
) -> None:
    """front proxy -> host proxy -> brain-mcp: XFF is "client, front"; the client is the 2nd from the right."""
    srv = server_factory(TRUST_PROXY_HOPS="2", MCP_RATE_LIMIT_PER_MIN="2")
    assert [_hit(srv, "198.51.100.1, 100.64.0.7") for _ in range(3)] == [401, 401, 429]
    assert _hit(srv, "198.51.100.2, 100.64.0.7") == 401  # another client behind the same proxy
    # a forged leftmost entry changes nothing: only the entry added by the trusted proxy counts
    assert _hit(srv, "192.0.2.6, 198.51.100.2, 100.64.0.7") == 401
    assert _hit(srv, "192.0.2.7, 198.51.100.2, 100.64.0.7") == 429


def test_an_unauthenticated_flood_cannot_starve_the_valid_connector(
    server_factory: Callable[..., Server],
) -> None:
    from .conftest import call_tool, obtain_tokens

    srv = server_factory(TRUST_PROXY_HOPS="1", MCP_RATE_LIMIT_PER_MIN="3")
    with srv.client() as http:
        token = obtain_tokens(http)["access_token"]
        # the flood shares ONE bucket (every request looks like the proxy's address)
        floods = [_hit(srv, "203.0.113.9") for _ in range(10)]
        assert floods[:3] == [401] * 3 and set(floods[3:]) == {429}
        for _ in range(5):  # the owner's bearer requests still pass while the flood is limited
            assert call_tool(http, token, "get_status", {})["repo_ok"] is False


def test_an_anonymous_token_flood_cannot_block_the_owners_token_refresh(
    server_factory: Callable[..., Server],
) -> None:
    import httpx

    from .conftest import CLIENT_ID, CLIENT_SECRET, obtain_tokens

    srv = server_factory(TRUST_PROXY_HOPS="1")  # every request shares one IP key (proxy address)
    with srv.client() as http:
        tokens = obtain_tokens(http)
        codes = [
            http.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "x",
                    "client_id": CLIENT_ID,
                    "client_secret": "wrong",
                },
                headers={"X-Forwarded-For": "203.0.113.9"},
            ).status_code
            for _ in range(45)
        ]
        assert 429 in codes and codes[0] == 401  # the anonymous bucket is exhausted
        refreshed = http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
            },
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
    assert isinstance(refreshed, httpx.Response) and refreshed.status_code == 200, refreshed.text
    assert refreshed.json()["access_token"]


def test_authenticated_responses_report_xff_entries_and_trusted_hops_as_counts_only(
    server_factory: Callable[..., Server],
) -> None:
    from .conftest import MCP_HEADERS, obtain_tokens

    srv = server_factory(TRUST_PROXY_HOPS="2")
    with srv.client() as http:
        token = obtain_tokens(http)["access_token"]
        auth = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
        two = http.post(
            "/mcp", headers={**auth, "X-Forwarded-For": "198.51.100.1, 100.64.0.7"}, content="{}"
        )
        none = http.post("/mcp", headers=auth, content="{}")
        anon = http.post("/mcp", headers=MCP_HEADERS, content="{}")
    assert two.headers["x-mcp-proxy-hops"] == "seen=2;trusted=2"
    assert none.headers["x-mcp-proxy-hops"] == "seen=0;trusted=2"
    assert "x-mcp-proxy-hops" not in anon.headers  # nothing is revealed to anonymous callers
    assert "198.51.100.1" not in two.headers["x-mcp-proxy-hops"]


def _hit_header(srv: Server, value: str) -> int:
    with srv.client() as http:
        resp = http.post("/mcp", headers={**MCP_HEADERS, "Cf-Connecting-Ip": value}, content="{}")
    return resp.status_code


def test_configured_client_ip_header_buckets_per_real_client(
    server_factory: Callable[..., Server],
) -> None:
    """Behind the Cloudflare Tunnel every peer is cloudflared: Cf-Connecting-Ip is the real client."""
    srv = server_factory(CLIENT_IP_HEADER="Cf-Connecting-Ip", MCP_RATE_LIMIT_PER_MIN="2")
    assert [_hit_header(srv, "198.51.100.1") for _ in range(3)] == [401, 401, 429]
    assert _hit_header(srv, "198.51.100.2") == 401
    # a malformed value falls back to the socket peer instead of becoming a bucket of its own
    assert [_hit_header(srv, f"junk{i}") for i in range(3)] == [401, 401, 429]


def test_client_ip_header_is_ignored_unless_configured(
    server_factory: Callable[..., Server],
) -> None:
    srv = server_factory(MCP_RATE_LIMIT_PER_MIN="2")
    assert [_hit_header(srv, f"198.51.100.{i}") for i in range(1, 4)] == [401, 401, 429]


def _auth_params(challenge: str) -> dict[str, str]:
    from .conftest import CLIENT_ID, PUBLIC_HOST, REDIRECT_URI

    return {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st4te",
        "resource": f"https://{PUBLIC_HOST}/mcp",
    }


def test_visitors_cannot_evict_the_owners_pending_login_behind_the_tunnel(
    server_factory: Callable[..., Server],
) -> None:
    from .conftest import ADMIN_PASSWORD, pkce_pair, request_id_from

    srv = server_factory(CLIENT_IP_HEADER="Cf-Connecting-Ip")
    with srv.client() as http:
        _, challenge = pkce_pair()
        owner = {"Cf-Connecting-Ip": "198.51.100.10"}
        page = http.get("/authorize", params=_auth_params(challenge), headers=owner)
        owner_rid = request_id_from(page.text)
        for i in range(6):  # more than MAX_PENDING_PER_IP, from other addresses
            http.get(
                "/authorize",
                params=_auth_params(challenge),
                headers={"Cf-Connecting-Ip": f"203.0.113.{i + 1}"},
            )
        resp = http.post(
            "/authorize",
            data={"request_id": owner_rid, "password": ADMIN_PASSWORD},
            headers=owner,
        )
    assert resp.status_code == 303, resp.text
