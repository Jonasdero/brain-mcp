"""Tools must never vanish from a client: the HTTP transport is stateless.

No session to evict (idle) or lose (restart/redeploy); a stale Mcp-Session-Id
is simply ignored. The bearer check still runs on every request.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from brain_mcp.allowlist import enabled_tools

from .conftest import Server, mcp_rpc, mcp_session, obtain_tokens

OLD_SESSION = "0123456789abcdef0123456789abcdef"
CALL = {"name": "get_status", "arguments": {}}


def test_no_idle_timeout_and_stateless_configured(server: Server) -> None:
    mgr = server.gateway.inner.routes[0].app.session_manager
    assert mgr.stateless is True
    # The idle guarantee: no idle eviction is configured, and stateless mode has
    # no per-client state to evict in the first place.
    assert mgr.session_idle_timeout is None


def test_initialize_issues_no_session_id(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        resp = mcp_rpc(
            http,
            token,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        )
    assert resp.status_code == 200
    assert "mcp-session-id" not in resp.headers


def test_tools_work_without_initialize(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        listed = mcp_rpc(http, token, "tools/list", {}, rpc_id=2)
        called = mcp_rpc(http, token, "tools/call", CALL, rpc_id=3)
    assert listed.status_code == 200
    assert {t["name"] for t in listed.json()["result"]["tools"]} == set(enabled_tools(False))
    assert called.status_code == 200
    assert called.json()["result"].get("isError") is not True


def test_tools_work_after_long_clock_advance(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        mcp_session(http, token)
        # Simulate far more than any former idle timeout (30 min): nothing in the
        # server keeps per-client state, so only the OAuth token matters (1 h).
        server.clock[0] += 50 * 60
        listed = mcp_rpc(http, token, "tools/list", {}, rpc_id=2)
        called = mcp_rpc(http, token, "tools/call", CALL, rpc_id=3)
    assert listed.status_code == 200
    assert {t["name"] for t in listed.json()["result"]["tools"]} == set(enabled_tools(False))
    assert called.status_code == 200
    assert called.json()["result"].get("isError") is not True


def test_stateless_restart_keeps_token_valid(
    server_factory: Callable[..., Server], tmp_path: Path
) -> None:
    """Server B reuses A's data dir (a persistent volume) via a pinned DATA_DIR."""
    shared = str(tmp_path / "shared")
    os.makedirs(shared)
    a = server_factory(DATA_DIR=shared)
    with a.client() as http:
        token = obtain_tokens(http)["access_token"]
        mcp_session(http, token)
    a.stop()  # the old process is gone; sessions it held are gone with it
    # B is a fresh server (new FastMCP, session manager, gateway) on the same store.
    b = server_factory(DATA_DIR=shared)
    with b.client() as http:
        listed = mcp_rpc(http, token, "tools/list", {}, session_id=OLD_SESSION, rpc_id=2)
        called = mcp_rpc(http, token, "tools/call", CALL, session_id=OLD_SESSION, rpc_id=3)
    assert listed.status_code == 200, listed.text
    assert {t["name"] for t in listed.json()["result"]["tools"]} == set(enabled_tools(False))
    assert called.status_code == 200, called.text
    assert json.loads(called.json()["result"]["content"][0]["text"])


def test_bearer_still_required_on_every_request(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        no_auth = http.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "Mcp-Session-Id": OLD_SESSION,
            },
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        bad = mcp_rpc(http, "x" * 40, "tools/list", {}, session_id=OLD_SESSION)
        good = mcp_rpc(http, token, "tools/list", {}, session_id=OLD_SESSION)
    assert no_auth.status_code == 401
    assert bad.status_code == 401
    assert good.status_code == 200


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_get_and_delete_are_405_after_auth(server: Server, method: str) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        hdrs = {"Accept": "text/event-stream", "Mcp-Session-Id": OLD_SESSION}
        anon = http.request(method, "/mcp", headers=hdrs)
        authed = http.request(method, "/mcp", headers={**hdrs, "Authorization": f"Bearer {token}"})
        after = mcp_rpc(http, token, "tools/list", {}, rpc_id=2)
    assert anon.status_code == 401
    assert authed.status_code == 405
    assert authed.headers["allow"] == "POST"
    assert after.status_code == 200  # server unaffected


def test_many_sequential_requests_do_not_leak(server_factory: Callable[..., Server]) -> None:
    server = server_factory(MCP_RATE_LIMIT_PER_MIN="1000")
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        mcp_rpc(http, token, "tools/list", {})  # warm up lazily created threads
        threads_before = threading.active_count()
        tasks_before = server.task_count()
        for i in range(200):
            resp = mcp_rpc(http, token, "tools/list", {}, rpc_id=i + 10)
            assert resp.status_code == 200
    # Stateless mode spawns a task per request; none may outlive its request.
    assert server.task_count() <= tasks_before + 2
    # (_server_instances/_session_owners are unused in stateless mode, so asserting
    # on them would be vacuous; the thread count is the meaningful leak signal.)
    assert threading.active_count() <= threads_before + 2
