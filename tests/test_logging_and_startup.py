"""Logs never carry secrets, request paths or payloads."""

from __future__ import annotations

import os
from typing import Any

from brain_mcp.http.server import configure_logging
from brain_mcp.server import build_server

from .conftest import (
    ADMIN_PASSWORD,
    CLIENT_SECRET,
    MCP_HEADERS,
    ORIGIN_SECRET,
    Server,
    login_and_get_code,
    mcp_rpc,
    mcp_session,
    obtain_tokens,
)


def test_no_path_query_body_in_logs(server: Server, captured_logs: list[str]) -> None:
    bad_bearer = "eyJBEARERVALUE.payload.sig"
    with server.client() as http:
        code, _ = login_and_get_code(http)
        http.post("/authorize", data={"request_id": "nope", "password": "wrong-password-xyz"})
        tokens = obtain_tokens(http)
        sid = mcp_session(http, tokens["access_token"])
        mcp_rpc(
            http,
            tokens["access_token"],
            "tools/call",
            {"name": "get_status", "arguments": {}},
            session_id=sid,
            rpc_id=5,
        )
        http.post("/mcp", headers={"Authorization": f"Bearer {bad_bearer}"}, content="{}")
        http.get("/some/secret/looking/path-abc123", params={"q": "query-marker-abc123"})

    with open(os.path.join(server.secrets_dir, "admin_password_hash")) as fh:
        password_hash = fh.read().strip()
    blob = "\n".join(captured_logs)
    forbidden = [
        tokens["access_token"],
        tokens["refresh_token"],
        code,
        ADMIN_PASSWORD,
        "wrong-password-xyz",
        CLIENT_SECRET,
        password_hash,
        bad_bearer,
        ORIGIN_SECRET,
        "query-marker-abc123",
        "/some/secret/looking/path-abc123",
        "path-abc123",
        "code_challenge",
    ]
    for value in forbidden:
        assert value not in blob, f"log leaked: {value[:12]}..."
    # FastMCP's own debug chatter (message bodies, session ids).
    assert "Received message" not in blob
    assert "session ID" not in blob


def test_configure_logging_silences_noisy_libraries() -> None:
    import logging

    configure_logging()
    assert logging.getLogger("uvicorn.access").disabled
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("mcp").getEffectiveLevel() >= logging.WARNING


def test_configure_logging_replaces_fastmcp_root_handler() -> None:
    import logging
    import sys

    # FastMCP() installs its own RichHandler via basicConfig; ours must win.
    build_server()
    configure_logging()
    root = logging.getLogger()
    stream_handlers = [h for h in root.handlers if isinstance(h, logging.StreamHandler)]
    assert len(root.handlers) == 1
    assert len(stream_handlers) == 1
    assert stream_handlers[0].stream is sys.stderr
    fmt = stream_handlers[0].formatter
    assert fmt is not None
    assert "%(name)s" in fmt._fmt  # type: ignore[operator]


def test_invalid_json_rpc_payloads_never_reach_the_logs(
    server: Server, captured_logs: list[str]
) -> None:
    """mcp logs rejected JSON-RPC messages (params, pydantic input_value) on the root
    logger and the tool name the caller sent; the event stays, the payload goes."""
    import json

    marker = "LEAKMARKER-7f3a9c"
    with server.client() as http:
        tokens = obtain_tokens(http)
        auth = {**MCP_HEADERS, "Authorization": f"Bearer {tokens['access_token']}"}
        bodies: list[dict[str, Any]] = [
            # invalid notification (unknown method, params carry the marker)
            {
                "jsonrpc": "2.0",
                "method": f"notifications/{marker}",
                "params": {"secret": marker},
            },
            # known notification with invalid params
            {
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": {"secret": marker}, "reason": [marker]},
            },
            # invalid request: wrong parameter types for a known method
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": [marker], "arguments": {"secret": marker}},
            },
            # unknown method
            {"jsonrpc": "2.0", "id": 12, "method": f"{marker}/x", "params": {"secret": marker}},
            # tools/call with an unknown tool name and marker arguments
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": f"tool-{marker}", "arguments": {"secret": marker}},
            },
        ]
        for body in bodies:
            resp = http.post("/mcp", headers=auth, content=json.dumps(body))
            assert resp.status_code in (200, 202, 400), resp.status_code
        # unauthenticated invalid bodies and an unknown path with a query
        unauth_bodies = [
            marker,
            json.dumps({"jsonrpc": "2.0", "method": marker, "params": [marker]}),
        ]
        for content in unauth_bodies:
            resp = http.post("/mcp", headers=MCP_HEADERS, content=content)
            assert resp.status_code == 401
        assert http.get(f"/nope/{marker}", params={"q": marker}).status_code == 404

    blob = "\n".join(captured_logs)
    assert "invalid JSON-RPC" in blob, "expected the sanitized rejection events in the log"
    assert marker not in blob, "request payload leaked into the logs"
    assert "input_value" not in blob
    assert "Message was" not in blob
