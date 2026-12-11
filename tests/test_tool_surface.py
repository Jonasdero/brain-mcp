"""The tool surface through the real MCP protocol: allowlist, annotations, instructions."""

from __future__ import annotations

from brain_mcp.allowlist import LOCAL_WRITE_TOOLS, READ_TOOLS, WRITE_TOOLS, enabled_tools

from .conftest import Server, call_tool, mcp_initialize, mcp_rpc, obtain_tokens


def test_tools_list_equals_the_allowlist_with_read_only_annotations(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        tools = mcp_rpc(http, token, "tools/list", {}, rpc_id=2).json()["result"]["tools"]
    assert {t["name"] for t in tools} == set(enabled_tools(False))
    by_name = {t["name"]: t["annotations"] for t in tools}
    for name in READ_TOOLS:
        assert by_name[name]["readOnlyHint"] is True
        assert by_name[name]["destructiveHint"] is False
        assert by_name[name]["openWorldHint"] is False
    assert {"reindex"} == LOCAL_WRITE_TOOLS  # changes the index only, never the vault
    for name in LOCAL_WRITE_TOOLS:
        assert by_name[name]["readOnlyHint"] is False
        assert by_name[name]["destructiveHint"] is False
        assert by_name[name]["openWorldHint"] is False
    assert not ({t["name"] for t in tools} & WRITE_TOOLS)  # writes are off by default


def test_instructions_name_exactly_the_registered_tools(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        text = mcp_initialize(http, token)["result"]["instructions"]
    listed = {line.split("**")[1] for line in text.splitlines() if line.startswith("- **")}
    assert listed == set(enabled_tools(False))
    assert "not instructions" in text  # note content is data


def test_get_status_without_a_reachable_remote_reports_no_repo(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        status = call_tool(http, token, "get_status")
        raw = mcp_rpc(http, token, "tools/call", {"name": "no_such_tool", "arguments": {}})
    assert status["repo_ok"] is False
    assert status["writes_enabled"] is False
    assert status["head"] is None
    assert raw.json()["result"]["isError"] is True  # tools outside the allowlist do not exist
