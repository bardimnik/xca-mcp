"""Tests for the MCP server (xca_mcp.server)."""
import subprocess

from xca_mcp.server import create_server

EXPECTED_TOOLS = {
    "xca_list_items",
    "xca_list_issuers",
    "xca_list_curves",
    "xca_get_item",
    "xca_keygen",
    "xca_import_files",
    "xca_crlgen",
    "xca_version",
    "xca_revoke",
    "xca_unrevoke",
    "xca_sign_request",
}


def test_all_tools_registered():
    server = create_server(binary="xca")
    tools = __import__("asyncio").run(server.list_tools())
    names = {t.name for t in tools}
    assert EXPECTED_TOOLS <= names


def test_list_items_tool_returns_clean_text(monkeypatch):
    def _run(argv, **kw):
        return subprocess.CompletedProcess(
            argv, 0,
            stdout="\x1b[33m   42 \x1b[0m\x1b[32mKey  \x1b[0m MyKey\n",
            stderr="",
        )

    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    server = create_server(binary="xca", database="/tmp/ca.xdb", password="pw")
    res = __import__("asyncio").run(server.call_tool("xca_list_items", {}))
    assert not res.is_error
    assert "MyKey" in res.content[0].text


def test_keygen_tool_forwards_arguments(monkeypatch):
    captured = {}

    def _run(argv, **kw):
        captured["argv"] = list(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="key created\n", stderr="")

    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    server = create_server(binary="xca")
    res = __import__("asyncio").run(
        server.call_tool(
            "xca_keygen", {"key_type": "RSA:2048", "name": "test-key"}
        )
    )
    assert not res.is_error
    argv = captured["argv"]
    assert argv[argv.index("--keygen") + 1] == "RSA:2048"
    assert argv[argv.index("--name") + 1] == "test-key"
