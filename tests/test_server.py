"""Tests for the MCP server (xca_mcp.server)."""
import asyncio
import subprocess

import pytest
from mcp.server.mcpserver.exceptions import ToolError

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


def call(*args, **kwargs):
    return asyncio.run(*args, **kwargs)


def patch_run(monkeypatch, rc=0, stdout="", stderr=""):
    def _run(argv, **kw):
        captured["argv"] = list(argv)
        return subprocess.CompletedProcess(argv, rc, stdout=stdout, stderr=stderr)

    captured = {}
    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    return captured


def test_all_tools_registered():
    server = create_server(binary="xca")
    tools = call(server.list_tools())
    names = {t.name for t in tools}
    assert EXPECTED_TOOLS <= names


def test_list_items_tool_returns_clean_text(monkeypatch):
    patch_run(
        monkeypatch,
        stdout="\x1b[33m   42 \x1b[0m\x1b[32mKey  \x1b[0m MyKey\n",
    )
    server = create_server(binary="xca", database="/tmp/ca.xdb", password="pw")
    res = call(server.call_tool("xca_list_items", {}))
    assert not res.is_error
    assert "MyKey" in res.content[0].text


def test_keygen_tool_forwards_arguments(monkeypatch):
    captured = patch_run(monkeypatch, stdout="key created\n")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_keygen", {"key_type": "RSA:2048", "name": "test-key"}
    ))
    assert not res.is_error
    argv = captured["argv"]
    assert argv[argv.index("--keygen") + 1] == "RSA:2048"
    assert argv[argv.index("--name") + 1] == "test-key"


def test_revoke_tool_forwards_arguments(monkeypatch):
    captured = patch_run(monkeypatch, stdout="revoked\n")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_revoke", {"item": "web-cert", "reason": "Superseded"}
    ))
    assert not res.is_error
    argv = captured["argv"]
    assert argv[argv.index("--revoke") + 1] == "web-cert"
    assert argv[argv.index("--reason") + 1] == "Superseded"


def test_unrevoke_tool_forwards_arguments(monkeypatch):
    captured = patch_run(monkeypatch, stdout="unrevoked\n")
    server = create_server(binary="xca")
    res = call(server.call_tool("xca_unrevoke", {"item": "web-cert"}))
    assert not res.is_error
    assert captured["argv"][captured["argv"].index("--unrevoke") + 1] == "web-cert"


def test_sign_request_tool_forwards_arguments(monkeypatch):
    captured = patch_run(monkeypatch, stdout="signed\n")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_sign_request",
        {"request": "9", "signer": "Test IntermediateCA",
         "name": "web-cert", "days": 90, "hash_algo": "sha256",
         "copy_req_ext": True},
    ))
    assert not res.is_error
    argv = captured["argv"]
    assert argv[argv.index("--sign-req") + 1] == "9"
    assert argv[argv.index("--signer") + 1] == "Test IntermediateCA"
    assert argv[argv.index("--name") + 1] == "web-cert"
    assert argv[argv.index("--days") + 1] == "90"
    assert argv[argv.index("--hash") + 1] == "sha256"
    assert "--copy-req-ext" in argv


def test_crlgen_tool_forwards_pss(monkeypatch):
    captured = patch_run(monkeypatch, stdout="crl created\n")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_crlgen", {"issuer": "Root CA", "pss": True, "pss_saltlen": 32}
    ))
    assert not res.is_error
    argv = captured["argv"]
    assert "--pss" in argv
    assert argv[argv.index("--pss-saltlen") + 1] == "32"


def test_sign_request_tool_forwards_pss(monkeypatch):
    captured = patch_run(monkeypatch, stdout="signed\n")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_sign_request",
        {"request": "9", "signer": "Test IntermediateCA", "pss": True},
    ))
    assert not res.is_error
    assert "--pss" in captured["argv"]
    assert "--pss-saltlen" not in captured["argv"]


def test_xca_failure_becomes_tool_error_with_details(monkeypatch):
    patch_run(monkeypatch, rc=1, stderr="Error: password wrong\n")
    server = create_server(binary="xca", database="/tmp/ca.xdb", password="pw")
    with pytest.raises(ToolError, match="password wrong"):
        call(server.call_tool("xca_list_items", {}))


def test_export_ssh_tool_public(monkeypatch):
    captured = patch_run(monkeypatch, stdout="ecdsa-sha2-nistp384 AAA...\n")
    server = create_server(binary="xca")
    res = call(server.call_tool("xca_export_ssh", {"key": "p384"}))
    assert not res.is_error
    assert res.content[0].text == "ecdsa-sha2-nistp384 AAA..."
    argv = captured["argv"]
    assert argv[argv.index("--ssh-export") + 1] == "p384"
    assert "--ssh-private" not in argv


def test_export_ssh_tool_private_to_file(monkeypatch):
    captured = patch_run(monkeypatch, stdout="")
    server = create_server(binary="xca")
    res = call(server.call_tool(
        "xca_export_ssh",
        {"key": "p384", "private": True, "file": "/tmp/p384"},
    ))
    assert not res.is_error
    argv = captured["argv"]
    assert "--ssh-private" in argv
    assert argv[argv.index("--ssh-file") + 1] == "/tmp/p384"


def test_export_ssh_tool_private_without_file_is_error(monkeypatch):
    patch_run(monkeypatch)
    server = create_server(binary="xca")
    with pytest.raises(ToolError, match="requires a file"):
        call(server.call_tool(
            "xca_export_ssh", {"key": "p384", "private": True},
        ))
