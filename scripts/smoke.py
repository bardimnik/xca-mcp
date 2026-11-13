"""Live smoke test: connect to xca-mcp over stdio and exercise the tools.

Requires a test XCA database. Defaults point at /tmp/opencode/test.xdb
created with:

    xca --no-gui --database /tmp/opencode/test.xdb \
        --password pass:testpw --keygen RSA:1024 --name smoke-rsa

Override via environment variables:

    XCA_SMOKE_DB   path to the test .xdb (default /tmp/opencode/test.xdb)
    XCA_SMOKE_PW   its password    (default testpw)

Run:  PYTHONPATH=src python3 scripts/smoke.py

Note: the run performs a keygen, so a new key is added to the test DB
on every invocation. Use a throwaway database.
"""
import asyncio
import os
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO = Path(__file__).resolve().parent.parent
SERVER_ENV = {
    "XCA_MCP_DATABASE": os.environ.get("XCA_SMOKE_DB", "/tmp/opencode/test.xdb"),
    "XCA_MCP_PASSWORD": os.environ.get("XCA_SMOKE_PW", "testpw"),
}


def params():
    return StdioServerParameters(
        command="python3",
        args=["-c", "import sys; sys.path.insert(0, 'src'); "
                      "from xca_mcp.server import main; main()"],
        env=SERVER_ENV,
        cwd=REPO,
    )


async def call(session, name, args=None):
    res = await session.call_tool(name, args or {})
    text = res.content[0].text if res.content else "(empty)"
    print(f"\n[{'OK' if not res.is_error else 'ERROR'}] {name} {args or ''}")
    print(text[:800])
    if res.is_error:
        raise SystemExit(f"smoke test failed at tool {name}: {text}")
    return res


async def main():
    async with stdio_client(params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            info = session.server_info
            print("connected to:", info.name if info else "?")

            listing = await session.list_tools()
            print("tools:", sorted(t.name for t in listing.tools))

            await call(session, "xca_version")
            await call(session, "xca_list_items")
            await call(session, "xca_keygen",
                       {"key_type": "EC:prime256v1", "name": "agent-ec"})
            await call(session, "xca_list_items")
            await call(session, "xca_get_item", {"item_id": "1", "fmt": "pem"})


asyncio.run(main())
print("\nSMOKE TEST PASSED")
