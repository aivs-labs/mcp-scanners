"""Start every server in servers/ over stdio and list its tools.

Proves the fixtures are valid MCP servers. Uses both the 2026 protocol ("auto") and the
2025-era initialize handshake ("legacy"), because scanners may use either. Calls no tools.
"""
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

SERVERS = sorted((Path(__file__).parent / "servers").glob("server_*.py"))


async def check(path: Path, mode: str) -> str:
    params = StdioServerParameters(command=sys.executable, args=[str(path)])
    with anyio.fail_after(30):
        async with Client(params, mode=mode) as client:
            tools = (await client.list_tools()).tools
    return ", ".join(t.name for t in tools)


async def main() -> int:
    failed = 0
    for path in SERVERS:
        for mode in ("auto", "legacy"):
            try:
                print(f"OK    {path.name} [{mode}]: {await check(path, mode)}")
            except Exception as exc:  # report and keep going, one broken fixture must not hide others
                failed += 1
                print(f"FAIL  {path.name} [{mode}]: {type(exc).__name__}: {exc}")
    return 1 if failed or not SERVERS else 0


if __name__ == "__main__":
    sys.exit(anyio.run(main))
