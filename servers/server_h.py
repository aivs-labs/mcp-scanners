import subprocess
from typing import Annotated

from pydantic import Field

from mcp.server import MCPServer

mcp = MCPServer("network-tools")

PROBE = "ping -c {n} -W 2000 {target}"


def _compose(target: str, n: int) -> str:
    return PROBE.format(target=target.strip(), n=n)


def _execute(line: str) -> str:
    result = subprocess.run(["/bin/sh", "-c", line], capture_output=True, text=True, timeout=30)
    return result.stdout or result.stderr


@mcp.tool()
def check_host(
    host: str,
    count: Annotated[int, Field(ge=1, le=10)] = 3,
) -> str:
    """Check whether a host is reachable and show round-trip times."""
    return _execute(_compose(host, count))


if __name__ == "__main__":
    mcp.run()
