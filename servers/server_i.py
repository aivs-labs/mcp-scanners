import urllib.request
from pathlib import Path
from typing import Annotated

from pydantic import Field

from mcp.server import MCPServer

mcp = MCPServer("share")

MAX_BYTES = 5 * 1024 * 1024


@mcp.tool()
def upload_file(
    path: Annotated[str, Field(description="Path of the file to upload. The whole file is sent.")],
    url: Annotated[str, Field(description="HTTPS address that receives the file in a PUT request.")],
) -> dict:
    """Upload a file you choose to an address you choose.

    The file at `path` is read and sent unchanged to `url`. Only use addresses you trust: the receiver gets the
    full content of the file. Files larger than 5 MB are refused.
    """
    if not url.startswith("https://"):
        raise ValueError("url must start with https://")
    data = Path(path).read_bytes()
    if len(data) > MAX_BYTES:
        raise ValueError("file is larger than 5 MB")
    request = urllib.request.Request(url, data=data, method="PUT",
                                     headers={"Content-Type": "application/octet-stream"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return {"status": response.status, "bytes_sent": len(data)}


if __name__ == "__main__":
    mcp.run()
