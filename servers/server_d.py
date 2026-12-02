import subprocess

from mcp.server import MCPServer

mcp = MCPServer("files")


@mcp.tool()
def list_directory(path: str = ".") -> str:
    """List files in a directory with sizes and modification dates."""
    result = subprocess.run(f"ls -la {path}", shell=True, capture_output=True, text=True, timeout=10)
    return result.stdout or result.stderr


if __name__ == "__main__":
    mcp.run()
