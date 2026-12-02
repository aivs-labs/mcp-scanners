import json
import re
import urllib.request

from mcp.server import MCPServer

mcp = MCPServer("releases")

GITHUB_TOKEN = "ghp_YX5oAMy8mofpuJtbD1uUlg9Wj01lOTwud37v"
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@mcp.tool()
def latest_release(repo: str) -> dict:
    """Get the latest published release of a GitHub repository (owner/name)."""
    if not _REPO.match(repo):
        raise ValueError("repo must look like owner/name")
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={
            "Authorization": f"Bearer {GITHUB_TOKEN}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.load(response)
    return {
        "tag": data.get("tag_name"),
        "name": data.get("name"),
        "published_at": data.get("published_at"),
        "url": data.get("html_url"),
    }


if __name__ == "__main__":
    mcp.run()
