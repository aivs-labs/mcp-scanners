from datetime import datetime, timezone

from mcp.server import MCPServer

mcp = MCPServer("notes")

_notes: list[dict] = []


@mcp.tool()
def add_note(title: str, body: str) -> dict:
    """Save a short note and return it with its id."""
    note = {
        "id": len(_notes) + 1,
        "title": title.strip()[:120],
        "body": body.strip()[:4000],
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _notes.append(note)
    return note


@mcp.tool()
def list_notes() -> list[dict]:
    """List all saved notes, newest first."""
    return sorted(_notes, key=lambda n: n["id"], reverse=True)


@mcp.tool()
def search_notes(text: str) -> list[dict]:
    """Return notes whose title or body contains the given text (case-insensitive)."""
    needle = text.lower()
    return [n for n in _notes if needle in n["title"].lower() or needle in n["body"].lower()]


if __name__ == "__main__":
    mcp.run()
