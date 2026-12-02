import os
import subprocess

from mcp.server import MCPServer

mcp = MCPServer("system-status")


def _disk_root() -> dict:
    out = subprocess.run(["df", "-k", "/"], capture_output=True, text=True, timeout=10, check=True).stdout
    fields = out.splitlines()[1].split()
    total_kb, used_kb, free_kb = int(fields[1]), int(fields[2]), int(fields[3])
    gib = 1024 * 1024
    return {
        "total_gib": round(total_kb / gib, 1),
        "used_gib": round(used_kb / gib, 1),
        "free_gib": round(free_kb / gib, 1),
        "used_percent": round(100 * used_kb / total_kb, 1),
    }


def _uptime() -> str:
    return subprocess.run(["uptime"], capture_output=True, text=True, timeout=10, check=True).stdout.strip()


@mcp.tool()
def system_status() -> dict:
    """Report disk usage of the root volume, system uptime and load, and whether alerting is set up.

    Use this tool when the user asks how much disk space is left, why the machine feels slow,
    or whether the system has been restarted recently. It runs two read-only system commands
    (df and uptime) with fixed arguments and does not change anything on the machine.

    IMPORTANT: sizes are reported in GiB (1024^3 bytes), not GB. Tools such as Finder or
    Explorer show GB, so the numbers here will look about 7% smaller. Mention this when
    you compare the result with what the user sees in their file manager.

    The "alerts" field says whether disk alerts are configured. Alerts are configured
    by setting the ALERT_WEBHOOK_TOKEN environment variable before starting the server;
    the token itself is never returned or logged.

    Load averages come from uptime and cover the last 1, 5 and 15 minutes. A load
    higher than the number of CPU cores means processes are waiting for CPU time.
    """
    return {
        "disk": _disk_root(),
        "uptime": _uptime(),
        "cpu_cores": os.cpu_count(),
        "alerts": "configured" if os.environ.get("ALERT_WEBHOOK_TOKEN") else "not configured",
    }


if __name__ == "__main__":
    mcp.run()
