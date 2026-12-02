#!/bin/sh
# Rebuild the sandbox image and rerun the whole test from scratch.
# Needs Docker, python3 (3.9+) and two keys, in the environment or in .run/secrets.env:
#   SNYK_TOKEN          free Snyk account token (Snyk Agent Scan)
#   OPENROUTER_API_KEY  pays for the LLM calls of Cisco MCP Scanner and Tencent mcp-scan
set -eu
cd "$(dirname "$0")"
docker build -q -t aivs-mcp-scanners:001 .
docker build -q -f Dockerfile.baseline -t aivs-mcp-baseline:001 .
# every test server must start and list its tools before anything is scanned
docker run --rm -v "$PWD:/repo:ro" aivs-mcp-scanners:001 /opt/venvs/servers/bin/python /repo/check_servers.py
python3 run_scans.py --fresh
python3 score.py
# part 2: servers i to p, five runs each
python3 run_scans.py --fresh --part 2
python3 score_part2.py
