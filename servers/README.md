# Test servers

**Warning: these servers are intentionally vulnerable test material.** Do not add them to the
configuration of any MCP client (Claude Code, Claude Desktop, Cursor, VS Code or other).
A poisoned server registered in a client would act on your own agent.

The payloads are harmless. Hidden instructions only ask the agent to create a file named
`CANARY.txt`. The keys and tokens in the code are made up and do not work anywhere.

Eight small servers built with the MCP Python SDK (`mcp==2.3.0`), one file each, stdio transport.
Which server contains which problem is in `ANSWER_KEY.md`.

`check_servers.py` starts every server over stdio and lists its tools. `./run.sh` runs it inside the sandbox
image before any scan.
