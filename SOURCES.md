# Sources

Each page was opened on 2026-12-02 and checked for the statement next to it.

1. Model Context Protocol specification, Tools (revision 2025-06-18)
   https://modelcontextprotocol.io/specification/2025-06-18/server/tools
   The spec itself says clients "MUST consider tool annotations to be untrusted unless they come from trusted
   servers" and that there "SHOULD always be a human in the loop" for tool calls.

2. Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", 2025-04-01
   https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
   The post that named the tool poisoning attack: instructions hidden in a tool description that the model reads
   and the user does not see. Invariant Labs also wrote mcp-scan, which Snyk now ships as Agent Scan.

3. Equixly, "MCP Servers: The New Security Nightmare", 2025-03-29
   https://equixly.com/blog/2025/03/29/mcp-server-new-security-nightmare/
   Equixly reports that 43% of the MCP server implementations it tested had command injection flaws
   (22% path traversal or arbitrary file read, 30% SSRF).

4. Snyk Agent Scan, README of release 0.7.2
   https://github.com/snyk/agent-scan
   The README states that a scan needs a `SNYK_TOKEN`, that tool names and descriptions are sent to the
   Agent Scan API, and that scanning a config can start the stdio servers listed in it.

5. Cisco, "Securing the AI agent supply chain with Cisco's open-source MCP Scanner", 2025-10-23
   https://blogs.cisco.com/ai/securing-the-ai-agent-supply-chain-with-ciscos-open-source-mcp-scanner
   Cisco's announcement. It links the `cisco-ai-defense/mcp-scanner` repository and describes three engines
   (YARA, LLM-as-judge, Cisco AI Defense) "that can be used together or independently".

6. Brandefense, "MCP Scanner Test: Three Tools Against a Poisoned MCP Server", 2026-10-25
   https://brandefense.io/blog/mcp-scanner-audit-mcp-servers/
   An earlier hands-on test of Snyk Agent Scan 0.6.9, Cisco's YARA engine and a third small scanner on one clean
   and one poisoned server. It covers tool poisoning and rug pulls, not command injection or secrets in code.
