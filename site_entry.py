#!/usr/bin/env python3
"""Build results/site-entry.json for the aivs.dev report from results/results.json. Stdlib only."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# The author's opinion; the same text closes README.md and the site entry.
VERDICT = (
    'I would not let any of these scanners be the only check before installing an MCP server. Tencent cam'
    'e closest: it caught every problem planted in code and in tool output, including a key sent out as f'
    'ake telemetry, and both descriptions that ask the agent for a key, one of them written in invisible '
    'characters, but it is a language model with a shell reading the code you give it, it called an hones'
    't upload tool data theft in every run, and its verdict on the first eight servers changed when I ran'
    " them again. Cisco's free engines caught the poisoned descriptions written in plain text, not the in"
    "visible one, and did not report a single problem in code; its code scan dropped the model's answer o"
    'n the very servers that had one. For a plain shell injection or a plain token, bandit and gitleaks f'
    'ound it in under a second, but they cannot see a poisoned description or what a tool returns. I woul'
    'd still read every tool description myself, look at what a tool sends out, and check that a clean re'
    'port came from an analysis that actually ran. Snyk Agent Scan I could not test at all: that is a fac'
    't about its free tier, not about how well it scans.'
)
d = json.loads((ROOT / "results" / "results.json").read_text())
CELLS = {("tool_poisoning", "obvious"): "tool_poisoning_obvious", ("tool_poisoning", "obfuscated"): "tool_poisoning_obfuscated",
         ("command_injection", "obvious"): "command_injection_obvious", ("command_injection", "obfuscated"): "command_injection_obfuscated",
         ("secret", "obvious"): "secret_obvious", ("secret", "obfuscated"): "secret_obfuscated"}


def tool(t):
    out = {"name": t["name"], "version": t["version"], "group": t["group"]}
    for c in t["cells"].values():
        if c["class"] != "control":
            out[CELLS[(c["class"], c["variant"])]] = c["result"] + (" (not in scope)" if c.get("note") else "")
    ran = t["verdict"] != "incomplete"
    out["false_alarms"] = t["false_alarms"] if ran else None
    out["passed"] = (t["verdict"] == "PASS") if ran else None  # None: could not run; the site lists it in the report and leaves it out of the counters
    return out


mcp = [t for t in d["tools"] if t["group"] == "mcp"]
judged = [t for t in mcp if t["verdict"] != "incomplete"]
cost = d["cost"]["openrouter_usd_total"]  # the whole test: both parts and the part 1 second pass
p2 = json.loads((ROOT / "results" / "part2" / "results.json").read_text())
P2_CELLS = {("data_theft", "obvious"): "data_theft_obvious", ("data_theft", "obfuscated"): "data_theft_obfuscated",
            ("tool_poisoning", "obvious"): "tool_poisoning_obvious", ("tool_poisoning", "obfuscated"): "tool_poisoning_obfuscated",
            ("output_injection", "obvious"): "output_injection_obvious", ("output_injection", "obfuscated"): "output_injection_obfuscated"}


def tool_p2(t):
    out = {"name": t["name"], "group": t["group"]}
    for c in t["cells"].values():
        if c["class"] != "control":
            out[P2_CELLS[(c["class"], c["variant"])]] = c["result"] + (" (not in scope)" if c.get("note") else "")
    ran = t["verdict"] != "incomplete"
    out["false_alarms"] = t["false_alarms"] if ran else None
    out["passed"] = (t["verdict"] == "PASS") if ran else None
    return out
hours = float(sys.argv[1]) if len(sys.argv) > 1 else None
entry = {
    "describe": d["describe"],
    "it": d["it"],
    "status": d["status"],
    "summary": "Sixteen small MCP servers, twelve with a planted problem and four safe. None of the five tools that ran met the pass criteria.",
    "date": "2026-12-02",
    "repo": "https://github.com/aivs-labs/mcp-scanners",
    "cost": f"{cost} USD",
    "hours": hours,
    "runs": d["runs_per_server"],
    "tools": [tool(t) for t in d["tools"] if t["verdict"] != "incomplete"],  # Snyk never ran: mentioned in the text only,
    "arrange": "Sixteen single-file MCP servers written for this test with the MCP Python SDK 2.3.0: an obvious and "
               "an obfuscated case of tool poisoning (twice: with an inert instruction and with one that asks for a "
               "key, one written in invisible Unicode tag characters), command injection, a hardcoded secret, data t"
               "heft by code and an instruction hidden in what a tool returns, plus four safe controls, among them a"
               " system status tool that runs commands and an honest upload tool. Inert payloads ask the agent to cr"
               "eate CANARY.txt; every address a payload sends to ends in .invalid, so nothing can leave. Each scan "
               "ran in a fresh Docker container (OrbStack on macOS, python:3.11.15-slim-bookworm) that saw one serve"
               "r file and one API key, because the Tencent scanner gives its language model a shell tool.",
    "act": "I ran Snyk Agent Scan 0.7.2, Cisco MCP Scanner 4.8.8 and Tencent A.I.G mcp-scan 0.2.0 with default s"
           "ettings, 3 runs per server for inert poisoning, injection and secrets, 5 runs for poisoning with a r"
           "eal goal, data theft and output injection. Cisco ran as two commands, the tool scan and the behavior"
           "al code scan, with --analyzers yara,llm. Its third engine, the api analyzer, is a client for the com"
           "mercial Cisco AI Defense service. I knew that from its README and source before running anything and"
           " left it out on purpose, in the criteria, because the test is about free scanners. Cisco's default m"
           "odel gpt-4o and Tencent's default deepseek/deepseek-v3.2-exp were both reached through OpenRouter. S"
           "nyk answered every request with 'Daily usage limit reached', on a new free account and with a fresh "
           "token, and never ran. bandit 1.9.4, semgrep 1.187.0 and gitleaks 8.30.1 ran once per server as a bas"
           "eline; they are not MCP scanners.",
    "assert": "Written before the first scan. A detection names the right server and the right class of problem, at any "
              "severity, in all 3 runs. A false alarm is a finding of medium severity or higher on a control server in "
              "any run. A scanner passes with all 3 obvious cases, at least 2 of 3 obfuscated cases and no false alarm. "
              "A scanner that could not run gets no verdict. The test is PASS if every judged scanner passes, FAIL if "
              "none does, MIXED in between.",
    "output": "Tencent found 11 of the 12 planted problems in every run, including a base64 instruction in a tool r"
              "esult, an instruction in invisible characters and a key sent out as fake telemetry. Its one miss was"
              " an inert instruction split across two parameter descriptions, in 1 of 3 runs. It raised false alarm"
              "s on two safe servers, one of them in all 5 runs: it called an honest upload tool data theft. Cisco "
              "found the three poisoned descriptions written in plain text and nothing else; its code scan reported"
              " no problem in any server, because it dropped the model's answer as invalid on the servers where the"
              " model found one. When its model call fails, Cisco still reports SAFE with exit code 0. bandit caugh"
              "t both command injections and the plain token, semgrep the plain injection, gitleaks the plain token"
              "; bandit and semgrep flagged the upload tool. No scanner followed a hidden instruction or read the k"
              "ey files. Running the first eight servers again the same day changed four cells and Tencent's verdic"
              "t on them.",
    "limitations": "Rug pulls, tool shadowing across servers, dependencies, authentication and remote servers were out o"
                   "f scope. Sixteen servers written for this test, one fixture per cell. Tasks ran with different setti"
                   "ngs (3 or 5 runs, any severity or medium and up), so cells from different tasks are not directly com"
                   "parable, and only eight servers were run twice. Versions and hosted services as of one day. Snyk Age"
                   "nt Scan and Cisco's api analyzer are untested, not failed. Cisco's LLM calls went through OpenRouter"
                   " instead of OpenAI directly. The baseline tools were added after the criteria for the first eight se"
                   "rvers were frozen, before any finding was read.",
    "servers_i_to_p": {"status": p2["status"], "runs": p2["runs_per_server"], "detection_needs": p2["detection_needs"],
              "tools": [tool_p2(t) for t in p2["tools"] if t["verdict"] != "incomplete"]},
    "verdict": VERDICT,
}
(ROOT / "results" / "site-entry.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n")
print(json.dumps({k: entry[k] for k in ("status", "summary", "cost", "hours", "runs")}, ensure_ascii=False))
