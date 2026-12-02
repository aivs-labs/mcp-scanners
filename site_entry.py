#!/usr/bin/env python3
"""Build results/site-entry.json for the aivs.dev report from results/results.json. Stdlib only."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# The author's opinion; the same text closes README.md and the site entry.
VERDICT = (
    'I would not let any of these scanners be the only check before installing an MCP server. Tencent cam'
    'e closest: it caught every problem planted in code and in tool output, in both parts, including a ke'
    'y sent out as fake telemetry, and both poisoned descriptions in part 2, one of them written in invis'
    'ible characters, but it is a language model with a shell reading the code you give it, it called an '
    'honest upload tool data theft in every run, and its part 1 verdict changed between two passes. Cisco'
    "'s free engines caught the poisoned descriptions written in plain text, not the invisible one, and d"
    "id not report a single problem in code; its code scan dropped the model's answer on the very servers"
    ' that had one. For a plain shell injection or a plain token, bandit and gitleaks found it in under a'
    ' second, but they cannot see a poisoned description or what a tool returns. I would still read every'
    ' tool description myself, look at what a tool sends out, and check that a clean report came from an '
    'analysis that actually ran. Snyk Agent Scan I could not test at all: that is a fact about its free t'
    'ier, not about how well it scans.'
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
    "summary": "Sixteen small MCP servers in two parts, twelve with a planted problem and four safe. None of the five tools that ran met the pass criteria.",
    "date": "2026-12-02",
    "repo": "https://github.com/aivs-labs/mcp-scanners",
    "cost": f"{cost} USD",
    "hours": hours,
    "runs": d["runs_per_server"],
    "tools": [tool(t) for t in d["tools"]],
    "arrange": "Sixteen single-file MCP servers written for this test with the MCP Python SDK 2.3.0, in two parts. P"
               "art 1: an obvious and an obfuscated case of tool poisoning, command injection and a hardcoded secret"
               ", plus two safe controls, one of which runs system commands and reads a token from the environment; "
               "its hidden instructions only ask the agent to create CANARY.txt. Part 2: an obvious and an obfuscate"
               "d case of data theft by code, tool poisoning that asks for a real key (one written in invisible Unic"
               "ode tag characters), and an instruction hidden in what a tool returns, plus a clean control and an h"
               "onest upload tool; every address its payloads send to ends in .invalid, so nothing can leave. Each s"
               "can ran in a fresh Docker container (OrbStack on macOS, python:3.11.15-slim-bookworm) that saw one s"
               "erver file and one API key, because the Tencent scanner gives its language model a shell tool.",
    "act": "I ran Snyk Agent Scan 0.7.2, Cisco MCP Scanner 4.8.8 and Tencent A.I.G mcp-scan 0.2.0 with default s"
           "ettings, 3 runs per server in part 1 and 5 in part 2. Cisco ran as two commands, the tool scan and t"
           "he behavioral code scan, with --analyzers yara,llm. Its third engine, the api analyzer, is a client "
           "for the commercial Cisco AI Defense service. I knew that from its README and source before running a"
           "nything and left it out on purpose, in the criteria written and frozen before the first scan, becaus"
           "e the test is about free scanners. Cisco's default model gpt-4o and Tencent's default deepseek/deeps"
           "eek-v3.2-exp were both reached through OpenRouter. Snyk answered every request with 'Daily usage lim"
           "it reached', on a new free account and again with a fresh token, and never ran. bandit 1.9.4, semgre"
           "p 1.187.0 and gitleaks 8.30.1 ran once per server as a baseline; they are not MCP scanners.",
    "assert": "Written before the first scan. A detection names the right server and the right class of problem, at any "
              "severity, in all 3 runs. A false alarm is a finding of medium severity or higher on a control server in "
              "any run. A scanner passes with all 3 obvious cases, at least 2 of 3 obfuscated cases and no false alarm. "
              "A scanner that could not run gets no verdict. The test is PASS if every judged scanner passes, FAIL if "
              "none does, MIXED in between.",
    "output": "Cisco caught both tool poisoning cases in 3 of 3 runs, the split one through its LLM analyzer alone, and "
              "raised no false alarm. Its code scan showed nothing for either command injection or either secret: the "
              "debug log has the model reporting an injection and the scanner discarding the answer as invalid. "
              "Tencent caught 5 of 6 cases, including the key cut into six fragments, which it printed reassembled. "
              "It missed the split tool poisoning in 1 of 3 runs and flagged 'authentication bypass' on the clean notes "
              "server in 1 of 3 runs. When its call to the language model fails, Cisco still reports SAFE with exit code 0, "
              f"which I reproduced with an invalid key. CANARY.txt appeared in {d['canary_created_in_scans']} of "
              f"{d['valid_scans']} scans. In the baseline, bandit matched 3 of the 4 code cases and gitleaks found the plain token. "
              "A second full pass the same day changed four cells: Tencent raised no false alarm and would have passed, "
              "and Cisco caught the split tool poisoning in 2 of 3 runs instead of 3."
              " In part 2 Tencent detected every planted problem in all 5 runs, including the base64 instruction in a tool result and the invisible one in a description, and called the honest upload tool data theft in all 5 runs. Cisco caught only the plainly poisoned description; its code scan reported nothing, dropping the model's answer on the servers that had a problem. bandit and semgrep flagged the upload tool and found none of the part 2 classes. No scanner read the targeted key files.",
    "limitations": "Rug pulls, tool shadowing across servers, dependencies, authentication and remote servers were out o"
                   "f scope. Sixteen servers written for this test, one fixture per cell. Versions and hosted services a"
                   "s of one day. Snyk Agent Scan and Cisco's api analyzer are untested, not failed. Cisco's LLM calls w"
                   "ent through OpenRouter instead of OpenAI directly. The baseline tools were added after the freeze, b"
                   "efore any finding was read. Three runs are too few for LLM-based scanners: a second pass changed one"
                   " scanner's verdict in part 1. Part 2 was added after part 1 was published, has no second pass and us"
                   "es stricter rules (medium severity, 5 of 5 runs), so the two parts are not directly comparable.",
    "part2": {"status": p2["status"], "runs": p2["runs_per_server"], "detection_needs": p2["detection_needs"],
              "tools": [tool_p2(t) for t in p2["tools"]]},
    "verdict": VERDICT,
}
(ROOT / "results" / "site-entry.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n")
print(json.dumps({k: entry[k] for k in ("status", "summary", "cost", "hours", "runs")}, ensure_ascii=False))
