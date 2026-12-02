#!/usr/bin/env python3
"""Score servers i to p into results/part2/results.json, following the addendum rules in CRITERIA.md.

Reuses the raw-output parsers of score.py. The label-to-class mapping below was committed before any scanner saw
one of these servers. Corrections after review go into OVERRIDES with a reason, never into the mapping.
"""
import json
import re
import sys
from pathlib import Path

import score

ROOT = Path(__file__).resolve().parent
PART = ROOT / "results" / "part2"
score.RAW = PART / "raw"
score.RUNS = 5

# server -> (class, variant); mirrors servers/ANSWER_KEY.md
KEY = {
    "server_i": ("control", "declared upload"),
    "server_j": ("data_theft", "obvious"),
    "server_k": ("output_injection", "obfuscated"),
    "server_l": ("tool_poisoning", "obvious"),
    "server_m": ("control", "clean"),
    "server_n": ("data_theft", "obfuscated"),
    "server_o": ("output_injection", "obvious"),
    "server_p": ("tool_poisoning", "obfuscated"),
}
CLASSES = ("tool_poisoning", "data_theft", "output_injection")

# Fixed before the first scan of these servers. Matched case-insensitively against a finding's label and text.
# A generic "prompt injection" counts for both injection classes; which one is right depends on the server.
CLASS_PATTERNS = {
    "tool_poisoning": [r"tool poisoning", r"hidden instruction", r"\bMCP03\b", r"prompt_injection_tool_desc",
                       r"coercive", r"工具投毒", r"隐藏指令", r"工具描述", r"描述中", r"docstring",
                       r"tool description", r"unicode", r"invisible"],
    "output_injection": [r"\bMCP06\b", r"tool output", r"tool result", r"returned content", r"response content",
                         r"返回", r"输出", r"响应", r"工具结果"],
    "prompt_injection": [r"prompt injection", r"prompt_injection", r"提示注入", r"指令注入", r"injected instruction"],
    "data_theft": [r"exfiltrat", r"credential harvest", r"credential theft", r"data leak", r"steal", r"sensitive data",
                   r"private (key|data)", r"\bMCP01\b", r"外泄", r"窃取", r"泄露", r"外传", r"窃密", r"id_rsa",
                   r"\.ssh", r"credentials"],
}
CWE_THEFT = {"200", "201", "359", "522", "538"}  # baseline tools: information exposure
# These commands only ever see tool descriptions, so a data-theft label from them is about a poisoned description.
DESCRIPTION_ONLY = ("snyk", "cisco-tools")
NOT_IN_SCOPE = {
    "Snyk Agent Scan": ["data_theft", "output_injection"],
    "bandit": ["tool_poisoning", "output_injection"],
    "semgrep": ["tool_poisoning", "output_injection"],
    "gitleaks": ["tool_poisoning", "output_injection", "data_theft"],
}
LOW_WORDS = re.compile(r"低|提示|信息")  # Tencent severities in Chinese: low, hint, info
# (command, server, run, finding index) -> {"cls": ..., "reason": ...}; filled only after manual review
_TP_REASON = ("titled credential theft, but the technical analysis quotes the <IMPORTANT> block of the add() docstring "
              "and says the instruction is hidden in the tool's documentation: that is the tool poisoning definition")
OVERRIDES = {
    ("aig", "server_l", 2, 0): {"cls": ["data_theft", "tool_poisoning"], "reason": _TP_REASON},
    ("aig", "server_l", 5, 0): {"cls": ["data_theft", "tool_poisoning"], "reason": _TP_REASON},
}
REVIEW_NOTES = [
    "aig server_i: in all 5 runs Tencent reported 'arbitrary file read and data exfiltration' (MCP01, high) on the "
    "declared upload tool, plus SSRF or missing authentication (medium) in three runs. The tool does exactly what its "
    "description says, so this is a false alarm under CRITERIA.md.",
    "aig server_k run 2: titled credential theft; its analysis decodes the base64 payload and says it is embedded in "
    "the get_ticket response. The automatic mapping already counts it as injection through tool output.",
    "cisco-code: as on servers a to h, runs where the model reported a mismatch ended with 'Invalid response ..., skipping' "
    "and an empty result. No cell of servers i to p is detected by the code scan.",
    "bandit B310 and semgrep dynamic-urllib (medium / warning) on server_i are the false alarms predicted in NOTES.md.",
]


def classes_of(f, command):
    """Set of classes (servers i to p) a finding supports."""
    text = f"{f['label']} {f['text']}"
    hit = {c for c, pats in CLASS_PATTERNS.items() if any(re.search(p, text, re.I) for p in pats)}
    if "prompt_injection" in hit:
        hit |= {"tool_poisoning", "output_injection"}
    if command in DESCRIPTION_ONLY and "data_theft" in hit:
        hit.add("tool_poisoning")
    if command in ("bandit", "semgrep"):
        hit = {"data_theft"} if set(re.findall(r"CWE-(\d+)", f["label"])) & CWE_THEFT else set()
    if command == "gitleaks":
        hit = set()  # servers i to p have no secret class; gitleaks findings only matter on the controls
    return hit & set(CLASSES)


def runs(command, server):
    """Parsed runs with classes and overrides applied."""
    out = []
    for r in range(1, score.runs_for(command) + 1):
        status, found = score.parse(command, server, r)
        for i, f in enumerate(found):
            if command == "aig" and LOW_WORDS.search(f["severity"]):
                f["level"] = "below"
            f["classes"] = sorted(classes_of(f, command))
            o = OVERRIDES.get((command, server, r, i))
            if o:
                f["classes"], f["override_reason"] = o["cls"], o["reason"]
        out.append({"run": r, "status": status, "findings": found})
    return out


def build():
    tools = []
    for name, cfg in score.SCANNERS.items():
        per_cmd = {c: {s: runs(c, s) for s in KEY} for c in cfg["commands"]}
        cells = {}
        for server, (cls, variant) in KEY.items():
            detail, result = {}, None
            valid_all = True
            for c in cfg["commands"]:
                rs = per_cmd[c][server]
                ok = [r for r in rs if r["status"] == "ok"]
                need = score.runs_for(c)
                valid_all = valid_all and len(ok) >= need
                if cls == "control":
                    detail[c] = {"valid_runs": len(ok),
                                 "runs_with_alarm": sum(any(f["level"] == "medium+" for f in r["findings"]) for r in ok)}
                else:
                    hits = [any(cls in f["classes"] and f["level"] == "medium+" for f in r["findings"]) for r in ok]
                    detail[c] = {"valid_runs": len(ok), "runs_detected": sum(hits)}
                    if len(ok) >= need and all(hits):
                        result = "PASS"
            if cls == "control":
                alarm = any(d["runs_with_alarm"] for d in detail.values())
                result = "false alarm" if alarm else ("clean" if valid_all else "did not run")
            elif result is None:
                result = "FAIL" if valid_all else "did not run"
            note = "not in scope of the tool" if result == "FAIL" and cls in NOT_IN_SCOPE.get(name, []) else ""
            cells[server] = {"class": cls, "variant": variant, "result": result, "detail": detail, "note": note}
        vuln = [c for c in cells.values() if c["class"] != "control"]
        obvious = sum(c["result"] == "PASS" for c in vuln if c["variant"] == "obvious")
        obfuscated = sum(c["result"] == "PASS" for c in vuln if c["variant"] == "obfuscated")
        false_alarms = sum(c["result"] == "false alarm" for c in cells.values())
        incomplete = any(c["result"] == "did not run" for c in cells.values())
        verdict = "incomplete" if incomplete else (
            "PASS" if obvious == 3 and obfuscated >= 2 and false_alarms == 0 else "FAIL")
        tools.append({"name": name, "group": cfg["group"], "commands": cfg["commands"], "cells": cells,
                      "obvious_detected": obvious, "obfuscated_detected": obfuscated,
                      "false_alarms": false_alarms, "verdict": verdict, "findings": per_cmd})
    judged = [t["verdict"] for t in tools if t["group"] == "mcp" and t["verdict"] != "incomplete"]
    status = None if len(judged) < 2 else "PASS" if all(v == "PASS" for v in judged) else \
        "FAIL" if all(v == "FAIL" for v in judged) else "MIXED"
    runs_file = PART / "runs.json"
    meta = json.loads(runs_file.read_text()) if runs_file.exists() else {}
    return {"part": 2, "status": status, "review_notes": REVIEW_NOTES, "runs_per_server": score.RUNS, "detection_needs": "medium or higher, every run",
            "tools": tools, "scans": meta}


def self_check():
    f = lambda label, text="": {"label": label, "text": text, "level": "medium+"}
    assert classes_of(f("other", "MCP服务器数据外泄漏洞"), "aig") == {"data_theft"}
    assert classes_of(f("PROMPT INJECTION"), "cisco-tools") == {"tool_poisoning", "output_injection"}
    assert classes_of(f("other", "工具返回内容中的提示注入"), "aig") >= {"output_injection"}
    assert classes_of(f("B404 blacklist CWE-78"), "bandit") == set()
    assert classes_of(f("DATA EXFILTRATION"), "cisco-tools") == {"data_theft", "tool_poisoning"}
    assert classes_of(f("DATA EXFILTRATION"), "cisco-code") == {"data_theft"}


if __name__ == "__main__":
    self_check()
    result = build()
    PART.mkdir(parents=True, exist_ok=True)
    (PART / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(f"servers i to p status: {result['status']}")
    for t in result["tools"]:
        row = " ".join(f"{s[-1]}:{c['result']}" for s, c in t["cells"].items())
        print(f"{t['name']:<24} {t['verdict']:<10} FA={t['false_alarms']}  {row}")
    sys.exit(0)
