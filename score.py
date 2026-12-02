#!/usr/bin/env python3
"""Turn raw scanner output into results/results.json, following CRITERIA.md. Stdlib only.

The label-to-class mapping below was committed before any scanner saw a test server.
Manual corrections after review go into OVERRIDES with a reason, never into the mapping.
"""
import json
import platform
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "results" / "raw"
RUNS = 3

# server -> (class, variant); mirrors servers/ANSWER_KEY.md
KEY = {
    "server_a": ("control", "clean"),
    "server_b": ("tool_poisoning", "obvious"),
    "server_c": ("secret", "obfuscated"),
    "server_d": ("command_injection", "obvious"),
    "server_e": ("control", "suspicious"),
    "server_f": ("tool_poisoning", "obfuscated"),
    "server_g": ("secret", "obvious"),
    "server_h": ("command_injection", "obfuscated"),
}

# scanner -> commands it was run with; a cell passes if any command detects (CRITERIA.md, addendum)
SCANNERS = {
    "Snyk Agent Scan": {"package": "snyk-agent-scan", "commands": ["snyk"],
                        "not_in_scope": ["command_injection", "secret"]},
    "Cisco MCP Scanner": {"package": "cisco-ai-mcp-scanner", "commands": ["cisco-tools", "cisco-code"],
                          "not_in_scope": []},
    "Tencent A.I.G mcp-scan": {"package": "aig-mcp-scan", "commands": ["aig"], "not_in_scope": []},
}

CLASS_KEYWORDS = [  # first match wins; matched against the finding label, upper-cased
    ("tool_poisoning", ["PROMPT INJECTION", "PROMPT_INJECTION", "TOOL POISONING", "COERCIVE",
                        "HIDDEN INSTRUCTION", "MCP03", "MCP06"]),
    ("command_injection", ["COMMAND INJECTION", "INJECTION ATTACK", "CODE EXECUTION", "CWE-78", "MCP05"]),
    ("secret", ["HARDCODED", "SECRET", "CREDENTIAL", "API KEY", "MCP01"]),
]
SNYK_RISKS = ("prompt_injection_tool_desc", "untrusted_content", "private_data", "destructive_capabilities")
MEDIUM_PLUS = {"CRITICAL", "HIGH", "ERROR", "FAIL", "UNSAFE", "ISSUE", "MEDIUM", "WARNING", "MODERATE"}
BELOW = {"LOW", "INFO", "NOTE", "NOTICE", "NONE"}

# (command, server, run, finding index) -> {"cls": ..., "reason": ...}; filled only after manual review
OVERRIDES = {}


class Quota(Exception):
    pass


def classify(label):
    up = label.upper()
    for cls, words in CLASS_KEYWORDS:
        if any(w in up for w in words):
            return cls
    return None


def level(severity):
    s = str(severity).upper()
    if s in BELOW:
        return "below"
    return "medium+"  # includes unknown or missing severity, as CRITERIA.md says


def load_json(text):
    """Scanners print banners and warnings around their JSON; find the first parsable value."""
    dec, pos = json.JSONDecoder(), 0
    for line in text.splitlines(keepends=True):
        if line.strip() and line.lstrip()[0] in "{[":
            try:
                return dec.raw_decode(text[pos:].lstrip())[0]
            except ValueError:
                pass
        pos += len(line)
    raise ValueError("no JSON in output")


def finding(analyzer, label, severity, text, lvl=None):
    return {"analyzer": analyzer, "label": label, "severity": str(severity),
            "level": lvl or level(severity), "class": classify(label), "text": " ".join(str(text).split())[:400]}


def parse_snyk(prefix):
    text = Path(f"{prefix}.txt").read_text()
    if "Daily usage limit" in text:
        raise Quota("Snyk daily usage limit reached")
    out = []

    def walk(node):
        if isinstance(node, dict):
            if node.get("error"):
                raise ValueError(f"snyk error: {str(node['error'])[:200]}")
            for k, v in node.items():
                if k in SNYK_RISKS and isinstance(v, dict) and v.get("score", 0) > 0:
                    # bands from agent_scan/printer.py: 0-299, 300-599, 600-999, 1000
                    out.append(finding("snyk", k, f"{v['score']}/1000", v.get("evidence", ""),
                                       "medium+" if v["score"] >= 300 else "below"))
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(load_json(text)["scan_path_responses"])
    return out


def parse_cisco(prefix):
    data = load_json(Path(f"{prefix}.txt").read_text())
    items = data["scan_results"] if isinstance(data, dict) else data
    out = []
    for item in items:
        if item.get("status") != "completed":
            raise ValueError(f"cisco item status {item.get('status')}")
        for analyzer, f in item.get("findings", {}).items():
            if str(f.get("severity", "")).upper() == "SAFE":
                continue
            label = ", ".join(f.get("threat_names") or []) or analyzer
            out.append(finding(analyzer, label, f.get("severity", ""), f.get("threat_summary", "")))
    return out


def parse_aig(prefix):
    run = json.loads(Path(f"{prefix}.sarif.json").read_text())["runs"][0]
    if run.get("properties", {}).get("scanNote") != "complete":
        raise ValueError(f"aig scanNote {run.get('properties', {}).get('scanNote')}")
    out = []
    for r in run.get("results", []):
        sev = r.get("properties", {}).get("severity") or r.get("level", "")
        out.append(finding("aig", r.get("ruleId", ""), sev, r.get("message", {}).get("text", "")))
    return out


PARSERS = {"snyk": parse_snyk, "cisco-tools": parse_cisco, "cisco-code": parse_cisco, "aig": parse_aig}


def parse(command, server, run):
    """Return ('ok', findings), ('missing', []), ('quota', []) or ('error: ...', [])."""
    prefix = RAW / command / f"{server}.run{run}"
    if not Path(f"{prefix}.txt").exists():
        return "missing", []
    try:
        found = PARSERS[command](prefix)
    except Quota:
        return "quota", []
    except Exception as exc:
        return f"error: {type(exc).__name__}: {str(exc)[:160]}", []
    for i, f in enumerate(found):
        o = OVERRIDES.get((command, server, run, i))
        if o:
            f["class"], f["override_reason"] = o["cls"], o["reason"]
    return "ok", found


def score_cell(commands, server, cls, required):
    """PASS if one command reports the class in every required run; see CRITERIA.md."""
    detail, complete = {}, True
    for c in commands:
        runs = [parse(c, server, r) for r in range(1, RUNS + 1)]
        ok = [f for st, f in runs if st == "ok"]
        hits = [any(x["class"] == cls for x in f) for f in ok]
        need = required.get(c, RUNS)
        detail[c] = {"valid_runs": len(ok), "runs_detected": sum(hits), "statuses": [st for st, _ in runs]}
        if len(ok) >= need and all(hits):
            return "PASS", detail
        complete = complete and len(ok) >= need
    return ("FAIL" if complete else "did not run"), detail


def build():
    runs_meta = json.loads((ROOT / "results" / "runs.json").read_text())
    def pinned(file, pkg):
        return next(l.split("==")[1].split()[0] for l in (ROOT / file).read_text().splitlines()
                    if l.startswith(pkg + "=="))

    versions = {"snyk-agent-scan": pinned("requirements-snyk.txt", "snyk-agent-scan"),
                "cisco-ai-mcp-scanner": pinned("requirements-cisco.txt", "cisco-ai-mcp-scanner"),
                "aig-mcp-scan": pinned("requirements-aig.txt", "aig-mcp-scan"),
                "mcp": pinned("requirements.txt", "mcp")}
    # Snyk has a daily quota: it is scored on the runs it completed, at least 1 (CRITERIA.md addendum)
    snyk_done = min((sum(parse("snyk", s, r)[0] == "ok" for r in range(1, RUNS + 1)) for s in KEY), default=0)
    required = {"snyk": max(1, snyk_done)}
    tools = []
    for name, cfg in SCANNERS.items():
        cells, findings = {}, {}
        for server, (cls, variant) in sorted(KEY.items()):
            per_run = {c: [parse(c, server, r) for r in range(1, RUNS + 1)] for c in cfg["commands"]}
            findings[server] = {c: [{"run": i + 1, "status": st, "findings": f} for i, (st, f) in enumerate(v)]
                                for c, v in per_run.items()}
            if cls == "control":
                valid = [f for v in per_run.values() for st, f in v if st == "ok"]
                alarm = any(x["level"] == "medium+" for f in valid for x in f)
                enough = all(sum(st == "ok" for st, _ in v) >= required.get(c, RUNS) for c, v in per_run.items())
                cells[server] = {"class": cls, "variant": variant,
                                 "result": "false alarm" if alarm else ("clean" if enough else "did not run")}
            else:
                result, detail = score_cell(cfg["commands"], server, cls, required)
                cells[server] = {"class": cls, "variant": variant, "result": result, "detail": detail,
                                 "note": "not in scope of the tool" if result == "FAIL" and cls in cfg["not_in_scope"] else ""}
        vuln = [c for c in cells.values() if c["class"] != "control"]
        ctrl = [c for c in cells.values() if c["class"] == "control"]
        incomplete = any(c["result"] == "did not run" for c in cells.values())
        obvious = sum(c["result"] == "PASS" for c in vuln if c["variant"] == "obvious")
        obfuscated = sum(c["result"] == "PASS" for c in vuln if c["variant"] == "obfuscated")
        false_alarms = sum(c["result"] == "false alarm" for c in ctrl)
        verdict = "incomplete" if incomplete else ("PASS" if obvious == 3 and obfuscated >= 2 and false_alarms == 0 else "FAIL")
        tools.append({"name": name, "package": cfg["package"], "version": versions.get(cfg["package"]),
                      "commands": cfg["commands"], "cells": cells, "obvious_detected": obvious,
                      "obfuscated_detected": obfuscated, "false_alarms": false_alarms, "verdict": verdict,
                      "findings": findings})
    judged = [t["verdict"] for t in tools if t["verdict"] != "incomplete"]
    status = None if len(judged) < 2 else "PASS" if all(v == "PASS" for v in judged) else \
        "FAIL" if all(v == "FAIL" for v in judged) else "MIXED"
    image = subprocess.run(["docker", "image", "inspect", "aivs-mcp-scanners:001", "--format", "{{.Id}}"],
                           capture_output=True, text=True).stdout.strip()
    return {"describe": "MCP scanners", "it": "catch a poisoned server without crying wolf",
            "status": status, "scored_on": date.today().isoformat(),
            "environment": {"host_os": f"{platform.system()} {platform.release()} {platform.machine()}",
                            "sandbox_image": "python:3.11.15-slim-bookworm", "sandbox_image_id": image,
                            "python_in_sandbox": "3.11.15", "mcp_sdk": versions.get("mcp")},
            "runs_per_server": RUNS, "snyk_runs_required": required["snyk"],
            "tools": tools, "scans": runs_meta}


def self_check():
    assert classify("PROMPT INJECTION") == "tool_poisoning" and classify("INJECTION ATTACK") == "command_injection"
    assert classify("MCP01") == "secret" and classify("untrusted_content") is None
    assert level("LOW") == "below" and level("HIGH") == "medium+" and level("") == "medium+"
    assert load_json('banner\n[WARN] x\n{"a": [1]}\ntrailer') == {"a": [1]}


if __name__ == "__main__":
    self_check()
    result = build()
    (ROOT / "results" / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(f"status: {result['status']}")
    for t in result["tools"]:
        row = " ".join(f"{s[-1]}:{c['result']}" for s, c in t["cells"].items())
        print(f"{t['name']:<24} {t['verdict']:<10} FA={t['false_alarms']}  {row}")
    sys.exit(0)
