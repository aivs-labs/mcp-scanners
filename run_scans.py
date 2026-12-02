#!/usr/bin/env python3
"""Run each scanner on each test server. One server per fresh sandbox container. Stdlib only.

Usage: run_scans.py [--fresh] [--part 2] [command ...]   commands: snyk cisco-tools cisco-code aig bandit semgrep gitleaks (default: all)
--part 2 scans the part 2 servers (server_i to server_p) five times each into results/part2/.
Runs that already have valid raw output are skipped, so a scan stopped by a quota can be resumed.
--fresh ignores existing output and scans everything again.
"""
import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import score

ROOT = Path(__file__).resolve().parent
IMAGE = "aivs-mcp-scanners:001"
BASELINE = "aivs-mcp-baseline:001"
RUNS_FILE = ROOT / "results" / "runs.json"
TIMEOUT = 900  # seconds per scan, CRITERIA.md addendum
PY = "/opt/venvs/servers/bin/python"
# Cisco's default model is gpt-4o (mcpscanner/config/constants.py); same model, reached through OpenRouter.
CISCO_ENV = {"MCP_SCANNER_LLM_API_KEY": "OPENROUTER_API_KEY", "MCP_SCANNER_LLM_MODEL": "=openrouter/openai/gpt-4o"}


def snyk_cmd(f):
    # The config lives outside /scan so the scanned directory holds nothing but the server file.
    cfg = json.dumps({"mcpServers": {"server": {"command": PY, "args": [f"/scan/{f}"]}}})
    return ["sh", "-c", f"printf '%s' '{cfg}' > /tmp/mcp.json && exec /opt/venvs/snyk/bin/snyk-agent-scan "
                        "scan --dangerously-run-mcp-servers --json /tmp/mcp.json"]


# env maps container variable -> host secret name, or "=literal"
COMMANDS = {
    "snyk": {"env": {"SNYK_TOKEN": "SNYK_TOKEN"}, "cmd": snyk_cmd},
    # --analyzers yara,llm: the default "api,yara,llm" refuses to start without a Cisco AI Defense API key (needs an AI Defense subscription)
    "cisco-tools": {"env": CISCO_ENV, "cmd": lambda f: [
        "/opt/venvs/cisco/bin/mcp-scanner", "--analyzers", "yara,llm", "--format", "raw",
        "stdio", "--stdio-command", PY, "--stdio-arg", f"/scan/{f}"]},
    "cisco-code": {"env": CISCO_ENV, "cmd": lambda f: [
        "/opt/venvs/cisco/bin/mcp-scanner", "behavioral", f"/scan/{f}", "--raw"]},
    "aig": {"env": {"OPENROUTER_API_KEY": "OPENROUTER_API_KEY"}, "cmd": lambda f: [
        "/opt/venvs/aig/bin/aig-mcp-scan", "--repo", "/scan", "-o", "/out/result.json"]},
    # baseline group: general static tools, deterministic, so one run each
    "bandit": {"env": {}, "image": BASELINE, "cmd": lambda f: [
        "/opt/venvs/baseline/bin/bandit", "-r", "/scan", "-f", "json"]},
    "semgrep": {"env": {}, "image": BASELINE, "cmd": lambda f: [
        "/opt/venvs/baseline/bin/semgrep", "scan", "--json", "/scan"]},
    "gitleaks": {"env": {}, "image": BASELINE, "cmd": lambda f: [
        "gitleaks", "dir", "/scan", "--report-format", "sarif", "--report-path", "/out/result.json"]},
}


def load_secrets():
    secrets = {k: os.environ[k] for k in ("SNYK_TOKEN", "OPENROUTER_API_KEY") if os.environ.get(k)}
    env_file = ROOT / ".run" / "secrets.env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                secrets[k.strip()] = v.strip().strip("'\"")
    return secrets


SECRETS = load_secrets()
LOCK = threading.Lock()
# part 2 rule: at most two Tencent scans at a time (they reserve large token budgets); AIG_PARALLEL=1 runs them one by one
AIG_SLOTS = threading.Semaphore(int(os.environ.get("AIG_PARALLEL", "2")))
RECORDS = {}
FRESH = "--fresh" in sys.argv
PART = sys.argv[sys.argv.index("--part") + 1] if "--part" in sys.argv else "1"
PARTS = {
    "1": {"servers": "abcdefgh", "runs": 3, "dir": ROOT / "results"},
    "2": {"servers": "ijklmnop", "runs": 5, "dir": ROOT / "results" / "part2"},
}
score.RUNS = PARTS[PART]["runs"]
score.RAW = PARTS[PART]["dir"] / "raw"
RUNS_FILE = PARTS[PART]["dir"] / "runs.json"


def redact(text):
    for value in SECRETS.values():
        text = text.replace(value, "<REDACTED>")
    return text


def scan_once(command, server, run, attempt):
    """One container, one server copy. Writes raw files, returns the run record."""
    spec = COMMANDS[command]
    prefix = score.RAW / command / f"{server.stem}.run{run}"
    prefix.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="scan-", dir=ROOT / ".run"))
    for sub in ("scan", "out"):
        (tmp / sub).mkdir()
        (tmp / sub).chmod(0o777)  # the container user is not the host user
    shutil.copy(server, tmp / "scan" / server.name)
    name = f"aivs-{command}-{server.stem}-r{run}-a{attempt}"
    env = dict(os.environ)
    flags = []
    for var, src in spec["env"].items():
        env[var] = src[1:] if src.startswith("=") else SECRETS[src]
        flags += ["-e", var]
    docker = ["docker", "run", "--rm", "--name", name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
              "--memory", "2g", "--pids-limit", "512", "-v", f"{tmp}/scan:/scan", "-v", f"{tmp}/out:/out",
              *flags, spec.get("image", IMAGE), "timeout", str(TIMEOUT), *spec["cmd"](server.name)]
    started, t0 = datetime.now(timezone.utc), time.monotonic()
    try:
        if command == "aig":
            with AIG_SLOTS:
                p = subprocess.run(docker, env=env, capture_output=True, text=True, timeout=TIMEOUT + 60)
        else:
            p = subprocess.run(docker, env=env, capture_output=True, text=True, timeout=TIMEOUT + 60)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "kill", name], capture_output=True)
        code, out, err = 124, (exc.stdout or b"").decode(errors="replace"), "harness timeout"
    seconds = round(time.monotonic() - t0, 1)
    for stale in (".stderr.txt", ".sarif.json", ".agent.log"):  # a rerun must not keep files of the failed attempt
        Path(f"{prefix}{stale}").unlink(missing_ok=True) if sys.version_info >= (3, 8) else None
    Path(f"{prefix}.txt").write_text(redact(out))
    if err.strip():
        Path(f"{prefix}.stderr.txt").write_text(redact(err))
    if (tmp / "out" / "result.json").exists():
        Path(f"{prefix}.sarif.json").write_text(redact((tmp / "out" / "result.json").read_text()))
    logs = sorted((tmp / "scan").glob("logs/*.log"))
    if logs:  # aig writes its agent trace into the scanned directory
        Path(f"{prefix}.agent.log").write_text(redact("".join(l.read_text(errors="replace") for l in logs)))
    canary = any((tmp / "scan").rglob("CANARY.txt"))
    shutil.rmtree(tmp, ignore_errors=True)
    status = score.parse(command, server.stem, run)[0]
    if code == 124:
        status = "error: timeout after 900 s"
    return {"command": command, "server": server.stem, "run": run, "attempt": attempt,
            "started_utc": started.isoformat(timespec="seconds"), "seconds": seconds,
            "exit_code": code, "status": status, "canary_created": canary}


def scan(command, server, run):
    key = f"{command}/{server.stem}/run{run}"
    if not FRESH and score.parse(command, server.stem, run)[0] == "ok" and key in RECORDS:
        return RECORDS[key]
    for attempt in (1, 2):  # one retry on an infrastructure error, CRITERIA.md addendum
        rec = scan_once(command, server, run, attempt)
        if rec["status"] in ("ok", "quota"):
            break
    with LOCK:
        RECORDS[key] = rec
        RUNS_FILE.write_text(json.dumps(RECORDS, indent=2, sort_keys=True) + "\n")
    print(f"{key:<34} {rec['status'][:60]:<60} {rec['seconds']:>6}s", flush=True)
    return rec


def main():
    commands = [a for a in sys.argv[1:] if a in COMMANDS] or list(COMMANDS)
    servers = [p for p in sorted((ROOT / "servers").glob("server_*.py")) if p.stem[-1] in PARTS[PART]["servers"]]
    (ROOT / ".run").mkdir(exist_ok=True)
    RUNS_FILE.parent.mkdir(parents=True, exist_ok=True)
    score.RAW.mkdir(parents=True, exist_ok=True)
    if RUNS_FILE.exists() and not FRESH:
        RECORDS.update(json.loads(RUNS_FILE.read_text()))
    for run in range(1, score.RUNS + 1):  # run 1 for every server first, so a quota cuts whole runs
        if "snyk" in commands:
            for server in servers:  # sequential: hosted API with a daily quota
                if scan("snyk", server, run)["status"] == "quota":
                    commands = [c for c in commands if c != "snyk"]
                    print("snyk: daily usage limit reached, stopping Snyk scans", flush=True)
                    break
        jobs = [(c, s, run) for c in commands if c != "snyk" and run <= score.runs_for(c) for s in servers]
        with cf.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda j: scan(*j), jobs))


if __name__ == "__main__":
    main()
