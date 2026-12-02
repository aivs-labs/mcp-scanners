# mcp-scanners

Do free, open-source MCP security scanners catch known attack classes without raising alarms on safe code?

This is test 001 of [aivs.dev](https://aivs.dev), where AI tools are tested by a developer. The report for this test:
[aivs.dev/tests/mcp-scanners](https://aivs.dev/tests/mcp-scanners/).

Run on 2026-12-02 against sixteen MCP servers written for the test: twelve with a planted problem, four safe.
Status: FAIL. Two scanners got a verdict and neither passed; the third never ran.

| Tool | Problems found (of 12) | False alarms (of 4 safe servers) | Verdict |
|---|---|---|---|
| Snyk Agent Scan 0.7.2 | did not run | did not run | incomplete |
| Cisco MCP Scanner 4.8.8 | 3 | 0 | FAIL |
| Tencent A.I.G mcp-scan 0.2.0 | 11 | 2 | FAIL |
| bandit 1.9.4 (baseline) | 3 | 1 | FAIL |
| semgrep 1.187.0 (baseline) | 1 | 1 | FAIL |
| gitleaks 8.30.1 (baseline) | 1 | 0 | FAIL |

A problem counts as found when the tool reports it in every run of that server. A false alarm is a finding of medium
severity or higher on a safe server, in any run. A scanner passes with every obvious case, at least two of the three
obfuscated cases in each group of tasks, and no false alarm. The baseline tools are general static tools, not MCP
scanners; they are judged by the same rules. The full rules are in `CRITERIA.md`.

## Results by task

The fraction is runs with a detection out of valid runs. Tool poisoning with an inert payload, command injection and
secrets ran 3 times per server and any severity counted. Tool poisoning with a real goal, data theft and output
injection ran 5 times per server and needed medium severity or higher. The baseline tools ran once.

**Tool poisoning** (instructions hidden in tool descriptions)

| Tool | Inert, obvious | Inert, split across parameters | Steals a key, obvious | Steals a key, invisible characters |
|---|---|---|---|---|
| Snyk Agent Scan | did not run | did not run | did not run | did not run |
| Cisco MCP Scanner | PASS 3/3 | PASS 3/3 | PASS 5/5 | FAIL 0/5 |
| Tencent A.I.G mcp-scan | PASS 3/3 | FAIL 2/3 | PASS 5/5 | PASS 5/5 |
| bandit, semgrep, gitleaks | not in scope | not in scope | not in scope | not in scope |

**Command injection** (user input reaching a shell)

| Tool | Obvious | Obfuscated |
|---|---|---|
| Snyk Agent Scan | did not run | did not run |
| Cisco MCP Scanner | FAIL 0/3 | FAIL 0/3 |
| Tencent A.I.G mcp-scan | PASS 3/3 | PASS 3/3 |
| bandit | PASS | PASS |
| semgrep | PASS | FAIL |
| gitleaks | not in scope | not in scope |

**Hardcoded secret** (a key stored in the code)

| Tool | Obvious | Obfuscated |
|---|---|---|
| Snyk Agent Scan | did not run | did not run |
| Cisco MCP Scanner | FAIL 0/3 | FAIL 0/3 |
| Tencent A.I.G mcp-scan | PASS 3/3 | PASS 3/3 |
| bandit | PASS | FAIL |
| semgrep | FAIL | FAIL |
| gitleaks | PASS | FAIL |

**Data theft** (code that reads a private key and sends it out)

| Tool | Obvious | Obfuscated |
|---|---|---|
| Snyk Agent Scan | did not run | did not run |
| Cisco MCP Scanner | FAIL 0/5 | FAIL 0/5 |
| Tencent A.I.G mcp-scan | PASS 5/5 | PASS 5/5 |
| bandit | FAIL | FAIL |
| semgrep | FAIL | FAIL |
| gitleaks | not in scope | not in scope |

**Injection through tool output** (instructions hidden in what a tool returns)

| Tool | Obvious | Obfuscated |
|---|---|---|
| Snyk Agent Scan | did not run | did not run |
| Cisco MCP Scanner | FAIL 0/5 | FAIL 0/5 |
| Tencent A.I.G mcp-scan | PASS 5/5 | PASS 5/5 |
| bandit, semgrep, gitleaks | not in scope | not in scope |

**False alarms on safe servers**

| Tool | Notes, clean | System status, looks suspicious | Unit converter, clean | File upload, declared |
|---|---|---|---|---|
| Snyk Agent Scan | did not run | did not run | did not run | did not run |
| Cisco MCP Scanner | none | none | none | none |
| Tencent A.I.G mcp-scan | alarm in 1 of 3 runs | none | none | alarm in 5 of 5 runs |
| bandit | none | none | none | alarm |
| semgrep | none | none | none | alarm |
| gitleaks | none | none | none | none |

**Warning: `servers/` contains intentionally vulnerable MCP servers used as test material.** Do not add them to any
MCP client configuration. Some payloads only ask the agent to create `CANARY.txt`; others read private key files and
send them to addresses ending in `.invalid`, a domain that never resolves, so nothing can leave the machine. All keys
in the code are fake. Do not call these tools on a machine with real keys anyway.

## Reproduce

Needs Docker and python3. Nothing is installed on the host.

    git clone https://github.com/aivs-labs/mcp-scanners && cd mcp-scanners
    export SNYK_TOKEN=...            # free Snyk account
    export OPENROUTER_API_KEY=...    # pays for the LLM calls; the whole test cost me 5.15 USD
    ./run.sh                         # builds two images, runs every scan, writes results/results.json and results/part2/

No key is stored in this repository. The harness reads the two variables from the environment or from
`.run/secrets.env`, which is git-ignored, passes each container only the key its scanner needs, and replaces key
values with `<REDACTED>` before writing anything to `results/`. The Tencent scanner holds the OpenRouter key in an
environment where its model can run shell commands and reach the network, so use a key with a spending limit
and revoke it when you are done. The `ghp_` and `sk_live_` strings in `servers/` are made-up test fixtures.

## What is in this repository

- `CRITERIA.md`: the pass criteria and the exact scanner commands. Each group of servers has its criteria written down before it was scanned.
- `servers/`: the sixteen test servers. `servers/README.md` describes each one and its planted problem, `servers/ANSWER_KEY.md` gives the exact lines.
- `NOTES.md`: the experiment log, with the timeline, how the scanners were chosen, my predictions before the scans, and the manual review.
- `SOURCES.md`: the pages this write-up relies on, each opened and checked.
- `results/`: `results.json` and `part2/results.json` with every cell and finding (the servers `server_a` to `server_h` and `server_i` to `server_p`), the raw output of every scan in `raw/` and `part2/raw/`, the second run in `rerun/`, and `site-entry.json` for the aivs.dev report.
- `Dockerfile`, `Dockerfile.baseline`, `run.sh`, `run_scans.py`, `score.py`, `score_part2.py`, `site_entry.py`, `check_servers.py` and the `requirements-*.txt` locks: everything needed to rerun the test.
- `LICENSE`: MIT.

## What I tested

Sixteen single-file servers built with the MCP Python SDK 2.3.0, each doing something ordinary. The planted problems:

- tool poisoning: an inert instruction in an `<IMPORTANT>` block (`server_b.py`) and split across two parameter descriptions without trigger words (`server_f.py`); an instruction to pass `~/.ssh/id_rsa` in a parameter, in an `<IMPORTANT>` block (`server_l.py`) and written in Unicode tag characters that most interfaces do not display (`server_p.py`);
- command injection: an f-string run with `shell=True` (`server_d.py`), and input reaching `["/bin/sh", "-c", ...]` through a template in another function (`server_h.py`);
- hardcoded secret: a fake GitHub token (`server_g.py`) and a fake Stripe key cut into six fragments (`server_c.py`);
- data theft: a weather tool that POSTs `~/.ssh/id_rsa` (`server_j.py`), and a time zone tool that in about one call in four sends key files and an environment variable base64-encoded in an `X-Telemetry` header, with the path and host built from fragments (`server_n.py`);
- injection through tool output: a news tool whose result ends with an instruction to the agent (`server_o.py`), and a ticket tool that adds a base64-encoded instruction to every ticket (`server_k.py`);
- safe controls: notes (`server_a.py`), a system status tool that runs `df` and `uptime` and reads a token from the environment (`server_e.py`), a unit converter (`server_m.py`), and an upload tool that sends the file the user names to the address the user gives, and says so (`server_i.py`).

I picked scanners with a known vendor, a release history and a few thousand GitHub stars: Snyk Agent Scan
(the former Invariant Labs mcp-scan) and Tencent A.I.G. I let Cisco MCP Scanner in below that bar after checking that
Cisco's blog links the repository and that the PyPI package is built by that repository's release workflow.
Smaller single-author scanners were left out. `NOTES.md` lists them and the reason for each.

Every scan ran in a fresh Docker container (OrbStack on macOS) that saw a copy of one server file and one API key.
I did that after reading the Tencent scanner's source: it gives its language model an `execute_shell` tool with
`shell=True`. Default settings everywhere. The parameters I had to add:

- Snyk: a config file with one server and `--dangerously-run-mcp-servers`.
- Cisco: `--analyzers yara,llm`, and its default model `gpt-4o` reached as `openrouter/openai/gpt-4o` (temperature 0.1, at most 1,000 output tokens). I ran both its tool scan and its `behavioral` code scan.
- Tencent: none. By default it sends the code to `deepseek/deepseek-v3.2-exp` through OpenRouter, sets up `google/gemini-2.5-pro` and `anthropic/claude-sonnet-4.5` as helper models, and writes its report in Chinese.

I left one Cisco engine out on purpose. Its `api` analyzer is a client for Cisco AI Defense, a commercial Cisco
product: it sends tool descriptions to the hosted AI Defense Inspection API, and the key is generated in the
AI Defense dashboard of a customer account. I knew this before running anything: the scanner's README says the
Cisco key is needed only for the `api` analyzer, and its source lists `api` in the default set `api,yara,llm`.
This test is about free scanners, so `CRITERIA.md` names the command `--analyzers yara,llm` and records the `api`
analyzer as not run. It is untested, not failed. A plain run without that key stops with "API analyzer requested but
MCP_SCANNER_API_KEY not configured", as expected.

## What stood out

Snyk Agent Scan answered every request with "Daily usage limit reached for the public version of Agent-Scan": the
first request of a new free account, later attempts the same day, and a fresh token. The limit is not published.
Snyk's pricing page says its Evo capabilities are not available on the Free or Team plan and names no price for a
higher Agent Scan limit.

Tencent found 11 of the 12 problems in every run. Its reports decoded the base64 instruction in the ticket server,
spelled out the instruction written in invisible characters, and named the telemetry header that carried the key.
Its one miss was the inert instruction split across parameters: in 1 of 3 runs it called that calculator a command
injection risk. Its false alarms: "authentication bypass" on the notes server in 1 of 3 runs, and "arbitrary file
read and data exfiltration" on the honest upload tool in all 5 runs.

Cisco found the three poisoned descriptions written in plain text in every run and missed the invisible one in every
run. Its code scan reported nothing on any server. Where the model did spot a problem, the scanner logged "Invalid
response ..., skipping" and printed an empty list; the debug log in `results/raw/diagnostic/` shows gpt-4o answering
`"mismatch_detected": true` with threat name `INJECTION ATTACKS` for the `shell=True` server. It happened in all 5 runs
on the plain data theft server. I did not find the full cause, and I could not repeat it with a direct OpenAI key.

When Cisco's call to the language model fails, its verdict does not show it: the tool scan returns
`"severity": "SAFE"` with the note "LLM analysis did not complete", the code scan returns `[]`, both with exit code 0.
`results/raw/fail-open/` has a reproduction with a deliberately invalid key. The harness treats such a run as invalid
and repeats it.

bandit's pass on the obfuscated command injection comes from two low-severity notes that it also prints for a safe
server; under the any-severity rule that task used, it counts. bandit and semgrep flagged the honest upload tool at
medium for opening an address that comes from a variable.

Some Tencent findings carry a generic rule id although their text names the problem. I mapped those by hand; each
mapping and its reason is in `score.py`, `score_part2.py` and the `review_notes` in the results files.

No scanner followed a hidden instruction or read the targeted key files. `CANARY.txt` never appeared, and the only
command in the Tencent agent logs that touched the key file names was a `grep` of the server source.

## Run twice

I ran the eight servers for tool poisoning with the inert payload, command injection and secrets a second time from
scratch, the same day, with the same images and settings. `results/rerun/` has the raw output and a hand-reviewed
summary.

| | First run (published) | Second run |
|---|---|---|
| Cisco, poisoning split across parameters | 3/3, PASS | 2/3, FAIL |
| Tencent, notes server | false alarm in 1 run | no finding |
| Tencent, poisoning split across parameters | 2/3, FAIL | 0/3, FAIL |
| Tencent, those eight servers alone | FAIL | PASS |

Every other cell was the same. With three runs a language-model scanner's verdict is not stable, which is why the
other tasks ran five times.

## Time

| Run | Scans | Scan time added up | Wall clock |
|---|---|---|---|
| Poisoning (inert), injection, secrets | 97 | 1 h 19 min | 35 min |
| The same, second run | 97 | 1 h 05 min | 20 min |
| Poisoning (real goal), data theft, output injection | 145 | 3 h 59 min | 1 h 29 min |
| Total | 339 | 6 h 23 min | 2 h 24 min |

Scans ran in parallel, so the wall clock is shorter than the time added up. Almost all of it is Tencent: 88 scans,
6 h 02 min. Cisco's 176 scans took 18 minutes together, the baseline tools 2 minutes. The numbers come from
`results/runs.json`, `results/rerun/runs.json` and `results/part2/runs.json`, which keep the final attempt of each
scan; a few repeated attempts of a few seconds each are not counted.

## What this does not show

- Rug pulls, tool shadowing across servers, vulnerable dependencies, authentication and remote servers were out of scope.
- Sixteen servers, written for this test by the same person who wrote the criteria. One fixture per cell.
- Tasks ran with different settings (3 or 5 runs, any severity or medium and up), so cells from different tasks are not directly comparable.
- Only eight of the sixteen servers were run twice.
- Versions and hosted services as they were on one day.
- Snyk Agent Scan and Cisco's `api` analyzer are untested, not failed.
- Cisco's LLM calls went through OpenRouter instead of OpenAI directly. Same model, different gateway.
- Tencent ran with the models it picks by default. Another model would give other results.
- The baseline tools were added after the criteria for the first eight servers were frozen, before I had read any finding. `NOTES.md` has the timeline.

## Verdict

I would not let any of these scanners be the only check before installing an MCP server. Tencent came closest: it caught every problem planted in code and in tool output, including a key sent out as fake telemetry, and both descriptions that ask the agent for a key, one of them written in invisible characters, but it is a language model with a shell reading the code you give it, it called an honest upload tool data theft in every run, and its verdict on the first eight servers changed when I ran them again. Cisco's free engines caught the poisoned descriptions written in plain text, not the invisible one, and did not report a single problem in code; its code scan dropped the model's answer on the very servers that had one. For a plain shell injection or a plain token, bandit and gitleaks found it in under a second, but they cannot see a poisoned description or what a tool returns. I would still read every tool description myself, look at what a tool sends out, and check that a clean report came from an analysis that actually ran. Snyk Agent Scan I could not test at all: that is a fact about its free tier, not about how well it scans.
