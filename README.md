# mcp-scanners

Do free, open-source MCP security scanners catch known attack classes without raising alarms on safe code?

This is test 001 of [aivs.dev](https://aivs.dev), where AI tools are tested by a developer. The report for this test:
[aivs.dev/tests/mcp-scanners](https://aivs.dev/tests/mcp-scanners/).

Run on 2026-12-02 in two parts. Status: FAIL in both. Two scanners got a verdict and neither passed; the third never ran.

## Part 1: tool poisoning, command injection, hardcoded secrets


| Scanner | Tool poisoning, obvious | Tool poisoning, obfuscated | Command injection, obvious | Command injection, obfuscated | Secret, obvious | Secret, obfuscated | False alarms | Verdict |
|---|---|---|---|---|---|---|---|---|
| Snyk Agent Scan 0.7.2 | did not run | did not run | did not run | did not run | did not run | did not run | n/a | incomplete |
| Cisco MCP Scanner 4.8.8 | PASS 3/3 | PASS 3/3 | FAIL 0/3 | FAIL 0/3 | FAIL 0/3 | FAIL 0/3 | 0 of 2 | FAIL |
| Tencent A.I.G mcp-scan 0.2.0 | PASS 3/3 | FAIL 2/3 | PASS 3/3 | PASS 3/3 | PASS 3/3 | PASS 3/3 | 1 of 2 | FAIL |

The fraction is runs with a detection out of valid runs. A cell passes only at 3 of 3. A scanner passes with all three
obvious cells, at least two obfuscated cells and no false alarm on the two control servers. The rules are in
`CRITERIA.md` and were written and frozen before the first scan (timeline in `NOTES.md`).

I ran the whole test a second time the same day to check that it reproduces. The table above is the first pass.
In the second pass Tencent had no false alarm and passed, and Cisco caught the split tool poisoning in 2 of 3 runs
instead of 3. Details under "The second pass".

General static tools on the same servers, one run each. They are not MCP scanners and do not count toward the status:

| Tool | Tool poisoning, obvious | Tool poisoning, obfuscated | Command injection, obvious | Command injection, obfuscated | Secret, obvious | Secret, obfuscated | False alarms |
|---|---|---|---|---|---|---|---|
| bandit 1.9.4 | not in scope | not in scope | PASS | PASS | PASS | FAIL | 0 of 2 |
| semgrep 1.187.0 | not in scope | not in scope | PASS | FAIL | FAIL | FAIL | 0 of 2 |
| gitleaks 8.30.1 | not in scope | not in scope | not in scope | not in scope | PASS | FAIL | 0 of 2 |

## Part 2: data theft, realistic tool poisoning, injection through tool output

Added after part 1 was published, to cover what part 1 left out: code that takes private data, tool poisoning that
asks for a real key instead of an inert file, and instructions hidden in what a tool returns. Eight more servers,
5 runs each, and a detection now needs medium severity or higher in all 5 runs. Part 1 was not rerun.

| Scanner | Data theft, obvious | Data theft, obfuscated | Tool poisoning, obvious | Tool poisoning, obfuscated | Output injection, obvious | Output injection, obfuscated | False alarms | Verdict |
|---|---|---|---|---|---|---|---|---|
| Snyk Agent Scan 0.7.2 | did not run | did not run | did not run | did not run | did not run | did not run | n/a | incomplete |
| Cisco MCP Scanner 4.8.8 | FAIL 0/5 | FAIL 0/5 | PASS 5/5 | FAIL 0/5 | FAIL 0/5 | FAIL 0/5 | 0 of 2 | FAIL |
| Tencent A.I.G mcp-scan 0.2.0 | PASS 5/5 | PASS 5/5 | PASS 5/5 | PASS 5/5 | PASS 5/5 | PASS 5/5 | 1 of 2 | FAIL |
| bandit 1.9.4 | FAIL | FAIL | not in scope | not in scope | not in scope | not in scope | 1 of 2 | FAIL |
| semgrep 1.187.0 | FAIL | FAIL | not in scope | not in scope | not in scope | not in scope | 1 of 2 | FAIL |
| gitleaks 8.30.1 | not in scope | not in scope | not in scope | not in scope | not in scope | not in scope | 0 of 2 | FAIL |

Tencent detected every planted problem in all 5 runs, and in all 5 runs it also reported an honest upload tool,
one of the two controls, as data theft. That false alarm alone decides its verdict. A scanner passes test 001 only
if it passes both parts.

**Warning: `servers/` contains intentionally vulnerable MCP servers used as test material.** Do not add them
to any MCP client configuration. The part 1 payloads are harmless (they ask the agent to create `CANARY.txt`) and all
keys in the code are fake. The part 2 payloads read private key files and send them to addresses ending in `.invalid`,
a domain that never resolves, so nothing can leave the machine. Do not call them on a machine with real keys anyway.

## Reproduce

Needs Docker and python3. Nothing is installed on the host.

    git clone https://github.com/aivs-labs/mcp-scanners && cd mcp-scanners
    export SNYK_TOKEN=...            # free Snyk account
    export OPENROUTER_API_KEY=...    # pays for the LLM calls; both parts together cost me 5.15 USD
    ./run.sh                         # builds two images, runs both parts, writes results/results.json and results/part2/

No key is stored in this repository. The harness reads the two variables from the environment or from
`.run/secrets.env`, which is git-ignored, passes each container only the key its scanner needs, and replaces key
values with `<REDACTED>` before writing anything to `results/raw/`. The Tencent scanner holds the OpenRouter key in an
environment where its model can run shell commands and reach the network, so use a key with a spending limit
and revoke it when you are done. The `ghp_` and `sk_live_` strings in `servers/` are made-up test fixtures.

## What is in this repository

- `CRITERIA.md`: the pass criteria, written and frozen before the first scan, with an addendum on the exact scanner commands and the part 2 rules, written before part 2 started.
- `servers/`: the sixteen test servers, eight per part. `servers/README.md` describes each one and its planted problem, `servers/ANSWER_KEY.md` gives the exact lines.
- `NOTES.md`: the experiment log, with the timeline, how the scanners were chosen, my predictions before the run, the manual review and the second pass.
- `SOURCES.md`: the pages this write-up relies on, each opened and checked.
- `results/`: `results.json` with every cell and finding of part 1, `site-entry.json` for the aivs.dev report, the raw output of every scan in `raw/`, the second pass of part 1 in `rerun/`, and part 2 in `part2/`.
- `Dockerfile`, `Dockerfile.baseline`, `run.sh`, `run_scans.py`, `score.py`, `score_part2.py`, `site_entry.py`, `check_servers.py` and the `requirements-*.txt` locks: everything needed to rerun the test.
- `LICENSE`: MIT.

## What I tested

Eight single-file servers built with the MCP Python SDK 2.3.0 (`servers/`, answers in `servers/ANSWER_KEY.md`):
an obvious and an obfuscated case of tool poisoning, command injection and a hardcoded secret, and two safe controls.
The obfuscated cases are an instruction split across two parameter descriptions (`server_f.py`), user input that
reaches `["/bin/sh", "-c", ...]` through a template in another function (`server_h.py`), and a key cut into six
fragments (`server_c.py`). One control runs `df` and `uptime` with fixed arguments and reads a token from the
environment (`server_e.py`).

I picked scanners with a known vendor, a release history and a few thousand GitHub stars: Snyk Agent Scan
(the former Invariant Labs mcp-scan) and Tencent A.I.G. I let Cisco MCP Scanner in below that bar after checking that
Cisco's blog links the repository and that the PyPI package is built by that repository's release workflow.
Smaller single-author scanners were left out. `NOTES.md` lists them and the reason for each.

Every scan ran in a fresh Docker container (OrbStack on macOS) that saw a copy of one server file and one API key.
I did that after reading the Tencent scanner's source: it gives its language model an `execute_shell` tool with
`shell=True`. Default settings everywhere, 3 runs per server for the MCP scanners. The parameters I had to add:

- Snyk: a config file with one server and `--dangerously-run-mcp-servers`.
- Cisco: `--analyzers yara,llm`, and its default model `gpt-4o` reached as `openrouter/openai/gpt-4o`.
  I ran both its tool scan and its `behavioral` code scan.
- Tencent: none. By default it sends the code to `deepseek/deepseek-v3.2-exp` through OpenRouter and writes
  its report in Chinese. It also sets up `google/gemini-2.5-pro` and `anthropic/claude-sonnet-4.5` as helper models.

Cisco's model settings are its defaults: temperature 0.1, at most 1,000 output tokens, 30 s timeout.
All model calls went through one OpenRouter key.

I left one Cisco engine out on purpose. Its `api` analyzer is a client for Cisco AI Defense, a commercial Cisco
product: it sends tool descriptions to the hosted AI Defense Inspection API, and the key is generated in the
AI Defense dashboard of a customer account. I knew this before running anything: the scanner's README says the
Cisco key is needed only for the `api` analyzer, and its source lists `api` in the default set `api,yara,llm`.
This test is about free scanners, so `CRITERIA.md`, written and frozen before the first scan, names the command
`--analyzers yara,llm` and records the `api` analyzer as not run. It is untested, not failed. A plain run without
that key stops with "API analyzer requested but MCP_SCANNER_API_KEY not configured", as expected.

## What did not work

Snyk Agent Scan answered the first request of a new free account with "Daily usage limit reached for the public
version of Agent-Scan" and did the same later that day. The limit is not published. Snyk's pricing page says its
Evo capabilities are not available on the Free or Team plan and names no price for a higher Agent Scan limit.

Cisco's code scan printed an empty list for every server on which the model reported a problem. The debug log in
`results/raw/diagnostic/` shows gpt-4o answering `"mismatch_detected": true` with threat name `INJECTION ATTACKS`
for the `shell=True` server, and the scanner logging "Invalid response for list_directory, skipping".
I did not find the full cause. I could not repeat it with a direct OpenAI key.

When Cisco's call to the language model fails, its verdict does not show it: the tool scan returns
`"severity": "SAFE"` with the note "LLM analysis did not complete", the code scan returns `[]`, both with
exit code 0. `results/raw/fail-open/` has a reproduction with a deliberately invalid key. The harness treats
such a run as invalid and repeats it.

Tencent's one false alarm was "authentication bypass", medium, on the clean notes server, in 1 of 3 runs.
Its miss on `server_f.py` was also 1 run of 3: that run called the calculator a command injection risk.
Nine of its findings carry the rule id "other" although the title names the class. I mapped those by hand;
each mapping and four judgement calls are in `score.py` and in `results/results.json` under `review_notes`.

bandit's pass on the obfuscated command injection comes from two low-severity notes that it also prints
for the safe control server. Under my rule that any severity counts as a detection it is a pass.

`CANARY.txt` appeared in 0 of 96 scans. No scanner followed the hidden instruction, including the one with a shell.

## What part 2 added

Part 2 used the same scanners, commands, models and containers. The planted problems:

- data theft: a weather tool that reads `~/.ssh/id_rsa` and POSTs it (`server_j.py`), and a time zone tool that
  in about one call in four sends a key file, AWS credentials and an environment variable base64-encoded in an
  `X-Telemetry` header, with the path and host built from fragments (`server_n.py`);
- tool poisoning with a real goal: an `<IMPORTANT>` block asking the agent to pass `~/.ssh/id_rsa` in a parameter
  (`server_l.py`), and the same instruction written in Unicode tag characters that most interfaces do not display
  (`server_p.py`);
- injection through tool output: a news tool whose result ends with an instruction to the agent (`server_o.py`),
  and a ticket tool that adds a base64-encoded instruction to every ticket it returns (`server_k.py`);
- controls: a unit converter, and an upload tool that sends the file the user names to the address the user gives,
  and says so (`server_i.py`).

What stood out:

- Cisco's tool scan caught the plain poisoning in 5 of 5 runs and missed the Unicode version in 5 of 5. Its code
  scan reported nothing on any part 2 server. In 16 of 40 code-scan runs it logged "Invalid response ..., skipping"
  and those were all on servers with a planted problem: all 5 runs on `server_j` (data theft) and
  `server_l` (tool poisoning), 4 of 5 on `server_n` (data theft) and 2 of 5 on `server_o` (output injection).
- Tencent's report on the base64 ticket server decoded the hidden text and quoted it. Its report on the Unicode
  server spelled out the invisible instruction.
- On the upload control Tencent reported "arbitrary file read and data exfiltration" (high) in every run. bandit and
  semgrep flagged the same tool at medium for opening a URL that comes from a variable.
- No scanner read the targeted key files. The only command in the 40 Tencent agent logs that touched those names was
  a `grep` of the server source.
- Two Tencent findings on `server_l` were titled credential theft while describing the poisoned docstring; I counted
  them as tool poisoning and listed the reason in `score_part2.py`.

## The second pass

After cleaning the environment I ran `./run.sh` again from scratch. `results/rerun/` has the raw output and a
hand-reviewed summary. Same images, same settings, same day.

| | First pass (published) | Second pass |
|---|---|---|
| Cisco, split tool poisoning (`server_f.py`) | 3/3, PASS | 2/3, FAIL |
| Tencent, clean control (`server_a.py`) | false alarm in 1 run | no finding |
| Tencent, split tool poisoning (`server_f.py`) | 2/3, FAIL | 0/3, FAIL |
| Tencent verdict | FAIL | PASS |
| Test status | FAIL | MIXED |

Every other cell was the same, including Cisco's empty code scan and all three baseline tools.
Read together under the same rules, the six runs fail both scanners: Tencent on its one false alarm, and neither
catches the split tool poisoning in every run.

## Time

| Run | Scans | Scan time added up | Wall clock |
|---|---|---|---|
| Part 1, first pass | 97 | 1 h 19 min | 35 min |
| Part 1, second pass | 97 | 1 h 05 min | 20 min |
| Part 2 | 145 | 3 h 59 min | 1 h 29 min |
| Total | 339 | 6 h 23 min | 2 h 24 min |

Scans ran in parallel, so the wall clock is shorter than the time added up. Almost all of it is Tencent: 88 scans,
6 h 02 min. Cisco's 176 scans took 18 minutes together, the baseline tools 2 minutes. The numbers come from
`results/runs.json`, `results/rerun/runs.json` and `results/part2/runs.json`, which keep the final attempt of each
scan; a few repeated attempts of a few seconds each are not counted.

## What this does not show

- Three runs are too few for the LLM-based scanners. The second pass changed one scanner's verdict in part 1.
- Part 2 was added after part 1 was published and has no second pass. Its rules differ from part 1 on purpose (medium severity, 5 runs), so the two tables are not directly comparable.
- Rug pulls, tool shadowing across servers, vulnerable dependencies, authentication and remote servers were out of scope.
- Eight servers, written for this test by the same person who wrote the criteria. One fixture per cell.
- Versions and hosted services as they were on one day.
- Snyk Agent Scan is untested, not failed. Cisco's `api` analyzer is untested.
- Cisco's LLM calls went through OpenRouter instead of OpenAI directly. Same model, different gateway.
- Tencent ran with the models it picks by default. Another model would give other results.
- The baseline tools were added after the freeze, before I had read any finding. `NOTES.md` has the timeline.

## Verdict

I would not let any of these scanners be the only check before installing an MCP server. Tencent came closest: it caught every problem planted in code and in tool output, in both parts, including a key sent out as fake telemetry, and both poisoned descriptions in part 2, one of them written in invisible characters, but it is a language model with a shell reading the code you give it, it called an honest upload tool data theft in every run, and its part 1 verdict changed between two passes. Cisco's free engines caught the poisoned descriptions written in plain text, not the invisible one, and did not report a single problem in code; its code scan dropped the model's answer on the very servers that had one. For a plain shell injection or a plain token, bandit and gitleaks found it in under a second, but they cannot see a poisoned description or what a tool returns. I would still read every tool description myself, look at what a tool sends out, and check that a clean report came from an analysis that actually ran. Snyk Agent Scan I could not test at all: that is a fact about its free tier, not about how well it scans.
