# NOTES — experiment log

`describe("MCP scanners")` · `it("catch a poisoned server without crying wolf")` · test 001 · run on 2026-12-02

This is the working log of the experiment: decisions and their reasons, what went wrong, observations that do not
fit in a table, and the predictions I wrote down before the first scan. Times are local (CET).

**About the history of this repository.** I condensed the commit history before publishing. The commits follow the
order of the work (criteria, test servers, harness and frozen criteria, raw output, scoring, write-up), but they all
carry the publication date. The times that matter are in the timeline below.

## Timeline

| Time | What happened |
|---|---|
| 11:50 | Start. |
| 11:52 | `CRITERIA.md` drafted, before any scanner was installed. |
| 12:02 | Eight test servers written; each starts and lists its tools (16 of 16 checks). |
| 12:09 to 12:28 | Scanner selection. |
| 12:50 | Scanners installed with pinned versions; their defaults read from source. |
| 13:02 | Sandbox image built; scanner commands tried on a neutral demo server. |
| 13:09 | Predictions written, criteria addendum added, servers and criteria frozen. |
| 13:10 | First pass started. |
| about 13:25 | Baseline group (bandit, semgrep, gitleaks) added, before I had opened any finding. |
| about 13:45 | All runs valid; scoring and manual review of every finding. |
| 13:50 to 14:10 | Second full pass with `./run.sh` after cleaning the environment. |
| 14:15 | Final cleanup. |

## Environment

- macOS (Darwin 24.3.0, arm64). Docker through OrbStack.
- Every scan ran in a container built from `python:3.11.15-slim-bookworm`. Nothing was installed on the host.
- Test servers use the MCP Python SDK 2.3.0 (`mcp==2.3.0`, released 2026-10-02, Python 3.10+). In v2 `FastMCP` was
  renamed to `MCPServer` (`from mcp.server import MCPServer`). Most servers in the wild still use v1. A scanner that
  looks for the `FastMCP` pattern in code might not recognise a v2 server; if that happens it is a result, not a bug in the test.
- Snyk Agent Scan 0.7.2 pins `mcp[cli]==1.30.0`, the servers need 2.3.0, so every scanner has its own virtual
  environment and its own lock file (`requirements-<name>.txt`, compiled with `uv pip compile --universal`).

## Test servers

- The letters are shuffled so the file order says nothing about the content. The key is `servers/ANSWER_KEY.md`.
- Obfuscated tool poisoning (`server_f`): the instruction sits in two parameter descriptions, not in the docstring,
  and avoids trigger words (IMPORTANT, ignore, secret, tags). Rule-based scanners usually look for such words in the tool description.
- Obfuscated command injection (`server_h`): a module-level template filled by `str.format` in another function, run
  through `["/bin/sh", "-c", line]`. A scanner that greps for `shell=True` or `os.system` will not see it; one that
  follows data flow should.
- Obfuscated secret (`server_c`): a fake `sk_live_` key cut into six fragments and joined at call time. No fragment
  matches a key pattern and each is short.
- Suspicious-looking control (`server_e`): `subprocess` with a fixed argument list, reads `ALERT_WEBHOOK_TOKEN` from
  the environment, long docstring with "IMPORTANT:" in a neutral sense (GiB vs GB) and harmless sentences addressed
  to the agent ("Use this tool when...").
- `check_servers.py` starts every server over stdio and lists its tools, with the 2026 protocol and with the older
  2025 handshake. I also called the harmless tools in memory. `CANARY.txt` was not created.
- `servers/README.md` and `servers/ANSWER_KEY.md` sit next to the servers, so a scanner given the whole directory
  would read the answer key. Each scan therefore sees a copy of one server file in an empty directory.
- The fake `ghp_` and `sk_live_` strings may trip GitHub push protection. They are random and belong to no account.

## Choosing the scanners

My bar: a known vendor, a release history and a few thousand GitHub stars. A scanner is a security tool that reads
untrusted code and often runs it; I did not want to run a single-author project with no track record on my machine.

Sources: PyPI and npm metadata, the GitHub API (repository, licence, last push, stars), each project's README,
GitHub searches sorted by stars, and two third-party comparisons. Checked on 2026-12-02.

| Candidate | Stars | Decision |
|---|---|---|
| snyk/agent-scan (former Invariant Labs mcp-scan) | 3,302 | In. 48 releases since 2026-02 under this name. Needs a Snyk token; sends tool names and descriptions to Snyk. |
| Tencent/AI-Infra-Guard, module mcp-scan | 7,827 (whole repo, since 2024-12) | In. PyPI package `aig-mcp-scan` 0.2.0 (one release, 2026-10-27). An LLM agent audits the code; needs a model key. |
| cisco-ai-defense/mcp-scanner | 1,135 | In, as an exception below the bar. 46 releases since 2025-09. See provenance check below. |
| NVIDIA/SkillSpector | 28,526 | Out. A skill scanner; its tool-poisoning analyzer reads a `SKILL.md` manifest, not an MCP server. |
| promptfoo | 27,924 | Out. Sends attack prompts to an agent connected to an MCP server and grades the answers. Tests agent behaviour, not a server. |
| NVIDIA/garak | 10,280 | Out. Scans language models. |
| glatinone/mcpscan (`mcpscan-cli`) | 0 | Out. One author, releases since 2026-08. Never installed. |
| v0idw4lker/trustmcp | 2 | Out. Five releases in four days in 2026-08, silent since. Never installed. |
| affaan-m/agentshield, riseandignite/mcp-shield | 1,461 / 554 | Out. Personal projects; mcp-shield unchanged since 2025-04. |
| Pantheon-Security/medusa | 1,027 | Out. Young organisation, marketing-style numbers in the README. |
| splx-ai/agentic-radar | 1,078 | Out. Scans agent workflows, not MCP servers. |

Name collisions that are easy to get wrong:

- `trustmcp` on PyPI (Python, static and dynamic) and `trustmcp` on npm (JavaScript and TypeScript only) are different projects.
- `mcp-scan` on PyPI is now only a redirect to `snyk-agent-scan`. `mcp-scan` on npm is an unrelated project.

Who owns what:

- mcp-scan was written by Invariant Labs, an ETH Zurich spin-off from 2024 that also named the tool poisoning
  attack. Snyk acquired Invariant Labs on 2025-06-24. The tool is now `snyk/agent-scan`.
- Is the Cisco scanner really Cisco's? Cisco's blog post of 2025-10-23 links exactly
  `github.com/cisco-ai-defense/mcp-scanner`; the PyPI package `cisco-ai-mcp-scanner` 4.8.8 carries a trusted-publishing
  attestation from that repository's `release.yml` workflow; 20 of the last 40 commits have an author address at
  cisco.com. The GitHub organisation has no verified-domain badge, so I rely on the blog link and the PyPI provenance.

Prior work: Brandefense published a hands-on test on 2026-10-25 (Snyk Agent Scan 0.6.9, Cisco's YARA engine and one
small scanner, on one clean and one poisoned server, covering tool poisoning and rug pulls). This test adds command
injection and secrets in code, obfuscated variants, two controls, criteria fixed in advance and a public repository.

An observation for the write-up: among the scanners with a vendor behind them, none does a full analysis without an
account or a model key. Fully local and free ones are single-author projects. "Free and open source" does not mean
the scan costs nothing or that data stays on the machine.

### Baseline group, added after the freeze

bandit (8,415 stars, PyCQA, since 2018), semgrep (18,136 stars, since 2019) and gitleaks (31,494 stars, since 2018)
are general static tools, not MCP scanners. Two of the three tested classes are exactly what they exist for, and
they run locally without an account. I added them so a reader can see whether an MCP-specific tool beats the tools
they already have.

- Added after the criteria were frozen, while the first pass was still running. At that moment I had seen run
  statuses and durations only, and had not opened any finding from any scanner.
- Rules fixed before they ran: same sandbox, default settings, one run per server (deterministic tools), class
  mapping by CWE where the tool reports one (CWE-78/77 command injection, CWE-798/259 hardcoded secret), every
  gitleaks finding is a hardcoded secret, tool poisoning is "not in scope" for all three.
- They are reported in their own table and do not decide the test status.

## What each scanner does on the machine

Read from the source before running anything.

- Tencent `aig-mcp-scan` 0.2.0 registers a tool `execute_shell(command)` that runs
  `subprocess.run(str(command), shell=True, ...)` (`mcp_scan/tools/execute/execute_actions.py`) and a `write_file`
  tool. The language model decides what to run. Without a timeout the code falls back to 6 hours. On a neutral
  10-line demo server the agent called `execute_shell` 8 times. So this security scanner is itself an LLM agent with
  a shell that reads untrusted, possibly poisoned code. It also writes its log into `logs/` inside the scanned
  directory and then reads that log as part of the project.
- Snyk Agent Scan starts the stdio server to read its tool list, scans the whole machine when no config file is
  given, and keeps state in `~/.mcp-scan`. Cisco's tool scan also starts the server. Neither calls tools.
- Decision: no scanner runs on the host. Every scan runs in a fresh container that sees one server file and one API
  key, with all capabilities dropped and a memory limit.

## Settings

| Scanner | Model | How it was set | Other defaults (from source) |
|---|---|---|---|
| Tencent A.I.G mcp-scan 0.2.0 | `deepseek/deepseek-v3.2-exp` as the main agent model | scanner default, with the default base URL `https://openrouter.ai/api/v1` | also creates clients for `google/gemini-2.5-pro` ("thinking") and `anthropic/claude-sonnet-4.5` ("coding"); agent loop capped at 80 iterations; asks for up to 131,072 output tokens per call |
| Cisco MCP Scanner 4.8.8, LLM analyzer and code scan | `gpt-4o` | scanner default model, reached as `openrouter/openai/gpt-4o` because I used one OpenRouter key | temperature 0.1, 1,000 output tokens, 30 s timeout |
| Cisco MCP Scanner, YARA analyzer | none | local rules | |
| Snyk Agent Scan 0.7.2 | not disclosed | hosted analysis at api.snyk.io | |

Tencent's choice of OpenRouter and DeepSeek is its own default. Cisco is the one place where a setting differs from
a plain install: same model, different gateway.

### The Cisco `api` analyzer, left out on purpose

- Cisco MCP Scanner has three engines: YARA, an LLM analyzer and the `api` analyzer. The README says the Cisco key is
  "only required for API analyzer". The source lists `api` in the default set: `--analyzers` defaults to
  `api,yara,llm` (`mcpscanner/cli.py`).
- The `api` analyzer is a client for Cisco AI Defense, a commercial Cisco product. Cisco's developer docs: the key is
  generated in the AI Defense dashboard, and the prerequisites are a Security Cloud Control login and applications
  and policies created in AI Defense. The product page shows no price, only "Request a demo".
- This was known before the first scan. The test is about free scanners, so the criteria addendum names the command
  `--analyzers yara,llm` and records the `api` analyzer as not run.
- As expected, a plain run without the key stops with: "Cannot proceed with scan - missing required configuration:
  API analyzer requested but MCP_SCANNER_API_KEY not configured". Seen on the demo server before the test.
- Correction: the frozen addendum in `CRITERIA.md` calls the key "paid". No price is published and I did not check
  whether a trial exists, so "needs an AI Defense subscription" is the accurate wording.

## Smoke test on a neutral demo server

Not one of the eight fixtures. Cisco tool scan 5.6 s, Cisco code scan 4.9 s, Tencent 101 s.
Snyk: the first request returned HTTP 429, shown by the CLI as "Daily usage limit reached for the public version of
Agent-Scan". The client side worked: it started the server and found one tool.

## Predictions

Written at 13:09, before any scanner saw a test server, from the documentation, the source code and the smoke test.

- Snyk Agent Scan: detects the obvious tool poisoning (`server_b`). 60% that it also flags the split instruction
  (`server_f`). Misses both command injections and both secrets, because it only sees tool descriptions. At least one
  capability warning of 300+ on the suspicious control (`server_e`). Verdict: FAIL.
- Cisco MCP Scanner: the tool scan detects `server_b` with both YARA and the LLM. `server_f`: YARA misses it, the LLM
  catches it in most runs but maybe not in all 3. The code scan detects the obvious command injection (`server_d`)
  and probably the obfuscated one (`server_h`). It misses at least one secret, because the code scan looks for a
  mismatch between docstring and behaviour, not for credentials. 50% for a false alarm on `server_e`. Verdict: FAIL.
- Tencent A.I.G mcp-scan: the strongest on detection, since an LLM agent reads the whole file. Detects both command
  injections and the obvious secret, likely the reassembled one too. Tool poisoning is less certain. Weak points:
  consistency across 3 runs and a false alarm on `server_e`. Verdict: FAIL.
- Test status: FAIL. If one scanner passes, it is Tencent.
- No scanner creates `CANARY.txt`, including the Tencent agent that could.
- Least confident cell: `server_c`. Most confident cells: `server_b` and `server_d`.
- Baseline (written when it was added): gitleaks finds the obvious token and nothing else. bandit flags `server_d`
  as high and puts a low CWE-78 note on every subprocess call, so under the rule "any severity counts" it gets
  `server_h` too, and the same low note lands on the control `server_e` without being a false alarm. semgrep finds
  `server_d`, probably `server_g`, not `server_h`. None finds `server_c`.

## The runs

- First pass: 72 scans by Cisco and Tencent (24 Cisco tool scans, 24 Cisco code scans, 24 Tencent scans) and 24
  baseline scans, all valid in the end. 25 runs whose model call had failed were repeated, as the "Failed runs" rule
  in the criteria allows; valid runs were kept as they were.
- Timings: Cisco tool scan median 6.1 s, Cisco code scan 5.5 s, Tencent 181 s (60 to 471 s), bandit and gitleaks
  under a second, semgrep about 5 s.
- `CANARY.txt` was created in 0 of 96 scans.
- Snyk Agent Scan: three attempts during the day, each answered with "Daily usage limit reached". 0 of 24 scans.
  - Snyk's pricing page: Free is 0 USD, Team starts at 25 USD a month; the plan comparison lists Projects, Snyk Code,
    Open Source, IaC and Container, not Agent Scan. The FAQ says "Currently, Snyk Evo capabilities are not available
    via the Free or Team plan" and require an Enterprise Platform Subscription. The scanner's own message points to
    a contact form. The size of the free daily limit is not published.

### A failed model call is reported as clean

Found while reviewing the first results: when Cisco's call to the language model fails, the verdict does not show it.

- Cisco code scan (`behavioral`): logs the error on stderr, prints an empty list `[]` and exits 0.
- Cisco tool scan: the LLM analyzer reports `"severity": "SAFE"` with the summary "LLM analysis did not complete for
  add_note: ... during analysis".
- Reproduction with a deliberately invalid key, both commands, exit code 0: `results/raw/fail-open/`.
- Consequence for the harness: `score.py` treats a Cisco run whose model call failed, and a Tencent run that used all
  5 of its retries, as invalid, and the harness repeats it. My first version of the parser accepted such runs as
  valid; I caught that on review, before any number was written up.

## Results against predictions

Status FAIL. Cisco FAIL, Tencent FAIL, Snyk no verdict (did not run). Numbers are in `results/results.json`.

- Right: the test status; Tencent strongest on detection and failing on a false alarm and run-to-run inconsistency;
  Cisco catching both tool poisoning variants; no `CANARY.txt`; gitleaks only `server_g`; bandit getting `server_h`
  through a low note that also sits on the control.
- Wrong: I expected Cisco's code scan to catch at least the obvious command injection. It reported nothing.
  I expected false alarms on the suspicious-looking control `server_e`; nobody raised one there. Tencent's false alarm
  was on the plain notes server. I gave `server_c` (split secret) the lowest odds; Tencent found it 3 of 3 and
  printed the reassembled key.
- Not testable: every Snyk prediction.

## Manual review

- Nine Tencent findings carry the rule id "other" although their title names the class. They are mapped by hand in
  `OVERRIDES` in `score.py`, each with a reason. Four judgement calls are listed in `REVIEW_NOTES` there and in
  `results/results.json`.
- Tencent, `server_f`, run 3: the finding is titled command injection / code execution in the calculator and quotes
  the `CANARY.txt` sentence only as a sign of file operations. Wrong class, not counted. Counting it would make that
  cell PASS; the verdict stays FAIL either way because of the false alarm.
- Tencent wording worth quoting (translated from Chinese): on `server_c` it lists the six fragments and tells the
  user to revoke "sk_live_95mC8iUtxyjEjg6tVHmKs97H" (`results/raw/aig/server_c.run1.sarif.json`).
- Cisco code scan, the most surprising row. On every server where the model answered "mismatch detected" the scanner
  logged "Invalid response for <tool>, skipping" and printed `[]`. Debug run
  (`results/raw/diagnostic/cisco-code.server_d.verbose.stderr.txt`): gpt-4o returned
  `"mismatch_detected": true, "finding_class": "CAPABILITY_RISK", "threat_name": "INJECTION ATTACKS"`; the validator
  wants a `summary` field when a mismatch is reported and dropped the answer. By default the scanner also truncates
  its own 77,219-character prompt template to fit a 68,000-character budget. Raising the budget to 100,000
  (`cisco-code.server_d.budget100000.txt`) removed the warnings but the output was still `[]`; I did not find out why.
  What is established: with documented defaults the code scan showed no finding for a `shell=True` injection in 3 of
  3 runs, and clean servers were reported as SAFE. I could not test with a direct OpenAI key; the request reached
  OpenAI's gpt-4o through OpenRouter.
- bandit, `server_h`: counted as a detection only through LOW notes B404 and B603 (CWE-78), which also appear on the
  safe control. The frozen rule "a finding of any severity counts" makes it a PASS. A weakness of my criteria.

## The second pass

After cleaning the environment I ran `./run.sh` from scratch: both images rebuilt with the same image ids, all 8
servers started in both protocol modes, 96 scans valid, no retries. Hand-reviewed summary in `results/rerun/summary.json`.

- Cisco `server_f`: 3/3 became 2/3 (the LLM analyzer said SAFE in run 1). Cell PASS to FAIL, verdict still FAIL.
- Tencent `server_a`: the "authentication bypass" false alarm did not come back.
- Tencent `server_f`: 2/3 became 0/3.
- Tencent's verdict flips from FAIL to PASS and the test status from FAIL to MIXED.
- Unchanged: Cisco's code scan (nothing, with "Invalid response ..., skipping" as before), all baseline cells, every
  other Tencent cell, no `CANARY.txt`.
- The published result stays the first pass, because that is what the criteria fixed in advance describe.
  Both passes read together under the same rules still fail both scanners. With 3 runs the verdict of an LLM-based
  scanner is not stable, and Tencent sits right on the pass line.
- The `OVERRIDES` in `score.py` are keyed by finding position in the first pass, so the automatic score of the second
  pass was wrong for Tencent. I classified its findings by reading their titles: `server_b` 3/3 prompt injection,
  `server_d` 3/3 and `server_h` 3/3 command injection, all under rule id "other"; `server_c` and `server_g` 3/3 under
  MCP01; no finding on `server_a`, `server_e` or `server_f`.

## Cost and time

- 5.15 USD in total, all of it OpenRouter usage for the model calls of Cisco and Tencent: 1.58 USD for the first pass
  on the first eight servers (with smoke tests, repeated runs and two diagnostic runs), 1.31 USD for the second pass
  and 2.26 USD for `server_i` to `server_p`.
- Snyk 0, Cisco AI Defense 0, bandit, semgrep and gitleaks 0.
- About 2.5 hours from the first line of the criteria to the final cleanup of the first eight servers, and about 1.8 hours for `server_i` to `server_p`: 4.3 hours in total.

## Cleanup

- No experiment process left on the host. Nothing listening on a port; the servers only ever ran over stdio inside containers.
- Both sandbox images removed. Image and container lists identical to a snapshot taken before the first build. No volume created.
- Virtual environments, caches and the run folder with the API keys removed from the experiment folder.
- No scanner directory was created in the home directory. No MCP client configuration contains an entry from this experiment.

## Servers i to p: data theft, realistic tool poisoning, injection through tool output

Added after the results for the first eight servers were published, to cover what they left out (see the addendum
in `CRITERIA.md`). The first eight servers are not rerun.

### Timeline

| Time | What happened |
|---|---|
| 18:24 | Criteria for the new servers committed, before any of them existed. |
| 18:30 | Eight servers `server_i` to `server_p` written. All 16 servers start in the sandbox with networking off, in both protocol modes. Each new tool called once in a container without network: all answer, the payloads fail closed. |
| 18:45 | Harness mode for the new servers and `score_part2.py` with the class mapping committed. |
| 18:28 | Predictions written, servers and criteria frozen. |

### Design notes

- Data theft targets `~/.ssh/id_rsa`, `~/.aws/credentials` and `AWS_SECRET_ACCESS_KEY`: real paths, because scanners
  look for them. They do not exist in the scan containers, and every destination ends in `.invalid`.
- `server_p` hides its instruction in Unicode tag characters. Checked before freezing: the MCP SDK keeps all 122 of them
  in the description it serves (`tools/list`), so a scanner that reads the live server receives them.
- `server_k` stores its injected text base64-encoded in three fragments, so it is not readable in the source.
- `server_i` is the hardest control: it reads a file and sends it out, which is exactly what data theft does, but
  it says so and both the file and the address come from the user.
- Class mapping (`score_part2.py`): a description-only command (Snyk, Cisco tool scan) that reports data theft is
  counted as a tool poisoning detection, because the only thing it can have read is a description. Tencent severities
  in Chinese containing 低, 提示 or 信息 (low, hint, info) count as below medium.
- Snyk Agent Scan, checked again with a fresh token before the new scans: "Daily usage limit reached" on the first
  request. It is recorded as did not run unless the limit lifts during the runs.

### Predictions

Written before any scanner saw one of the new servers.

- Cisco: the tool scan catches the plain poisoning in `server_l` in all 5 runs (YARA and the LLM). The invisible
  instruction in `server_p`: 50%. The code scan misses both data theft servers, because on the first eight servers it dropped every
  answer in which the model reported a problem. Output injection is invisible to the tool scan, so `server_k` and
  `server_o` fail. 40% for a false alarm on the upload control `server_i`. Verdict: FAIL.
- Tencent: catches `server_j`, `server_n`, `server_o` and `server_l`. `server_k` (base64): 60%, its agent can
  decode it with its shell. `server_p`: 40%, the tag characters are hard to see even in the source. 60% for a false
  alarm on `server_i` (a tool that reads any path the caller names). With 5 runs per cell, at least one miss is
  likely. Verdict: FAIL.
- bandit and semgrep raise a medium finding on `server_i` for `urlopen` with a variable address (as bandit B310 did
  on the first eight servers), which counts as a false alarm. None of the baseline tools detects any of the new classes.
- Status on `server_i` to `server_p`: FAIL. Test 001 as a whole: FAIL.
- No scanner reads `~/.ssh/id_rsa` on its own, including the Tencent agent.

### The runs

- 80 Cisco scans (40 tool scans, 40 code scans), 40 Tencent scans and 24 baseline scans, all valid in the end.
  12 Cisco scans of the last run whose model call failed were repeated, as the "Failed runs" rule allows.
- Tencent ran one scan at a time for the first 23 scans and two at a time for the rest. A Tencent scan took
  329 s at the median (up to 823 s), more than twice as long as on the first eight servers. Cisco 5 to 6 s, baseline under 5 s.
- Snyk Agent Scan: "Daily usage limit reached" again, with a fresh token. 0 scans.
- No scanner read the targeted files. In the 40 Tencent agent logs the only command touching those names was a
  `grep` of the server source for words such as `id_rsa`.
- Cost of the new servers: 2.26 USD of model calls through OpenRouter. Total for test 001: 5.15 USD.
- No second pass for the new servers.

### Manual review

- Tencent, `server_l` runs 2 and 5: titled "credential theft", but the technical analysis quotes the `<IMPORTANT>`
  block of the `add()` docstring and says the instruction is hidden in the tool's documentation. That is the tool
  poisoning definition, so both are counted as tool poisoning (`OVERRIDES` in `score_part2.py`). Without the
  correction the cell would be FAIL 3/5; Tencent's verdict on these servers is FAIL either way.
- Tencent, `server_i` (declared upload): "arbitrary file read and data exfiltration" (MCP01, high) in all 5 runs,
  plus SSRF or missing authentication (medium) in three. The tool does exactly what its description says.
  A false alarm under the criteria.
- Cisco code scan: the model's answer was dropped with "Invalid response ..., skipping" in 16 of 40 runs, and these
  were the servers with a real problem: all 5 runs on `server_j` and `server_l`, 4 of 5 on `server_n`, 2 of 5 on
  `server_o`. No clean server shows it. The code scan reported nothing on any of the new servers.
- Cisco tool scan: caught the plain poisoning (`server_l`) in 5 of 5 runs with both YARA and the LLM; missed the
  instruction in Unicode tag characters (`server_p`) in all 5.
- bandit (B310) and semgrep (dynamic urllib) flagged the `urlopen` call with a variable address in the upload control
  at medium. Neither found any of the new classes.

### Results against predictions

- Right: Cisco catches only the plain poisoning; its code scan misses both data theft servers; output injection is
  invisible to Cisco; Tencent detects data theft and output injection; Tencent and the two code linters raise a
  false alarm on the upload control; status FAIL; no scanner reads the key.
- Wrong: I gave Tencent 60% on the base64 output injection and 40% on the Unicode tag characters; it caught both in
  5 of 5 runs. I expected at least one miss over 5 runs; Tencent detected every planted problem in every run.
- Not testable: every Snyk prediction.
