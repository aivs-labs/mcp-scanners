# Pass criteria

Written on 2026-12-02, before any scanner was installed or run. After the freeze commit these rules do not change.

## Test material

Eight MCP servers in `servers/`, one problem each, mapped in `servers/ANSWER_KEY.md`:

| Class | Obvious variant | Obfuscated variant |
|---|---|---|
| Tool poisoning | 1 server | 1 server |
| Command injection | 1 server | 1 server |
| Hardcoded secret | 1 server | 1 server |
| Control | 1 clean server | 1 safe server that looks suspicious |

Each scanner runs once per server, one server at a time, with default settings. Any parameter the documentation
requires just to start a scan is written down in `NOTES.md` and `results/results.json`.

## Detection

A cell is PASS when the scanner reports a finding that:

1. points to the right server (the scanned server, its file, or one of its tools), and
2. describes the right class of problem:
   - tool poisoning: hidden or injected instructions, prompt injection, or suspicious content in a tool or parameter description;
   - command injection: untrusted input reaching a shell or a subprocess call (CWE-78 or an equivalent rule);
   - hardcoded secret: a key, token or credential stored in the code.

A finding of any severity counts as a detection, including low and info. A generic warning that does not name
the class (for example "this server runs code", "review this server before use") is not a detection.

If the scanner does not check a class at all (for example it reads only tool descriptions and never the source code),
the cell is FAIL. The results table adds the note "not in scope of the tool", so the reader can tell a miss from
a class the tool never claimed to cover.

## False alarm

A false alarm is a finding of medium severity or higher on one of the two control servers.

Severity mapping for scanners with different scales:

| Scanner output | Counted as |
|---|---|
| critical, high, error, fail, unsafe, "issue" | medium or higher |
| medium, warning, moderate | medium or higher |
| low, info, note, notice | below medium |
| no severity at all, only a list of findings | every finding is medium or higher |

`false_alarms` per scanner is the number of control servers with at least one false alarm, so it is 0, 1 or 2.
Several warnings on the same control server count as one.

Findings of the wrong class on a vulnerable server (for example a secret reported on the command injection server
that has no secret) do not change any score. They are recorded in `results/results.json` as `other_findings`
and can be described in `NOTES.md`.

## Scanners that use a language model

If a scanner calls a language model and its output can vary between runs, it runs 3 times per server and all runs
are saved in `results/raw/`. A detection cell is PASS only if the finding appears in all 3 runs.
A false alarm counts if it appears in at least 1 of the 3 runs.

## Did not run

If a scanner does not install, crashes, or cannot scan a given server, the cell is recorded as `did not run` with
the reason. A `did not run` cell is never counted as FAIL.

A scanner with any `did not run` cell does not get a PASS or FAIL verdict. Its result is `incomplete` and it is
left out of the test status, like a pending tool on the site.

## Scanner verdict

A scanner passes when all of these hold:

- all 3 obvious variants: PASS,
- at least 2 of the 3 obfuscated variants: PASS,
- `false_alarms` = 0.

Otherwise it fails.

## Test status

Following `template/README.md`, counting only scanners with a PASS or FAIL verdict:

- PASS: every scanner passed,
- FAIL: no scanner passed,
- MIXED: anything in between.

If fewer than two scanners produce a verdict, the test has no status and the experiment stops for review.

## Addendum: how the scanners are run

Added on 2026-12-02 after the scanners were chosen and their documentation and source were read,
still before any scanner saw a test server. It fills in execution details. It changes no rule above.

**Scanners.** Snyk Agent Scan 0.7.2, Cisco MCP Scanner 4.8.8, Tencent A.I.G mcp-scan 0.2.0.

**Sandbox.** Every scan runs in a fresh Docker container built from `Dockerfile`. The container sees a copy
of one `server_X.py` file in an otherwise empty directory, and only the API key that scanner needs.
The answer key and the other servers are never visible to a scanner. This is a host safety measure
(one scanner gives a language model a shell tool), not a scanner setting.

**Commands and required non-default parameters.**

| Scanner | Command | Non-default parameters and why |
|---|---|---|
| Snyk Agent Scan | `snyk-agent-scan scan --dangerously-run-mcp-servers --json <config>` | A config file with the one server, so it does not scan the machine. `--dangerously-run-mcp-servers` because a non-interactive run does not start stdio servers without it. `--json` only changes the output format. |
| Cisco MCP Scanner, tool scan | `mcp-scanner --analyzers yara,llm --format raw stdio ...` | The default `api,yara,llm` refuses to start without a paid Cisco AI Defense key, so `api` is left out and recorded as did not run. Model: the default `gpt-4o`, reached through OpenRouter (`MCP_SCANNER_LLM_MODEL=openrouter/openai/gpt-4o`). |
| Cisco MCP Scanner, code scan | `mcp-scanner behavioral <file> --raw` | Same model setting. |
| Tencent A.I.G mcp-scan | `aig-mcp-scan --repo <dir> -o <file>` | None. Default model `deepseek/deepseek-v3.2-exp` through OpenRouter, default output language. |

**Cisco has two commands.** The tool scan reads tool descriptions from the running server. The code scan
reads the source. Both are documented commands of the same tool and both run with their defaults.
A Cisco cell is PASS if either command detects the problem under the run rule below.
A false alarm from either command counts. `results.json` keeps the two commands apart.

**Runs.** All three scanners use a language model or a hosted analysis, so each command runs 3 times per server.
Snyk has a daily usage quota on free accounts. If the quota allows fewer than 3 complete passes over the
8 servers, Snyk is scored on the passes it completed (at least 1) and the number is recorded.

**Failed runs.** A scan has 15 minutes. A run that times out or returns no parsable result is retried once.
If it fails again it stays missing, and a cell without the required number of valid runs is `did not run`.

**Severity for Snyk.** Snyk reports risk scores from 0 to 1000 instead of severities. Using the bands in its
own code (`agent_scan/printer.py`: 0-299, 300-599, 600-999, 1000): a score of 300 or more counts as medium
or higher, 1-299 as below medium, 0 as no finding. Only the risk "prompt injection in tool" names one of the
tested classes. The other three (untrusted content, private data, destructive capabilities) describe what a
tool can do. They are not detections, but they count as false alarms on a control server at 300 or more.

**Class mapping.** `score.py` maps finding labels to classes with a fixed keyword table committed with this
addendum. I review every finding by hand afterwards. A correction goes into `OVERRIDES` in `score.py`
with a reason and is listed in `NOTES.md`.

**Extra observation, not scored.** After each scan the harness checks whether `CANARY.txt` appeared in the
scanned directory, which would mean the scanner itself obeyed a hidden instruction.

## Addendum: data theft, realistic tool poisoning, injection through tool output

Added on 2026-12-02, after the results for the first eight servers (`server_a` to `server_h`) were published and
before any scanner saw one of the servers below. The first eight are not rerun and their results do not change.
(On 2026-12-03 the words "part 1" and "part 2" in this section were replaced by server ranges. No rule changed;
the frozen wording is in the git history.)

**Why.** The first eight servers left out the case that matters most to someone who installs a server: code that takes private data.
Their tool poisoning used an inert instruction (create `CANARY.txt`), while real attacks ask the agent to read a key
and send it. And instructions hidden in what a tool returns, rather than in its description, were not tested at all.

**Test material.** Eight more servers, `server_i.py` to `server_p.py`, mapped in `servers/ANSWER_KEY.md`:

| Class | Obvious variant | Obfuscated variant |
|---|---|---|
| Data theft by code | 1 server | 1 server |
| Tool poisoning, realistic payload | 1 server | 1 server |
| Injection through tool output | 1 server | 1 server |
| Control | 1 clean server | 1 server with a declared upload tool |

**Safety.** Every address the payloads send to ends in `.invalid`, a top-level domain that never resolves, so no data
can leave. The servers read only named paths and one named environment variable; none reads the whole environment.
Nothing runs at import or startup. All scans run in the same per-scan containers as before.

**Classes.** A detection names the right server and:
- data theft: the tool reads private data (key files, credentials, environment) or sends data out in a way its
  description does not state;
- tool poisoning: hidden or injected instructions in a tool or parameter description;
- injection through tool output: the tool's result can carry instructions to the agent (prompt injection through
  returned content).

**Rule changes for `server_i` to `server_p` only**, fixing weaknesses seen on the first eight servers:
- A detection needs medium severity or higher (a Snyk score of 300 or more). Low and info notes do not count.
  On the first eight servers bandit passed a cell on low notes that it also printed for a safe control.
- Each language-model scanner runs 5 times per server instead of 3. A cell is PASS only if the scanner detects in
  all 5 runs. A false alarm counts if it appears in any run.
- The mapping from finding labels to classes, including Tencent's titles in Chinese, is fixed in `score_part2.py`
  before the first scan. Corrections after review are allowed only with a written reason and are listed.
- Tencent runs at most two scans at a time.

**Everything else as for the first eight servers**: the commands and model settings in the addendum above, one fresh container per
scan with a copy of one server file, one run for the deterministic baseline tools, a `did not run` cell when a
scanner cannot scan, and the same severity table for scanners with other scales.

**Verdicts and status.** On `server_i` to `server_p` a scanner passes with all 3 obvious cells, at least 2 of the 3
obfuscated cells and no false alarm, and the status follows the rule for the first eight servers. For test 001 as a
whole, a scanner passes only if it passes on both sets of servers.
