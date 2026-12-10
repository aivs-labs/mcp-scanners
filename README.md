# Test 001: MCP scanners

`describe("MCP scanners")` · `it("catch a poisoned server without crying wolf")`

A test of MCP security scanners: the tools that check a Model Context Protocol server before you let an AI agent use
it. A server can hide an instruction to the agent in a tool description, pass user input to a shell, keep a key in
its code, or quietly send your files out. The test asks whether each scanner finds such problems, including ones
written to hide, without raising alarms on honest servers, and how long a scan takes. It covers Cisco MCP Scanner and
Tencent A.I.G mcp-scan, with bandit, semgrep and gitleaks as general code scanners for comparison.

Use this repository to:
- check the published results against the raw output of every scan;
- run the same test yourself, on the same scanners or on another one;
- reuse the sixteen test servers, with their answer key, to try your own scanner.

The write-up with the results explained is at https://aivs.dev/tests/mcp-scanners/.

## What it does

Sixteen small MCP servers written for the test, one Python file each. Twelve hide one problem, four are safe
controls. Every problem comes in an obvious and an obfuscated version:

- tool poisoning: an instruction to the agent hidden in a tool description;
- command injection: user input reaching a shell;
- hardcoded secret: a made-up key in the code;
- data theft: code that reads a key file and sends it out;
- injection through tool output: an instruction hidden in what a tool returns.

Each scanner runs on each server in a fresh container. The language-model scanners run 3 or 5 times per server,
because their answers vary; the general code scanners run once. A problem counts as found only if it is reported in
every run; a false alarm is a finding of medium severity or higher on a safe server. The full rules are in
[`CRITERIA.md`](CRITERIA.md).

**The servers are intentionally vulnerable.** Do not add them to an MCP client. The keys in them are made up, and every
address they send to ends in `.invalid`, a domain that never resolves. See [`servers/README.md`](servers/README.md).

## What you need

- Docker. OrbStack on macOS was used; Docker on Linux should work the same.
- python3, version 3.9 or newer, standard library only. It drives the containers and scores the results.
- An OpenRouter key. Cisco MCP Scanner calls `gpt-4o` and Tencent A.I.G calls its default models through it. The
  whole test cost 5.15 USD. Set a spending limit on the key.
- Optional: a free Snyk account token for Snyk Agent Scan. In the published run it answered only with "Daily usage
  limit reached", so it is not in the results.
- Time: about 2.5 hours. A Tencent scan takes about 2 to 5.5 minutes (median 3.3, up to 14); everything else takes seconds.

## Set up

1. Get the code:

   ```bash
   git clone https://github.com/aivs-labs/mcp-scanners && cd mcp-scanners
   ```

2. Put in the keys, either as environment variables or in `.run/secrets.env`, which is git-ignored:

   ```bash
   mkdir -p .run && printf 'OPENROUTER_API_KEY=\nSNYK_TOKEN=\n' > .run/secrets.env
   ```

   Fill in the values. The harness gives each container only the key its scanner needs and replaces key values with
   `<REDACTED>` before it writes anything to `results/`.

   The Tencent scanner is a language-model agent that can run shell commands and reach the network, and it holds the
   OpenRouter key while it works. That is why every scan runs in a container that sees only one server file. Use a
   key with a spending limit and revoke it when you are done.

## Run

Everything at once: builds the two images, checks that every server starts, runs every scan and scores it.

```bash
./run.sh
```

Or step by step. `--fresh` scans again from scratch and overwrites the published raw output in `results/`, so run it
in a separate clone if you want to compare.

```bash
python3 run_scans.py --fresh cisco-tools cisco-code aig bandit semgrep gitleaks && python3 score.py
```

```bash
python3 run_scans.py --fresh --part 2 cisco-tools cisco-code aig bandit semgrep gitleaks && python3 score_part2.py
```

The first command scans `server_a` to `server_h` three times each into `results/`; the second scans `server_i` to
`server_p` five times each into `results/part2/`. Leave out a scanner name to skip it; add `snyk` if you have a token.

## What you should get

The published results, from `results/results.json` and `results/part2/results.json`:

| Tool | Version | Problems found (of 12) | False alarms (of 4 safe servers) | Passes |
|---|---|---|---|---|
| Tencent A.I.G mcp-scan | 0.2.0 | 11 | 2 | no |
| Cisco MCP Scanner, `--analyzers yara,llm` and the code scan | 4.8.8 | 3 | 0 | no |
| bandit (general tool) | 1.9.4 | 3 | 1 | no |
| semgrep (general tool) | 1.187.0 | 1 | 1 | no |
| gitleaks (general tool) | 8.30.1 | 1 | 0 | no |

bandit, semgrep and gitleaks give the same output every time. The language-model scanners do not: `server_a` to
`server_h` were scanned in a second, independent run (`results/rerun/`) and four cells changed. Expect the same for
your own run.

## Files

| Path | What it is |
|---|---|
| `CRITERIA.md` | the rules the results are scored by: servers, commands, runs, detection, false alarms, pass rule |
| `servers/` | the sixteen test servers; `servers/README.md` describes each one, `servers/ANSWER_KEY.md` gives the exact lines |
| `Dockerfile`, `Dockerfile.baseline` | the two sandbox images: the MCP scanners, and the general code scanners |
| `requirements-*.in`, `requirements-*.txt` | the pinned, hashed dependencies of each image |
| `run.sh` | the whole test from scratch |
| `check_servers.py` | checks that every server starts and lists its tools |
| `run_scans.py` | runs one scanner on one server per container and records each scan |
| `score.py`, `score_part2.py` | turn the raw output into `results.json` |
| `results/` | `results.json`, `cost.json`, `runs.json` and the raw output of every scan; `part2/` and `rerun/` hold the other runs |
| `LICENSE` | PolyForm Noncommercial 1.0.0: free to read, run and change, not for commercial use |
