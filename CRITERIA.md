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
