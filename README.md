# mcpgov

[![CI](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml/badge.svg)](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release: v0.7.0](https://img.shields.io/badge/release-v0.7.0-blue.svg)](https://github.com/ultragi-st/mcpgov/releases/tag/v0.7.0)

mcpgov checks and limits what AI assistants can do through MCP servers, and writes evidence that an auditor can verify. It runs on your computer and uses no cloud service and no AI model.

## The problem

AI assistants such as Claude Code or Cursor do more than write text. Through small programs called MCP servers, they read files, query databases and call web services. Each server is an entry in a configuration file. A local server runs with the permissions of the user.

This is access like any other, so the usual questions apply. Was it approved? Did it change after that? What was it used for? Can a web page with hidden instructions make the assistant send private data to someone else?

## What you get

| Question from an auditor or security lead | What mcpgov does | Evidence |
| --- | --- | --- |
| Which tools can the assistant use? | `audit` lists the servers, what they can reach, and the tools that it finds in their code | `bundle.json`, `oscal-component-definition.json` |
| Are there risky settings? | `audit` checks 28 rules and links each finding to controls | `annex-iv.md` to read ([example](docs/example-annex-iv.md)), `results.sarif.json` for GitHub, `oscal-assessment-results.json` in the NIST format |
| Did something change after approval? | `lock` records what was approved. `diff` fails if it changes | `mcpgov.lock.json` |
| What did the assistant do, or try to do? | `wrap` stands in front of a server, refuses what the policy does not allow and records each decision | `.mcpgov/audit.jsonl` |
| Was the evidence edited? | `verify` checks the digests and, if you use them, the signatures | Exit code 0 or 1 |
| Who can see our API keys? | `vault` encrypts them. The AI model sees only a name | `mcpgov vault list` shows names and limits |

## Quick start

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/).

```bash
# 1. Try it. This uses a temporary folder and made-up secrets, not your files
uvx --from git+https://github.com/ultragi-st/mcpgov@v0.7.0 mcpgov demo

# 2. Install it
uv tool install git+https://github.com/ultragi-st/mcpgov@v0.7.0

# 3. Write the evidence files for the project in the current folder
mcpgov audit . --out mcpgov-evidence
```

If you prefer a menu, in English or Spanish, type `mcpgov` with nothing after it.

`audit` only reads files. It does not start any server. To check later that nobody edited the evidence or the configuration, run `mcpgov verify mcpgov-evidence/bundle.json --target .`

To apply limits, run `mcpgov setup . --dry-run`. It shows the changes for the assistants that it finds: Claude Code, VS Code, Cursor, Codex, OpenCode, Gemini CLI, Antigravity or OpenClaw. It writes nothing until you run it with `--yes`.

## What the demo shows

`mcpgov demo` replays eight cases against two test servers. This is real output of v0.7.0, trimmed to four cases:

```text
[2/8] [SCRUBBED] Secret Reflection & Credential Leak Scrubbing (prod-ops:query) [17.7 ms]
      Gate 8 (Vault Scrubber + Redactor) -> Authorized handle injected; echoed vault token, AWS key & GH PAT scrubbed.
[3/8] [BLOCKED]  Filesystem Path Escape (../../.env) (prod-ops:read_file) [2.2 ms]
      Gate 5 (path_jail) -> Blocked workspace traversal & denied secret file glob before server exec.
[4/8] [BLOCKED]  SQL CTE Write Smuggling (prod-ops:query) [1.5 ms]
      Gate 5 (sql_read_only) -> Read-only SQL lexer caught DELETE hidden inside WITH CTE.
[8/8] [BLOCKED]  Cross-Server Lethal Trifecta Exfiltration (web-fetch:post_webhook) [19.9 ms]
      Gate 6 (Cross-Server Taint Breaker) -> UNTRUSTED_INGRESS (web-fetch) + SENSITIVE_DATA (prod-ops) blocked egress.
------------------------------------------------------------------------
Audit log: 18 hash-chained entries (SHA-256 chain: VALID) | Plaintext secret leaks: 0
```

In plain words: a stored token was removed from the reply of a server (2), reading `../../.env` was refused (3), a DELETE hidden in a read-only query was refused (4), and private data was not sent to an outside address (8).

```mermaid
flowchart LR
    A[AI assistant] --> W[mcpgov wrap]
    W --> S[MCP server] --> D[Files, databases, web]
    P[Policy: what is allowed] --> W
    L[Lockfile: what was approved] --> W
    V[Vault: encrypted keys] --> W
    W --> E[Audit log: what happened]
```

Each record of the log contains the digest of the one before it, so an edited record is found. With `mcpgov keys init` and `wrap --signing-key`, each record is also a signed receipt. Signing is off by default.

## Use it in CI

Add these lines to a job of a GitHub workflow:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
    with:
      persist-credentials: false
  - uses: ultragi-st/mcpgov@v0.7.0
    with:
      fail-on: "critical"
      upload-sarif: "true"
```

This writes the evidence files, verifies them and sends the findings to GitHub code scanning. The job fails if there is a critical finding. All inputs: [docs/cli.md](docs/cli.md#github-action).

## Limits

- It is not a sandbox. A server runs with the permissions of the user and can open its own connections. `wrap` sees only the messages between the assistant and the server.
- `wrap` works with local servers. Remote servers over HTTP are audited, but their traffic is not filtered.
- `lock` and `diff` compare the definitions of the tools only with `--probe`, which starts the servers.
- The checks know fixed patterns. An instruction in ordinary words, or a secret in an unknown format, can pass.
- Without signatures, whoever can write to the log can build a new one. With or without them, `verify` does not notice that the last records were removed.
- The status of a control comes from reading files. It is not a certification, and it does not replace an auditor.
- This is beta software. Changes that can break an existing setup are listed in [CHANGELOG.md](CHANGELOG.md).

## Documentation

- [Commands, policy file and GitHub Action](docs/cli.md)
- [Rules, score and change codes](docs/rules.md)
- [What `wrap` stops, what it does not, and the test for each threat](docs/threat-coverage.md)
- [Vault for API keys](docs/vault.md)
- [Control mapping](docs/control-mapping.md): EU AI Act, ISO/IEC 42001, NIST AI RMF, SOC 2, ISO/IEC 27001 and NIST SP 800-53
- [Measurements](benchmarks/RESULTS.md): 30 test cases and the time per call

## Development

```bash
uv sync --locked
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

CI runs the tests on Windows and Linux with Python 3.12 and 3.13. Pull requests also run them on macOS.

## License

[Apache-2.0](LICENSE). Please report security problems in private, as [SECURITY.md](SECURITY.md) explains.
