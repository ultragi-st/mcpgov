# Security policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.6.x | Yes |
| 0.5.x and older | No. Please upgrade to 0.6.x |

## Report a vulnerability

Report it in private through GitHub: https://github.com/ultragi-st/mcpgov/security/advisories/new

Please do not open a public issue for a problem that has no fix yet. Include:

- the version (`mcpgov --version`) and the operating system
- a small example that shows the problem, without real secrets
- what you expected and what happened

## What counts as a vulnerability

- A command that should only read files starts a server or runs code from the project. Only `wrap`, `demo` and the `--probe` option start servers.
- A vault secret reaches the model, the screen, the audit log, an evidence file or a server that is not allowed to receive it.
- A path, a query, an address or a command gets past a check of `wrap` that should refuse it.
- `lock`, `diff` or `wrap` accepts a tool definition that changed.
- `verify` accepts a log or a bundle that was edited, except for the cases in [Audit log](docs/threat-coverage.md#audit-log).
- mcpgov reads or writes outside the project folder through a link or `..`.
- An input of `action.yml` runs a command.
- A small file or message makes mcpgov hang or use up the memory.

## What does not count

- The limits listed in [Not covered](docs/threat-coverage.md#not-covered). For example, a server that opens its own connections.
- Problems in the MCP servers that you check. Report them to their authors.
- A rule that misses a risky pattern or reports a safe one. Open a normal issue.

How the protection works: [docs/threat-coverage.md](docs/threat-coverage.md) and [docs/vault.md](docs/vault.md).
