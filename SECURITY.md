# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories:
https://github.com/ultragi-st/mcpgov/security/advisories/new

Do not open public issues for unpatched vulnerabilities. Include a minimal reproduction fixture, the exact `mcpgov` version, and the observed vs. expected output.

## Security Boundary

`mcpgov` is an offline, zero-execution static analyzer. It never spawns MCP servers, imports target Python modules, evaluates target JavaScript/TypeScript, or makes outbound network calls.

In-scope vulnerabilities:
- Arbitrary code execution triggered while parsing untrusted JSON, TOML, Markdown, lockfiles, or Python/JS/TS source files.
- Secret value leakage from MCP `env` maps, CLI flags, HTTP headers, or URL credentials into emitted JSON, SARIF, OSCAL, or Annex IV artifacts (only key names may be emitted).
- Symlink or path-traversal escapes (`..`) reading files outside the audited root directory, or bypassing `mcpgov verify` SHA-256 digest binding.
- Denial of service via pathological JSON/TOML/AST nesting or unbounded recursion on malformed inputs.

Out of scope:
- False negatives in obfuscated or dynamically constructed runtime code (see README `Limitations & Non-Goals`).
- Vulnerabilities inside third-party MCP servers being audited.
