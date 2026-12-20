# mcpgov

[![CI](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml/badge.svg)](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release: v0.2.0](https://img.shields.io/badge/release-v0.2.0-0ea5e9.svg)](https://github.com/ultragi-st/mcpgov/releases/tag/v0.2.0)

Offline, deterministic least-privilege governance engine for Model Context Protocol (MCP) servers and AI coding clients.

No cloud account, API keys, or LLM classifiers. Every check, diff, lockfile hash, and runtime firewall decision is deterministic and reproducible across Windows, macOS, and Linux.

## Capabilities

1. **Cross-Client Static Permission & MCP Audit (`audit`, `graph`, `verify`)**
   - Audits MCP configs, client permission profiles, agent instructions (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.github/copilot-instructions.md`), tool manifests, lockfiles, and Python/TypeScript/JavaScript server code with zero execution.
   - Covers 9 client ecosystems: **Claude Code**, **Cursor / Grok Build**, **VS Code Copilot**, **Codex CLI**, **OpenCode**, **Gemini CLI**, **Cline**, **Roo Code**, and **Windsurf** (including JSONC comments/trailing commas).
   - Scans instructions and tool descriptions for Trojan Unicode (zero-width, BiDi overrides, Unicode Tags), hidden HTML directives, dishonest `ToolAnnotations`, and cross-server Lethal Trifecta exfiltration paths (`UNTRUSTED_INGRESS` + private data/secrets + `NET_EGRESS`).
   - Compiles canonical SHA-256-bound evidence in **SARIF 2.1.0**, **OSCAL 1.1.2** (Assessment Results + Component Definition), and **EU AI Act Annex IV** Markdown. `verify` validates bundle schemas, on-disk digests, sibling SARIF/OSCAL exports, unrecorded config additions, and `.jsonl` audit hash chains.

2. **Git-Native Cryptographic Schema & Permission Lockfile (`lock`, `diff`)**
   - Pins MCP server specs, sanitized args, env key names, client permission profiles, and tool definition digests (`description_sha256`, `schema_sha256`, `tool_sha256`) into a tamper-evident `mcpgov.lock.json` (`lockfile_sha256`).
   - Offline by default (accepts `--tools-snapshot SERVER=PATH`), with opt-in isolated `--probe` (scrubbed env, `shell=False`, bounded timeout/pages/bytes) to defeat MCPoison and tool-description rug-pulls.
   - `diff` classifies drift into `RUG_PULL_SUSPECT`, `PRIVILEGE_ESCALATION`, `PRIVILEGE_REDUCTION`, and `METADATA_CHANGE` in `text`, `json`, or `sarif` formats (`--allow-narrowing` permits pure privilege reductions).

3. **Zero-Daemon Stdio Least-Privilege Firewall (`wrap`)**
   - Dual-thread JSON-RPC 2.0 stdio proxy enforcing 8 deterministic gates with Windows/macOS/Linux parity:
     1. Spawn `env` & `cwd` scrubbing (`shell=False`, allowlisted env names only)
     2. `initialize` capability downgrade (strips `sampling`, `elicitation`, `roots`)
     3. `tools/list` projection & live SHA-256 lockfile verification + `tools/list_changed` guard
     4. `tools/call` gate (batch rejection, frame size cap, rate limit, allow/deny/read-only enforcement)
     5. Deep argument validators (`path_jail` with `realpath` containment + NTFS ADS/UNC checks, `sql_read_only` lexer, `no_shell_meta`, `url_allow_domains`, regex rules)
     6. Configurable deny responses (`tool_error` or `jsonrpc_error`)
     7. Reverse server-to-client firewall (blocks `sampling/createMessage` and `elicitation/create`, jails `roots/list`)
     8. Outbound secret redaction + SHA-256 hash-chained `.mcpgov/audit.jsonl`

4. **Actionable Least-Privilege Compiler & Trace Shrinker (`init-policy`, `harden`, `tighten`)**
   - `init-policy`: fingerprints stack and MCP configs to emit a read-only-by-default `mcpgov.yaml`.
   - `harden`: generates unified diffs (or applies atomically with `--write`) for Claude Code, OpenCode, Codex CLI, and VS Code Copilot permission/sandbox configs, and optionally rewrites stdio MCP configs to route through `mcpgov wrap` (`--wrap`).
   - `tighten`: shrinks `allow_tools` in `mcpgov.yaml` down to tools actually observed as allowed in `.mcpgov/audit.jsonl`.

## Architecture

```mermaid
flowchart LR
    Repo["Workspace\n(MCP configs, client settings,\ninstructions, server code)"]
    Ingest["Static Ingest (ingest.py + clients.py)\n9 clients, JSONC, AST, SHA-256"]
    Analyze["Rule Engine & Flow Graph (analyze.py)\n21 rules + Lethal Trifecta"]
    Evidence["Evidence & Verify\nSARIF 2.1.0 | OSCAL 1.1.2 | Annex IV"]
    Lock["Lockfile Engine (lock.py)\nmcpgov lock / diff"]
    Policy["Hardening Compiler (policy.py)\ninit-policy | harden | tighten"]
    Wrap["Stdio Firewall (wrap.py)\n8 gates + hash-chained audit.jsonl"]

    Repo --> Ingest --> Analyze --> Evidence
    Ingest --> Lock
    Ingest --> Policy --> Wrap
    Lock --> Wrap
    Wrap --> Policy
```

## Quickstart

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync --locked
```

### Static Audit, Verification, Lockfile & Policy Demo

```bash
uv run mcpgov audit examples --out mcpgov-out --format all
uv run mcpgov verify mcpgov-out/bundle.json --target examples
uv run mcpgov lock examples -o mcpgov-out/mcpgov.lock.json
uv run mcpgov diff examples --lockfile mcpgov-out/mcpgov.lock.json
uv run mcpgov init-policy examples -o mcpgov-out/mcpgov.yaml
```

Verbatim CLI output:

```text
mcpgov audit complete: examples
  Artifacts: 3 | Servers: 3 | Client profiles: 0 | Flow edges: 5 | Findings: 18
  Severity: critical=5 high=10 medium=3 low=0 info=0
  Controls: satisfied=0 not_satisfied=25 needs_review=2 not_applicable=0
  Outputs:
    - json: mcpgov-out/bundle.json
    - sarif: mcpgov-out/results.sarif.json
    - oscal-ar: mcpgov-out/oscal-assessment-results.json
    - oscal-cd: mcpgov-out/oscal-component-definition.json
    - annex-iv: mcpgov-out/annex-iv.md
OK: mcpgov-out/bundle.json verified: 3 artifacts, 3 servers, 18 findings, 27 assessments (verified 3 on-disk SHA-256 digests)
mcpgov lock complete: mcpgov-out/mcpgov.lock.json
  Servers locked: 3 (tools captured: 0 across 0 server(s))
  Client profiles locked: 0
  lockfile_sha256: dea9196715559c029e9a71d8f1abcbb6c40e1b5bdba447cfb8a12a242c52d73a
mcpgov lock diff: PASS (allow_narrowing=false)
Summary: total=0 rug_pull=0 escalation=0 reduction=0 metadata=0
No lockfile drift detected.
mcpgov policy initialized: mcpgov-out/mcpgov.yaml (3 server(s))
```

### Closed-Loop Least-Privilege Workflow

```bash
# 1. Generate default read-only policy and harden client configs (dry-run first, then --write)
uv run mcpgov init-policy .
uv run mcpgov harden . --client all --wrap --write

# 2. Pin server configs, client profiles, and live tool schemas (opt-in --probe)
uv run mcpgov lock . --probe

# 3. Gate CI against rug-pulls and permission escalations
uv run mcpgov diff . --probe --format sarif

# 4. Run a stdio MCP server through the 8-gate runtime firewall
uv run mcpgov wrap --policy mcpgov.yaml --server postgres --lockfile mcpgov.lock.json -- \
  npx -y @modelcontextprotocol/server-postgres@0.6.2

# 5. Verify hash-chained runtime audit log and shrink policy to observed tools
uv run mcpgov verify .mcpgov/audit.jsonl
uv run mcpgov tighten --policy mcpgov.yaml --audit-log .mcpgov/audit.jsonl --write
```

### Capability Graph

```bash
uv run mcpgov graph examples --format mermaid
```

```mermaid
flowchart LR
    legacy_crm["legacy-crm\n[net_egress]"]
    ops_shell["ops-shell\n[db_access, exec_shell, fs_write, net_egress, secret_env]"]
    web_research["web-research\n[net_egress, untrusted_ingress]"]
    ops_shell -->|"critical: db_access, net_egress, secret_env"| legacy_crm
    ops_shell -->|"critical: db_access, net_egress, secret_env"| web_research
    web_research -->|"critical: db_access, net_egress, secret_env, untrusted_ingress"| ops_shell
    web_research -->|"critical: exec_shell, untrusted_ingress"| ops_shell
    web_research -->|"high: db_access, secret_env, untrusted_ingress"| ops_shell
```

### GitHub Action

```yaml
steps:
  - name: Checkout repository
    uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
    with:
      persist-credentials: false

  - name: Run MCP Governance Audit
    uses: ultragi-st/mcpgov@v0.2.0
    with:
      target: "."
      output-dir: "mcpgov-evidence"
      formats: "all"
      fail-on: "critical"
      verify: "true"
      upload-sarif: "true"
```

## Rule Catalog

| Rule ID | Category | Description |
| --- | --- | --- |
| `MCP-SC-001` | Supply Chain | Unpinned `npx`, `uvx`, `docker`, `deno`, `pipx`, or mutable package reference |
| `MCP-SC-002` | Supply Chain | Missing dependency lockfile (`uv.lock`, `package-lock.json`, `requirements.txt`) |
| `MCP-CFG-001` | Config | Shell wrapper, inline interpreter eval (`python -c`, `node -e`, `pwsh -enc`), or command injection |
| `MCP-CFG-002` | Config | Cleartext non-loopback HTTP transport or deprecated SSE endpoint |
| `MCP-CFG-003` | Config | Overbroad secret environment variable exposure (key names only; values never stored) |
| `MCP-CFG-004` | Config | Missing or wildcard outbound egress allowlist |
| `MCP-CFG-005` | Config | Workspace-escaping `..` traversal or overbroad host/container mount |
| `MCP-CFG-006` | Config | Fail-closed parse error on malformed MCP configuration or tool manifest |
| `MCP-AST-001` | Source AST | Unsandboxed shell execution or dynamic `eval`/`exec` sink |
| `MCP-AST-002` | Source AST | Unsandboxed filesystem write in MCP tool handler |
| `MCP-AST-003` | Source AST | Unconstrained programmatic network egress in MCP tool handler |
| `MCP-PERM-001` | Permissions | Destructive tools or capabilities lacking human-in-the-loop (HITL) approval |
| `MCP-PERM-002` | Permissions | Missing audit-logging hook for privileged MCP server |
| `MCP-FLOW-001` | Compositional | Cross-server Lethal Trifecta exfiltration path (`UNTRUSTED_INGRESS` + data/secrets + `NET_EGRESS`) |
| `MCP-FLOW-002` | Compositional | Untrusted ingress bridged to unguarded shell execution |
| `MCP-AGENT-001` | Client Permissions | Unrestricted agent auto-approve, `bypassPermissions`/yolo mode, or non-deterministic classifier auto |
| `MCP-AGENT-002` | Client Permissions | Shell allowlist permitting wildcards, interpreters, or flag-injectable binaries (`git -c`, `find -exec`, `tar`) |
| `MCP-AGENT-003` | Client Permissions | Auto-approved edits lacking `DENY` protection on agent control-plane files (`.claude/**`, `.mcp.json`, `.git/hooks/**`) |
| `MCP-AGENT-004` | Client Permissions | Committed repo execution hooks, auto-project MCP (`CVE-2025-59536`), external dirs, or unprotected secret paths |
| `MCP-AGENT-005` | Client Permissions | Client config footguns (`legacy_conflict`, deprecated keys, `${file:...}`) or cross-client privilege asymmetry |
| `MCP-INJ-001` | Prompt / Unicode | Trojan Unicode (zero-width, BiDi, Tag chars), hidden HTML directives, or dangerous shell directives |
| `MCP-SCHEMA-001` | Tool Schema | Dishonest `ToolAnnotations` (`readOnlyHint=true` on mutating tool) or unconstrained high-risk `inputSchema` params |

## Regulatory & Standards Mapping

Static checks mark a control `NOT_SATISFIED` when mapped findings exist and `SATISFIED` only for technical invariants verified directly from inspected inputs. Organizational, procedural, governance, and documentation controls under EU AI Act (Art. 9-15 / Annex IV), ISO/IEC 42001:2023 (Annex A), NIST AI RMF 1.0, and NIST AI 600-1 evaluate to `NEEDS_REVIEW` when no static violation is present.

## Limitations & Non-Goals

- **`mcpgov wrap` is a protocol and spawn-boundary firewall, not a kernel syscall sandbox:** `wrap` mediates child `env`, `cwd`, and bidirectional JSON-RPC 2.0 traffic. It does **not** confine a trojanized native binary that opens arbitrary sockets or reads arbitrary files outside JSON-RPC; pair `wrap` with native OS sandboxing (e.g., Seatbelt/Bubblewrap/`sandbox-runtime` on macOS/Linux or Windows AppContainer/containers).
- **Static AST coverage vs. runtime behavior:** Python AST and JS/TS static scanners do not prove runtime safety under obfuscated/dynamic `eval`, native extensions, or remote server mutations unless paired with `lock --probe` and runtime enforcement via `wrap`.
- **Deterministic rules only:** `mcpgov` makes zero cloud calls, requires no API keys, and uses no LLM classifiers; subtle semantic prompt-injection attacks in plain natural language without structural/Unicode indicators require human review and runtime least-privilege boundaries.
- **Non-technical compliance duties:** Organizational, legal, and governance clauses in the EU AI Act, ISO 42001, and NIST AI RMF cannot be attested by static analysis alone.

## Development

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest
```

## License & Security

Licensed under [Apache-2.0](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
