# mcpgov

[![CI](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml/badge.svg)](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release: v0.1.0](https://img.shields.io/badge/release-v0.1.0-0ea5e9.svg)](https://github.com/ultragi-st/mcpgov/releases/tag/v0.1.0)

Offline, zero-execution static analyzer for Model Context Protocol (MCP) configurations, agent instruction files, lockfiles, and server source code.

`mcpgov` parses MCP configs (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `codex.toml`, `opencode.json`), instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`), dependency lockfiles, and local Python/TypeScript/JavaScript server code without spawning any server or opening network connections. It constructs a compositional capability graph to detect cross-server exfiltration paths (`UNTRUSTED_INGRESS` + `SECRET_ENV`/`FS_READ`/`DB_ACCESS` + `NET_EGRESS`) and compiles deterministic evidence bundles in SARIF 2.1.0, OSCAL 1.1.2, and EU AI Act Annex IV Markdown.

## Architecture

```mermaid
flowchart LR
    Repo["Repository / MCP Workspace\n(mcp.json, fastmcp_server.py,\nAGENTS.md, lockfiles)"]
    Ingest["Static Ingest (ingest.py)\nSHA-256 digests + AST/Config parse\n(zero execution, secret-value safe)"]
    Analyze["Analyzer & Graph (analyze.py)\nSupply-chain, Config, AST, Perm,\nCompositional Flow Graph"]
    Compiler["Regulatory Compiler\nEU AI Act Art. 9-15 / Annex IV\nISO 42001 | NIST AI RMF & 600-1"]
    Bundle["AuditBundle (models.py)\nCanonical JSON + SHA-256 digests"]
    SARIF["SARIF 2.1.0\nresults.sarif.json"]
    OSCAL_AR["OSCAL 1.1.2 AR\noscal-assessment-results.json"]
    OSCAL_CD["OSCAL 1.1.2 CD\noscal-component-definition.json"]
    AnnexIV["EU AI Act Annex IV\nannex-iv.md"]
    Verify["mcpgov verify\nSchema + On-Disk SHA-256 Check"]

    Repo --> Ingest --> Analyze --> Compiler --> Bundle
    Bundle --> SARIF
    Bundle --> OSCAL_AR
    Bundle --> OSCAL_CD
    Bundle --> AnnexIV
    Bundle --> Verify
```

## Quickstart

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync --dev
```

### Audit and verify the bundled example

```bash
uv run mcpgov audit examples --out mcpgov-out --format all
uv run mcpgov verify mcpgov-out/bundle.json --target examples
```

Sample output:

```text
mcpgov audit complete: examples
  Artifacts: 3 | Servers: 3 | Flow edges: 4 | Findings: 18
  Severity: critical=4 high=11 medium=3 low=0 info=0
  Controls: satisfied=0 not_satisfied=25 needs_review=2 not_applicable=0
  Outputs:
    - json: mcpgov-out/bundle.json
    - sarif: mcpgov-out/results.sarif.json
    - oscal-ar: mcpgov-out/oscal-assessment-results.json
    - oscal-cd: mcpgov-out/oscal-component-definition.json
    - annex-iv: mcpgov-out/annex-iv.md
OK: mcpgov-out/bundle.json verified: 3 artifacts, 3 servers, 18 findings, 27 assessments (verified 3 on-disk SHA-256 digests)
```

Generated artifacts in `mcpgov-out/`:

- `bundle.json`: canonical sorted `AuditBundle` with per-file SHA-256 digests
- `results.sarif.json`: SARIF 2.1.0 for GitHub Code Scanning and IDEs
- `oscal-assessment-results.json`: OSCAL 1.1.2 Assessment Results (deterministic UUIDv5 IDs, observations, findings)
- `oscal-component-definition.json`: OSCAL 1.1.2 Component Definition modeling each MCP server
- `annex-iv.md`: EU AI Act Annex IV technical documentation draft

### Emit the compositional capability graph

```bash
uv run mcpgov graph examples --format mermaid
```

```mermaid
flowchart LR
    legacy_crm["legacy-crm\n[net_egress]"]
    ops_shell["ops-shell\n[db_access, exec_shell, fs_write, net_egress, secret_env]"]
    web_research["web-research\n[untrusted_ingress]"]
    ops_shell -->|"critical: db_access, net_egress, secret_env"| legacy_crm
    web_research -->|"critical: db_access, net_egress, secret_env, untrusted_ingress"| ops_shell
    web_research -->|"critical: exec_shell, untrusted_ingress"| ops_shell
    web_research -->|"high: db_access, secret_env, untrusted_ingress"| ops_shell
```

### Fail CI on severity threshold

```bash
uv run mcpgov audit examples --out mcpgov-out --fail-on high
```

### GitHub Action usage

```yaml
- name: Run MCP Governance Audit
  uses: ultragi-st/mcpgov@v0.1.0
  with:
    target: "."
    output-dir: "mcpgov-evidence"
    formats: "all"
    fail-on: "critical"
    verify: "true"
    upload-sarif: "true"
```

## Regulatory & Standards Mapping

Static checks mark a control `NOT_SATISFIED` when violations exist and `SATISFIED` only for technical invariants verified directly from inspected inputs. Procedural, organizational, governance, and documentation obligations always evaluate to `NEEDS_REVIEW` when no static violation is found.

### EU AI Act (Regulation (EU) 2024/1689)

| Control ID | Scope | Obligation Type | Mapped Rules |
| --- | --- | --- | --- |
| `EU-AI-ACT-ART-9` | Risk management system (compositional and supply-chain risks) | Technical / Procedural | `MCP-FLOW-001`, `MCP-FLOW-002`, `MCP-SC-001`, `MCP-SC-002` |
| `EU-AI-ACT-ART-10` | Data and data governance (secret isolation, egress control) | Technical / Governance | `MCP-CFG-003`, `MCP-CFG-004`, `MCP-FLOW-001` |
| `EU-AI-ACT-ART-11` | Technical documentation (Annex IV dossier) | Documentation | `MCP-SC-001`, `MCP-SC-002`, `MCP-CFG-001`..`005` |
| `EU-AI-ACT-ART-12` | Record-keeping and automatic event logging | Technical | `MCP-PERM-002` |
| `EU-AI-ACT-ART-13` | Transparency and provision of information to deployers | Documentation | `MCP-SC-001`, `MCP-CFG-002`, `MCP-PERM-001` |
| `EU-AI-ACT-ART-14` | Human oversight (HITL gating for destructive actions) | Procedural / Technical | `MCP-PERM-001`, `MCP-FLOW-002`, `MCP-AST-001` |
| `EU-AI-ACT-ART-15` | Accuracy, robustness, and cybersecurity | Technical | `MCP-AST-001`..`003`, `MCP-CFG-001`, `MCP-CFG-002`, `MCP-CFG-005`, `MCP-FLOW-001`, `MCP-FLOW-002` |

### ISO/IEC 42001:2023 (Annex A)

| Control Area | Mapped Rules |
| --- | --- |
| Annex A.6 (AI system life cycle and third-party supply chain) | `MCP-SC-001`, `MCP-SC-002`, `MCP-CFG-002` |
| Annex A.7 (Data for AI systems and secret/egress boundaries) | `MCP-CFG-003`, `MCP-CFG-004`, `MCP-FLOW-001` |
| Annex A.8 (Information for interested parties and transparency) | `MCP-PERM-002`, `MCP-SC-001` |
| Annex A.9 (Use of AI systems and human oversight) | `MCP-PERM-001`, `MCP-AST-001`, `MCP-FLOW-002` |
| Annex A.10 (Third-party and customer relationships) | `MCP-SC-001`, `MCP-CFG-002`, `MCP-AST-003` |

### NIST AI RMF 1.0 & NIST AI 600-1

| Function | Mapped Rules |
| --- | --- |
| GOVERN (third-party and supply-chain accountability) | `MCP-SC-001`, `MCP-SC-002`, `MCP-PERM-002` |
| MAP (context, capability inventory, attack surface) | `MCP-CFG-001`..`005`, `MCP-FLOW-001`, `MCP-FLOW-002` |
| MEASURE (static AST and compositional risk evaluation) | `MCP-AST-001`..`003`, `MCP-FLOW-001`, `MCP-FLOW-002` |
| MANAGE (HITL gating, egress allowlists, dependency pinning) | `MCP-PERM-001`, `MCP-CFG-004`, `MCP-SC-001` |

## Rule Catalog

| Rule ID | Category | Description |
| --- | --- | --- |
| `MCP-SC-001` | Supply Chain | Unpinned `npx`, `uvx`, Docker image, or mutable package reference |
| `MCP-SC-002` | Supply Chain | Missing dependency lockfile (`uv.lock`, `package-lock.json`, `requirements.txt`) |
| `MCP-CFG-001` | Config | Shell wrapper or command injection vector in MCP server launch config |
| `MCP-CFG-002` | Config | Cleartext remote HTTP transport or deprecated SSE endpoint |
| `MCP-CFG-003` | Config | Overbroad secret environment variable exposure (key names only; values never stored) |
| `MCP-CFG-004` | Config | Missing or wildcard outbound egress allowlist |
| `MCP-CFG-005` | Config | Parent-directory path traversal (`..`) in server command or arguments |
| `MCP-AST-001` | Source AST | Unsandboxed shell execution or dynamic `eval`/`exec` sink |
| `MCP-AST-002` | Source AST | Unsandboxed filesystem write in MCP tool handler |
| `MCP-AST-003` | Source AST | Unconstrained programmatic network egress in MCP tool handler |
| `MCP-PERM-001` | Permissions | Destructive tools or capabilities lacking human-in-the-loop (HITL) approval |
| `MCP-PERM-002` | Permissions | Missing audit-logging hook for MCP server |
| `MCP-FLOW-001` | Compositional | Cross-server exfiltration path (`UNTRUSTED_INGRESS` + sensitive data/secrets + `NET_EGRESS`) |
| `MCP-FLOW-002` | Compositional | Untrusted ingress bridged to unguarded shell execution |

## Limitations & Non-Goals

- Dynamic and obfuscated code: Python AST and JS/TS static parsers detect direct calls, aliased imports, and common `getattr`/`__builtins__` patterns, but cannot resolve runtime-assembled strings, dynamically loaded native extensions, or minified/obfuscated JS bundles.
- Opaque external servers: servers referenced only as container images, remote URLs, or prebuilt packages without local source cannot have their internal tool handlers audited; runtime-dependent controls remain `NEEDS_REVIEW`.
- Coarse capability flow modeling: compositional edges (`MCP-FLOW-001`, `MCP-FLOW-002`) reflect static capability overlap across configured servers rather than interprocedural taint tracking or execution-trace analysis.
- Not a runtime enforcement proxy: `mcpgov` runs offline during CI or audit preparation; it does not intercept live MCP JSON-RPC traffic, enforce egress firewalls, or prompt for HITL approval at runtime.
- Non-technical compliance obligations: organizational, governance, and legal duties under the EU AI Act, ISO 42001, and NIST AI RMF cannot be satisfied by static analysis alone and always require human review.

## Development

```bash
uv run ruff check .
uv run mypy src
uv run pytest
```

## License & Security

Licensed under [Apache-2.0](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
