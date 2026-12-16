# mcpgov

**Zero-execution, offline MCP & Agent Governance Evidence Compiler.**

`mcpgov` statically inspects Model Context Protocol (MCP) configurations (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `codex.toml`, `opencode.json`), instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`), dependency lockfiles, and MCP server source code (Python AST & TypeScript/JavaScript) without executing any server or making network calls. It builds a compositional capability graph to detect cross-server **Lethal Trifecta** paths (`UNTRUSTED_INGRESS` + `SECRET_ENV`/`FS_READ`/`DB_ACCESS` + `NET_EGRESS`) and compiles tamper-evident compliance artifacts in **SARIF 2.1.0**, **OSCAL 1.1.2**, and **EU AI Act Annex IV** formats.

## Architecture

```mermaid
flowchart LR
    Repo["Repository / MCP Workspace\n(mcp.json, fastmcp_server.py,\nAGENTS.md, lockfiles)"]
    Ingest["Static Ingest (ingest.py)\nSHA-256 digests + AST/Config parse\n(Zero execution, secret-value safe)"]
    Analyze["Analyzer & Graph (analyze.py)\nSupply-chain, Config, AST, Perm,\nLethal Trifecta Flow Graph"]
    Compiler["Regulatory Compiler\nEU AI Act Art. 9-15 / Annex IV\nISO 42001 | NIST AI RMF & 600-1"]
    Bundle["AuditBundle (models.py)\nImmutable, referential integrity"]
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

### Install with `uv`

```bash
uv sync --dev
```

### Audit the bundled insecure example

```bash
uv run mcpgov audit examples --out mcpgov-out --format all
```

This generates deterministic governance artifacts in `mcpgov-out/`:
- `bundle.json` — Canonical sorted `AuditBundle` with SHA-256 artifact digests
- `results.sarif.json` — SARIF 2.1.0 for GitHub Code Scanning / IDE integration
- `oscal-assessment-results.json` — OSCAL 1.1.2 Assessment Results (UUIDv5 IDs, observations, findings)
- `oscal-component-definition.json` — OSCAL 1.1.2 Component Definition modeling each MCP server
- `annex-iv.md` — EU AI Act Annex IV Technical Documentation dossier

### Verify bundle integrity against on-disk files

```bash
uv run mcpgov verify mcpgov-out/bundle.json --target examples
```

Re-validates the bundle schema, referential integrity, sibling SARIF/OSCAL exports, and recomputes every recorded file's SHA-256 digest on disk.

### Emit the compositional capability graph

```bash
uv run mcpgov graph examples --format mermaid
```

### Fail CI on severity threshold

```bash
uv run mcpgov audit examples --out mcpgov-out --fail-on high
```

### Use as a GitHub Action

```yaml
- name: Run MCP Governance Audit
  uses: ./
  with:
    target: "."
    output-dir: "mcpgov-evidence"
    formats: "all"
    fail-on: "critical"
    verify: "true"
    upload-sarif: "true"
```

## Regulatory & Standards Mapping

`mcpgov` enforces **zero false-green inflation**: purely static checks can mark a control `NOT_SATISFIED` when violations are detected or `SATISFIED` for purely technical static invariants, while procedural, organizational, governance, and documentation obligations always evaluate to `NEEDS_REVIEW` when no static violation is found.

### EU AI Act (Regulation (EU) 2024/1689)

| Control ID | Scope | Obligation Type | Mapped Rules |
| --- | --- | --- | --- |
| `EU-AI-ACT-ART-9` | Risk management system (compositional & supply-chain risks) | Technical / Procedural | `MCP-FLOW-001`, `MCP-FLOW-002`, `MCP-SC-001`, `MCP-SC-002` |
| `EU-AI-ACT-ART-10` | Data & data governance (secret isolation, egress control) | Technical / Governance | `MCP-CFG-003`, `MCP-CFG-004`, `MCP-FLOW-001` |
| `EU-AI-ACT-ART-11` | Technical documentation (**Annex IV** evidence dossier) | Documentation | `MCP-SC-001`, `MCP-SC-002`, `MCP-CFG-001`..`004` |
| `EU-AI-ACT-ART-12` | Record-keeping & automatic event logging | Technical | `MCP-PERM-002` |
| `EU-AI-ACT-ART-13` | Transparency & provision of information to deployers | Documentation | `MCP-SC-001`, `MCP-CFG-002`, `MCP-PERM-001` |
| `EU-AI-ACT-ART-14` | Human oversight (HITL gating for destructive actions) | Procedural / Technical | `MCP-PERM-001`, `MCP-FLOW-002`, `MCP-AST-001` |
| `EU-AI-ACT-ART-15` | Accuracy, robustness & cybersecurity | Technical | `MCP-AST-001`, `MCP-AST-002`, `MCP-AST-003`, `MCP-CFG-001`, `MCP-CFG-002`, `MCP-FLOW-001`, `MCP-FLOW-002` |

### ISO/IEC 42001:2023 (AI Management System — Annex A)

| Control Area | Mapped Rules |
| --- | --- |
| Annex A.6 (AI system life cycle & third-party supply chain) | `MCP-SC-001`, `MCP-SC-002`, `MCP-CFG-002` |
| Annex A.7 (Data for AI systems & secret/egress boundaries) | `MCP-CFG-003`, `MCP-CFG-004`, `MCP-FLOW-001` |
| Annex A.8 (Information for interested parties & transparency) | `MCP-PERM-002`, `MCP-SC-001` |
| Annex A.9 (Use of AI systems & human oversight) | `MCP-PERM-001`, `MCP-AST-001`, `MCP-FLOW-002` |
| Annex A.10 (Third-party and customer relationships) | `MCP-SC-001`, `MCP-CFG-002`, `MCP-AST-003` |

### NIST AI RMF 1.0 & NIST AI 600-1 (GenAI Profile)

| Function / Category | Mapped Rules |
| --- | --- |
| **GOVERN** (Third-party & supply-chain accountability) | `MCP-SC-001`, `MCP-SC-002`, `MCP-PERM-002` |
| **MAP** (Context, capability inventory & attack surface) | `MCP-CFG-001`..`004`, `MCP-FLOW-001`, `MCP-FLOW-002` |
| **MEASURE** (Static AST & compositional risk evaluation) | `MCP-AST-001`..`003`, `MCP-FLOW-001`, `MCP-FLOW-002` |
| **MANAGE** (HITL gating, egress allowlists, pinning) | `MCP-PERM-001`, `MCP-CFG-004`, `MCP-SC-001` |

## Rule Catalog

| Rule ID | Category | Description |
| --- | --- | --- |
| `MCP-SC-001` | Supply Chain | Unpinned `npx`, `uvx`, Docker image, or mutable package ref |
| `MCP-SC-002` | Supply Chain | Missing dependency lockfile (`uv.lock`, `package-lock.json`, `requirements.txt`) |
| `MCP-CFG-001` | Config | Shell wrapper / command injection vector in MCP server launch config |
| `MCP-CFG-002` | Config | Cleartext remote HTTP transport or deprecated SSE endpoint |
| `MCP-CFG-003` | Config | Overbroad secret environment variable exposure (key names only, values never stored) |
| `MCP-CFG-004` | Config | Missing or wildcard outbound egress allowlist |
| `MCP-AST-001` | Source AST | Unsandboxed shell execution or dynamic `eval`/`exec` sink |
| `MCP-AST-002` | Source AST | Unsandboxed filesystem write in MCP tool handler |
| `MCP-AST-003` | Source AST | Unconstrained programmatic network egress in MCP tool handler |
| `MCP-PERM-001` | Permissions | Destructive tools/capabilities lacking human-in-the-loop (HITL) approval |
| `MCP-PERM-002` | Permissions | Missing audit-logging hook for privileged MCP server |
| `MCP-FLOW-001` | Compositional | **Lethal Trifecta** (`UNTRUSTED_INGRESS` + sensitive data/secrets + `NET_EGRESS`) |
| `MCP-FLOW-002` | Compositional | Untrusted ingress bridged to unguarded shell execution |

## Development

```bash
uv run ruff check .
uv run mypy src
uv run pytest
```
