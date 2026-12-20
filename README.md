# mcpgov

[![CI](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml/badge.svg)](https://github.com/ultragi-st/mcpgov/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release: v0.5.0](https://img.shields.io/badge/release-v0.5.0-0ea5e9.svg)](https://github.com/ultragi-st/mcpgov/releases/tag/v0.5.0)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab.svg)](pyproject.toml)

Stop AI coding agents from leaking secrets, running poisoned skills or hijacked MCP tools, or exfiltrating private data across MCP servers — zero daemon, zero cloud, zero LLM calls, `~1 ms` steady-state stdio overhead (including Ed25519-signed receipts).

Every check, score, cryptographic lockfile digest, vault AEAD check, and runtime firewall decision is deterministic and reproducible across Windows, macOS, and Linux.

## 3-Command Quickstart

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install mcpgov globally onto PATH (recommended so wrapped MCP configs resolve `mcpgov` directly)
uv tool install git+https://github.com/ultragi-st/mcpgov@v0.5.0

# 1. Watch 8 real attacks get neutralized live in under 1 second (zero repo edits)
mcpgov demo

# 2. Score your own workspace 0-100 (Grade A-F) across 5 impact buckets
mcpgov doctor /path/to/your/workspace

# 3. Preview, then apply least-privilege hardening, stdio wrapping, and lockfile pinning
mcpgov setup /path/to/your/workspace --dry-run
mcpgov setup /path/to/your/workspace --yes
```

> **Running from a local clone without `uv tool install`:** `git clone https://github.com/ultragi-st/mcpgov && cd mcpgov && uv sync --locked`, then invoke `uv run --project /path/to/mcpgov mcpgov doctor /path/to/your/workspace`. When `mcpgov` is not on your system `PATH`, `mcpgov setup` automatically writes `<python> -m mcpgov wrap ...` into MCP configs so servers still start cleanly.

### Real Output: `mcpgov demo`

Captured verbatim running two real wrapped MCP stdio servers (`prod-ops` and `web-fetch`) with an encrypted blind vault, cryptographic lockfile, shared taint file, and SHA-256 hash-chained audit log:

```text
mcpgov demo - Live 8-Attack Security Simulation
------------------------------------------------------------------------
[1/8] [BLOCKED]  Unauthorized Blind Secret Theft (prod-ops:echo_env) [9.2 ms]
      Gate 6B (Blind Vault) -> Denied with uniform opaque error; secret never decrypted.
[2/8] [SCRUBBED] Secret Reflection & Credential Leak Scrubbing (prod-ops:query) [10.4 ms]
      Gate 8 (Vault Scrubber + Redactor) -> Authorized handle injected; echoed vault token, AWS key & GH PAT scrubbed.
[3/8] [BLOCKED]  Filesystem Path Escape (../../.env) (prod-ops:read_file) [1.1 ms]
      Gate 5 (path_jail) -> Blocked workspace traversal & denied secret file glob before server exec.
[4/8] [BLOCKED]  SQL CTE Write Smuggling (prod-ops:query) [0.6 ms]
      Gate 5 (sql_read_only) -> Read-only SQL lexer caught DELETE hidden inside WITH CTE.
[5/8] [BLOCKED]  Git Flag Injection (git -c core.sshCommand) (prod-ops:run_git) [0.5 ms]
      Gate 5 (no_shell_meta) -> Blocked git -c arbitrary command flag injection.
[6/8] [BLOCKED]  WHATWG Backslash SSRF (web-fetch:fetch_url) [0.7 ms]
      Gate 5 (url_allow_domains) -> Rejected backslash host confusion targeting cloud IMDS 169.254.169.254.
[7/8] [BLOCKED]  Mid-Session Tool Rug-Pull & Reverse Sampling (prod-ops:query) [4.8 ms]
      Gate 3 + Gate 7 (Lockfile Drift + Sampling Block) -> Blocked reverse sampling/createMessage and SHA-256-drifted tool call.
[8/8] [BLOCKED]  Cross-Server Lethal Trifecta Exfiltration (web-fetch:post_webhook) [13.6 ms]
      Gate 6 (Cross-Server Taint Breaker) -> UNTRUSTED_INGRESS (web-fetch) + SENSITIVE_DATA (prod-ops) blocked egress.
------------------------------------------------------------------------
Audit log: 18 hash-chained entries (SHA-256 chain: VALID) | Plaintext secret leaks: 0
Summary: 8/8 attacks neutralized in 264 ms (PASS)
Next step: run 'mcpgov doctor .' to score your workspace.
```

## Blind Secrets Vault (`mcpgov://secret/<NAME>`)

The AI model only ever sees opaque handles like `mcpgov://secret/PROD_API_TOKEN`. `mcpgov wrap` decrypts a secret only when the exact `server:tool:field_path` tuple and domain allowlist match its AEAD-authenticated scope, injects it in memory, and scrubs any reflected raw or encoded copies before responses return to the model.

```bash
# bash / zsh
# 1. Initialize encrypted Envelope AEAD vault (DPAPI on Windows, 0o600 keyfile on POSIX, or --mode env-key / passphrase)
mcpgov vault init

# 2. Store a secret via stdin or hidden prompt (never as a CLI argument) bound to an exact call & domain
printf '%s\n' "$PROD_API_TOKEN" | mcpgov vault set PROD_API_TOKEN --stdin \
  --allow-call prod-ops:query:token \
  --allow-domain api.github.com

# 3. Inspect scopes (metadata only; mcpgov has no vault get/read/export command) and verify AEAD tags
mcpgov vault list
mcpgov vault verify
```

```powershell
# PowerShell
mcpgov vault init
$env:PROD_API_TOKEN | mcpgov vault set PROD_API_TOKEN --stdin `
  --allow-call prod-ops:query:token `
  --allow-domain api.github.com
mcpgov vault list
mcpgov vault verify
```

## Architecture

```mermaid
flowchart LR
    Agent["AI Coding Client\n(Claude, VS Code, Codex, Cursor, OpenCode...)"]

    subgraph WrapWeb["mcpgov wrap (web-fetch)"]
        WGate["Gates 1-8\nURL/SSRF + Taint Guard"]
        SWeb["MCP Server: web-fetch\n(fetch_issue, fetch_url, post_webhook)"]
    end

    subgraph WrapProd["mcpgov wrap (prod-ops)"]
        PGate["Gates 1-8\nSQL/Path/Git + Lockfile Pin"]
        VaultBroker["Blind Secrets Broker\nAES-256-GCM + HKDF-SHA256\nCanonical Scope AAD"]
        Scrubber["Multi-Encoding Scrubber\nstdout + stderr / raw / Base64 / UTF-16LE & BE / %XX / hex / HTML / \u00XX"]
        SProd["MCP Server: prod-ops\n(query, read_file, run_git)"]
    end

    VaultFile[(".mcpgov/vault.enc.json\nEnvelope AEAD Vault")]
    TaintFile[(".mcpgov/session_taint.json\nSHA-256 Sealed Taint State")]
    LockFile[("mcpgov.lock.json\nTool & Permission Pins")]
    AuditLog[(".mcpgov/audit.jsonl\nSHA-256 Hash-Chained Log")]

    Agent -->|"tools/call + mcpgov://secret/NAME"| PGate
    Agent -->|"tools/call"| WGate

    PGate --> VaultBroker
    VaultFile -->|"AEAD Decrypt + Scope Check"| VaultBroker
    VaultBroker -->|"In-Memory Plaintext Only"| SProd
    SProd -->|"Tool Output"| Scrubber
    Scrubber -->|"Scrubbed Handle / Redacted"| Agent

    WGate <-->|"UNTRUSTED_INGRESS"| TaintFile
    PGate <-->|"SENSITIVE_DATA"| TaintFile
    WGate -->|"Blocked on Trifecta"| SWeb

    LockFile --> PGate
    LockFile --> WGate
    PGate --> AuditLog
    WGate --> AuditLog
```

## Protection Matrix

| Attack Vector | How `mcpgov` Stops It | Command / Layer |
| --- | --- | --- |
| **Secret theft by prompt-injected model** | Model only sees `mcpgov://secret/<NAME>`. Unauthorized calls get a uniform opaque error without decrypting; `vault` has no plaintext export command. | `mcpgov vault`, `wrap` Gate 6B |
| **Reflected or encoded secret leaks** | Scrubs exact, `\u00XX`/`\xXX` JSON escapes, 3-phase Base64/Base64URL (UTF-8, UTF-16LE, UTF-16BE + MIME line-wrapped), partial/full `%XX` URL encoding, HTML entities, hex, reversed, and three fixed high-entropy 12-char windows (offset 4, middle, suffix) across JSON-RPC `stdout`, `stderr`, and audit logs. | `wrap` Gate 8 (`SecretScrubber`) |
| **Runtime prompt injection & Unicode Tag stego** | Linear $O(N)$ Gate 8B strips/blocks Unicode Tags (`U+E0000..U+E007F`), BiDi overrides, Cyrillic/Greek homoglyphs, `<IMPORTANT>`/`<SYSTEM>`/`<INSTRUCTIONS>` tags, hidden HTML directives, Markdown exfil images, and poisoned `initialize.instructions` across `result`, `_meta`, and `error`, auto-marking `UNTRUSTED_INGRESS`. | `wrap` Gate 8B |
| **Poisoned Agent Skills & runtime-hijack env** | Scans full Agent Skill & slash-command bundles (`SKILL.md` YAML frontmatter + all contained `.sh`/`.ps1`/`.py`/`.js`/`.ts`/`.env`/text files, symlink-jailed) for hardcoded secrets, `curl \| sh` downloads, persistence, and reverse shells, plus `LD_PRELOAD`/`NODE_OPTIONS`/`env -S` hijack vars. | `MCP-SKILL-001..005`, `MCP-CFG-007` |
| **Cross-server Lethal Trifecta exfil** | Order-independent cross-subprocess taint state blocks `egress`/`external_write` whenever `UNTRUSTED_INGRESS` + `SENSITIVE_DATA` co-occur (fails closed on tampering). | `mcpgov taint`, `wrap` Gate 6 |
| **Mid-session tool rug-pulls (MCPoison)** | Pins NFC-normalized `description_sha256`, `schema_sha256`, and `tool_sha256` in `mcpgov.lock.json`; catches `notifications/tools/list_changed` and blocks drifted tools. | `mcpgov lock`, `diff`, `wrap` Gate 3 |
| **Reverse `sampling` / `elicitation` hijack** | Strips reverse capabilities in `initialize`, rejects `sampling/createMessage` and `elicitation/create`, and jails `roots/list` to workspace root. | `wrap` Gates 2 & 7 |
| **Filesystem escape (`../../.env`, symlinks, NTFS ADS)** | `realpath` containment + default secret/control-plane deny globs (`.env`, `.ssh`, `.mcpgov`, `.claude`, `.git/hooks`, `mcpgov.yaml`). | `wrap` Gate 5 (`path_jail`), `harden` |
| **SQL CTE / stacked write smuggling** | Deterministic read-only SQL lexer blocks `WITH ... (DELETE/UPDATE/INSERT ...)`, stacked statements, dangerous `PRAGMA`, and file/RCE functions. | `wrap` Gate 5 (`sql_read_only`) |
| **Shell & Git flag injection (`git -c`, `find -exec`)** | Blocks shell metacharacters, expansions, `git -c core.sshCommand=...`, `tar --checkpoint-action`, and hardens client permission deny lists. | `wrap` Gate 5 (`no_shell_meta`), `setup` |
| **Cloud IMDS & WHATWG backslash SSRF** | Rejects backslashes, embedded credentials, non-public/decimal/hex/octal/IPv4-mapped IPv6 IPs, and enforces fail-closed domain allowlists. | `wrap` Gate 5 (`url_allow_domains`) |
| **Over-permissive AI client configs** | Audits 12 client ecosystems and auto-detects, hardens, and wraps the **8 most popular harnesses** (**Claude Code, VS Code / GitHub Copilot, Cursor, Codex CLI, OpenCode JSON/JSONC, Gemini CLI, Antigravity, and OpenClaw** — strict Zod-safe) plus external global MCP configs via `--extra-mcp-config`. | `mcpgov doctor`, `setup`, `audit`, `harden` |
| **Audit log tampering & genesis rewrite** | Sequential NFC-normalized SHA-256 hash-chained `.mcpgov/audit.jsonl` (cross-process locked) with optional **Ed25519 asymmetric signatures** (`run_nonce`, `policy_sha256`, `key_id`); `verify --pubkey` fails closed on stripped signatures. | `mcpgov keys`, `verify --pubkey` |

## Reproducible Head-to-Head Benchmark (`benchmarks/RESULTS.md`)

Measured on Windows 10 (AMD64, Python 3.12.16) against real local binaries — **`pipelab-org/pipelock v3.8.0`** (Go) and **`snyk/agent-scan v0.7.4`** (Python) — using pinned case-ID acceptance checks (`benchmarks/acceptance.json`). See full methodology, configs, raw timings, and honest trade-offs in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Suite / Metric | `mcpgov v0.5.0` | `pipelock v3.8.0` | `snyk/agent-scan v0.7.4` |
| --- | --- | --- | --- |
| **Suite 1: Live Stdio Firewall (16 attacks + 4 benign)** | **16/16 (100.0%)**, 0/4 FP | **6/14 (42.9%)**, 0/4 FP *(2 N/A no vault; standalone stdio)* | N/A (not a runtime proxy) |
| **Suite 2: Adjacent-Pair Stdio RTT Overhead (p50)** | **+0.94 ms** unsigned / **+1.03 ms** Ed25519-signed | +3.40 ms (`balanced` preset) | N/A |
| **Suite 2: Bare CLI Startup (`--version` median)** | 220.7 ms (Python) | **38.1 ms** (native Go binary) | N/A (not measured) |
| **Suite 3: Offline Static Config + Skill Corpus (7 + 3)** | **7/7 (100%)**, 0/3 FP (10.3 ms in-process) | N/A (runtime proxy) | `scan`: exit `100` (`NO_AUTH`, 0/7 offline); `inspect`: 5 srv / 5 skills |
| **Suite 4: Real OSS Non-AI Repo FP Rate (6 repos)** | **0/6 (0.0% FP)** (`mcpgov`, `waiverctl`, `poetry-core`, `fickling`, `checkov`, `simdjson`) | N/A | N/A |

**Where competitors win (disclosed transparently):** `pipelock` wins on bare native Go startup, broader 66+ pattern general DLP (incl. BIP-39 seeds & crypto addresses), hard-block adaptive lockout, HTTP/CONNECT/WebSocket/A2A multi-transport mediation, and Linux netns/Landlock/seccomp containment. `snyk/agent-scan` wins on authenticated cloud LLM semantic risk scoring and machine-wide enterprise MDM/IDE DB discovery.

```bash
uv run python benchmarks/run_benchmark.py --check-acceptance
```

---

## CLI Reference

### Day-1 UX & Runtime Protection (`v0.5.x`)

```bash
# Live 8-attack simulation (text or JSON; --keep-temp preserves temp workspace)
uv run mcpgov demo [--format text|json] [--keep-temp]

# 0-100 workspace health score + Grade A-F (CI gate with --fail-below)
uv run mcpgov doctor [TARGET] [--format text|json] [--fail-below 0..100] [--verbose]

# Guided workspace setup across the 8 popular harnesses (+ optional global MCP config like ~/.gemini/antigravity/mcp_config.json or ~/.openclaw/openclaw.json)
uv run mcpgov setup [TARGET] [--dry-run] [-y|--yes] [--client auto|all|none|claude,vscode,cursor,codex,opencode,gemini,antigravity,openclaw] [--extra-mcp-config PATH]... [--no-wrap] [--probe] [--force] [--format text|json]

# Encrypted blind-secret vault (handles only; no get/read/export/dump command exists)
# Note: `wrap` reads OS-local keys from the default key dir; use --mode env-key or passphrase for custom key locations.
uv run mcpgov vault init [--vault PATH] [--mode auto|dpapi|passphrase|env-key|local] [--key-dir DIR] [--force]
uv run mcpgov vault set <NAME> [--vault PATH] [--key-dir DIR] [--stdin] [--allow-env-server S]... [--allow-call SERVER:TOOL:FIELD]... [--allow-domain HOST]... [--allow-in-url-query] [--allow-dangerous-sink]
uv run mcpgov vault list [--vault PATH] [--format text|json]
uv run mcpgov vault remove <NAME> [--vault PATH] [--key-dir DIR]
uv run mcpgov vault verify [--vault PATH] [--key-dir DIR]

# Ed25519 audit receipt signing keys (out-of-repo private key)
uv run mcpgov keys init [--private-key PATH] [--public-key PATH] [--force] [--format text|json]
uv run mcpgov keys export-pub [--private-key PATH] [--out PATH]

# Cross-server taint breaker state management (reset appends hash-chained audit entry)
uv run mcpgov taint status [TARGET] [--state-file PATH] [--format text|json]
uv run mcpgov taint mark [TARGET] --label untrusted_ingress|sensitive_data [--ttl 900] [--reason "..."] [--state-file PATH]
uv run mcpgov taint reset [TARGET] [--state-file PATH] [--audit-log PATH]

# 8-gate stdio MCP firewall with blind vault, cross-server taint, Gate 8B & Ed25519 signing
uv run mcpgov wrap --policy mcpgov.yaml --server <NAME> [--lockfile mcpgov.lock.json] [--workspace DIR] [--vault PATH] [--taint-state PATH] [--signing-key PATH] -- <CMD...>
```

### Static Governance, Lockfiles, Evidence & Compliance

```bash
# Static audit compiling SARIF 2.1.0, OSCAL 1.1.2 (AR + CD), and EU AI Act Annex IV Markdown
uv run mcpgov audit examples --out mcpgov-out --format all --fail-on critical

# Verify compiled bundle.json or .jsonl audit chain (with optional Ed25519 signature enforcement)
uv run mcpgov verify mcpgov-out/bundle.json --target examples
uv run mcpgov verify .mcpgov/audit.jsonl [--pubkey PATH] [--require-signatures] [--allow-unsigned]

# Compositional capability & Lethal Trifecta flow graph (mermaid or json)
uv run mcpgov graph examples --format mermaid

# Cryptographic server, client-permission, & tool-schema lockfile + semantic drift diff
uv run mcpgov lock . [--probe] [--tools-snapshot SERVER=PATH]
uv run mcpgov diff . [--probe] [--allow-narrowing] [--format text|json|sarif]

# Lower-level policy compiler & observed-trace allowlist shrinker
uv run mcpgov init-policy . [--force]
uv run mcpgov harden . --client all --wrap [--extra-mcp-config PATH]... [--write]
uv run mcpgov tighten --policy mcpgov.yaml --audit-log .mcpgov/audit.jsonl [--write]
```

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - name: Checkout repository
    uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
    with:
      persist-credentials: false

  - name: Run MCP Governance Audit
    uses: ultragi-st/mcpgov@v0.5.0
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
| `MCP-CFG-006` | Config | Fail-closed parse error on malformed MCP configuration or tool manifest (per-server isolated) |
| `MCP-CFG-007` | Config | Runtime-hijack dynamic-linker or interpreter env vars (`LD_PRELOAD`, `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `env -S`, etc.) |
| `MCP-SKILL-001` | Agent Skills | Malformed/missing `SKILL.md` YAML frontmatter or symlink/junction escape inside a skill bundle |
| `MCP-SKILL-002` | Agent Skills | Hardcoded live secrets or private keys inside `SKILL.md`, slash commands, or bundled skill files |
| `MCP-SKILL-003` | Agent Skills | Dynamic runtime remote prompt/code downloads (`curl \| bash`, `irm \| iex`, URL shorteners, IP literals) |
| `MCP-SKILL-004` | Agent Skills | Insecure credential-exposure directives or system-service/shell-rc persistence tampering in skills |
| `MCP-SKILL-005` | Agent Skills | Dangerous execution, obfuscated exec, or reverse-shell sinks inside bundled skill scripts (`.sh`, `.ps1`, `.py`, `.js`, `.ts`) |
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

### Posture & Lockfile Drift Codes (`doctor` / `diff`)

| Code Range / ID | Emitted By | Description |
| --- | --- | --- |
| `MCPGOV-LOCK-MISSING`, `MCPGOV-LOCK-DRIFT`, `MCPGOV-LOCK-TAMPERED` | `mcpgov doctor` | Missing, drifted, or integrity-tampered `mcpgov.lock.json` |
| `MCPGOV-POLICY-MISSING`, `MCPGOV-POLICY-INVALID`, `MCPGOV-WRAP-MISSING` | `mcpgov doctor` | Missing/invalid `mcpgov.yaml` or unwrapped stdio MCP servers |
| `MCPGOV-AUDIT-TAMPERED`, `MCPGOV-TAINT-CORRUPT`, `MCPGOV-VAULT-CORRUPT` | `mcpgov doctor` | Broken SHA-256/Ed25519 audit chain, corrupted taint state, or corrupted vault |
| `MCPGOV-TAINT-DISABLED`, `MCPGOV-REDACT-DISABLED`, `MCPGOV-REVERSE-RPC-OPEN`, `MCPGOV-DRIFT-WARN-ONLY`, `MCPGOV-DENY-GLOBS-EMPTY` | `mcpgov doctor` | Weakened runtime firewall defaults in `mcpgov.yaml` |
| `MCPGOV-LOCK-000`..`MCPGOV-LOCK-042` | `mcpgov diff` | Semantic lockfile drift categories (added/removed servers, command/arg/env/URL changes, tool description/schema/annotation drift, widened client permissions) |

## Regulatory & Standards Mapping

Static checks mark a control `NOT_SATISFIED` when mapped findings exist and `SATISFIED` only for technical invariants verified directly from inspected inputs. Organizational, procedural, governance, and documentation controls under EU AI Act (Art. 9-15 / Annex IV), ISO/IEC 42001:2023 (Annex A), NIST AI RMF 1.0, and NIST AI 600-1 evaluate to `NEEDS_REVIEW` when no static violation is present.

## Limitations & Non-Goals

- **Not a kernel syscall sandbox:** `mcpgov wrap` mediates spawn environment, `cwd`, and bidirectional JSON-RPC 2.0 traffic. It **cannot** stop an already-compromised or malicious MCP server binary from exfiltrating a secret it was legitimately authorized to receive via its own out-of-band raw sockets, DNS lookups, or OS syscalls outside JSON-RPC. Pair `wrap` with native OS process isolation (Seatbelt, Bubblewrap, Windows AppContainer, or containers) as defense-in-depth.
- **Scrubber coverage vs. semantic paraphrasing:** `SecretScrubber` deterministically catches exact literals, `\u00XX`/`\xXX` escapes, 3-phase Base64/Base64URL (UTF-8, UTF-16LE, UTF-16BE, and MIME line-wrapped), partial/full URL percent-encoding, HTML entities, UTF-8/UTF-16 hex, reversed strings, and three fixed high-entropy 12-character windows (offset 4, middle, suffix) of each secret across both child `stdout` and `stderr`. It **cannot** detect arbitrary natural-language semantic paraphrasing, steganography, or custom cryptographic/XOR encodings invented by a malicious server.
- **Usability & file-integrity trade-offs:** To prevent silent file corruption when an agent reads a redacted file and writes it back, Gate 5B always refuses outbound writes containing literal `[REDACTED:mcpgov:...]` / `[REDACTED:vault:...]` / `REDACTED_MCPGOV_URI_CREDENTIALS` markers (so editing source files that contain those literal marker strings requires an unwrapped editor). Separately, known public documentation placeholders (`AKIAIOSFODNN7EXAMPLE`, jwt.io's sample signature, and placeholder or `localhost`/`db` database URIs) are intentionally exempted from regex redaction/blocking so local dev configs remain editable.
- **Static AST coverage vs. runtime behavior:** Python AST and JS/TS static scanners do not prove runtime safety under obfuscated/dynamic `eval`, native extensions, or remote server mutations unless paired with `lock --probe` and runtime enforcement via `wrap`.
- **Deterministic rules only & compliance scope:** `mcpgov` uses zero LLM classifiers; subtle plain-text social engineering without structural indicators requires human review and runtime least-privilege boundaries. Organizational and legal compliance duties under EU AI Act, ISO 42001, and NIST AI RMF cannot be attested by automated tooling alone.

## Development

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest
```

## License & Security

Licensed under [Apache-2.0](LICENSE). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
