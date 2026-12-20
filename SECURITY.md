# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes via upgrade to `0.2.x` |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories:
https://github.com/ultragi-st/mcpgov/security/advisories/new

Do not open public issues for unpatched vulnerabilities. Include a minimal reproduction fixture, the exact `mcpgov` version, and the observed vs. expected output.

## Security Boundary & Verified Invariants

### Static Analysis (`audit`, `graph`, `verify`, `lock`, `diff`, `init-policy`, `harden`, `tighten`)

- **Zero execution by default:** Static commands never spawn MCP servers, import target Python modules, evaluate target JavaScript/TypeScript, or initiate network requests. Subprocess probing in `lock`/`diff` is strictly opt-in via `--probe` and runs with `shell=False`, scrubbed minimal environment, process-tree cleanup, and bounded time/page/byte limits.
- **Generalized secret redaction:** Secret values in MCP `env` maps, CLI flags (`--token`, `--api-key=...`, `-e KEY=VAL`), HTTP headers (`Authorization`, `X-API-Key`, `Cookie`), and embedded URI credentials/query parameters are never stored in emitted bundles, lockfiles, SARIF, OSCAL, or Annex IV artifacts (only variable/key names are retained).
- **`mcpgov verify` containment & anti-omission:** `--target` verification enforces strict relative path containment (`resolve().is_relative_to(base_root)`), rejects `..`, absolute paths, symlinks, and Windows junctions before any read or hash (preventing file-existence/hash/size oracles outside the target root), verifies sibling SARIF `evidenceDigests`/`artifacts[].hashes["sha-256"]` and OSCAL digests, fails closed when unrecorded MCP/client configs or tool manifests exist on disk, and validates SHA-256 hash chains in `.jsonl` audit logs.
- **GitHub Action hardening (`action.yml`):** Every `shell: bash` step binds GitHub Actions inputs via `env:` variables rather than interpolating `${{ inputs.* }}` directly into shell scripts, and every external `uses:` reference is pinned to an immutable 40-character commit SHA.

### Runtime Stdio Firewall (`mcpgov wrap`)

- **What `wrap` enforces:** Scrubbed child `env` and `cwd` (`shell=False`), `initialize` capability stripping, live `tools/list` projection and lockfile SHA-256 drift blocking, `tools/call` rate/size/batch/allow/deny/read-only gates, deep argument validation (`path_jail` with `realpath` containment and NTFS ADS/UNC blocking, `sql_read_only` lexer, `no_shell_meta`, `url_allow_domains`), reverse `sampling`/`elicitation` blocking, outbound secret redaction, and SHA-256 hash-chained `.mcpgov/audit.jsonl`.
- **Threat boundary:** `mcpgov wrap` mediates spawn environment and JSON-RPC 2.0 stdio frames. It is **not** a kernel syscall sandbox and cannot stop a compromised or malicious child binary from making direct OS syscalls or opening network sockets outside JSON-RPC. Pair `wrap` with native OS sandboxing (e.g., Seatbelt/Bubblewrap/`sandbox-runtime` or containers) when running untrusted binaries.

### In-Scope Vulnerabilities

- Arbitrary code execution triggered while parsing untrusted JSON, JSONC, TOML, YAML, Markdown, lockfiles, or Python/JS/TS source files.
- Secret value leakage from MCP configs, flags, headers, URIs, or `wrap` tool outputs into artifacts or audit logs.
- Symlink, junction, NTFS ADS, UNC, or `..` path-traversal bypasses in `ingest`, `verify`, or `wrap` `path_jail`.
- SQL read-only lexer bypasses, reverse JSON-RPC firewall bypasses, or hash-chain verification bypasses in `wrap`/`verify`.
- Shell or `GITHUB_OUTPUT` injection in `action.yml`.
- Denial of service via pathological nesting, oversized frames, or unbounded recursion on malformed inputs.

### Out of Scope

- False negatives in obfuscated or dynamically constructed runtime code (see `README.md` `Limitations & Non-Goals`).
- Direct OS syscalls made outside JSON-RPC by a malicious child binary running under `wrap` without an OS kernel sandbox.
- Vulnerabilities inside third-party MCP servers being audited.
