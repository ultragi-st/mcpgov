# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `0.4.x` | Security fixes via upgrade to `0.5.x` |
| `< 0.4.0` | No |

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories:
https://github.com/ultragi-st/mcpgov/security/advisories/new

Do not open public issues for unpatched vulnerabilities. Include a minimal reproduction fixture, the exact `mcpgov` version, and the observed vs. expected output.

## Security Boundary & Verified Invariants

### Static Analysis (`doctor`, `setup`, `audit`, `graph`, `verify`, `lock`, `diff`, `init-policy`, `harden`, `tighten`)

- **Zero execution by default:** Static commands never spawn MCP servers, import target Python modules, evaluate target JavaScript/TypeScript, or initiate network requests. Subprocess probing in `lock`/`diff`/`setup --probe` is strictly opt-in and runs with `shell=False`, scrubbed minimal environment, process-tree cleanup, and bounded time/page/byte limits.
- **Generalized secret redaction:** Secret values in MCP `env` maps, CLI flags (`--token`, `--api-key=...`, `-e KEY=VAL`), HTTP headers (`Authorization`, `X-API-Key`, `Cookie`), and embedded URI credentials/query parameters are never stored in emitted bundles, lockfiles, SARIF, OSCAL, or Annex IV artifacts (only variable/key names are retained).
- **`mcpgov verify` containment & anti-omission:** `--target` verification enforces strict relative path containment (`resolve().is_relative_to(base_root)`), rejects `..`, absolute paths, symlinks, and Windows junctions before any read or hash (preventing file-existence/hash/size oracles outside the target root), verifies sibling SARIF `evidenceDigests`/`artifacts[].hashes["sha-256"]` and OSCAL digests, fails closed when unrecorded MCP/client configs or tool manifests exist on disk, and validates SHA-256 hash chains in `.jsonl` audit logs.
- **GitHub Action hardening (`action.yml`):** Every `shell: bash` step binds GitHub Actions inputs via `env:` variables rather than interpolating `${{ inputs.* }}` directly into shell scripts, and every external `uses:` reference is pinned to an immutable 40-character commit SHA.

### Blind-Secret Encrypted Vault (`mcpgov vault` & `wrap` Gate 6B / Gate 8)

- **Envelope AEAD cryptography:** Each vault generates a random 32-byte Vault Master Key (VMK) that is never written in plaintext to disk. Every secret entry derives a distinct 256-bit key via `HKDF-SHA256` bound to `mcpgov.vault.v1.entry:<NAME>` and a 16-byte random salt, and encrypts under `AES-256-GCM` with a random 96-bit nonce.
- **Canonical scope AAD binding:** Entry AES-GCM Additional Authenticated Data binds canonical RFC-8785-style NFC-normalized JSON `{"v": 1, "vault_id", "name", "scope"}`. Any on-disk modification of `allowed_env_servers`, `allowed_calls`, `url_allow_domains`, flags, secret name, or `vault_id` deterministically fails authentication with `InvalidTag`.
- **Key custody slots:** The VMK is wrapped in one or more `AES-256-GCM` key slots authenticated with slot AAD:
  - `env_key`: `MCPGOV_VAULT_KEY` (`mcpgov-vk1-<base64url 32B>`) + `HKDF-SHA256` (stripped from every spawned child MCP server environment).
  - `passphrase`: `scrypt` (`N=32768`, `r=8`, `p=1`, `dklen=32`) via `MCPGOV_VAULT_PASSPHRASE` or hidden TTY prompt (stripped from child server env).
  - OS-local slot: Windows DPAPI (a random 32-byte KEK protected with `CryptProtectData` using `CRYPTPROTECT_UI_FORBIDDEN` and vault-bound entropy `mcpgov.vault.v1.dpapi:<vault_id>`, stored out-of-repo at `%LOCALAPPDATA%\mcpgov\keys\<vault_id>.dpapi`), or POSIX `0o600` regular-file key under `$XDG_CONFIG_HOME/mcpgov/keys` verified via `os.lstat` (rejects symlinks and group/world permissions).
- **Zero-oracle & no-export invariants:**
  - The CLI provides `init`, `set`, `list` (metadata only), `remove`, and `verify`; there is strictly **no** `get`, `read`, `export`, or `dump` command, and `vault set` rejects plaintext secret values as positional CLI arguments (`--stdin` or hidden `getpass` prompt only).
  - Wildcards (`*`) are rejected in `allowed_env_servers`, `allowed_calls`, and `url_allow_domains`.
  - Every authorization, missing-handle, or AEAD failure returns the identical `OPAQUE_DENY_MESSAGE` (no existence/scope oracle).
  - Dangerous sinks (tokenized across both tool names and field paths: `bash*`, `run_shell`, `write_text_file`, `sql_query`, `command`, `script`, etc.) and URL netloc/path/query/fragment placement (parsed via sentinelized `urlsplit` and recursive embedded/JSON URL scanning) are denied unless explicitly opted in inside AEAD-bound scope (URL netloc/userinfo interpolation is unconditionally forbidden).
  - All resolved secrets are registered in `SecretScrubber` before injection, scrubbing exact literals, `\u00XX`/`\xXX` escapes, 3-phase Base64/Base64URL (UTF-8, UTF-16LE, UTF-16BE, and MIME line-wrapped), partial/full URL `%XX`, HTML entities, UTF-8/UTF-16 hex, reversed strings, and three fixed high-entropy 12-char windows (offset 4, middle, suffix) of each secret across JSON-RPC responses, errors, `method`/`id`, non-JSON stdout, child `stderr`, taint metadata, and audit logs.

### Cross-Server Runtime Taint Tracking (`mcpgov taint` & `wrap` Gate 6)

- **Order-independent Lethal Trifecta breaker:** Sibling `mcpgov wrap` processes share `.mcpgov/session_taint.json` coordinated via cross-platform advisory sidecar locks (`msvcrt` on Windows, `fcntl` on POSIX) and atomic file replacement.
- **Tamper-evident fail-closed integrity:** Every write seals canonical NFC-normalized JSON with `state_sha256`. Any corrupted JSON, missing field, or hash mismatch causes `TaintTracker` and `mcpgov taint status` to fail closed (treating the session as holding both `UNTRUSTED_INGRESS` and `SENSITIVE_DATA`).
- **Audited resets & client-config defense:** `mcpgov taint reset` appends a hash-chained `taint_reset` record to `.mcpgov/audit.jsonl`. Hardened client policies (`mcpgov setup` / `mcpgov harden`) deny agent read/write access to `.mcpgov/**` and block agent invocation of `mcpgov taint reset*` and `mcpgov vault *`.

### Runtime Stdio Firewall (`mcpgov wrap`, Gate 8B & Ed25519 Signed Receipts)

- **What `wrap` enforces:** Scrubbed child `env` and `cwd` (`shell=False`), spawn-time blind `env_secrets`, `initialize` capability stripping, live `tools/list` projection and lockfile SHA-256 drift blocking, `tools/call`, `resources/read`, and `prompts/get` rate/size/batch/allow/deny/read-only gates, deep argument validation (`path_jail` with `realpath` containment and NTFS ADS/UNC blocking, `sql_read_only` lexer, `no_shell_meta`, `url_allow_domains`, plus post-substitution re-validation), cross-server taint circuit breaker, call-time blind secret resolution, reverse `sampling`/`elicitation` blocking, multi-encoding `stdout` + `stderr` secret scrubbing + regex redaction, **Gate 8B linear $O(N)$ runtime prompt-injection & Unicode-Tag/BiDi/homoglyph guard** across `initialize` results, `result`, `_meta`, and `error` (auto-marking `UNTRUSTED_INGRESS`), and cross-process locked NFC-normalized SHA-256 hash-chained `.mcpgov/audit.jsonl` with optional **Ed25519 asymmetric signatures** (`mcpgov keys init`, `wrap --signing-key`, `verify --pubkey` failing closed on signature-stripping downgrades).
- **Threat boundary:** `mcpgov wrap` mediates spawn environment and JSON-RPC 2.0 stdio frames. It is **not** a kernel syscall sandbox and cannot stop an already-compromised or malicious child binary from making direct OS syscalls or opening out-of-band sockets to exfiltrate data or secrets it was legitimately authorized to receive. Pair `wrap` with native OS sandboxing (Seatbelt, Bubblewrap, Windows AppContainer, or containers) when running untrusted binaries.

### In-Scope Vulnerabilities

- Arbitrary code execution triggered while parsing untrusted JSON, JSONC, TOML, YAML, Markdown, lockfiles, or Python/JS/TS source files.
- Vault AEAD authentication bypasses, scope-binding bypasses, key-slot permission/symlink bypasses, oracle leaks, or plaintext secret leakage into CLI output, artifacts, child env vars (master keys), or audit logs.
- Cross-server taint integrity bypasses, lock/race corruption causing fail-open behavior, or `taint reset` audit-chain corruption.
- Symlink, junction, NTFS ADS, UNC, or `..` path-traversal bypasses in `ingest`, `verify`, or `wrap` `path_jail`.
- SQL read-only lexer bypasses, SSRF/WHATWG URL bypasses, reverse JSON-RPC firewall bypasses, or hash-chain verification bypasses in `wrap`/`verify`.
- Shell or `GITHUB_OUTPUT` injection in `action.yml`.
- Denial of service via pathological nesting, oversized frames, or unbounded recursion on malformed inputs.

### Out of Scope

- False negatives in obfuscated or dynamically constructed runtime code or natural-language semantic paraphrasing/steganographic encodings of secrets (see `README.md` `Limitations & Non-Goals`).
- Direct OS syscalls or out-of-band network sockets made outside JSON-RPC by a compromised child binary running under `wrap` without an OS kernel sandbox.
- Vulnerabilities inside third-party MCP servers being audited.
