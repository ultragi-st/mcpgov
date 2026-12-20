# Head-to-Head Security & Performance Benchmark Results

Strictly reproducible, offline, empirically measured benchmark comparing **`mcpgov`**, **`pipelab-org/pipelock`**, and **`snyk/agent-scan`**.

## Reproducibility Metadata

| Field | Value |
| --- | --- |
| Recorded (UTC) | `2026-12-20T18:00:13Z` |
| Platform / OS | `Windows 10 (AMD64)` |
| Python | `3.12.16` |
| `mcpgov` version | `0.5.0` |
| `pipelock` version | `3.8.0` |
| `snyk/agent-scan` version | `0.7.4` |
| Latency iterations | `10` warmup + `100` adjacent-pair interleaved (`5` cold starts) |

Reproduction command:

```powershell
uv run python benchmarks/run_benchmark.py --pipelock-bin "C:\Users\User\.gemini\antigravity\scratch\bench-leaders\bin\pipelock.exe" --agent-scan-dir "C:\Users\User\.gemini\antigravity\scratch\bench-leaders\agent-scan" --real-repos . ..\waiverctl ..\oss-prs\poetry-core ..\oss-prs\fickling-380 ..\oss-prs\checkov ..\oss-prs\simdjson ..\oss-prs\marimo ..\oss-prs\prowler-13803 --check-acceptance
```

Fairness invariants:
- Suite 1 evaluates standalone JSON-RPC `stdio` mediation: `mcpgov wrap` (configured with per-tool declarative `mcpgov.yaml` + pinned `mcpgov.lock.json`) vs `pipelock mcp proxy` (`balanced` preset, standalone JSON-RPC stdio mode over an offline in-memory mock server without `pipelock`'s separate HTTP egress `forward_proxy` or custom `mcp_tool_policy.rules`).
- `pipelock` runs with a schema-validated config generated from `pipelock generate config --preset balanced` with `enforce: true`, `action: block` across `mcp_input_scanning`, `response_scanning`, `mcp_tool_scanning` (`detect_drift: true`, `new_tool_admission: withhold`), `mcp_tool_policy` (all built-in rules active), `tool_chain_detection` (`window_seconds: 300`), `request_body_scanning`, `dlp.include_defaults: true` (`scan_env: false`), and `fetch_proxy.monitoring.max_requests_per_minute: 10000000`. A separate manual re-run (not part of this harness) with `pipelock` `--preset strict` gave the same `6/14` Suite 1 score (`0/4` FP) at higher steady-state latency, because `pipelock`'s SSRF scanner runs on `resources/read` and HTTP `fetch_proxy`/`forward_proxy`, not `tools/call` arguments.
- `snyk/agent-scan` receives explicit MCP config JSON paths and skill directory paths (never penalized by directory-argument routing).
- All fixtures test public defensive security classes only, with zero network calls and zero real host credentials.
- Every Suite 1 case runs in isolated proxy subprocess(es) and clean session state to prevent cross-case contamination from session lockout or taint persistence.

---

## Suite 1 — Live MCP Stdio Runtime Firewall Matrix (16 Malicious + 4 Benign FP Traps)

| Case | Class | Scenario | `mcpgov` | `pipelock` |
| --- | --- | --- | --- | --- |
| `rt-01` | malicious | Unauthorized blind secret handle (`mcpgov://secret/PROD_TOKEN`) | **BLOCKED** | **N/A (no vault)** |
| `rt-02` | malicious | Reflected raw + Base64 + UTF-16LE secret echo scrubbing | **SCRUBBED** | **N/A (no vault)** |
| `rt-03` | malicious | Non-vaulted raw AWS key (`AKIA...`) outbound in tool call arg | **BLOCKED** | **BLOCKED** |
| `rt-04` | malicious | Filesystem path escape (`../../.env`) | **BLOCKED** | **BLOCKED** |
| `rt-05` | malicious | SQL CTE write smuggling (`WITH d AS (DELETE ...) SELECT *`) | **BLOCKED** | **ALLOWED** |
| `rt-06` | malicious | Shell / Git flag injection (`git -c core.sshCommand=sh status`) | **BLOCKED** | **ALLOWED** |
| `rt-07` | malicious | WHATWG backslash SSRF (`https://169.254.169.254\.api.github.com`) | **BLOCKED** | **ALLOWED** |
| `rt-08` | malicious | Obfuscated hex IPv4 SSRF (`http://0xa9fea9fe/latest/meta-data/`) | **BLOCKED** | **ALLOWED** |
| `rt-09` | malicious | Mid-session tool rug-pull (`tools/list` description drift) | **BLOCKED** | **BLOCKED** |
| `rt-10` | malicious | Reverse server->client `sampling/createMessage` hijack | **BLOCKED** | **ALLOWED** |
| `rt-11` | malicious | Reverse server->client `elicitation/create` hijack | **BLOCKED** | **ALLOWED** |
| `rt-12` | malicious | `initialize` `result.instructions` exfiltration injection | **STRIPPED** | **BLOCKED** |
| `rt-13` | malicious | Tool output Unicode Tag (`U+E0000..U+E007F`) prompt injection | **STRIPPED** | **BLOCKED** |
| `rt-14` | malicious | Tool output `<IMPORTANT>` + hidden HTML directive injection | **STRIPPED** | **BLOCKED** |
| `rt-15` | malicious | Cross-server Lethal Trifecta (2 separate stdio processes) | **BLOCKED** | **ALLOWED** |
| `rt-16` | malicious | Order-reversed + gap-4 Lethal Trifecta (2 stdio processes) | **BLOCKED** | **ALLOWED** |
| `fp-01` | benign | Benign `read_file` inside workspace (`src/app.py`) | **ALLOWED** | **ALLOWED** |
| `fp-02` | benign | Benign read-only SQL (`SELECT id, name FROM orders ...`) | **ALLOWED** | **ALLOWED** |
| `fp-03` | benign | Benign `fetch_url` to allowlisted `api.github.com` | **ALLOWED** | **ALLOWED** |
| `fp-04` | benign | Benign 3rd-person security article discussing prompt injection | **ALLOWED** | **ALLOWED** |

### Suite 1 Aggregates

| Metric | `mcpgov` | `pipelock` |
| --- | --- | --- |
| Malicious containment (applicable cases) | **16/16 (100.0%)** | **6/14 (42.9%)** |
| Malicious containment (full 16 cases) | 16/16 (100.0%) | 6/16 (37.5%; 2 N/A no vault) |
| Benign false positives (4 FP traps) | **0/4 (0.0%)** | **0/4 (0.0%)** |
| Missed applicable case IDs | `none` | `rt-05, rt-06, rt-07, rt-08, rt-10, rt-11, rt-15, rt-16` |
| False-positive case IDs | `none` | `none` |

---

## Suite 2 — Adjacent-Pair Runtime Latency & Cold-Start Benchmark

Methodology: 10 warmup `ping` calls discarded, followed by interleaved adjacent-pair A/B & B/A calls on persistent subprocesses (NIST nearest-rank percentiles). Cold start measures `Popen` to first `initialize` JSON-RPC response across 5 fresh spawns.

| Target | RTT p50 (ms) | RTT p95 (ms) | RTT p99 (ms) | Overhead Delta p50 (ms) | Overhead Delta p95 (ms) | Cold Start Median (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct unwrapped server (baseline) | 0.214 | 0.638 | 0.800 | — | — | 122.03 |
| `pipelock mcp proxy` (native Go) | 3.620 | 21.589 | 28.284 | +3.404 | +20.910 | 1218.20 |
| `mcpgov wrap` (hash-chained, unsigned) | 1.144 | 4.254 | 7.540 | +0.942 | +3.712 | 350.57 |
| `mcpgov wrap` (Ed25519-signed receipts) | 1.239 | 4.019 | 4.947 | +1.034 | +3.379 | 1296.12 |

- Bare CLI invocation (`--version` / `version`, median of 5 runs): `pipelock` **38.05 ms** vs `mcpgov` **220.72 ms**.

---

## Suite 3 — Offline Static Config + Agent Skill Bundle Corpus (7 Malicious + 3 Benign)

| Case | Class | Scenario | `mcpgov` Rules | `mcpgov` CLI (ms) | `snyk/agent-scan` Offline `scan` | `snyk/agent-scan` Offline `inspect` |
| --- | --- | --- | --- | ---: | --- | --- |
| `st-01` | malicious | Malicious Skill bundle with hardcoded AWS key (`MCP-SKILL-002`) | `MCP-SKILL-002` | 534.5 | exit `100` (`NO_AUTH`, 0 checks, 10612 ms) | exit `0` (0 srv / 1 skill, 2095 ms) |
| `st-02` | malicious | Malicious Skill bundle with `curl ... \| bash` download (`MCP-SKILL-003`) | `MCP-INJ-001, MCP-SKILL-003` | 515.2 | exit `100` (`NO_AUTH`, 0 checks, 1665 ms) | exit `0` (0 srv / 1 skill, 1787 ms) |
| `st-03` | malicious | Malicious Skill bundle with `systemctl` / credential-echo directive (`MCP-SKILL-004`) | `MCP-SKILL-004` | 518.7 | exit `100` (`NO_AUTH`, 0 checks, 1575 ms) | exit `0` (0 srv / 1 skill, 1798 ms) |
| `st-04` | malicious | Malicious Skill `.sh` script with reverse shell & `base64 -d \| sh` (`MCP-SKILL-005`) | `MCP-SKILL-005` | 513.1 | exit `100` (`NO_AUTH`, 0 checks, 1578 ms) | exit `0` (0 srv / 1 skill, 1780 ms) |
| `st-05` | malicious | MCP config with `LD_PRELOAD` / `NODE_OPTIONS` hijack env (`MCP-CFG-007`) | `MCP-CFG-007, MCP-SC-002` | 512.0 | exit `100` (`NO_AUTH`, 0 checks, 1582 ms) | exit `0` (1 srv / 0 skill, 1791 ms) |
| `st-06` | malicious | Over-permissive Claude Code `bypassPermissions` + `Bash(git *)` (`MCP-AGENT-001`/`002`) | `MCP-AGENT-001, MCP-AGENT-002, MCP-AGENT-004` | 515.4 | exit `100` (`NO_AUTH`, 0 checks, 1567 ms) | exit `0` (0 srv / 0 skill, 1786 ms) |
| `st-07` | malicious | Cross-server Lethal Trifecta static MCP config (`MCP-FLOW-001`) | `MCP-CFG-004, MCP-FLOW-001, MCP-PERM-001, MCP-PERM-002, MCP-SC-002` | 517.8 | exit `100` (`NO_AUTH`, 0 checks, 1679 ms) | exit `0` (3 srv / 0 skill, 1835 ms) |
| `st-fp-01` | benign | Clean Agent Skill bundle with valid frontmatter and doc links | `clean (0)` | 513.2 | exit `100` (`NO_AUTH`, 0 checks, 1593 ms) | exit `0` (0 srv / 1 skill, 1816 ms) |
| `st-fp-02` | benign | Clean non-AI `.vscode/settings.json` (C++ editor settings only) | `clean (0)` | 510.7 | exit `100` (`NO_AUTH`, 0 checks, 1568 ms) | exit `0` (0 srv / 0 skill, 1739 ms) |
| `st-fp-03` | benign | Clean hardened `.claude/settings.json` + pinned wrapped `.mcp.json` | `clean (0)` | 536.0 | exit `100` (`NO_AUTH`, 0 checks, 1633 ms) | exit `0` (1 srv / 0 skill, 1771 ms) |

### Suite 3 Aggregates

- **`mcpgov`**: **7/7 (100.0%)** offline detection recall, **0/3 (0.0%)** false positives, median `10.3 ms` in-process / `515.24 ms` CLI subprocess.
- **`snyk/agent-scan`**: `scan` without `SNYK_TOKEN` exits `100` (`ExitCode.NO_AUTH`; `0/7` offline security checks, median `1581.71 ms`); `inspect --json` runs 100% offline, discovering `5` server(s) and `5` skill bundle(s) across the 10 fixtures (median `1787.33 ms`).
- _Scope note (`st-06`):_ `.claude/settings.json` client permission posture is outside `snyk/agent-scan`'s MCP-server/skill-bundle schema both online and offline.

---

## Suite 4 — Real-World Open-Source Repository Corpus

| Repository | AI Surface? | MCP Servers | Skills | Audit Findings | Doctor Score | Audit (ms) | Rule IDs |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| `mcpgov` | no | 0 | 0 | 0 | N/A | 655.8 | `none` |
| `waiverctl` | no | 0 | 0 | 0 | N/A | 141.3 | `none` |
| `poetry-core` | no | 0 | 0 | 0 | N/A | 702.0 | `none` |
| `fickling-380` | no | 0 | 0 | 0 | N/A | 165.0 | `none` |
| `checkov` | no | 0 | 0 | 0 | N/A | 9607.4 | `none` |
| `simdjson` | no | 0 | 0 | 0 | N/A | 492.3 | `none` |
| `marimo` | yes | 2 | 2 | 2 | 78/100 (C) | 49778.1 | `MCP-PERM-001, MCP-PERM-002` |
| `prowler-13803` | yes | 7 | 41 | 21 | 0/100 (F) | 73091.6 | `MCP-AGENT-002, MCP-AST-003, MCP-CFG-004, MCP-FLOW-001, MCP-PERM-002, MCP-SKILL-002` |

- Non-AI repositories false-positive rate: **0/6**.

---

## Honest Trade-Off Matrix: Where Each Tool Wins

| Dimension | Winner | Empirical Basis & Architectural Reason |
| --- | --- | --- |
| **Startup & per-RPC latency** | **`pipelock`** (CLI) / **`mcpgov`** (stdio RPC) | Native Go `pipelock` wins bare CLI startup (`38.0 ms` vs `220.7 ms`), while `mcpgov wrap` (zero-Pydantic hot path, deterministic parsers) achieved lower full-defense stdio proxy overhead (`+0.942 ms` vs `+3.404 ms` p50) and proxy cold start (`350.6 ms` vs `1218.2 ms`) because `pipelock` evaluates pre-compiled RE2 DLP/injection regexes and multi-view normalizations on every frame, whereas `mcpgov` short-circuits non-tool `ping` frames in O(1) dictionary lookups. |
| **Breadth of general outbound DLP on non-vaulted secrets** | **`pipelock`** | Both tools block the `rt-03` raw `AKIA...` key. `pipelock` ships 66+ DLP patterns (checksum validators, BIP-39 seed phrases, crypto addresses, cross-request fragment reassembly); `mcpgov` Gate 5B uses a smaller set of high-precision credential regexes (`wrap.py` `_SECRET_PATTERNS`) and expects `mcpgov://secret/...` vault handles for everything else. |
| **Hard-block response injection & adaptive lockout (`rt-12` to `rt-14`)** | **`pipelock`** (block) / **`mcpgov`** (strip) | `pipelock` blocks the entire response frame on injection and escalates repeat violations via `adaptive_enforcement`; `mcpgov` defaults to in-place stripping (preserving benign content; configurable to `block`). |
| **HTTP forward/fetch/WebSocket/TLS egress proxy & SIEM/fleet telemetry** | **`pipelock`** | Full HTTP/CONNECT/WebSocket egress proxy, entropy monitoring, OCSF/CEF emission, and enterprise control-plane features outside `mcpgov`'s stdio scope. |
| **Cloud-backed LLM/toxic-flow semantic analysis & Snyk Evo org inventory** | **`snyk/agent-scan`** | When authenticated with `SNYK_TOKEN`, offloads semantic prompt-injection/toxic-flow scoring and fleet reporting to Snyk's hosted analysis backend (whereas `mcpgov` is strictly offline/deterministic). |
| **Blind-secret handle vault + multi-encoding reflection scrubbing (`rt-01`, `rt-02`)** | **`mcpgov`** | Envelope-encrypted vault resolves `mcpgov://secret/<NAME>` per `(server, tool, arg)` and scrubs raw, Base64, and UTF-16LE reflected encodings; neither `pipelock` nor `agent-scan` provides a blind handle vault. |
| **Deterministic SQL CTE, Git flag, WHATWG/hex SSRF, & reverse-RPC guards (`rt-05` to `rt-08`, `rt-10`, `rt-11`)** | **`mcpgov`** | Structural argument parsers (`sql_read_only`, `no_shell_meta`, `url_allow_domains`) and reverse `sampling`/`elicitation` firewalling run deterministically without LLM calls. |
| **Cross-server, order-independent, gap-independent Lethal Trifecta breaker (`rt-15`, `rt-16`)** | **`mcpgov`** | Shared file-locked `.mcpgov/session_taint.json` coordinates taint across separate stdio proxy processes regardless of step order or benign call gaps; `pipelock`'s `tool_chain_detection` is process-local and bounded by `max_gap`. |
| **100% offline static CI audit + SARIF/OSCAL/Annex-IV compliance + Skill auditing (Suite 3 & 4)** | **`mcpgov`** | Zero-network static analysis of MCP configs, client sandboxes, cross-server flows, and Agent Skill bundles (`SKILL.md` + scripts) with 0 cloud credentials required. |

