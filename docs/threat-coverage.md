# What mcpgov stops, and what it does not

`mcpgov wrap` starts one MCP server and stands between it and the AI client. Each request and each answer passes through it. This page lists what it checks, the limit of each check and the test that shows it.

- [Threats](#threats)
- [Order of the checks](#order-of-the-checks)
- [Session state](#session-state)
- [Audit log](#audit-log)
- [Not covered](#not-covered)

## Threats

A check on tool parameters works only if the policy sets it for that tool. `mcpgov setup` adds the ones that fit each server. The names in code style are the settings of [the policy file](cli.md#policy-file).

| What can go wrong | What mcpgov does | Limit | Test |
| --- | --- | --- | --- |
| The model asks for a file outside the project, or for a protected file | `path_jail` refuses paths that leave the allowed folders, also through links, network paths and Windows alternate streams. `deny_globs` refuses files such as `.env` | Only parameters named in the policy or with a common name such as `path` | `test_path_jail_cves_windows_and_globs` |
| A query that should only read also writes | `sql_read_only` accepts one read statement. It refuses hidden writes, several statements, and functions that read files or run commands | It checks the text. It does not replace a read-only database user | `test_sql_read_only_lexer_and_cves` |
| A parameter carries a second command or a dangerous flag | `no_shell_meta` refuses shell characters and flags such as `git -c` and `find -exec` | It knows a fixed list of flags | `test_no_shell_meta_and_flag_injection` |
| A web address points to an internal service | `url_allow_domains` accepts HTTPS to the listed hosts. It refuses private addresses, also in decimal, hexadecimal or octal form, passwords in the address and backslashes | It does not look up host names. A listed name that leads to a private address is not detected | `test_url_allow_domains_and_ssrf` |
| The model calls a tool that it should not use | `allow_tools`, `deny_tools`, `read_only` and a limit of calls per minute | `read_only` relies on the tool name and on what the server says about the tool | `test_tool_access_precedence_matrix`, `test_e2e_rate_limit_and_jsonrpc_error_mode` |
| A tool changes after it was approved | Compares each tool definition with the lockfile. Refuses changed tools, new tools and repeated names | Needs the definitions in the lockfile (`mcpgov lock --probe`). A server can change its code and keep the same definition | `test_e2e_mid_session_rug_pull_and_abort_session` |
| Private data is sent out after the model read untrusted content | Blocks the outgoing call, also when the reading and the sending happen in different servers. See [Session state](#session-state) | It classifies tools by name, parameters and what the server says | `test_e2e_cross_server_lethal_trifecta_two_concurrent_subprocesses` |
| An answer contains hidden instructions for the model | Removes or blocks invisible characters, orders in HTML comments, false system tags, images that carry data in their address, and direct orders to ignore earlier instructions | It knows fixed patterns. An order in ordinary words passes | `test_e2e_gate8b_all_vectors_and_signed_audit_receipts` |
| An answer contains a secret | Replaces vault secrets, also when they are encoded, and 15 known kinds of secret | See [Not covered](#not-covered) | `test_e2e_multi_encoding_reflection_scrubber_over_stdio` |
| The model sends a secret to a server | Refuses the call | Only the known kinds | `test_gate5b_blocks_outbound_plaintext_credentials_without_leaking_to_audit` |
| A server reads secrets from the environment | The server receives 16 basic variables, such as `PATH`, and the ones in `allow_env` | A server can still read files that the user can read | `test_e2e_spawn_time_env_secrets_injection_and_demo_server_scrub` |
| A server asks the model or the user for something | Refuses the request, unless the policy allows it | | `test_e2e_all_eight_gates_and_audit_tamper` |

The tests are in `tests/`. To run one: `uv run pytest -k test_path_jail_cves_windows_and_globs`.

The known kinds of secret are private keys, tokens of AWS, Stripe, GitHub, Anthropic, OpenAI, Slack, GitLab, npm, Google and PyPI, bearer tokens, JSON Web Tokens, and passwords inside addresses.

## Order of the checks

For a tool call:

1. Message size and form.
2. Calls per minute.
3. Has the tool changed, or is it new?
4. Allow and deny lists, then `read_only`.
5. Parameter checks.
6. Known secrets in the request.
7. Session state.
8. Vault names are replaced by their values, and the parameter checks run again.
9. The decision goes to the audit log, and the call goes to the server.

The first refusal stops the call. The model receives a text such as `[mcpgov] Denied by policy (path_jail): ...`.

Resources and prompts follow a shorter path. A resource is always limited to the project folder and to the allowed hosts, even without a rule. The allow and deny lists and `read_only` apply only to tools.

## Session state

The state records two facts: the session read untrusted content, or it read private data. All servers of the project share it. It lasts 15 minutes by default.

| The session has read | What is refused |
| --- | --- |
| No untrusted content | Nothing, because of this check |
| Untrusted content | Tools that write to other systems, and tools that delete or run things |
| Untrusted content and private data | Also any other call that sends data out, such as a web request |

- Web pages, issues and messages count as untrusted. Databases, vault secrets and, by default, project files count as private.
- Until something untrusted has been read, sending data out is allowed.
- If the state file was edited or cannot be read, both facts count as true.
  Test: `test_e2e_tampered_taint_state_fails_closed_and_warn_mode`.
- `tool_tags` in the policy corrects a wrong classification.

## Audit log

`wrap` writes one line to `.mcpgov/audit.jsonl` for each tool call, resource and prompt, allowed or refused, and for each thing that it blocks or removes. A plain request for the list of tools leaves no record.

| Field | Content |
| --- | --- |
| `seq`, `ts` | Number and UTC time |
| `server`, `method`, `tool` | What was called |
| `event`, `decision`, `rule`, `reason`, `severity` | What was decided and why |
| `args_sha256` | Digest of the parameters. The parameters are not stored, but `reason` can quote a refused path or address |
| `secret_handles` | Names of the vault secrets in the call, never values |
| `prev_sha256`, `entry_sha256` | Digest of the previous record and of this one |
| `run_nonce`, `policy_sha256`, `key_id`, `ed25519_sig` | Only when signing is on: session, policy digest, key and signature |

Each record contains the digest of the one before it, so `mcpgov verify` finds a record that was edited, or removed from the middle.
Test: `test_verify_audit_jsonl_detects_all_tamper_modes` in `tests/test_policy_harden.py`.

What a valid log does not prove:

- That nobody rewrote it. Whoever can write to the file can build a new chain. Signatures prevent this if that person cannot read the private key. Signing is off by default: see [keys](cli.md#keys).
- That it is complete. If the last records are removed, the rest is still valid, with or without signatures. To detect this, copy the last `entry_sha256` to a system that the same people cannot edit.
- Who asked. No field names the person or the model.
- What happened outside `wrap`. A server that starts without it leaves no record.

## Not covered

- mcpgov is not a sandbox. A server runs with the permissions of the user. It can open its own connections and read files without a message that mcpgov can see. For a server that you do not trust, add a container or the isolation of the operating system.
- Remote servers over HTTP or SSE are audited, but their traffic is not filtered.
- The built-in tools of the AI client, such as its terminal, do not pass through `wrap`. `mcpgov harden` restricts them through the client settings.
- A secret that is paraphrased, or encoded in a way that mcpgov does not know, is not removed. For vault secrets it knows the plain text, JSON escapes, Base64, percent encoding, HTML entities, hexadecimal, reversed text and three 12-character pieces of long values. Other known secrets are found only in plain text.
- A file with `[REDACTED:mcpgov` markers cannot be written back through `wrap`. This avoids losing the original value, but it also blocks files that contain that text on purpose.
- Public example secrets, such as the ones in the AWS documentation, and placeholder passwords of local databases are not removed.

[benchmarks/RESULTS.md](../benchmarks/RESULTS.md) has the results of 30 test cases and the time per call. The cases were written for mcpgov, so they do not measure how many real attacks would pass.
