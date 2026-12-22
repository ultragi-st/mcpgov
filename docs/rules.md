# Rules

`mcpgov audit` and `mcpgov doctor` read files. They do not start MCP servers and do not use the network.
Each finding has a rule id, a severity, a file, a reason and a fix.

- [What is read](#what-is-read)
- [Server packages](#server-packages): MCP-SC
- [Server configuration](#server-configuration): MCP-CFG
- [Server source code](#server-source-code): MCP-AST
- [Approval and logging](#approval-and-logging): MCP-PERM
- [Combinations of servers](#combinations-of-servers): MCP-FLOW
- [AI client settings](#ai-client-settings): MCP-AGENT
- [Instructions and tool definitions](#instructions-and-tool-definitions): MCP-INJ, MCP-SCHEMA
- [Agent skills](#agent-skills): MCP-SKILL
- [Doctor codes and score](#doctor-codes-and-score)
- [Lockfile change codes](#lockfile-change-codes)

The rules look for known patterns. A clean result means that no rule matched. It does not mean that a server is safe.

## What is read

| Kind | Files |
| --- | --- |
| MCP server configuration | `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `codex.toml`, `mcp_config.json`, `openclaw.json`, `opencode.json`, `opencode.jsonc`, and the MCP files under `.agent`, `.cline`, `.codeium/windsurf`, `.codex`, `.cursor`, `.gemini`, `.github`, `.kiro`, `.openclaw`, `.roo` and `.vscode` |
| AI client settings | `managed-settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/permissions.json`, `.cursor/cli.json`, `.cursor/cli-config.json`, `.gemini/settings.json`, `.vscode/settings.json`, `.zed/settings.json`, `.devcontainer/devcontainer.json` |
| Instructions | `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md` |
| Code and packages | Python and JavaScript/TypeScript server code, tool manifests, skill folders with their scripts, package lockfiles |

Values of secrets are not copied into the results. Only the names of the variables are kept.
Test: `test_env_secret_values_never_leak_into_env_keys_or_exports` in `tests/test_redteam.py`.

If a server is started through `mcpgov wrap`, the audit also looks at the command behind it. It gives credit for path limits, logging and read-only access only when the policy file is valid and inside the audited folder.

## Server packages

### MCP-SC-001

A server starts from a package version that can change. High. Critical when a one-off runner also asks for `latest`.

Covers `npx`, `pnpx`, `bunx`, `pnpm`, `npm`, `yarn`, `uvx`, `uv`, `pipx`, `docker`, `podman` and `deno`, and references such as `latest`, `next`, `main`, `*` or a version range.

Fix: use an exact version, a 40-character commit SHA or a SHA-256 digest.

### MCP-SC-002

There are servers but no package lockfile. Medium.

Accepts `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `bun.lockb`, `Cargo.lock` or `go.sum`. This is not the same as `mcpgov.lock.json`.

Limit: any `requirements.txt` is accepted. The rule does not check that it has pinned versions or hashes.

## Server configuration

### MCP-CFG-001

The configuration starts a shell or inline code. Critical.

Covers `sh -c`, `cmd /c`, PowerShell command and file flags, `python -c`, `node -e`, `deno eval`, `perl -e`, `ruby -e`, `git -c core.*`, `find -exec` and shell characters such as `|`, `;` and `$( )`.

Fix: start the server program directly, with its arguments as a list.

### MCP-CFG-002

Traffic is not encrypted, or the transport is deprecated. High for `http://` to another machine. Medium for the old SSE transport.

### MCP-CFG-003

A server receives more secrets than it should. High.

Covers secrets given to an unpinned package, three or more secret variables, names that suggest administrator access, two or more secrets together with risky capabilities, and secrets given to a server that reads outside content, runs commands or writes data without human approval.

### MCP-CFG-004

A server can use the network and no list of allowed hosts exists, or the list is a wildcard. High.

A remote server with one HTTPS address is not reported.

### MCP-CFG-005

A path or mount reaches outside the project. High. Critical for `--privileged`, the Docker socket or a mount of `/`.

Covers `..` that leaves the project folder, broad mounts and `--network=host`.

### MCP-CFG-006

A configuration file or tool manifest cannot be read. Medium. High when it is a symlink that leaves the project.

The file is reported instead of being skipped, so a broken file does not look like a clean one.

### MCP-CFG-007

A server environment sets a variable that can load other code. Critical or high.

- Critical: `LD_PRELOAD`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONHOME`, `RUBYOPT`, `PERL5OPT`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `DOTNET_STARTUP_HOOKS`, `BASH_ENV`, `PROMPT_COMMAND`, `ENV`, `ZDOTDIR`, `IFS`, `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`.
- High: `PATH`, `PATHEXT`, `COMSPEC`, `PYTHONPATH`, `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`.

## Server source code

### MCP-AST-001

Server code runs shell commands or evaluates code, and no sandbox is declared. High. Critical when the same server also reads outside content or uses `eval`.

### MCP-AST-002

Server code writes files without a folder limit. High. Medium when a human must approve.

A valid `path_jail` rule in the policy counts as a folder limit.

### MCP-AST-003

Server code sends network requests without a list of allowed hosts. High.

## Approval and logging

### MCP-PERM-001

A tool can delete, write or run commands without human approval. High. Critical for shell access together with destructive tools. Medium when writes are limited to the project folder and there is no shell or database access.

### MCP-PERM-002

A server leaves no audit log. High when it runs commands, uses a database or holds secrets. Medium otherwise.

`mcpgov wrap` with a valid `audit_log` in the policy counts as logging.

## Combinations of servers

### MCP-FLOW-001

The servers together can read untrusted content, read private data and send data out. Critical.

Each server can look harmless alone. The rule reports the combination, unless a human must approve or the outgoing hosts are limited.
Test: `test_three_server_baseline_lethal_trifecta_detected` in `tests/test_redteam.py`.

### MCP-FLOW-002

Untrusted content can reach a server that runs shell commands, without human approval. Critical.

## AI client settings

### MCP-AGENT-001

The AI client acts without asking. Critical. Medium when a model, not a person, decides what to approve.

Covers bypass and "yolo" modes, an OpenCode setup that allows everything by default, `trust=true` or `approval=auto` on a server, and a Cursor allowlist with `*`.

### MCP-AGENT-002

The list of allowed shell commands is too wide. Critical or high.

- Critical: a wildcard, any shell, and `docker`, `kubectl`, `node`, `npx`, `podman`, `python` or `uvx` with a wide pattern or an inline-code flag.
- High: wide patterns for `git`, `find`, `tar`, `awk`, `curl`, `sed` or `wget`, because their flags can run other programs or send files.

### MCP-AGENT-003

The AI client can edit its own guardrails. Critical.

Reported when file edits are approved automatically and there is no deny rule for all of `.claude/**`, `.mcp.json`, `.cursor/**`, `.vscode/**`, `.git/hooks/**`, `.git/config` and `mcpgov.*`.

### MCP-AGENT-004

The repository can run commands or read secrets on the machine of whoever opens it. Critical or high.

- Critical: hooks or helper commands committed to the repository, MCP servers of the project enabled automatically, or a helper command that produces request headers.
- High: folders outside the project, web addresses approved with a wildcard, or no sandbox and no deny rules for `.env*`, `~/.ssh` and `~/.aws`.

### MCP-AGENT-005

A client setting does not do what it seems to do, or one client is much looser than the others. High, medium or info.

Covers conflicting old and new settings, `danger-full-access`, `${file:...}` references, misspelled or deprecated keys, client files that cannot be read, and VS Code sandbox settings that have no effect on Windows.

## Instructions and tool definitions

### MCP-INJ-001

An instruction file or tool description contains hidden or dangerous text. Critical for invisible or direction-changing Unicode characters. High for the rest.

Covers orders inside HTML comments, flags that skip permissions, downloads piped to a shell, and text that tells the model to ignore its instructions. Instruction files over 2 MB are not read.

### MCP-SCHEMA-001

A tool describes itself wrongly, or accepts free text where a command goes. High for a tool marked read-only or not destructive that can write, run commands or change a database. Medium for a text parameter named `cmd`, `code`, `command`, `query`, `script`, `shell` or `sql` with no limits on its value, and for a destructive tool that accepts any extra parameter.

## Agent skills

A skill is a folder with a `SKILL.md` file and, often, scripts. The text files and scripts in it are read. Nothing in it is run.

### MCP-SKILL-001

The skill header is missing or wrong, or a link leaves the skill folder. Medium for the header. High for the link. The target of the link is not read.

### MCP-SKILL-002

A skill contains a real-looking secret. Critical.

Covers private keys and tokens for AWS, Anthropic, OpenAI, GitHub, GitLab, npm, Google, PyPI and Slack, and random-looking values given to a secret name. Placeholders are ignored. The value is not printed.

### MCP-SKILL-003

A skill downloads code or instructions when it runs. High.

Covers downloads piped to a shell or interpreter, raw code links, links to a bare IP address, link shorteners, and remote scripts or prompt files.

### MCP-SKILL-004

A skill exposes credentials or installs something that stays on the machine. High.

Covers orders to print secret files or variables, services, scheduled tasks, registry changes, `chmod +s` and changes to shell start-up files.

### MCP-SKILL-005

A skill script opens a remote shell or runs hidden code. Critical for reverse shells and encoded commands. High for `eval`, `Invoke-Expression`, `child_process.exec` and similar calls.

Covers Python, JavaScript, TypeScript, shell, PowerShell and batch files, and files without an extension that start with `#!`.

## Doctor codes and score

`mcpgov doctor` adds these codes about mcpgov's own files.

| Code | Severity | Meaning |
| --- | --- | --- |
| `MCPGOV-LOCK-MISSING` | medium | No `mcpgov.lock.json` |
| `MCPGOV-LOCK-DRIFT` | high or medium | Something changed since the lockfile was made. High when a tool changed or access grew |
| `MCPGOV-LOCK-TAMPERED` | critical | The lockfile fails its own checksum |
| `MCPGOV-POLICY-MISSING` | medium | No `mcpgov.yaml` |
| `MCPGOV-POLICY-INVALID` | high | The policy cannot be used |
| `MCPGOV-WRAP-MISSING` | medium | A local server does not run through `mcpgov wrap` |
| `MCPGOV-TAINT-DISABLED` | high | Data-flow blocking is not set to `enforce` |
| `MCPGOV-REDACT-DISABLED` | high | Secrets in tool output are not redacted |
| `MCPGOV-REVERSE-RPC-OPEN` | high | Servers can ask the model or the user for input |
| `MCPGOV-DRIFT-WARN-ONLY` | medium | A changed tool causes a warning, not a block |
| `MCPGOV-DENY-GLOBS-EMPTY` | high | No file patterns are blocked |
| `MCPGOV-AUDIT-TAMPERED` | critical | The audit log fails verification |
| `MCPGOV-TAINT-CORRUPT` | critical | The data-flow state file fails its checksum |
| `MCPGOV-VAULT-CORRUPT` | high | The vault file cannot be read |

The score starts at 100 and loses points per finding. The first finding of a rule costs the most, repeats cost less, and each rule has a cap.

| Cause | First | Each repeat | Cap |
| --- | --- | --- | --- |
| Critical finding | 18 | 6 | 36 per rule |
| High finding | 10 | 4 | 22 per rule |
| Medium finding | 4 | 2 | 10 per rule |

Problems with mcpgov's own files, listed above, cost points too. The score cannot be higher than 69 while there is a critical finding or a broken checksum. A folder with no AI configuration has no score. The score is this project's own measure. It is not a standard, and it is useful only to compare a workspace with itself over time.

## Lockfile change codes

`mcpgov diff` compares the workspace with `mcpgov.lock.json`. Codes start with `MCPGOV-LOCK-`.

| Codes | Group | Examples |
| --- | --- | --- |
| 000 to 006 | Tool changed after approval, critical | Lockfile checksum (000), description (001), parameters (002), new tool (003), annotations (004), any other tool field (005), two tools with the same name (006) |
| 010 to 021 | More access | New server (010), different command, arguments or address (011), tools no longer captured (012), transport (013), version no longer pinned (014, 015), wrapper removed (016), new environment variable (017), automatic approval turned on (018), sandbox turned off (019), looser client profile (020), looser rule (021) |
| 030 to 036 | Less access, info | Server removed (030), tool removed (031), version now pinned (032), server now wrapped (033), variable removed (034), tighter client profile (035), tighter rule (036) |
| 022, 040 to 042 | Metadata, low | Empty tool list (022), file locations (040), version label (041), neutral client change (042) |

Any change makes `diff` exit with 1. With `--allow-narrowing`, changes in the last two groups are accepted.
Test: `test_diff_pure_narrowing_passes_only_with_allow_narrowing` in `tests/test_lock_diff.py`.
