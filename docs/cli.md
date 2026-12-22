# Commands

- [Which command to use](#which-command-to-use)
- [Exit codes](#exit-codes)
- [Check a project](#check-a-project): `demo`, `doctor`, `audit`, `verify`, `graph`
- [Set limits](#set-limits): `setup`, `init-policy`, `harden`, `tighten`
- [Detect changes](#detect-changes): `lock`, `diff`
- [Control a running server](#control-a-running-server): `wrap`, `taint`, `keys`
- [Store secrets](#store-secrets): `vault`
- [Policy file](#policy-file)
- [GitHub Action](#github-action)

In every command, `TARGET` is a project folder. The default is the current folder.

mcpgov itself makes no network requests. `wrap` and the `--probe` option start MCP servers, and those servers can use the network.

## Guided menu

Type `mcpgov` with nothing after it, in a terminal, in the folder of your project. A numbered menu lets you look for risks, protect the servers, save a key, see the saved keys and see what was blocked. Before it changes your files, it lists them, asks, and keeps a copy in `.mcpgov/backup-*`. That copy can hold keys that were in the old files.

The menu is in English or Spanish. It follows the language of the system. To choose it, set `MCPGOV_LANG` to `en` or `es`. The names of the problems and the other commands are only in English, except `vault list`.

## Which command to use

| I want to | Command | What it writes |
| --- | --- | --- |
| Do it without learning commands | `mcpgov` | Only what you confirm |
| See how it works without a project | `mcpgov demo` | A temporary folder that it deletes |
| Get a score and the main problems | `mcpgov doctor` | Nothing |
| Get findings and evidence files | `mcpgov audit` | The output folder |
| Check that evidence was not edited | `mcpgov verify` | Nothing |
| See which servers are risky together | `mcpgov graph` | Nothing |
| Apply the recommended limits in one step | `mcpgov setup` | Policy, lockfile, `.gitignore`, client and server settings |
| Create a policy file | `mcpgov init-policy` | `mcpgov.yaml` |
| Restrict the AI client settings | `mcpgov harden` | Client settings, only with `--write` |
| Reduce the allowed tools to the ones in use | `mcpgov tighten` | `mcpgov.yaml`, only with `--write` |
| Record the approved servers and tools | `mcpgov lock` | `mcpgov.lock.json` |
| Compare the project with what was approved | `mcpgov diff` | Nothing |
| Run a server behind the policy | `mcpgov wrap` | The audit log and the session state |
| Keep API keys away from the model | `mcpgov vault` | `.mcpgov/vault.enc.json` |
| See, set or clear the session state | `mcpgov taint` | The session state and one log record |
| Create the keys that sign the audit log | `mcpgov keys` | Two key files outside the project |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command worked and the check passed |
| 1 | The check failed: a finding at or above the limit, a change, a broken log, a low score |
| 2 | Wrong input, a missing file or an error |

`mcpgov wrap` returns the exit code of the server. It returns 2 when mcpgov stops the session or cannot start it.

## Check a project

### demo

Starts two test servers in a temporary folder and sends them eight unsafe requests. It uses made-up secrets. Exit code 0 means that all eight were stopped, the log is intact and no secret leaked.

```bash
mcpgov demo
```

Options: `--format text|json`, `--keep-temp` (keep the folder to look at the log).

### doctor

Prints a score from 0 to 100, a grade and the main problems. It does not start any server.

```bash
mcpgov doctor .
mcpgov doctor . --verbose
```

Options: `--format text|json`, `--fail-below SCORE` (exit with 1 under that score), `--verbose` (show every problem). How the score works: [rules.md](rules.md#doctor-codes-and-score).

### audit

Reads the project and writes the evidence files. It does not start any server. To see findings without a project of your own, use the folder `examples/` of this repository, which is unsafe on purpose.

```bash
mcpgov audit . --out mcpgov-evidence --format all --fail-on none
```

| File | Content |
| --- | --- |
| `bundle.json` | Everything found: files with SHA-256 digests, servers, findings, control status |
| `results.sarif.json` | Findings in SARIF 2.1.0, the format that GitHub code scanning reads |
| `oscal-assessment-results.json` | Findings and control status in OSCAL 1.1.2 |
| `oscal-component-definition.json` | Servers, tools and settings in OSCAL 1.1.2 |
| `annex-iv.md` | A draft for the technical documentation of EU AI Act Annex IV, with servers, data flows, findings and control status |

| Option | Meaning |
| --- | --- |
| `--out DIR` (also `-o`, `--output-dir`) | Output folder. Without it, the result goes to the screen |
| `--format` | `json`, `sarif`, `oscal-ar`, `oscal-cd`, `annex-iv` or `all`. Separate several with commas |
| `--fail-on` | `none` (default), `info`, `low`, `medium`, `high` or `critical`. Exit with 1 at or above that severity |
| `--generated-at TIME` (also `--now`) | Use a fixed UTC time, so that two runs give identical files |
| `--quiet` | Do not print the summary |

### verify

Checks an evidence bundle or an audit log.

```bash
mcpgov verify mcpgov-evidence/bundle.json --target .
```

With `--target`, it calculates the digest of every recorded file again, repeats the analysis and compares. It fails if a file changed, if a finding was removed or edited, or if there is a new configuration file that the bundle does not mention. Without `--target`, it checks only the structure of the bundle and the digests in the files next to it. An edited severity, for example, is found only with `--target`.
Test: `test_verify_recomputes_analysis_and_catches_forged_bundles_and_unrecorded_files` in `tests/test_cli_v02.py`.

For an audit log, give the `.jsonl` file:

```bash
mcpgov verify .mcpgov/audit.jsonl
```

| Option | Meaning |
| --- | --- |
| `--pubkey FILE` | Check the signatures with this public key. Records without a signature make it fail |
| `--require-signatures` | Fail if any record has no signature, or if the log is empty. Needs `--pubkey` |
| `--allow-unsigned` | With `--pubkey`, accept records without a signature |
| `--format text\|json`, `--quiet` | Output |

What a valid log does and does not prove: [threat-coverage.md](threat-coverage.md#audit-log).

### graph

Prints which servers can read untrusted content, read private data and send data out.

```bash
mcpgov graph . --format mermaid
```

Options: `--format mermaid|json`.

## Set limits

### setup

Does `init-policy`, `harden --wrap` and `lock` in one step. Look at the changes first:

```bash
mcpgov setup . --dry-run
mcpgov setup . --yes
```

It writes `mcpgov.yaml` and `mcpgov.lock.json`, restricts the settings of the AI clients it finds, changes the MCP configuration so that local servers start through `mcpgov wrap`, and adds the runtime files to `.gitignore`. That includes the audit log. If you need the log as evidence, copy it to a place that you control.

A new policy aims for servers that stay useful without the most dangerous tools:

| Server | What the new policy allows |
| --- | --- |
| Files | Read and write inside the project folder |
| Databases | Read only |
| Any other | Everything except tools whose name says that they run commands or delete. Web addresses must be public |

The refused names are in `deny_tools`. To allow one, remove its pattern. The check reads names, so a dangerous tool with a harmless name passes: review the tools of each server, above all those that send messages or move money. For a stricter start, set `read_only: true`. A server that is not in the policy stays read-only.

`setup` and `harden --write` make no backup, and a settings file that needs a change loses its comments. Commit your files first.

| Option | Meaning |
| --- | --- |
| `--dry-run` | Show the changes and write nothing |
| `--yes` (also `-y`) | Do not ask. Required when there is no terminal |
| `--client` | `auto` (default: the clients that it finds, or `claude` if it finds none), `all`, `none`, or names separated by commas: `claude`, `vscode`, `cursor`, `codex`, `opencode`, `gemini`, `antigravity`, `openclaw` |
| `--no-wrap` | Do not change how the servers start |
| `--extra-mcp-config FILE` | Also change an MCP configuration outside the project |
| `--probe` | Start the servers to record their tools in the lockfile |
| `--force` | Replace an existing `mcpgov.yaml` |
| `--format text\|json` | Output |

### init-policy

Writes `mcpgov.yaml` for the servers it finds.

```bash
mcpgov init-policy . --output new-policy.yaml
```

Options: `--output FILE`, `--force` (replace the file), `--quiet`.

### harden

Shows the changes that restrict the settings of the AI clients. It writes nothing without `--write`.

```bash
mcpgov harden . --client all --wrap
```

Options: `--client` (default `all`, or the same names as in `setup`), `--wrap` (start the servers through `mcpgov wrap`), `--policy FILE`, `--extra-mcp-config FILE`, `--write`.

### tighten

Reads the audit log and proposes a policy that allows only the tools that were used. It writes nothing without `--write`. With it, the comments in `mcpgov.yaml` are lost. It refuses a log that fails verification.

```bash
mcpgov tighten --policy mcpgov.yaml --audit-log .mcpgov/audit.jsonl
```

Options: `--policy FILE`, `--audit-log FILE`, `--write`.

## Detect changes

### lock

Records the servers, the client permissions and a SHA-256 digest of each tool definition. Commit the file, so that a change needs a review.

```bash
mcpgov lock .
```

Without `--probe` no server is started, so the lockfile has no tool definitions. A changed tool is detected only if its definition was recorded, with `--probe` or with `--tools-snapshot`.

| Option | Meaning |
| --- | --- |
| `--output FILE` (also `-o`) | Lockfile path |
| `--probe` | Start each local server and ask it for its tools |
| `--timeout SECONDS` | Limit per server for `--probe`. Default 10 |
| `--allow-env NAME` | Pass this environment variable to the servers started by `--probe` |
| `--tools-snapshot SERVER=FILE` | Read the tools of a server from a JSON file |
| `--quiet` | Do not print the summary |

### diff

Compares the project with the lockfile. Exit code 1 means that something changed.

Without `--probe` or `--tools-snapshot` it compares the configuration, not the definitions of the tools. A changed tool gives no warning in that case.

```bash
mcpgov diff . --allow-narrowing --format text
```

Options: `--lockfile FILE`, `--allow-narrowing` (accept changes that only remove access), `--format text|json|sarif`, and `--probe`, `--timeout`, `--allow-env` and `--tools-snapshot` as in `lock`. The change codes are in [rules.md](rules.md#lockfile-change-codes).

## Control a running server

### wrap

Starts an MCP server and stands between it and the AI client. It checks each request and each answer against the policy. It works with servers that use standard input and output. It does not filter remote HTTP servers.

```bash
mcpgov wrap --policy mcpgov.yaml --server files -- python server.py
```

You normally do not type this. `setup` writes it into the MCP configuration.

| Option | Meaning |
| --- | --- |
| `--policy FILE` | Policy file. Required |
| `--server NAME` | Name of the server in the policy. Required. A server that is not in the policy gets read-only access |
| `--lockfile FILE` | Use another lockfile |
| `--workspace DIR` | Use another project folder for the path limits |
| `--vault FILE` | Use another vault |
| `--taint-state FILE` | Use another session state file |
| `--signing-key FILE` | Sign each log record with this private key |

What it checks: [threat-coverage.md](threat-coverage.md).

### taint

mcpgov remembers for 15 minutes that a session read untrusted content or private data. The servers of a project share this state.

```bash
mcpgov taint status .
mcpgov taint mark . --label untrusted_ingress --ttl 60 --reason "opened a public issue"
mcpgov taint reset .
```

- `status`: options `--state-file FILE`, `--format text|json`. Exit code 1 means that the state file was edited or is damaged.
- `mark`: options `--label untrusted_ingress|sensitive_data`, `--ttl SECONDS` (default 900), `--reason TEXT`, `--state-file FILE`.
- `reset`: options `--state-file FILE`, `--audit-log FILE`, `--signing-key FILE`. It adds a record to the audit log, signed when the log is signed. If the key of the log is not available, it changes nothing and returns exit code 2.

### keys

Creates an Ed25519 key pair to sign the audit log. Signing is off until you set `--signing-key` in `wrap` or `signing.enabled: true` in the policy.

```bash
mcpgov keys init --private-key keys/audit.pem --public-key keys/audit.pub.pem
mcpgov keys export-pub --private-key keys/audit.pem --out audit-public.pem
```

- `init`: options `--private-key FILE`, `--public-key FILE`, `--force` (replace the keys), `--format text|json`. The default folder is `%LOCALAPPDATA%\mcpgov\keys` on Windows and `~/.config/mcpgov/keys` on other systems.
- `export-pub`: options `--private-key FILE`, `--out FILE`.

The private key is not protected by a password, only by the file permissions. Whoever can read it can sign false records. Keep it out of the project, and give the auditor only the public key.

## Store secrets

The vault is explained in [vault.md](vault.md).

```bash
mcpgov vault init
mcpgov vault set PROD_API_TOKEN --allow-call prod-ops:query:token --allow-domain api.example.com
mcpgov vault list
mcpgov vault verify
mcpgov vault remove PROD_API_TOKEN
```

- All of them accept `--vault FILE`. All except `list` accept `--key-dir DIR`.
- `init`: options `--mode auto|dpapi|passphrase|env-key|local`, `--force` (replace the vault).
- `set`: asks for the value and does not show it while you type. Options `--stdin` (read the value from another program), `--allow-env-server SERVER`, `--allow-call SERVER:TOOL:FIELD`, `--allow-domain HOST`, `--allow-in-url-query`, `--allow-dangerous-sink`.
- `list`: option `--format text|json`. It shows names and limits, never values.

No command shows or exports a stored value.

## Policy file

`mcpgov.yaml` says what each server can do. This is a complete example:

```yaml
schema_version: "0.4.0"
workspace_root: .
lockfile: mcpgov.lock.json
audit_log: .mcpgov/audit.jsonl

defaults:
  max_calls_per_minute: 60

servers:
  database:
    read_only: true
    allow_tools: [query]
    arg_rules:
      query:
        sql_read_only: {fields: [sql]}
  files:
    read_only: false
    deny_tools: [delete_file]
    arg_rules:
      "*":
        path_jail: {fields: [path], allowed_roots: ["."]}
```

### Top level

| Key | Default | Meaning |
| --- | --- | --- |
| `schema_version` | `0.3.0` | `0.2.0`, `0.3.0` or `0.4.0` |
| `workspace_root` | `.` | Project folder, relative to the policy file |
| `lockfile` | `mcpgov.lock.json` | Approved servers and tools |
| `audit_log` | `.mcpgov/audit.jsonl` | Log file. Empty means no log |
| `vault` | `.mcpgov/vault.enc.json` | Encrypted secrets |

### `defaults`

| Key | Default | Meaning |
| --- | --- | --- |
| `block_sampling`, `block_elicitation` | `true` | Refuse requests from a server to the model or to the user |
| `jail_roots` | `true` | Tell servers that the project folder is the only root |
| `redact_output_secrets` | `true` | Remove known secret formats from answers |
| `block_outbound_secrets` | `true` | Refuse calls that contain a known secret format |
| `response_injection_action` | `strip` | What to do with hidden instructions in answers: `strip`, `block`, `warn` or `off` |
| `on_tool_hash_drift` | `block_tool` | What to do with a changed tool: `block_tool`, `abort_session` or `warn` |
| `deny_mode` | `tool_error` | How a refusal is returned: `tool_error` or `jsonrpc_error` |
| `deny_globs` | 18 patterns | Files that `path_jail` always refuses, such as `.env`, `*.pem`, `.ssh`, `.claude` and `mcpgov.yaml`. Your list replaces this one |
| `max_calls_per_minute` | `120` | Limit per server |
| `max_frame_bytes` | `4194304` | Largest message. The minimum is 1024 |
| `allow_jsonrpc_batches` | `false` | Accept several requests in one message, up to 100 |

### `servers.<name>`

| Key | Default | Meaning |
| --- | --- | --- |
| `read_only` | `true` | Refuse tools that, by their name or by what the server says, write, delete, send or run commands |
| `allow_tools`, `deny_tools` | empty | Tool names or patterns. An exact name wins over a pattern, and at the same level a refusal wins. Patterns in `deny_tools` ignore case |
| `default_allow_tools` | `true` | What happens to tools in neither list. If `allow_tools` has entries, the rest are refused |
| `allow_env` | empty | Environment variables that the server receives. Names only |
| `env_secrets` | empty | Variables filled from the vault, for example `API_KEY: mcpgov://secret/PROD_API_TOKEN` |
| `arg_rules` | empty | Checks on tool parameters, by tool name or `*` for all. A rule for one tool replaces the same rule under `*` |
| `tool_tags` | empty | Say what a tool does when its name does not: `untrusted_ingress`, `sensitive_read`, `egress`, `external_write`, `destructive`, `local_fs_write` or `taint_exempt` |
| `block_outbound_secrets` | as in `defaults` | Exception for one server |

### Checks for `arg_rules`

A check applies only where the policy sets it. `init-policy` and `setup` add the ones that fit the server.

| Check | Settings | What it reads |
| --- | --- | --- |
| `path_jail` | `fields`, `allowed_roots`, `write_tools`, `allow_write_roots` | `fields` and common names such as `path`, `file` and `uri`, at any depth |
| `url_allow_domains` | `fields`, `allowed_domains`, `allow_http_localhost`, `allow_any_public_domain` | `fields` and common names such as `url`, `href` and `*_url`, at any depth. A listed host includes its subdomains |
| `sql_read_only` | `fields` | `fields`, or `sql` and `query`. First level only |
| `no_shell_meta` | `fields`, `deny_flags`, `git_ref_fields` | `fields`, or `command`, `cmd` and `args`. First level only |
| `regex_allow`, `regex_deny` | parameter name and pattern | The named parameters. First level only |

### `taint` and `signing`

| Key | Default | Meaning |
| --- | --- | --- |
| `taint.mode` | `enforce` | `enforce`, `warn` or `off` |
| `taint.ttl_seconds` | `900` | How long the session state lasts |
| `taint.state_file` | `.mcpgov/session_taint.json` | Shared state file |
| `taint.workspace_reads_are_sensitive` | `true` | Reading a project file counts as private data |
| `taint.allow_jailed_local_writes` | `true` | Allow writes inside the project after reading untrusted content |
| `taint.strict` | `false` | Refuse those writes too |
| `taint.safe_egress_domains` | empty | Hosts that can still be read in that state |
| `signing.enabled` | `false` | Sign each log record |
| `signing.key_path` | none | Private key. Without it, the default key folder is used |
| `signing.require_signatures` | `false` | `doctor` and `tighten` refuse a log without valid signatures. `signing.enabled: true` has the same effect |

### Mistakes in the policy

| Mistake | `mcpgov wrap` | `mcpgov doctor` |
| --- | --- | --- |
| Unknown key at any level, such as `denied_tools` | Does not start | Reports `MCPGOV-POLICY-INVALID` |
| Misspelled check or setting inside `arg_rules`, such as `sql_readonly` | Does not start | Reports `MCPGOV-POLICY-INVALID` |
| Check without settings, such as `sql_read_only:` and nothing after it. Write `sql_read_only: {}` | Does not start | Reports `MCPGOV-POLICY-INVALID` |
| Wrong name of a tool in `arg_rules`, `allow_tools` or `deny_tools` | Ignores it | Does not report it |

The last case leaves a tool without the limit that you wanted. After a change, try one call that must be refused and look for it in the audit log.

## GitHub Action

| Input | Default | Meaning |
| --- | --- | --- |
| `target` | `.` | Folder to check |
| `output-dir` | `mcpgov-evidence` | Folder for the evidence files |
| `formats` | `all` | As `--format` in `audit` |
| `fail-on` | `none` | As `--fail-on` in `audit` |
| `verify` | `true` | Run `mcpgov verify` on the result |
| `upload-sarif` | `false` | Send the findings to GitHub code scanning. Needs `security-events: write` |
| `python-version` | `3.12` | 3.12 or later |

Outputs: `bundle-path`, `sarif-path`, `oscal-ar-path`, `oscal-cd-path` and `annex-iv-path`.

The action installs its dependencies from `uv.lock` with hash checking. The other actions that it uses are pinned by commit.
Test: `test_action_yml_has_no_shell_interpolation_and_pinned_shas` in `tests/test_cli_v02.py`.
