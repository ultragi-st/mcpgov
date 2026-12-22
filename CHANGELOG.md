# Changelog

For versions before 0.6.0, see the [releases page](https://github.com/ultragi-st/mcpgov/releases).

## 0.7.0 - 2026-12-22

This version was tested on Windows and Linux. It was not tested on macOS, because GitHub had no Macs free. If something fails there, please open an issue.

- **Guided menu.** `mcpgov` with nothing after it opens a menu in English or Spanish. It looks for risks, protects servers, saves keys and shows what was blocked. In scripts, it still ends with a usage error.
- **Clearer list of keys.** `vault list` says in words who can use each key. Scripts must use `--format json`, which did not change.
- **New policies are usable from the start.** `setup` and `init-policy` used to make almost every server read-only and allow no web address. Now servers can act, except for tools whose name says that they run commands or delete, and can reach public web addresses. Databases stay read-only and file servers stay inside the project folder. Existing policies do not change. For the old behavior, set `read_only: true` and `allow_any_public_domain: false`.
- **Patterns in `deny_tools` ignore case.** `*delete*` now also refuses `DELETE_ROW`.

## 0.6.0 - 2026-12-22

### Before you upgrade

These changes can stop a setup that worked with 0.5.0. After the upgrade, run `mcpgov doctor .` in each project, and `mcpgov diff .` with the options that you used for `lock`.

- **Policy file.** Misspelled or unknown keys are now rejected at every level, and `wrap` does not start. This includes the checks inside `arg_rules` and their settings. 0.5.0 ignored them. The same happens when a server entry is not a mapping, when `max_frame_bytes` is under 1024, or when the file has more than 2,000 values or 64 levels.
- **Lockfile.** The digest of a tool now includes its extra fields, such as `title`. If your servers use them, a lockfile made with 0.5.0 shows a change and `wrap` blocks those tools. Review the tools and run `mcpgov lock . --probe` again.
- **SQL.** `sql_read_only` also refuses dollar-quoted strings, `--` without a space after it, text after `#` that another database would run, `PRAGMA` table functions, and the DuckDB functions that read files.
- **Paths.** `path_jail` also reads the parameters `file`, `files`, `filename` and `filenames`. It refuses network paths with mixed slashes and Windows paths such as `C:name`.
- **Web addresses.** `url_allow_domains` also reads `href`, `endpoint`, and names that end in `_url`, `_uri`, `_urls` or `_uris`. Resources that are not files must pass the same check.
- **Patterns.** `regex_allow` refuses empty lists, objects and lists with values that are not simple.
- **Read-only servers.** `read_only: true` also refuses tools whose name says that they save, copy, send or upload, or that they run a shell, Python or Node.
- **Messages.** `wrap` refuses requests with an empty, invalid or repeated id, notifications with an id, unknown requests from the server, more than 64 levels of nesting, and batches of more than 100 requests.
- **Links.** The audit log, the session state and the lockfile are refused when their path goes through a symlink or a junction. `setup` and `harden` stop if a client settings file is one.
- **Secrets in the environment.** A server that receives a secret through `env_secrets` marks the session as holding private data. This can block later calls that send data out.
- **Verification.** `verify` fails for an empty log when signatures are required, and for logs with repeated keys or invalid characters. `tighten` refuses a log that fails verification.
- **Evidence files.** The status of a control is now `open`, `no_findings` or `needs_review`. Before, it could be `satisfied`, which said more than a check on files can show. The OSCAL file no longer says `satisfied` either. `verify` refuses bundles made with 0.5.0, so create them again.
- **CI.** `audit` now also looks at the command behind `mcpgov wrap`, and a server started with `uv run --with` or similar options no longer counts as wrapped. New findings can make a `--fail-on` step fail.

### Security

- `wrap` looks for known secrets in every message from the client, not only in tool calls.
- `wrap` looks for hidden instructions also in the lists of tools, resources and prompts, in notifications, in requests from the server, and in text split into several parts.
- `wrap` removes private keys that take several lines, and secrets that arrive split between two reads.
- `wrap` blocks two tools with the same name. A clean second page of the tool list no longer hides a change in the first one.
- The vault examines names inside JSON text, and refuses the call when it cannot examine all of it.
- The vault also checks the host of a web address that is joined to an option, such as `-xhttp://host`. 0.5.0 did not see it.
- The vault key kept in memory is dropped when the vault file changes.
- On Windows, `keys init` limits the private key file to the current user.
- `audit` finds more variables that load code, more ways to write PowerShell and `cmd` commands, and Python calls hidden behind other names. It also reads skill folders called `tests` or `examples`.
- Some patterns took too long on large inputs. Their time now grows in line with the size of the input.

### Changed

- `lock` records every configuration file that defines a server. A lockfile with repeated keys is refused.
- `diff` reports two tools with the same name as `MCPGOV-LOCK-006`.
- `tighten` replaces wildcards with the tools that were used, and never adds a refused one.
- `harden` and `setup` do not touch a settings file that is already correct, so its comments stay. They also recognize the user configuration of Antigravity and five layouts of the OpenClaw file.
- Findings use plain words. `annex-iv.md` is shorter, and there is an [example](docs/example-annex-iv.md).
- `audit` gives a status to 20 controls instead of 27. Nine had little to do with the checks and are gone, such as Article 10 of the EU AI Act, about the quality of data. Two are new: A.9.3 and A.10.3 of ISO/IEC 42001. The titles now follow the standards.
- The [measurements](benchmarks/RESULTS.md) were repeated. The page no longer compares mcpgov with other tools: the cases were written for mcpgov, so the comparison was not fair.
- Each call takes 1 to 3 ms longer than with 0.5.0 on the test computer, mostly because `wrap` now checks on every call that no folder of its files was replaced by a link.
- The reference documentation moved from the README to `docs/`. There is a new page with the [control mapping](docs/control-mapping.md).

### Fixed

- The draft for Annex IV of the EU AI Act used wrong point numbers. It now uses those of the regulation and says which points it does not touch.
- `taint reset` added a record without a signature to a signed log, and `doctor` then reported the log as invalid. The record is now signed.
- The help links in SARIF open the section of the rule in [docs/rules.md](docs/rules.md). In 0.5.0, six rules had no link.
- The demo said that a refused secret is never decrypted. That was wrong. mcpgov decrypts it to check its limits, and refuses it before it reaches the server. The text now says so.
- `wrap` continues the audit log when its last line was cut in the middle.
- Key ids with characters outside ASCII no longer stop `verify`.
- `harden` wrote invalid TOML when a key had characters outside ASCII.
