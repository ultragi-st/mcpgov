# Vault

API keys are often written in plain text in the configuration of an MCP server. The AI model, or a page that the model reads, can then get them. The vault keeps the keys in an encrypted file. The model sees only a name, such as `mcpgov://secret/PROD_API_TOKEN`.

- [Use it](#use-it)
- [Limits of each secret](#limits-of-each-secret)
- [What is refused](#what-is-refused)
- [Where the key of the vault is](#where-the-key-of-the-vault-is)
- [What it does not protect against](#what-it-does-not-protect-against)
- [Encryption details](#encryption-details)

The vault needs `mcpgov wrap` in front of the server. Without it, nothing replaces the name with the value.

## Use it

Create the vault, store a secret and check it:

```bash
mcpgov vault init
mcpgov vault set PROD_API_TOKEN --allow-call prod-ops:query:token
mcpgov vault list
mcpgov vault verify
```

`vault set` asks for the value and does not show it while you type. In a script, use `--stdin` to read it from another program. The value cannot be given as an argument, because arguments stay in the history of the terminal. Names use capital letters, digits and `_`. A value needs at least 8 bytes.

There are two ways to use a secret:

1. As an environment variable of the server. Store it with `--allow-env-server prod-ops` and add this to `mcpgov.yaml`:

   ```yaml
   servers:
     prod-ops:
       env_secrets:
         API_TOKEN: mcpgov://secret/PROD_API_TOKEN
   ```

2. As a parameter of a tool. Store it with `--allow-call prod-ops:query:token`. When the model calls the tool `query` of the server `prod-ops` with `mcpgov://secret/PROD_API_TOKEN` in the parameter `token`, `wrap` puts the value there. Then it removes the value from the answer if the server repeats it.

`vault list` shows names and limits, never values. No command shows, reads or exports a stored value.
Test: `test_no_plaintext_cli_getter_exported` in `tests/test_vault.py`.

## Limits of each secret

| Option of `vault set` | Effect |
| --- | --- |
| `--allow-env-server SERVER` | This server can receive it as an environment variable |
| `--allow-call SERVER:TOOL:FIELD` | It can go in this parameter of this tool |
| `--allow-domain HOST` | The call must also contain a web address, and the host of every address must be exactly one of these |
| `--allow-in-url-query` | It can be part of the path or the query of an address |
| `--allow-dangerous-sink` | It can go to tools that run commands or write files |

Without one of the first two options, the secret cannot be used. Wildcards are not accepted.
Test: `test_normalize_scope_rejects_wildcards_and_malformed` in `tests/test_vault.py`.

The limits are readable in the file, but they are part of the encryption. If someone edits a limit by hand, the secret cannot be decrypted.
Test: `test_aead_tampering_scope_or_name_raises_invalid_tag` in `tests/test_vault.py`.

## What is refused

- A server, tool or parameter that is not in the limits.
- A secret in the host name of an address. No option allows it.
- A secret in a parameter such as `command` or `script`, or in a tool that runs commands or writes files, unless you allowed it.
- A name inside a text that mcpgov cannot examine completely, for example JSON inside JSON more than four levels deep.

Every refusal has the same text. The model cannot learn from it whether a secret exists.
Test: `test_broker_enumeration_oracle_uniform_opaque_message` in `tests/test_vault.py`.

When a server receives a secret, the session counts as holding private data. See [Session state](threat-coverage.md#session-state).

## Where the key of the vault is

`mcpgov vault init --mode MODE` chooses it.

| Mode | Where the key is |
| --- | --- |
| `auto` (default) or `local` | On Windows, the same as `dpapi`. On other systems, a file that only the user can read, in `~/.config/mcpgov/keys`. That file is not encrypted |
| `dpapi` | Only on Windows. A file in `%LOCALAPPDATA%\mcpgov\keys`, encrypted by Windows for the user account |
| `passphrase` | Calculated from a passphrase, from `MCPGOV_VAULT_PASSPHRASE` or a hidden question |
| `env-key` | Printed once as `MCPGOV_VAULT_KEY=...`. You store it, for example in the secrets of the CI system |

`wrap` does not pass `MCPGOV_VAULT_KEY` or `MCPGOV_VAULT_PASSPHRASE` to the servers.

`wrap` looks for the `dpapi` and `local` keys only in the default folder. If you use `--key-dir`, use `env-key` or `passphrase` for the servers.

## What it does not protect against

- A server that is allowed to receive a secret has it. It can send it anywhere through its own connection.
- Another program of the same user can read the key file, or ask Windows to decrypt it.
- A server can hide the value in an answer in a way that mcpgov does not know. See [Not covered](threat-coverage.md#not-covered).
- There is no history and no automatic rotation of secrets. To change a secret, run `vault set` again.

## Encryption details

| Part | Method |
| --- | --- |
| Vault key | 32 random bytes, stored only in encrypted form |
| Key of each secret | HKDF-SHA256 with a random 16-byte salt |
| Secret | AES-256-GCM with a random 96-bit nonce |
| Data tied to each secret | Format version, vault id, name and limits |
| Passphrase | scrypt, n=32768, r=8, p=1 |

The code is in `src/mcpgov/vault.py`. It uses the Python package `cryptography`. This repository contains no external review of it.
