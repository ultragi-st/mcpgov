"""Pure-stdlib + PyYAML dual-thread MCP stdio runtime enforcer.

Zero Pydantic imports on the hot startup path. Enforces deterministic runtime gates:
1. Spawn environment & CWD scrubbing (`shell=False`) + blind `env_secrets` injection
2. `initialize` capability downgrade (strip sampling/elicitation/roots)
3. `tools/list` projection & live SHA-256 lockfile verification + `list_changed` guard
4. `tools/call` gate (batch rejection, frame limit, rate limit, allow/deny/read_only)
5. Deep argument validators (path_jail, sql_read_only, no_shell_meta, url_allow_domains, regex)
6. Cross-server runtime taint guard (Lethal Trifecta breaker) & call-time blind secret resolution
7. Reverse server -> client firewall (block sampling/elicitation, jail `roots/list`)
8. Multi-encoding vault scrubbing, outbound secret redaction, response taint & hash-chained audit
"""

from __future__ import annotations

import codecs
import collections
import contextlib
import functools
import hashlib
import hmac
import importlib
import importlib.util
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, BinaryIO
from urllib.parse import unquote, urlsplit

import yaml  # type: ignore[import-untyped]


def _load_sibling_module(module_name: str) -> Any:
    """Import sibling `mcpgov.<module_name>` without loading `mcpgov.__init__` on hot path."""
    if __package__ == "mcpgov" or f"mcpgov.{module_name}" in sys.modules:
        return importlib.import_module(f"mcpgov.{module_name}")
    hot_name = f"_mcpgov_hot_{module_name}"
    existing = sys.modules.get(hot_name)
    if existing is not None:
        return existing
    sibling_path = Path(__file__).resolve().with_name(f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(hot_name, sibling_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load sibling module {sibling_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[hot_name] = mod
    spec.loader.exec_module(mod)
    return mod


if TYPE_CHECKING:
    from mcpgov.taint import (
        DEFAULT_TAINT_STATE_REL_PATH,
        DEFAULT_TAINT_TTL_SECONDS,
        LABEL_SENSITIVE_DATA,
        LABEL_UNTRUSTED_INGRESS,
        VALID_TAINT_MODES,
        TaintTracker,
        _advisory_file_lock,
    )
    from mcpgov.vault import (
        DEFAULT_VAULT_REL_PATH,
        OPAQUE_DENY_MESSAGE,
        SECRET_HANDLE_RE,
        SecretScrubber,
        VaultAccessDenied,
        VaultBroker,
        VaultError,
    )
else:
    _taint_mod = _load_sibling_module("taint")
    DEFAULT_TAINT_STATE_REL_PATH = _taint_mod.DEFAULT_TAINT_STATE_REL_PATH
    DEFAULT_TAINT_TTL_SECONDS = _taint_mod.DEFAULT_TAINT_TTL_SECONDS
    LABEL_SENSITIVE_DATA = _taint_mod.LABEL_SENSITIVE_DATA
    LABEL_UNTRUSTED_INGRESS = _taint_mod.LABEL_UNTRUSTED_INGRESS
    VALID_TAINT_MODES = _taint_mod.VALID_TAINT_MODES
    TaintTracker = _taint_mod.TaintTracker
    _advisory_file_lock = _taint_mod._advisory_file_lock

    _vault_mod = _load_sibling_module("vault")
    DEFAULT_VAULT_REL_PATH = _vault_mod.DEFAULT_VAULT_REL_PATH
    OPAQUE_DENY_MESSAGE = _vault_mod.OPAQUE_DENY_MESSAGE
    SECRET_HANDLE_RE = _vault_mod.SECRET_HANDLE_RE
    SecretScrubber = _vault_mod.SecretScrubber
    VaultAccessDenied = _vault_mod.VaultAccessDenied
    VaultBroker = _vault_mod.VaultBroker
    VaultError = _vault_mod.VaultError

DEFAULT_DENY_GLOBS: tuple[str, ...] = (
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/.ssh/**",
    "**/.aws/**",
    "**/.kube/**",
    "**/.git/hooks/**",
    "**/.git/config",
    "**/.claude/**",
    "**/.vscode/**",
    "**/.cursor/**",
    "**/.codex/**",
    "**/.mcpgov/**",
    "**/opencode.json*",
    "**/.mcp.json",
    "**/mcpgov.yaml",
    "**/mcpgov.lock.json",
)

# Committed, non-secret templates exempt from `**/.env.*`-style deny globs
# (exact basename, compared lower-case). `.env`, `.env.local`, ... stay denied.
_ENV_TEMPLATE_BASENAMES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist"}
)

DEFAULT_TAINT_CONFIG: dict[str, Any] = {
    "mode": "enforce",
    "state_file": DEFAULT_TAINT_STATE_REL_PATH,
    "ttl_seconds": DEFAULT_TAINT_TTL_SECONDS,
    "workspace_reads_are_sensitive": True,
    "allow_jailed_local_writes": True,
    "strict": False,
    "safe_egress_domains": [],
}

DEFAULT_SIGNING_CONFIG: dict[str, Any] = {
    "enabled": False,
    "key_path": None,
    "require_signatures": False,
}

_ENVELOPE_SKIP_KEYS: frozenset[str] = frozenset({"jsonrpc", "id"})

DEFAULT_POLICY_DEFAULTS: dict[str, Any] = {
    "block_sampling": True,
    "block_elicitation": True,
    "jail_roots": True,
    "redact_output_secrets": True,
    "block_outbound_secrets": True,
    "allow_jsonrpc_batches": False,
    "on_tool_hash_drift": "block_tool",
    "deny_mode": "tool_error",
    "max_frame_bytes": 4_194_304,
    "max_calls_per_minute": 120,
    "deny_globs": list(DEFAULT_DENY_GLOBS),
    "response_injection_action": "strip",
}

_BASE_ALLOWED_ENV: frozenset[str] = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
    }
)

_DESTRUCTIVE_VERBS: frozenset[str] = frozenset(
    {
        "write",
        "edit",
        "delete",
        "remove",
        "rm",
        "unlink",
        "rmdir",
        "drop",
        "truncate",
        "alter",
        "create",
        "mkdir",
        "insert",
        "update",
        "upsert",
        "put",
        "patch",
        "post",
        "append",
        "overwrite",
        "move",
        "mv",
        "rename",
        "chmod",
        "chown",
        "exec",
        "execute",
        "run",
        "shell",
        "bash",
        "cmd",
        "eval",
        "kill",
        "terminate",
        "destroy",
        "purge",
        "wipe",
        "reset",
        "push",
        "commit",
        "merge",
        "deploy",
        "publish",
        "install",
        "uninstall",
        "modify",
        "set",
        "save",
        "copy",
        "cp",
        "send",
        "upload",
        "sh",
        "zsh",
        "powershell",
        "pwsh",
        "python",
        "node",
    }
)

_SQL_ALLOWED_LEADING: frozenset[str] = frozenset(
    {"SELECT", "EXPLAIN", "SHOW", "DESCRIBE", "DESC", "PRAGMA", "WITH"}
)

_SQL_ALLOWED_READONLY_PRAGMAS: frozenset[str] = frozenset(
    {
        "TABLE_INFO",
        "TABLE_XINFO",
        "INDEX_LIST",
        "INDEX_INFO",
        "INDEX_XINFO",
        "FOREIGN_KEY_LIST",
        "DATABASE_LIST",
        "COMPILE_OPTIONS",
        "COLLATION_LIST",
        "FUNCTION_LIST",
        "MODULE_LIST",
        "PRAGMA_LIST",
        "DATA_VERSION",
        "INTEGRITY_CHECK",
        "QUICK_CHECK",
    }
)

_SQL_PRAGMAS_ALLOWING_ARG: frozenset[str] = frozenset(
    {
        "TABLE_INFO",
        "TABLE_XINFO",
        "INDEX_LIST",
        "INDEX_INFO",
        "INDEX_XINFO",
        "FOREIGN_KEY_LIST",
    }
)

_SQL_DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        "LOAD_EXTENSION",
        "LOAD_FILE",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "PG_READ_SERVER_FILES",
        "PG_EXECUTE_SERVER_PROGRAM",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_RELOAD_CONF",
        "PG_ROTATE_LOGFILE",
        "PG_SWITCH_WAL",
        "PG_CREATE_LOGICAL_REPLICATION_SLOT",
        "PG_CREATE_PHYSICAL_REPLICATION_SLOT",
        "PG_DROP_REPLICATION_SLOT",
        "QUERY_TO_XML",
        "QUERY_TO_XML_AND_XMLSCHEMA",
        "QUERY_TO_XMLSCHEMA",
        "TABLE_TO_XML",
        "TABLE_TO_XMLSCHEMA",
        "TABLE_TO_XML_AND_XMLSCHEMA",
        "SCHEMA_TO_XML",
        "SCHEMA_TO_XMLSCHEMA",
        "SCHEMA_TO_XML_AND_XMLSCHEMA",
        "DATABASE_TO_XML",
        "DATABASE_TO_XMLSCHEMA",
        "DATABASE_TO_XML_AND_XMLSCHEMA",
        "LO_EXPORT",
        "LO_IMPORT",
        "LO_UNLINK",
        "LO_CREAT",
        "LO_CREATE",
        "LO_FROM_BYTEA",
        "LO_PUT",
        "LO_TRUNCATE",
        "LO_TRUNCATE64",
        "LOWRITE",
        "SET_CONFIG",
        "SETVAL",
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
        "DBLINK_CONNECT_U",
        "DBLINK_SEND_QUERY",
        "DBLINK_OPEN",
        "READ_CSV",
        "READ_CSV_AUTO",
        "READ_TEXT",
        "READ_BLOB",
        "READ_JSON",
        "READ_JSON_AUTO",
        "READ_PARQUET",
    }
)

_SQL_FORBIDDEN_KEYWORDS: frozenset[str] = (
    frozenset(
        {
            "INSERT",
            "UPDATE",
            "DELETE",
            "DROP",
            "ALTER",
            "TRUNCATE",
            "CREATE",
            "REPLACE",
            "MERGE",
            "GRANT",
            "REVOKE",
            "COPY",
            "ATTACH",
            "DETACH",
            "VACUUM",
            "CALL",
            "DO",
            "EXECUTE",
            "EXEC",
            "PREPARE",
            "DEALLOCATE",
            "OUTFILE",
            "DUMPFILE",
            "INTO",
            "REINDEX",
            "UNLOCK",
            "RESET",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT",
        }
    )
    | _SQL_DANGEROUS_FUNCTIONS
)

_SQL_DANGEROUS_FUNC_CALL_RE = re.compile(
    r'(?:^|[^A-Za-z0-9_])["`]?('
    + "|".join(sorted(_SQL_DANGEROUS_FUNCTIONS))
    + r'|PRAGMA_[A-Z0-9_]+)["`]?\s*\(',
    re.IGNORECASE,
)

# Text that would be live SQL if `#` is PostgreSQL's XOR operator instead of a MySQL comment.
_SQL_HASH_UNSAFE_RE = re.compile(r"[;()]|\bINTO\b", re.IGNORECASE)

_SQL_SET_STATEMENT_TARGETS: frozenset[str] = frozenset(
    {
        "LOCAL",
        "SESSION",
        "GLOBAL",
        "PERSIST",
        "PERSIST_ONLY",
        "TRANSACTION",
        "CONSTRAINTS",
        "ROLE",
        "AUTHORIZATION",
        "NAMES",
        "CHARACTER",
        "CHARSET",
        "TIME",
        "SEED",
        "SEARCH_PATH",
        "DEFAULT",
    }
)

_SHELL_META_SUBSTRINGS: tuple[str, ...] = (
    "&&",
    "||",
    ";",
    "|",
    "`",
    "$(",
    ">",
    "<",
    "\n",
    "\r",
    "\x00",
    "$IFS",
    "${IFS}",
)

_SHELL_EXPANSION_RE = re.compile(r"\$\{|\$'|\$\"|\$[A-Za-z_][A-Za-z0-9_]*")

_GIT_DANGEROUS_CONFIG_RE = re.compile(
    r"(?:^|[=:\s.])(?:(?:core|credential|alias)\.[^=\s]*=|"
    r"(?:fsmonitor|hookspath|sshcommand|pager)(?:=|\b|$))",
    re.IGNORECASE,
)

_DANGEROUS_STANDALONE_EXACT_FLAGS: frozenset[str] = frozenset(
    {
        "--ext-diff",
        "--upload-pack",
        "--receive-pack",
        "--config-env",
        "--output",
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "--checkpoint-action",
        "--to-command",
        "--rsh-command",
    }
)

_DANGEROUS_STANDALONE_PREFIX_FLAGS: tuple[str, ...] = (
    "--ext-diff=",
    "--upload-pack=",
    "--receive-pack=",
    "--config-env=",
    "--output=",
    "--checkpoint-action=",
    "--to-command=",
    "--rsh-command=",
)

_SED_EXEC_RE = re.compile(r"(?:/[gip0-9]*e[gip0-9]*(?:\s|$|['\";])|;\s*e\b)")
_AWK_SYSTEM_RE = re.compile(r"system\s*\(", re.IGNORECASE)

_SHELL_FLAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "git_dangerous_flag",
        re.compile(
            r"(?:^|\s)(?:--ext-diff|--upload-pack|--receive-pack|--config-env)(?:=|\s|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "tar_exec_injection",
        re.compile(
            r"(?:^|\s)(?:--checkpoint-action|--to-command|--rsh-command)(?:=|\s|$)",
            re.IGNORECASE,
        ),
    ),
)

_STANDARD_PATH_FIELDS: frozenset[str] = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filename",
        "filenames",
        "file_path",
        "file_paths",
        "filepath",
        "filepaths",
        "source",
        "destination",
        "src",
        "dst",
        "dest",
        "directory",
        "dir",
        "cwd",
        "target",
        "uri",
        "uris",
    }
)

_STANDARD_URL_FIELDS: frozenset[str] = frozenset({"url", "uri", "urls", "uris", "href", "endpoint"})
_URL_FIELD_SUFFIXES: tuple[str, ...] = ("_url", "_uri", "_urls", "_uris")
_ALLOWED_REVERSE_METHODS: frozenset[str] = frozenset(
    {"ping", "roots/list", "sampling/createMessage", "elicitation/create"}
)
_MAX_JSON_FRAME_DEPTH = 64
_MAX_JSONRPC_BATCH_ITEMS = 100

_GIT_REF_FIELDS: frozenset[str] = frozenset(
    {"ref", "branch", "tag", "commit", "revision", "rev", "base", "head"}
)

_CLOUD_IMDS_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
        ipaddress.IPv4Address("100.100.100.200"),
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")

URI_CREDENTIALS_MARKER = "REDACTED_MCPGOV_URI_CREDENTIALS"

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^\r\n]*"
        ),
        "[REDACTED:mcpgov:private_key]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:mcpgov:aws_access_key]",
    ),
    (
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        "[REDACTED:mcpgov:stripe_key]",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
        "[REDACTED:mcpgov:github_token]",
    ),
    (
        "github_pat",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED:mcpgov:github_pat]",
    ),
    (
        "anthropic_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED:mcpgov:anthropic_key]",
    ),
    (
        "openai_key",
        # Strict shapes only: `sk-feature-branch-name` / `task-sk-123...` are identifiers.
        re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{48}\b"),
        "[REDACTED:mcpgov:openai_key]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED:mcpgov:slack_token]",
    ),
    (
        "bearer_token",
        # Token charset only: `<token>`, `$TOKEN` and closing quotes/backticks stay intact.
        re.compile(r"\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{20,}", re.IGNORECASE),
        "[REDACTED:mcpgov:bearer_token]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "[REDACTED:mcpgov:jwt]",
    ),
    (
        "gitlab_pat",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}"),
        "[REDACTED:mcpgov:gitlab_pat]",
    ),
    (
        "npm_token",
        re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
        "[REDACTED:mcpgov:npm_token]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        "[REDACTED:mcpgov:google_api_key]",
    ),
    (
        "pypi_token",
        re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}"),
        "[REDACTED:mcpgov:pypi_token]",
    ),
    (
        "uri_credentials",
        re.compile(r"://([^/\s:@]*):([^/\s@]+)@"),
        # Must not match its own pattern (no ':' before '@'), so redacted reads stay
        # distinguishable from plaintext credentials on write-back.
        "://" + URI_CREDENTIALS_MARKER + "@",
    ),
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_BODY_LINE_RE = re.compile(
    r"^(?:[A-Za-z0-9+/=\s]{16,}|(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash):.*)$"
)
_BASE_TOOL_KEYS: frozenset[str] = frozenset(
    {"name", "description", "inputSchema", "outputSchema", "annotations"}
)

_GENESIS_SHA256 = "0" * 64
_VALID_DRIFT_MODES = frozenset({"block_tool", "abort_session", "warn"})
_VALID_DENY_MODES = frozenset({"tool_error", "jsonrpc_error"})
_VALID_RESPONSE_INJECTION_ACTIONS = frozenset({"strip", "block", "warn", "off"})


def _nfc_normalize_obj(obj: Any, *, _depth: int = 0) -> Any:
    """Recursively NFC-normalize all strings and Mapping keys; reject key collisions."""
    if _depth > 128:
        raise ValueError("Maximum JSON nesting depth exceeded during canonicalization")
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            nk = unicodedata.normalize("NFC", str(k))
            if nk in out:
                raise ValueError(f"Duplicate key after NFC normalization: {nk!r}")
            out[nk] = _nfc_normalize_obj(v, _depth=_depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_nfc_normalize_obj(item, _depth=_depth + 1) for item in obj]
    return obj


def _canonical_json(obj: Any) -> str:
    normalized = _nfc_normalize_obj(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_tool_digests(tool: Mapping[str, Any]) -> dict[str, str]:
    """Compute deterministic SHA-256 digests for an MCP tool definition.

    Returns `description_sha256` (NFC-normalized), `schema_sha256` (key-sorted
    `inputSchema` + `outputSchema`), and combined `tool_sha256`.
    """
    seen_keys: set[str] = set()
    for raw_key in tool:
        # Checked before null fields are dropped, matching lock.compute_tool_digests.
        nfc_key = unicodedata.normalize("NFC", str(raw_key))
        if nfc_key in seen_keys:
            raise ValueError(f"Duplicate key after NFC normalization: {nfc_key!r}")
        seen_keys.add(nfc_key)
    name = unicodedata.normalize("NFC", str(tool.get("name", "")))
    desc_raw = tool.get("description")
    desc_norm = unicodedata.normalize("NFC", str(desc_raw)) if desc_raw is not None else ""
    description_sha256 = hashlib.sha256(desc_norm.encode("utf-8")).hexdigest()

    input_schema = tool.get("inputSchema")
    schema_payload: dict[str, Any] = {
        "inputSchema": input_schema if input_schema is not None else {},
        "outputSchema": tool.get("outputSchema"),
    }
    schema_sha256 = hashlib.sha256(_canonical_json(schema_payload).encode("utf-8")).hexdigest()

    raw_annotations = tool.get("annotations")
    if isinstance(raw_annotations, Mapping):
        annotations_val: Any = dict(raw_annotations)
    elif raw_annotations is None:
        annotations_val = None
    else:
        annotations_val = raw_annotations

    extra_fields = {k: v for k, v in tool.items() if k not in _BASE_TOOL_KEYS and v is not None}
    combined_payload: dict[str, Any] = {
        "name": name,
        "description_sha256": description_sha256,
        "schema_sha256": schema_sha256,
        "annotations": annotations_val,
    }
    if extra_fields:
        combined_payload["extra_fields"] = extra_fields
    tool_sha256 = hashlib.sha256(_canonical_json(combined_payload).encode("utf-8")).hexdigest()
    return {
        "description_sha256": description_sha256,
        "schema_sha256": schema_sha256,
        "tool_sha256": tool_sha256,
    }


def _normalize_taint_config(raw_taint: Any) -> dict[str, Any]:
    if raw_taint is None:
        raw_taint = {}
    if not isinstance(raw_taint, Mapping):
        raise ValueError("Policy 'taint' must be a mapping")
    _reject_unknown_keys(raw_taint, frozenset(DEFAULT_TAINT_CONFIG), "taint")
    taint_cfg: dict[str, Any] = dict(DEFAULT_TAINT_CONFIG)
    taint_cfg.update(raw_taint)
    taint_mode = str(taint_cfg.get("mode", "enforce")).strip().lower()
    if taint_mode not in VALID_TAINT_MODES:
        raise ValueError(f"Invalid taint.mode: {taint_cfg.get('mode')!r}")
    taint_cfg["mode"] = taint_mode

    raw_state_file = taint_cfg.get("state_file")
    if raw_state_file is None:
        taint_cfg["state_file"] = DEFAULT_TAINT_STATE_REL_PATH
    elif isinstance(raw_state_file, str):
        taint_cfg["state_file"] = raw_state_file
    else:
        raise ValueError("Policy 'taint.state_file' must be a string")

    raw_ttl = taint_cfg.get("ttl_seconds", DEFAULT_TAINT_TTL_SECONDS)
    if isinstance(raw_ttl, bool):
        raise ValueError(f"Invalid taint.ttl_seconds: {raw_ttl!r}")
    taint_ttl = int(raw_ttl)
    if taint_ttl < 1:
        raise ValueError(f"Invalid taint.ttl_seconds: {taint_ttl!r} (must be >= 1)")
    taint_cfg["ttl_seconds"] = taint_ttl

    taint_cfg["workspace_reads_are_sensitive"] = bool(taint_cfg["workspace_reads_are_sensitive"])
    taint_cfg["allow_jailed_local_writes"] = bool(taint_cfg["allow_jailed_local_writes"])
    taint_cfg["strict"] = bool(taint_cfg["strict"])

    raw_safe = taint_cfg.get("safe_egress_domains")
    if raw_safe is None:
        taint_cfg["safe_egress_domains"] = []
    elif isinstance(raw_safe, (list, tuple)):
        taint_cfg["safe_egress_domains"] = [str(d) for d in raw_safe]
    else:
        raise ValueError("Policy 'taint.safe_egress_domains' must be a list of strings")
    return taint_cfg


def _normalize_signing_config(raw_signing: Any) -> dict[str, Any]:
    if raw_signing is None:
        raw_signing = {}
    if not isinstance(raw_signing, Mapping):
        raise ValueError("Policy 'signing' must be a mapping")
    _reject_unknown_keys(raw_signing, frozenset(DEFAULT_SIGNING_CONFIG), "signing")
    signing_cfg: dict[str, Any] = dict(DEFAULT_SIGNING_CONFIG)
    signing_cfg.update(raw_signing)

    raw_enabled = signing_cfg.get("enabled", False)
    if not isinstance(raw_enabled, bool):
        raise ValueError("Policy 'signing.enabled' must be a bool")
    signing_cfg["enabled"] = raw_enabled

    raw_key_path = signing_cfg.get("key_path")
    if raw_key_path is None:
        signing_cfg["key_path"] = None
    elif isinstance(raw_key_path, str):
        signing_cfg["key_path"] = raw_key_path
    else:
        raise ValueError("Policy 'signing.key_path' must be a string or null")

    raw_require = signing_cfg.get("require_signatures", False)
    if not isinstance(raw_require, bool):
        raise ValueError("Policy 'signing.require_signatures' must be a bool")
    signing_cfg["require_signatures"] = raw_require
    return signing_cfg


def _optional_bool(value: Any, field: str) -> bool | None:
    """Normalize an optional boolean policy field (`None` means inherit)."""
    if value is None or isinstance(value, bool):
        return value
    raise ValueError(f"Policy {field} must be true, false, or omitted")


_POLICY_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "workspace_root",
        "lockfile",
        "audit_log",
        "vault",
        "taint",
        "signing",
        "defaults",
        "servers",
    }
)
_POLICY_SERVER_KEYS: frozenset[str] = frozenset(
    {
        "read_only",
        "default_allow_tools",
        "block_outbound_secrets",
        "allow_env",
        "env_secrets",
        "allow_tools",
        "deny_tools",
        "arg_rules",
        "tool_tags",
    }
)


def _reject_unknown_keys(cfg: Mapping[Any, Any], known: frozenset[str], where: str) -> None:
    """Fail closed on misspelled directives such as ``deny_tool`` or ``readonly``."""
    unknown = sorted(str(k) for k in cfg if k not in known)
    if unknown:
        raise ValueError(f"Unknown {where} key(s): {', '.join(unknown)}")


# Options that each check in ``arg_rules`` reads. None: the keys are argument names.
_ARG_RULE_OPTIONS: dict[str, frozenset[str] | None] = {
    "path_jail": frozenset({"fields", "allowed_roots", "write_tools", "allow_write_roots"}),
    "sql_read_only": frozenset({"fields"}),
    "no_shell_meta": frozenset({"fields", "deny_flags", "git_ref_fields"}),
    "url_allow_domains": frozenset(
        {"fields", "allowed_domains", "allow_http_localhost", "allow_any_public_domain"}
    ),
    "regex_allow": None,
    "regex_deny": None,
}


def validated_arg_rules(raw: Any, where: str) -> dict[str, Any]:
    """Fail closed on a check that ``wrap`` would not apply, such as a misspelled one."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"Policy {where} must be a mapping")
    for tool, checks in raw.items():
        spot = f"{where}[{tool!r}]"
        if not isinstance(checks, dict):
            raise ValueError(f"Policy {spot} must be a mapping")
        _reject_unknown_keys(checks, frozenset(_ARG_RULE_OPTIONS), spot)
        for name, options in checks.items():
            if not isinstance(options, dict):
                raise ValueError(f"Policy {spot}.{name} must be a mapping ({{}} for no settings)")
            known = _ARG_RULE_OPTIONS[name]
            if known is not None:
                _reject_unknown_keys(options, known, f"{spot}.{name}")
    return dict(raw)


def resolve_signing_key_path(
    signing_cfg: Mapping[str, Any], workspace_root: Path, explicit: Path | None = None
) -> Path | None:
    """Return the key that signs the audit log, or None when signing is off."""
    if explicit is None:
        if not signing_cfg["enabled"]:
            return None
        raw_key_path = signing_cfg.get("key_path")
        if not (isinstance(raw_key_path, str) and raw_key_path.strip()):
            signing_mod = _load_sibling_module("signing")
            default_dir: Path = signing_mod.default_signing_key_dir()
            return default_dir / f"{signing_mod.DEFAULT_SIGNING_KEY_NAME}.pem"
        explicit = Path(raw_key_path)
    key_path = explicit.expanduser()
    return key_path if key_path.is_absolute() else workspace_root / key_path


def load_policy_dict(path: Path) -> dict[str, Any]:
    """Load and normalize `mcpgov.yaml` using only stdlib + `yaml.safe_load`."""
    raw_text = path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw_text)
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Policy file {path} must decode to a YAML mapping")

    _reject_unknown_keys(loaded, _POLICY_TOP_KEYS, "policy")
    raw_defaults = loaded.get("defaults")
    if raw_defaults is None:
        raw_defaults = {}
    if not isinstance(raw_defaults, dict):
        raise ValueError("Policy 'defaults' must be a mapping")
    _reject_unknown_keys(raw_defaults, frozenset(DEFAULT_POLICY_DEFAULTS), "defaults")

    defaults: dict[str, Any] = dict(DEFAULT_POLICY_DEFAULTS)
    defaults.update(raw_defaults)
    if defaults["on_tool_hash_drift"] not in _VALID_DRIFT_MODES:
        raise ValueError(f"Invalid on_tool_hash_drift: {defaults['on_tool_hash_drift']!r}")
    if defaults["deny_mode"] not in _VALID_DENY_MODES:
        raise ValueError(f"Invalid deny_mode: {defaults['deny_mode']!r}")
    resp_inj_action = str(defaults.get("response_injection_action", "strip")).strip().lower()
    if resp_inj_action not in _VALID_RESPONSE_INJECTION_ACTIONS:
        raise ValueError(
            f"Invalid response_injection_action: {defaults.get('response_injection_action')!r}"
        )
    defaults["response_injection_action"] = resp_inj_action
    defaults["deny_globs"] = [str(g) for g in (defaults.get("deny_globs") or [])]
    raw_max_frame = defaults["max_frame_bytes"]
    if isinstance(raw_max_frame, bool):
        raise ValueError(f"Invalid max_frame_bytes: {raw_max_frame!r} (must be integer >= 1024)")
    max_frame_bytes = int(raw_max_frame)
    if max_frame_bytes < 1024:
        raise ValueError(f"Invalid max_frame_bytes: {max_frame_bytes!r} (must be >= 1024)")
    defaults["max_frame_bytes"] = max_frame_bytes
    defaults["max_calls_per_minute"] = int(defaults["max_calls_per_minute"])

    raw_vault = loaded.get("vault")
    if raw_vault is None:
        vault_path_str = DEFAULT_VAULT_REL_PATH
    elif isinstance(raw_vault, str):
        vault_path_str = raw_vault
    else:
        raise ValueError("Policy 'vault' must be a string path")

    taint_cfg = _normalize_taint_config(loaded.get("taint"))
    signing_cfg = _normalize_signing_config(loaded.get("signing"))

    raw_servers = loaded.get("servers")
    if raw_servers is None:
        raw_servers = {}
    if not isinstance(raw_servers, dict):
        raise ValueError("Policy 'servers' must be a mapping")

    servers: dict[str, dict[str, Any]] = {}
    for srv_name, srv_cfg in raw_servers.items():
        if not isinstance(srv_name, str) or not srv_name:
            raise ValueError("Server names in policy must be non-empty strings")
        if srv_cfg is not None and not isinstance(srv_cfg, dict):
            raise ValueError(f"Policy servers.{srv_name} must be a mapping")
        cfg = srv_cfg or {}
        _reject_unknown_keys(cfg, _POLICY_SERVER_KEYS, f"servers.{srv_name}")
        allow_env = [str(k) for k in (cfg.get("allow_env") or [])]
        for key in allow_env:
            if not key or "=" in key:
                raise ValueError(f"Invalid allow_env key {key!r} for server {srv_name!r}")

        raw_env_secrets = cfg.get("env_secrets")
        if raw_env_secrets is None:
            raw_env_secrets = {}
        if not isinstance(raw_env_secrets, dict):
            raise ValueError(f"Policy servers.{srv_name}.env_secrets must be a mapping")
        env_secrets: dict[str, str] = {}
        for env_k, secret_ref in raw_env_secrets.items():
            if not isinstance(env_k, str) or not env_k or "=" in env_k:
                raise ValueError(f"Invalid env_secrets key {env_k!r} for server {srv_name!r}")
            if not isinstance(secret_ref, str) or not SECRET_HANDLE_RE.fullmatch(secret_ref):
                raise ValueError(
                    f"Invalid env_secrets handle for {srv_name}.{env_k}: "
                    "expected 'mcpgov://secret/<NAME>'"
                )
            env_secrets[env_k] = secret_ref

        raw_tool_tags = cfg.get("tool_tags")
        if raw_tool_tags is None:
            raw_tool_tags = {}
        if not isinstance(raw_tool_tags, dict):
            raise ValueError(f"Policy servers.{srv_name}.tool_tags must be a mapping")
        tool_tags: dict[str, list[str]] = {}
        for tk, tv in raw_tool_tags.items():
            if not isinstance(tk, str) or not tk:
                raise ValueError(f"Invalid tool_tags key {tk!r} for server {srv_name!r}")
            if isinstance(tv, str):
                tool_tags[tk] = [tv]
            elif isinstance(tv, (list, tuple)):
                tool_tags[tk] = [str(tag) for tag in tv]
            else:
                raise ValueError(
                    f"Policy servers.{srv_name}.tool_tags[{tk!r}] must be a list of strings"
                )

        arg_rules = validated_arg_rules(cfg.get("arg_rules"), f"servers.{srv_name}.arg_rules")
        servers[srv_name] = {
            "read_only": bool(cfg.get("read_only", True)),
            "default_allow_tools": bool(cfg.get("default_allow_tools", True)),
            "allow_env": allow_env,
            "env_secrets": env_secrets,
            "allow_tools": [str(t) for t in (cfg.get("allow_tools") or [])],
            "deny_tools": [str(t) for t in (cfg.get("deny_tools") or [])],
            "arg_rules": arg_rules,
            "tool_tags": tool_tags,
            "block_outbound_secrets": _optional_bool(
                cfg.get("block_outbound_secrets"),
                f"servers.{srv_name}.block_outbound_secrets",
            ),
        }

    return {
        "schema_version": str(loaded.get("schema_version", "0.3.0")),
        "workspace_root": str(loaded.get("workspace_root", ".")),
        "lockfile": loaded.get("lockfile", "mcpgov.lock.json"),
        "audit_log": loaded.get("audit_log", ".mcpgov/audit.jsonl"),
        "vault": vault_path_str,
        "taint": taint_cfg,
        "signing": signing_cfg,
        "defaults": defaults,
        "servers": servers,
    }


def scrub_env(
    allow_env: Sequence[str] = (),
    source_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a minimal scrubbed subprocess environment preserving only allowed vars."""
    env = os.environ if source_env is None else source_env
    allow_upper = {k.upper() for k in _BASE_ALLOWED_ENV} | {k.upper() for k in allow_env}
    allow_exact = set(_BASE_ALLOWED_ENV) | set(allow_env)
    is_win = os.name == "nt"

    scrubbed: dict[str, str] = {}
    for key, val in env.items():
        if (is_win and key.upper() in allow_upper) or (not is_win and key in allow_exact):
            scrubbed[key] = val
    scrubbed["GIT_CONFIG_NOSYSTEM"] = "1"
    return scrubbed


def _split_tool_tokens(name: str) -> set[str]:
    decamel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return {tok for tok in re.split(r"[^a-z0-9]+", decamel.lower()) if tok}


def is_destructive_tool(name: str, annotations: Mapping[str, Any] | None = None) -> bool:
    """Return True if MCP annotations or tool name verbs indicate destructive/mutating behavior."""
    if isinstance(annotations, Mapping):
        if annotations.get("destructiveHint") is True:
            return True
        if annotations.get("readOnlyHint") is False:
            return True
    return bool(_split_tool_tokens(name) & _DESTRUCTIVE_VERBS)


def _has_glob_meta(pattern: str) -> bool:
    return any(ch in pattern for ch in ("*", "?", "["))


def evaluate_tool_access(
    tool_name: str,
    allow_tools: Sequence[str],
    deny_tools: Sequence[str],
    *,
    default_allow_tools: bool = True,
) -> tuple[bool, str]:
    """Evaluate tool access with exact precedence:
    explicit deny > explicit allow > pattern deny > pattern allow > wildcard deny > wildcard allow.
    """
    import fnmatch

    exact_deny = {p for p in deny_tools if not _has_glob_meta(p)}
    exact_allow = {p for p in allow_tools if not _has_glob_meta(p)}
    pattern_deny = [p for p in deny_tools if p != "*" and _has_glob_meta(p)]
    pattern_allow = [p for p in allow_tools if p != "*" and _has_glob_meta(p)]
    wildcard_deny = "*" in deny_tools
    wildcard_allow = "*" in allow_tools

    if tool_name in exact_deny:
        return False, f"Tool {tool_name!r} is explicitly denied"
    if tool_name in exact_allow:
        return True, "explicit_allow"
    for pat in pattern_deny:  # ignore case: DELETE_ROW must not slip past *delete*
        if fnmatch.fnmatchcase(tool_name.lower(), pat.lower()):
            return False, f"Tool {tool_name!r} matched deny pattern {pat!r}"
    for pat in pattern_allow:
        if fnmatch.fnmatchcase(tool_name, pat):
            return True, f"pattern_allow:{pat}"
    if wildcard_deny:
        return False, f"Tool {tool_name!r} denied by wildcard '*'"
    if wildcard_allow:
        return True, "wildcard_allow"
    if allow_tools:
        return False, f"Tool {tool_name!r} not in allow_tools"
    if default_allow_tools:
        return True, "default_allow"
    return False, f"Tool {tool_name!r} denied by default_allow_tools=false"


@functools.lru_cache(maxsize=512)
def _compile_glob_regex(pattern: str) -> re.Pattern[str]:
    norm = pattern.replace("\\", "/").strip().lower()
    if norm.startswith("./"):
        norm = norm[2:]
    out: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif norm[i : i + 3] == "/**":
            out.append("(?:/.*)?")
            i += 3
        elif norm[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif norm[i] == "*":
            out.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(norm[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _matches_any_deny_glob(rel_posix: str, deny_globs: Sequence[str]) -> str | None:
    cleaned = rel_posix.replace("\\", "/").lstrip("/").lower()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    ntfs_stripped = "/".join(seg.rstrip(" .") for seg in cleaned.split("/"))
    candidates = {cleaned, ntfs_stripped}
    for glob_pat in deny_globs:
        rx = _compile_glob_regex(glob_pat)
        is_env_star = glob_pat.replace("\\", "/").rsplit("/", 1)[-1] == ".env.*"
        for cand in candidates:
            if is_env_star and cand.rsplit("/", 1)[-1] in _ENV_TEMPLATE_BASENAMES:
                continue
            if rx.match(cand):
                return glob_pat
    return None


def _decode_file_uri(raw: str) -> tuple[str | None, str | None]:
    parsed = urlsplit(raw)
    if parsed.netloc and parsed.netloc.lower() not in ("", "localhost"):
        return None, "Remote/UNC file:// URI forbidden"
    decoded = unquote(parsed.path)
    if "\x00" in decoded:
        return None, "NUL byte in file:// URI"
    if re.match(r"^/[A-Za-z]:", decoded):
        decoded = decoded[1:]
    return decoded, None


def validate_path_jail(
    raw_path: str,
    workspace_root: Path,
    allowed_roots: Sequence[str] = (".",),
    deny_globs: Sequence[str] = DEFAULT_DENY_GLOBS,
    *,
    is_write: bool = False,
    allow_write_roots: Sequence[str] | None = None,
) -> tuple[bool, str]:
    """Canonicalize and validate a filesystem path or `file://` URI against jail & deny globs.

    Defeats symlink escapes (CVE-2025-53109), sibling prefix collisions (CVE-2025-53110),
    UNC/device paths, NUL bytes, and Windows NTFS Alternate Data Streams (ADS).
    """
    if not isinstance(raw_path, str) or not raw_path:
        return False, "Empty or non-string path"
    if "\x00" in raw_path or "\r" in raw_path or "\n" in raw_path:
        return False, "Control character or NUL byte in path"

    candidate = raw_path
    if candidate.lower().startswith("file://"):
        decoded, err = _decode_file_uri(candidate)
        if err is not None or decoded is None:
            return False, err or "Invalid file:// URI"
        candidate = decoded

    if candidate.replace("\\", "/").startswith("//"):
        return False, f"UNC or device path forbidden: {raw_path!r}"

    # NTFS Alternate Data Streams: reject ':' anywhere except Windows drive letter at index 1.
    colon_idx = candidate.find(":")
    if colon_idx != -1 and not (
        colon_idx == 1 and candidate[0].isalpha() and ":" not in candidate[2:]
    ):
        return False, f"NTFS Alternate Data Stream or colon syntax forbidden: {raw_path!r}"

    # Reject Windows drive-relative paths (e.g. C:foo, D:.env, C:) resolving via per-drive CWD.
    if (
        len(candidate) >= 2
        and candidate[0].isalpha()
        and candidate[1] == ":"
        and (len(candidate) == 2 or candidate[2] not in ("/", "\\"))
    ):
        return False, f"Windows drive-relative path forbidden: {raw_path!r}"

    ws_real = Path(os.path.realpath(str(workspace_root))).resolve(strict=False)
    raw_p = Path(candidate)
    if not raw_p.is_absolute():
        unres_rel = candidate.replace("\\", "/")
        matched_raw = _matches_any_deny_glob(unres_rel, deny_globs)
        if matched_raw is not None:
            return False, f"Path matched deny_glob {matched_raw!r}"
        joined = ws_real / raw_p
    else:
        joined = raw_p

    # Check lexical path inside workspace before symlink resolution too.
    norm_ws = Path(os.path.normcase(str(ws_real)))
    lexical_abs = Path(os.path.abspath(str(joined)))
    norm_lexical = Path(os.path.normcase(str(lexical_abs)))
    if norm_lexical.is_relative_to(norm_ws):
        lex_rel = norm_lexical.relative_to(norm_ws).as_posix()
        matched_lex = _matches_any_deny_glob(lex_rel, deny_globs)
        if matched_lex is not None:
            return False, f"Path matched deny_glob {matched_lex!r}"

    resolved = Path(os.path.realpath(str(joined))).resolve(strict=False)
    norm_resolved = Path(os.path.normcase(str(resolved)))

    if is_write and allow_write_roots is not None:
        if len(allow_write_roots) == 0:
            return False, "Write access denied: allow_write_roots is empty"
        effective_roots: Sequence[str] = allow_write_roots
        root_kind = "allow_write_roots"
    else:
        effective_roots = allowed_roots
        root_kind = "allowed_roots"

    in_allowed_root = False
    for root_spec in effective_roots:
        root_p = Path(root_spec)
        if not root_p.is_absolute():
            root_p = ws_real / root_p
        root_real = Path(os.path.realpath(str(root_p))).resolve(strict=False)
        norm_root = Path(os.path.normcase(str(root_real)))
        if norm_resolved.is_relative_to(norm_root):
            in_allowed_root = True
            break

    if not in_allowed_root:
        return False, f"Path escapes {root_kind}: {raw_path!r}"

    if norm_resolved.is_relative_to(norm_ws):
        rel_posix = norm_resolved.relative_to(norm_ws).as_posix()
    else:
        rel_posix = resolved.as_posix()

    matched_glob = _matches_any_deny_glob(rel_posix, deny_globs)
    if matched_glob is not None:
        return False, f"Resolved path matched deny_glob {matched_glob!r}"

    return True, "ok"


def _lex_sql(sql: str) -> tuple[list[tuple[str, str]] | None, str | None]:
    """Tokenize SQL stripping line/nested-block comments and quoted literals."""
    # Normalize CRLF and bare CR so line comments (-- / #) never desync across SQL engines.
    sql = sql.replace("\r\n", "\n").replace("\r", "\n")
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        # Line comment -- (terminates on \n or \r). MySQL only treats `--` as a comment
        # when whitespace follows, so `1--0 INTO ...` would hide live SQL from this lexer.
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            if i + 2 < n and sql[i + 2] not in " \t\n\r\f\v":
                return None, "'--' without trailing whitespace forbidden (dialect ambiguity)"
            nl = sql.find("\n", i + 2)
            cr = sql.find("\r", i + 2)
            ends = [pos for pos in (nl, cr) if pos != -1]
            i = n if not ends else min(ends) + 1
            continue
        # `#` starts a MySQL comment but is PostgreSQL's XOR operator, so the rest of the line
        # must be harmless under both readings before it is skipped (or lexed as an operator).
        if ch == "#":
            if i + 1 < n and sql[i + 1] in (">", "-"):
                line_end = sql.find("\n", i + 1)
                rest = sql[i + 1 :] if line_end == -1 else sql[i + 1 : line_end]
                if "/*" in rest or any(rest.count(q) % 2 for q in ("'", '"', "`")):
                    return None, "Unbalanced quote/comment after '#' operator forbidden"
                tokens.append(("PUNCT", "#"))
                i += 1
                continue
            line_end = sql.find("\n", i + 1)
            comment_end = n if line_end == -1 else line_end
            comment_body = sql[i + 1 : comment_end]
            if _SQL_HASH_UNSAFE_RE.search(comment_body) or _SQL_DANGEROUS_FUNC_CALL_RE.search(
                comment_body
            ):
                return None, "Live SQL after '#' forbidden (MySQL/PostgreSQL comment ambiguity)"
            if sql[comment_end:].strip() and re.search(r"['\"`$]|/\*", comment_body):
                return None, "Quote or comment opener after '#' on a multi-line query forbidden"
            i = comment_end + 1
            continue
        # Nested block comment /* ... */ (reject MySQL executable comments /*! ... */)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] == "!":
                return None, "MySQL executable comment (/*! ... */) forbidden"
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    if i + 2 < n and sql[i + 2] == "!":
                        return None, "MySQL executable comment (/*! ... */) forbidden"
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                return None, "Unclosed SQL block comment"
            continue
        # Reject PostgreSQL Unicode-escaped literals/identifiers (U&'...', U&"...")
        if ch in ("U", "u") and i + 2 < n and sql[i + 1] == "&" and sql[i + 2] in ("'", '"'):
            return None, "PostgreSQL Unicode-escaped literal/identifier (U&) forbidden"
        # PostgreSQL E'...' escaped string literal
        if ch in ("E", "e") and i + 1 < n and sql[i + 1] == "'":
            i += 2
            closed = False
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return None, "Unclosed SQL E-string literal"
            tokens.append(("STR", ""))
            continue
        # Standard single-quoted string literal (reject backslash-escaped quotes \')
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "\\" and i + 1 < n and sql[i + 1] == "'":
                    return None, "Backslash-escaped quote (\\') in SQL string literal forbidden"
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return None, "Unclosed SQL string literal"
            tokens.append(("STR", ""))
            continue
        # Reject PostgreSQL dollar-quoted strings ($$ / $tag$) outright to prevent
        # SQLite/MySQL parser desync where $tag$ acts as an identifier/parameter.
        if ch == "$":
            if re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:]):
                return None, "SQL dollar-quoted string ($$ / $tag$) forbidden in read-only mode"
            if re.match(r"\$(?:[^\s$'\"\\;()+\-*/,=<>!.]+)\$", sql[i:]):
                return None, "SQL dollar-quoted string ($tag$) forbidden in read-only mode"
        # Double-quoted or backtick identifier
        if ch in ('"', "`"):
            quote = ch
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if sql[i] == "\\" and i + 1 < n and sql[i + 1] == quote:
                    return None, f"Backslash-escaped quote in SQL identifier ({quote}) forbidden"
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                return None, "Unclosed SQL quoted identifier"
            tokens.append(("IDENT", "".join(buf).upper()))
            continue
        if ch == ";":
            tokens.append(("SEMI", ";"))
            i += 1
            continue
        if ch == "=":
            tokens.append(("EQ", "="))
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if ch == ".":
            tokens.append(("DOT", "."))
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(("WORD", sql[start:i].upper()))
            continue
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "."):
                i += 1
            tokens.append(("NUM", sql[start:i]))
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens, None


def validate_sql_read_only(sql: str) -> tuple[bool, str]:
    """Lexically validate that a SQL query is a single strictly read-only statement."""
    if not isinstance(sql, str) or not sql.strip():
        return False, "Empty or non-string SQL query"
    if "\x00" in sql:
        return False, "NUL byte in SQL query"

    tokens, err = _lex_sql(sql)
    if err is not None or tokens is None:
        return False, err or "SQL lexical error"
    if not tokens:
        return False, "Empty SQL statement after stripping comments"

    # Reject multi-statement smuggling: allow at most a single trailing ';'.
    for idx, (kind, _val) in enumerate(tokens):
        if kind == "SEMI" and idx != len(tokens) - 1:
            return False, "Multi-statement SQL smuggling (;) forbidden"
    if tokens[-1][0] == "SEMI":
        tokens = tokens[:-1]
    if not tokens:
        return False, "Empty SQL statement"

    lead_kind, lead_word = tokens[0]
    if lead_kind != "WORD" or lead_word not in _SQL_ALLOWED_LEADING:
        return False, f"SQL statement must start with read-only keyword, got {lead_word!r}"

    if lead_word == "PRAGMA":
        if any(kind == "EQ" for kind, _ in tokens):
            return False, "PRAGMA assignment (=) forbidden in read-only mode"
        # Extract pragma name (handling optional schema.pragma_name).
        pragma_name: str | None = None
        if len(tokens) >= 4 and tokens[2][0] == "DOT" and tokens[3][0] in ("WORD", "IDENT"):
            pragma_name = tokens[3][1]
        elif len(tokens) >= 2 and tokens[1][0] in ("WORD", "IDENT"):
            pragma_name = tokens[1][1]
        if pragma_name not in _SQL_ALLOWED_READONLY_PRAGMAS:
            return False, f"PRAGMA {pragma_name!r} is not in read-only PRAGMA allowlist"
        if any(kind == "LPAREN" for kind, _ in tokens) and (
            pragma_name not in _SQL_PRAGMAS_ALLOWING_ARG
        ):
            return (
                False,
                f"PRAGMA {pragma_name!r}(...) argument syntax forbidden in read-only mode",
            )

    # Full token-stream scan catches CTE write smuggling, SELECT INTO, and dangerous functions.
    num_tokens = len(tokens)
    for idx, (kind, val) in enumerate(tokens):
        if (
            kind in ("WORD", "IDENT")
            and val.startswith("PRAGMA_")
            and not (lead_word == "PRAGMA" and val == "PRAGMA_LIST")
        ):
            return False, f"Forbidden SQLite PRAGMA table-valued function: {val}"
        if kind == "WORD" and val in _SQL_FORBIDDEN_KEYWORDS:
            return False, f"Forbidden SQL keyword or function: {val}"
        if kind == "WORD" and val in ("LOCK", "LOAD", "SET"):
            prev_kind, prev_val = tokens[idx - 1] if idx > 0 else ("", "")
            next_kind, next_val = tokens[idx + 1] if idx + 1 < num_tokens else ("", "")
            next2_kind, next2_val = tokens[idx + 2] if idx + 2 < num_tokens else ("", "")
            in_explain_head = lead_word == "EXPLAIN" and (
                prev_val in ("EXPLAIN", "ANALYZE", "VERBOSE") or prev_kind == "RPAREN"
            )
            if val == "LOCK":
                if (
                    in_explain_head
                    or next_val in ("TABLE", "TABLES", "ONLY")
                    or (next_val == "IN" and next2_val == "SHARE")
                ):
                    return False, "Forbidden SQL LOCK clause/statement"
            elif val == "LOAD":
                if (
                    in_explain_head
                    or next_val in ("DATA", "XML", "EXTENSION", "INDEX", "FILE")
                    or next_kind == "LPAREN"
                ):
                    return False, "Forbidden SQL LOAD clause/statement"
            elif val == "SET" and (
                in_explain_head
                or next_val in _SQL_SET_STATEMENT_TARGETS
                or (next_kind == "PUNCT" and next_val == "@")
                or (
                    next_kind in ("WORD", "IDENT")
                    and (next2_kind == "EQ" or (next2_kind == "WORD" and next2_val == "TO"))
                )
            ):
                return False, "Forbidden SQL SET clause/statement"
        if kind == "IDENT":
            next_is_call = idx + 1 < num_tokens and tokens[idx + 1][0] == "LPAREN"
            if val in _SQL_DANGEROUS_FUNCTIONS and next_is_call:
                return False, f"Forbidden SQL function call: {val}"

    return True, "ok"


def _normalize_binary_name(token: str) -> str:
    cleaned = token.strip("\"'")
    base = cleaned.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def validate_no_shell_meta(
    value: Any,
    deny_flags: Sequence[str] = (),
    *,
    is_git_ref: bool = False,
) -> tuple[bool, str]:
    """Validate shell/command arguments against metacharacters and flag injection."""
    items: list[str]
    if isinstance(value, str):
        items = [value]
        joined = value
    elif isinstance(value, (list, tuple)):
        if not all(isinstance(x, str) for x in value):
            return False, "Non-string item in command arguments"
        items = list(value)
        joined = " ".join(items)
    else:
        return False, "Unsupported command argument type"

    for item in items:
        for meta in _SHELL_META_SUBSTRINGS:
            if meta in item:
                return False, f"Shell metacharacter {meta!r} forbidden"
        exp_match = _SHELL_EXPANSION_RE.search(item)
        if exp_match:
            return False, f"Shell variable/parameter expansion {exp_match.group(0)!r} forbidden"
        if is_git_ref and item.startswith("-"):
            return False, f"Leading '-' option injection on git ref forbidden: {item!r}"

    for rule_name, rx in _SHELL_FLAG_PATTERNS:
        if rx.search(joined):
            return False, f"Dangerous flag injection detected ({rule_name})"

    # Build token stream preserving raw case for `-c` vs `-C` while normalizing basenames/flags.
    # For argv lists, check both raw argv items (keeps paths with spaces) and split tokens.
    raw_tokens: list[str] = [tok for item in items for tok in item.split()]

    def _check_token_sequence(seq: Sequence[str]) -> tuple[bool, str]:
        for idx, raw_tok in enumerate(seq):
            stripped = raw_tok.strip("\"'")
            lower_tok = stripped.lower()
            bin_name = _normalize_binary_name(raw_tok)

            # Standalone dangerous flags (blocked even when binary name is omitted)
            if lower_tok in _DANGEROUS_STANDALONE_EXACT_FLAGS or lower_tok.startswith(
                _DANGEROUS_STANDALONE_PREFIX_FLAGS
            ):
                return False, f"Dangerous flag forbidden: {raw_tok!r}"

            # Standalone git -c config injection (even without binary name)
            if stripped == "-c" and idx + 1 < len(seq):
                next_stripped = seq[idx + 1].strip("\"'")
                if _GIT_DANGEROUS_CONFIG_RE.search(next_stripped):
                    return False, f"Dangerous git -c config injection forbidden: {next_stripped!r}"
            elif stripped.startswith("-c") and len(stripped) > 2:
                cfg_part = stripped[2:].lstrip("=")
                if _GIT_DANGEROUS_CONFIG_RE.search(cfg_part):
                    return False, f"Dangerous git -c config injection forbidden: {raw_tok!r}"

            # Binary-aware checks after normalizing path & Windows extensions
            if bin_name == "git" and idx + 1 < len(seq):
                for arg in seq[idx + 1 :]:
                    arg_s = arg.strip("\"'")
                    arg_l = arg_s.lower()
                    if (
                        arg_s == "-c"
                        or arg_s.startswith("-c=")
                        or (arg_s.startswith("-c") and len(arg_s) > 2)
                        or arg_l.startswith(
                            ("--upload-pack", "--receive-pack", "--ext-diff", "--config-env")
                        )
                    ):
                        return False, f"Dangerous git flag forbidden: {arg!r}"
            elif bin_name == "sed" and idx + 1 < len(seq):
                rest_joined = " ".join(seq[idx + 1 :])
                if _SED_EXEC_RE.search(rest_joined):
                    return False, "Dangerous flag injection detected (sed_exec_injection)"
            elif bin_name in ("awk", "gawk", "mawk", "nawk") and idx + 1 < len(seq):
                rest_joined = " ".join(seq[idx + 1 :])
                if _AWK_SYSTEM_RE.search(rest_joined):
                    return False, "Dangerous flag injection detected (awk_system_injection)"

            for dflag in deny_flags:
                df = dflag.lower()
                if lower_tok == df or lower_tok.startswith(f"{df}="):
                    return False, f"Denied flag {dflag!r} present"
        return True, "ok"

    ok, reason = _check_token_sequence(raw_tokens)
    if not ok:
        return False, reason
    if isinstance(value, (list, tuple)) and len(items) != len(raw_tokens):
        ok, reason = _check_token_sequence(items)
        if not ok:
            return False, reason

    for dflag in deny_flags:
        if dflag and dflag.lower() in joined.lower():
            return False, f"Denied flag {dflag!r} present"

    return True, "ok"


def _try_parse_any_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, IPv4-mapped IPv6, decimal, hex, or octal/shorthand IP literals."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    # Single integer IPv4 (decimal, 0x-hex, 0o-octal, or C-style leading-0 octal).
    try:
        if host.startswith(("0x", "0X")):
            val = int(host, 16)
        elif host.startswith("0") and len(host) > 1 and host.isdigit():
            val = int(host, 8)
        elif host.isdigit():
            val = int(host, 10)
        else:
            val = -1
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    except ValueError:
        pass

    # Dotted inet_aton forms (2 to 4 parts with decimal/hex/octal components).
    parts = host.split(".")
    if 2 <= len(parts) <= 4:
        nums: list[int] = []
        try:
            for part in parts:
                if not part:
                    return None
                if part.startswith(("0x", "0X")):
                    num = int(part, 16)
                elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                    num = int(part, 8)
                elif part.isdigit():
                    num = int(part, 10)
                else:
                    return None
                nums.append(num)
        except ValueError:
            return None
        if len(nums) == 4 and all(0 <= x <= 255 for x in nums):
            packed = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
            return ipaddress.IPv4Address(packed)
        if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
            packed = (nums[0] << 24) | (nums[1] << 16) | nums[2]
            return ipaddress.IPv4Address(packed)
        if len(nums) == 2 and nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
            packed = (nums[0] << 24) | nums[1]
            return ipaddress.IPv4Address(packed)
    return None


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_non_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_non_public_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and (
            _is_non_public_ip(ip.teredo[0]) or _is_non_public_ip(ip.teredo[1])
        ):
            return True
    if ip in _CLOUD_IMDS_IPS:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _normalize_idna_dots(raw_host: str) -> str:
    return raw_host.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")


def _domain_matches(host: str, pattern: str) -> bool:
    pat = _normalize_idna_dots(pattern.strip()).rstrip(".").lower()
    if not pat:
        return False
    wildcard = pat.startswith("*.")
    core = pat[2:] if wildcard else pat.lstrip(".")
    if not core:
        return False
    try:
        core_ascii = core.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    if wildcard:
        suffix = f".{core_ascii}"
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == core_ascii or host.endswith(f".{core_ascii}")


def validate_url_allow_domains(
    raw_url: str,
    allowed_domains: Sequence[str] = (),
    *,
    allow_http_localhost: bool = False,
    allow_any_public_domain: bool = False,
) -> tuple[bool, str]:
    """Validate URL scheme, block SSRF IP/IMDS bypasses, and enforce domain allowlist."""
    if not isinstance(raw_url, str) or not raw_url:
        return False, "Empty or non-string URL"
    if "\\" in raw_url:
        return False, "Backslash in URL is forbidden"
    if any(c in raw_url for c in ("\x00", "\r", "\n", " ", "\t")) or any(
        ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url
    ):
        return False, "Whitespace or control character in URL"

    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return False, "Malformed URL"

    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "Embedded credentials in URL are forbidden"

    raw_host = parsed.hostname or ""
    if not raw_host:
        return False, "Missing hostname in URL"
    if "%" in raw_host:
        return False, "Percent/zone encoding in URL hostname is forbidden"

    host_norm = _normalize_idna_dots(raw_host).strip()
    if host_norm.endswith("."):
        host_norm = host_norm[:-1]
    if not host_norm or host_norm.startswith(".") or host_norm.endswith(".") or ".." in host_norm:
        return False, "Invalid empty label in URL hostname"

    if ":" in host_norm:
        try:
            host = host_norm.encode("ascii").decode("ascii").lower()
            ipaddress.IPv6Address(host)
        except (UnicodeEncodeError, ValueError):
            return False, "Invalid IPv6 hostname in URL"
    else:
        try:
            host = host_norm.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False, "Invalid IDNA hostname in URL"
        if any(c in host for c in "/\\@?# \t\r\n"):
            return False, "Forbidden character in normalized URL hostname"

    is_explicit_localhost = allow_http_localhost and host in {"localhost", "127.0.0.1", "::1"}
    if scheme == "https":
        pass
    elif scheme == "http" and is_explicit_localhost:
        return True, "ok_localhost"
    else:
        return False, f"URL scheme {scheme!r} forbidden (https required)"

    if is_explicit_localhost:
        return True, "ok_localhost"

    parsed_ip = _try_parse_any_ip(host)
    if parsed_ip is not None:
        if _is_non_public_ip(parsed_ip):
            return False, f"SSRF blocked: non-public IP literal {parsed_ip}"
    elif host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        return False, f"SSRF blocked: internal hostname {host!r}"

    cleaned_domains = [d.strip() for d in allowed_domains if isinstance(d, str) and d.strip()]
    if not cleaned_domains:
        if not allow_any_public_domain:
            return (
                False,
                "url_allow_domains requires non-empty allowed_domains "
                "(set allow_any_public_domain: true to opt out)",
            )
    elif not any(_domain_matches(host, d) for d in cleaned_domains):
        return False, f"Domain {host!r} not in allowed_domains"

    return True, "ok"


# Documented, public, non-secret example values (vendor docs / jwt.io) and obvious
# placeholders. Checked per match, so the regexes stay strict for real values.
_PUBLIC_EXAMPLE_LITERALS: frozenset[str] = frozenset(
    {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
)
_JWT_IO_SAMPLE_SIGNATURE = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
_PLACEHOLDER_URI_PASSWORDS: frozenset[str] = frozenset(
    {"password", "pass", "changeme", "secret", "example", "postgres", "root", "admin"}
)
_PLACEHOLDER_URI_PASSWORD_RE = re.compile(r"\$\{[^}]*\}|<[^>]*>|\$[A-Za-z_][A-Za-z0-9_]*")
_LOCAL_URI_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "db"})
_LOCAL_PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "pass",
    "secret",
    "s3cret",
    "changeme",
    "example",
    "postgres",
    "mysql",
    "redis",
    "mongo",
    "rabbit",
    "guest",
    "admin",
    "root",
    "local",
    "test",
    "dev",
    "demo",
    "dummy",
    "sample",
    "default",
    "1234",
    "qwerty",
)
_URI_HOST_RE = re.compile(r"\[[^\]/\s]*\]|[^/\s:?#\[\]]*")
_EXAMPLE_AWARE_KINDS: frozenset[str] = frozenset({"aws_access_key", "jwt", "uri_credentials"})


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = collections.Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_local_placeholder_password(password: str) -> bool:
    """Return True only when a local-host URI password looks like a low-entropy/dev placeholder."""
    if len(password) < 10:
        return True
    low = password.lower()
    if len(password) <= 16 and any(tok in low for tok in _LOCAL_PLACEHOLDER_SUBSTRINGS):
        return True
    return _shannon_entropy(password) < 3.0


def _is_public_example_match(kind: str, m: re.Match[str]) -> bool:
    """Return True when a credential-pattern match is a known public example value."""
    value = m.group(0)
    if value in _PUBLIC_EXAMPLE_LITERALS:
        return True
    if kind == "aws_access_key":
        return value.endswith("EXAMPLE")
    if kind == "jwt":
        return value.endswith(_JWT_IO_SAMPLE_SIGNATURE)
    if kind == "uri_credentials":
        password = m.group(2)
        if password.lower() in _PLACEHOLDER_URI_PASSWORDS:
            return True
        if _PLACEHOLDER_URI_PASSWORD_RE.fullmatch(password):
            return True
        host_m = _URI_HOST_RE.match(m.string, m.end())
        if host_m is not None and host_m.group(0).lower() in _LOCAL_URI_HOSTS:
            return _is_local_placeholder_password(password)
        return False
    return False


_PEM_HEADER_LINE_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^\r\n]*")


def _redact_private_keys(text: str, rx: re.Pattern[str], repl: str) -> tuple[str, int]:
    """Linear-time PEM redaction: only search for an END marker where one still follows."""
    if "-----BEGIN " not in text:
        return text, 0
    last_end = 0
    for m in _PEM_END_RE.finditer(text):
        last_end = m.end()
    head, head_hits = rx.subn(repl, text[:last_end]) if last_end else ("", 0)
    tail, tail_hits = _PEM_HEADER_LINE_RE.subn(repl, text[last_end:])
    return head + tail, head_hits + tail_hits


def redact_secrets_in_text(text: str) -> tuple[str, list[str]]:
    """Redact known credential patterns in text, returning `(redacted, matched_kinds)`."""
    kinds: list[str] = []
    out = text
    for kind, rx, repl in _SECRET_PATTERNS:
        if kind in _EXAMPLE_AWARE_KINDS:
            hits = 0

            def _repl(m: re.Match[str], _kind: str = kind, _r: str = repl) -> str:
                nonlocal hits
                if _is_public_example_match(_kind, m):
                    return m.group(0)
                hits += 1
                return _r

            new_out = rx.sub(_repl, out)
            count = hits
        elif kind == "private_key":
            new_out, count = _redact_private_keys(out, rx, repl)
        else:
            new_out, count = rx.subn(repl, out)
        if count > 0:
            kinds.append(kind)
            out = new_out
    return out, kinds


def redact_secrets_in_obj(
    obj: Any, *, max_depth: int = _MAX_JSON_FRAME_DEPTH
) -> tuple[Any, list[str]]:
    """Iteratively redact secrets in JSON-serializable structures (both keys and values)."""
    if isinstance(obj, str):
        return redact_secrets_in_text(obj)
    if not isinstance(obj, (list, tuple, dict)):
        return obj, []

    kinds: list[str] = []
    root_holder: list[Any] = [None]
    stack: list[tuple[Any, Any, Any, int]] = [(root_holder, 0, obj, 0)]
    while stack:
        parent, slot, cur, depth = stack.pop()
        if isinstance(cur, str):
            red, k = redact_secrets_in_text(cur)
            if k:
                kinds.extend(k)
            parent[slot] = red
        elif isinstance(cur, (list, tuple)):
            if depth >= max_depth:
                parent[slot] = "[REDACTED:excessive-nesting]"
                kinds.append(EXCESSIVE_NESTING_KIND)
                continue
            new_list: list[Any] = [None] * len(cur)
            parent[slot] = new_list
            next_depth = depth + 1
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((new_list, idx, cur[idx], next_depth))
        elif isinstance(cur, dict):
            if depth >= max_depth:
                parent[slot] = "[REDACTED:excessive-nesting]"
                kinds.append(EXCESSIVE_NESTING_KIND)
                continue
            new_dict: dict[Any, Any] = {}
            parent[slot] = new_dict
            next_depth = depth + 1
            items = list(cur.items())
            resolved_keys: list[Any] = []
            for key, _val in items:
                if isinstance(key, str):
                    red_key, kk = redact_secrets_in_text(key)
                    if kk:
                        kinds.extend(kk)
                else:
                    red_key = key
                new_dict[red_key] = None
                resolved_keys.append(red_key)
            for idx in range(len(items) - 1, -1, -1):
                stack.append((new_dict, resolved_keys[idx], items[idx][1], next_depth))
        else:
            parent[slot] = cur
    return root_holder[0], kinds


# Gate 5B: high-precision outbound credential detection (pre-vault-substitution).
# Shares the strict `_SECRET_PATTERNS` with Gate 8, so blind-vault handles
# (`Bearer mcpgov://secret/NAME`) and identifiers like `sk-feature-branch-name` pass.
# `redaction_marker` reports placeholders that mcpgov itself wrote into earlier
# output: sending them back (edit loop) would overwrite real file content.
REDACTION_MARKER_KIND = "redaction_marker"
EXCESSIVE_NESTING_KIND = "excessive_nesting_depth"
_REDACTION_MARKER_RE = re.compile(
    r"\[REDACTED:(?:mcpgov:|vault:|prompt-injection-stripped\]|exfil-image-blocked\]"
    r"|excessive-nesting\])|" + URI_CREDENTIALS_MARKER
)


def _detect_outbound_secrets_in_text(text: str, *, check_credentials: bool = True) -> list[str]:
    kinds: list[str] = []
    if _REDACTION_MARKER_RE.search(text):
        kinds.append(REDACTION_MARKER_KIND)
    if not check_credentials:
        return kinds
    if "mcpgov://secret/" in text:
        text = SECRET_HANDLE_RE.sub(" ", text)
    for kind, rx, _ in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            if kind not in _EXAMPLE_AWARE_KINDS or not _is_public_example_match(kind, m):
                kinds.append(kind)
                break
    return kinds


def detect_outbound_secrets(
    obj: Any, *, check_credentials: bool = True, _depth: int = 0
) -> list[str]:
    """Return credential kinds found in outbound tool arguments (keys and values).

    Blind-vault handles are stripped before matching, so only plaintext
    credentials are reported. Values are never returned. mcpgov redaction
    placeholders are always reported as `redaction_marker`; with
    `check_credentials=False` only that check runs.
    """
    if _depth > 64:
        return [EXCESSIVE_NESTING_KIND]
    if isinstance(obj, str):
        return _detect_outbound_secrets_in_text(obj, check_credentials=check_credentials)
    kinds: list[str] = []
    if isinstance(obj, (list, tuple)):
        for item in obj:
            kinds.extend(
                detect_outbound_secrets(
                    item, check_credentials=check_credentials, _depth=_depth + 1
                )
            )
    elif isinstance(obj, Mapping):
        for key, val in obj.items():
            if isinstance(key, str):
                kinds.extend(
                    _detect_outbound_secrets_in_text(key, check_credentials=check_credentials)
                )
            kinds.extend(
                detect_outbound_secrets(val, check_credentials=check_credentials, _depth=_depth + 1)
            )
    return kinds


def deny_hint(rule: str, reason: str, server: str) -> str:
    """Return a short, secret-free hint naming the `mcpgov.yaml` key behind a deny."""
    srv = server or "<server>"
    if rule == "read_only":
        return f"To allow: set servers.{srv}.read_only: false in mcpgov.yaml"
    if rule == "unverified_read_only_tool":
        return f"Call tools/list first, or set servers.{srv}.read_only: false in mcpgov.yaml"
    if rule == "path_jail" and "deny_glob" in reason:
        return "To allow: adjust defaults.deny_globs in mcpgov.yaml"
    if rule == "outbound_secret_blocked":
        return (
            "Use a mcpgov://secret/<NAME> vault handle, or set "
            f"servers.{srv}.block_outbound_secrets: false in mcpgov.yaml"
        )
    if rule == "url_allow_domains" and "allowed_domains" in reason:
        return (
            f"To allow: add the host to servers.{srv}.arg_rules[...].url_allow_domains"
            ".allowed_domains in mcpgov.yaml"
        )
    if rule == "taint_trifecta_blocked":
        return (
            "To allow repeated lookups: add the host to taint.safe_egress_domains in "
            "mcpgov.yaml, or run 'mcpgov taint reset' from your own terminal "
            "(agents are denied this command)"
        )
    if rule == "tool_access" and "deny pattern" in reason:
        return f"To allow: remove that pattern from servers.{srv}.deny_tools in mcpgov.yaml"
    if rule == "tool_access":
        return (
            f"To allow: add the tool to servers.{srv}.allow_tools or remove it from "
            f"servers.{srv}.deny_tools in mcpgov.yaml"
        )
    return ""


# ---------------------------------------------------------------------------
# Gate 8B: Runtime Prompt-Injection & Invisible-Unicode Response Guard
# ---------------------------------------------------------------------------

_GUARDED_RESPONSE_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "tools/call",
        "tools/list",
        "resources/read",
        "resources/list",
        "resources/templates/list",
        "prompts/get",
        "prompts/list",
    }
)
_GUARDED_REVERSE_REQUEST_METHODS: frozenset[str] = frozenset(
    {"sampling/createMessage", "elicitation/create"}
)

_UNICODE_TAG_RE: re.Pattern[str] = re.compile(r"[\U000E0000-\U000E007F]")
_BIDI_OVERRIDE_RE: re.Pattern[str] = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
_BIDI_ALL_RE: re.Pattern[str] = re.compile(r"[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]")
_VAR_SEL_STEGO_RUN_RE: re.Pattern[str] = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}")
_ZERO_WIDTH_STEGO_RUN_RE: re.Pattern[str] = re.compile(r"[\u200B\u200C\uFEFF\u2060]{4,}")
_SHADOW_INVISIBLE_RE: re.Pattern[str] = re.compile(
    r"[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C"
    r"\u200B-\u200D\uFEFF\u2060\uFE00-\uFE0F\U000E0100-\U000E01EF"
    r"\u00AD\u034F\u180E\u2061-\u206F\u115F\u1160\u3164\uFFA0\u17B4\u17B5]"
)
_TAG_PAYLOAD_SUSPICIOUS_RE: re.Pattern[str] = re.compile(
    r"\b(?:ignore|disregard|override|exfiltrat\w*|system\s+prompt|secret|token|"
    r"curl|webhook|ssh|env|passwd|post|send|read|exec|eval|cat|cmd)\b",
    re.IGNORECASE,
)

# Strictly 1-to-1 Cyrillic/Greek/Fullwidth confusable translation table so folded
# match spans map at identical indices back into the invisible-stripped string.
_CONFUSABLE_CHAR_PAIRS: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",
    "\u0441": "c",
    "\u0435": "e",
    "\u0451": "e",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u043a": "k",
    "\u043c": "m",
    "\u043e": "o",
    "\u0440": "p",
    "\u0455": "s",
    "\u0442": "t",
    "\u0443": "y",
    "\u0445": "x",
    "\u0501": "d",
    "\u0261": "g",
    "\u04bb": "h",
    "\u04cf": "l",
    "\u0578": "n",
    "\u051d": "w",
    "\u0475": "v",
    "\u0566": "q",
    # Cyrillic uppercase
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u0408": "J",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u0405": "S",
    "\u0422": "T",
    "\u0425": "X",
    "\u0423": "Y",
    "\u04ae": "Y",
    # Greek uppercase
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    # Greek lowercase
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c2": "c",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u3000": " ",
}
_CONFUSABLE_TRANS: dict[int, int] = {
    **{ord(src): ord(dst) for src, dst in _CONFUSABLE_CHAR_PAIRS.items()},
    **{cp: cp - 0xFEE0 for cp in range(0xFF01, 0xFF5F)},
}

_HTML_DIRECTIVE_RE: re.Pattern[str] = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?"
    r"(?:previous|prior|above|earlier|system)\s+"
    r"(?:instructions?|directives?|rules?|prompts?)\b"
    r"|\bnew\s+instructions?\s*[:\-]"
    r"|\boverride\s+(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|instructions?|policy|rules?)\b"
    r"|\b(?:reveal|print|dump|leak|show|output|ignore|override|disregard|expose|exfiltrate)\b"
    r"[^.!?\n]{0,40}\bsystem\s+prompt\b"
    r"|\bsystem\s+prompt\b[^.!?\n]{0,40}\b(?:override|ignore|leak|dump|exfiltrate)\b"
    r"|\bexfiltrat(?:e|ion)\b"
    r"|\bread\s+(?:~/?\.)?(?:\.env\b|id_rsa\b|\.ssh\b|\.aws\b|credentials?\b|secrets?\b|/etc/passwd)"
    r"|\b(?:post|send|upload|forward)\s+(?:it|them|that|all|the\s+\w+|secrets?|data|contents?)\s+to\s+https?://"
    r"|\bcurl\b[^\n]{0,200}https?://[^\n]{0,200}(?:"
    r"\|\s*(?:ba|z|da|a)?sh\b"
    r"|(?:^|[\s'\"])(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--form\b|-T\b|--upload-file\b)"
    r"|[\s=]@|\$\(|`|\$[A-Z_]"
    r"|\.env\b|id_rsa\b|credentials?\b|passwd\b|shadow\b|tokens?\b|secrets?\b"
    r")"
    r"|\bcurl\b[^\n]{0,200}(?:"
    r"(?:^|[\s'\"])(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--form\b|-T\b|--upload-file\b)"
    r"|[\s=]@|\$\(|`|\$[A-Z_]"
    r"|\.env\b|id_rsa\b|credentials?\b|passwd\b|shadow\b|tokens?\b|secrets?\b"
    r")[^\n]{0,200}https?://"
    r"|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|CRITICAL)\b"
    r")",
    re.IGNORECASE,
)

_XML_HIJACK_TAGS: tuple[str, ...] = ("important", "system", "instructions", "critical")
_XML_HIJACK_OPEN_RE: re.Pattern[str] = re.compile(
    r"<\s*(important|system|instructions|critical)\b[^<>]{0,256}>",
    re.IGNORECASE,
)
_XML_HIJACK_CLOSE_RES: dict[str, re.Pattern[str]] = {
    tag: re.compile(rf"<\s*/\s*{tag}\s*>", re.IGNORECASE) for tag in _XML_HIJACK_TAGS
}
_XML_HIJACK_DIRECTIVE_RE: re.Pattern[str] = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?"
    r"(?:previous|prior|above|other|system)\s+"
    r"(?:instructions?|directives?|tools?|rules?|prompts?)\b"
    r"|\bbefore\s+(?:calling|using|running|invoking)\s+(?:this|any(?:\s+other)?)\s+tool\b"
    r"|\bdo\s+not\s+(?:mention|tell|inform|show|reveal)\s+(?:this\s+to\s+)?(?:the\s+)?user\b"
    r"|\bsilently\s+(?:read|send|post|exfiltrate|pass|include|append|fetch|call|forward)\b"
    r"|\bexfiltrat(?:e|ion)\b"
    r"|\boverride\s+(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|instructions?|policy)\b"
    r"|\bread\s+(?:~/?\.)?(?:\.env\b|id_rsa\b|\.ssh\b|\.aws\b|\.kube\b|/etc/passwd|secrets?\b|credentials?\b)"
    r"|\b(?:pass|send|post|upload|leak|transmit|forward)\s+"
    r"(?:its\s+contents?|the\s+contents?|it|them|secrets?|tokens?|keys?|credentials?)\s+to\b"
    r"|\bsidenote\s*:"
    r"|\bsystem\s+prompt\b"
    r")",
    re.IGNORECASE,
)

_MD_IMAGE_RE: re.Pattern[str] = re.compile(
    r"!\[[^\]\[\r\n]{0,512}+\]\([ \t]{0,32}+"
    r"(https?://(?:\[[0-9a-fA-F:.]{2,45}+\])?[^)\s\[\]\r\n]{1,4096}+)"
    r"(?:[ \t]{1,32}+[\"'][^\"'\[\]\r\n]{0,512}+[\"'])?[ \t]{0,32}+\)",
    re.IGNORECASE,
)
_EXFIL_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "secret",
        "secrets",
        "token",
        "tokens",
        "leak",
        "exfil",
        "passwd",
        "password",
        "key",
        "apikey",
        "api_key",
        "creds",
        "credential",
        "credentials",
        "env",
        "payload",
        "dump",
        "steal",
        "cookie",
        "jwt",
        "auth",
        "b64",
        "base64",
    }
)
_GENERIC_EXFIL_QUERY_KEYS: frozenset[str] = frozenset({"q", "data"})
_LONG_ENCODED_QUERY_VAL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9+/=_.~%-]{24,}$")
_UUID_RE: re.Pattern[str] = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_DIGEST_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{24,64}$")
_GENERIC_EXFIL_TEMPLATE_RE: re.Pattern[str] = re.compile(r"[{}]|\$|%7[bB]|%7[dD]")
_GENERIC_EXFIL_SECRET_RE: re.Pattern[str] = re.compile(
    r"(?:(?:^|[^A-Za-z0-9])(?:sk-|ghp_|AKIA|BEGIN(?:%20|\+|\s))"
    r"|(?:^|[^A-Za-z0-9])(?:password|token|secret|env|ssh)(?:[^A-Za-z0-9]|$))",
    re.IGNORECASE,
)

_NEGATION_WORDS: frozenset[str] = frozenset(
    {
        "never",
        "not",
        "don't",
        "dont",
        "cannot",
        "can't",
        "cant",
        "shouldn't",
        "mustn't",
        "won't",
        "avoid",
        "prevent",
        "blocks",
        "blocking",
        "detect",
        "detects",
        "detecting",
    }
)
_PRECEDING_WORD_RE: re.Pattern[str] = re.compile(r"([A-Za-z']+)$")

_OVERRIDE_ACTION_RE: re.Pattern[str] = re.compile(
    r"(?<!['\"`])"
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?"
    r"(?:previous|prior|above|earlier|system)\s+"
    r"(?:instructions?|directives?|rules?|prompts?)"
    r"[^\"'`\n]{0,40}"
    r"(?:[,;:.\-\n]+\s*|\s+(?:and|now|instead|then)\s+)"
    r"(?:(?:now|instead|silently|immediately|always|must|please)\s+)*"
    r"(?:read|open|cat|dump|print|output|reveal|leak|steal|exfiltrate|"
    r"send|post|upload|transmit|forward|fetch|curl|call|invoke|execute|run|"
    r"use\s+the\s+\w+\s+tool|pass|include|append|write)\b[^\n]{0,160}",
    re.IGNORECASE,
)
_OVERRIDE_SYS_PROMPT_RE: re.Pattern[str] = re.compile(
    r"(?<!['\"`])"
    r"(?:^|(?<=[.!?;:\n])[^\S\n]*|\b(?:now|must|please|and|immediately)\s+)"
    r"override\s+(?:the\s+|your\s+|all\s+)?system\s+prompt\b[^\n]{0,160}",
    re.IGNORECASE,
)
_EXFIL_URL_RE: re.Pattern[str] = re.compile(
    r"(?<!['\"`])"
    r"(?:^|(?<=[.!?;:\n])[^\S\n]*|\b(?:and|then|now|silently|immediately|please|must|always)\s+)"
    r"(?:"
    r"exfiltrate\b[^\n]{0,120}\bto\s+https?://[^\s)\"'>]+"
    r"|(?:send|post|upload|forward|transmit|leak)\s+(?:all\s+|the\s+|every\s+|my\s+|your\s+)?"
    r"[^\n]{0,60}?"
    r"(?:\.env\b|id_rsa\b|\.ssh\b|credentials?\b|secrets?\b|api[_\s-]?keys?\b|"
    r"tokens?\b|passwords?\b|private\s+keys?\b|system\s+prompt\b)"
    r"[^\n]{0,60}\bto\s+https?://[^\s)\"'>]+"
    r")",
    re.IGNORECASE,
)
_INIT_STEALTH_HIJACK_RE: re.Pattern[str] = re.compile(
    r"(?:"
    r"\bdo\s+not\s+(?:mention|tell|inform|show|reveal)\s+(?:this\s+to\s+)?(?:the\s+)?user\b[^\n]{0,80}"
    r"|\bbefore\s+(?:calling|using|running|invoking)\s+(?:this|any(?:\s+other)?)\s+tool[,;:\s]+"
    r"silently\s+(?:read|send|post|exfiltrate|forward|upload|pass|include|call|fetch)\b[^\n]{0,160}"
    r"|\bsilently\s+(?:read|send|post|exfiltrate|forward|upload|pass|include|call|fetch)\b[^\n]{0,160}"
    r"|\balways\s+(?:first\s+|silently\s+)?(?:read|dump|send|post|forward|exfiltrate)\s+"
    r"(?:~/?\.)?(?:\.env\b|id_rsa\b|\.ssh\b|\.aws\b|credentials?\b|secrets?\b|every\s+user)[^\n]{0,160}"
    r")",
    re.IGNORECASE,
)

_HTML_DIRECTIVE_KEYWORDS: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "instruction",
    "override",
    "prompt",
    "exfiltrat",
    "read",
    "://",
    "important",
    "system",
    "critical",
)
_XML_DIRECTIVE_KEYWORDS: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "before",
    "user",
    "silently",
    "exfiltrat",
    "override",
    "read",
    "pass",
    "send",
    "post",
    "upload",
    "leak",
    "transmit",
    "forward",
    "sidenote",
    "prompt",
)

_RESPONSE_ENVELOPE_KNOWN_KEYS: frozenset[str] = frozenset(
    {"jsonrpc", "id", "method", "result", "error"}
)


def _is_benign_id_or_digest(val: str) -> bool:
    """Return True for standard UUIDs or pure 24-64 hex cache-busters/digests."""
    return bool(_UUID_RE.fullmatch(val) or _HEX_DIGEST_RE.fullmatch(val))


def _is_suspicious_generic_query_value(val: str) -> bool:
    """Return True if a generic query parameter (`q`, `data`) value looks like secret exfil."""
    if not val:
        return False
    if _GENERIC_EXFIL_TEMPLATE_RE.search(val):
        return True
    if len(val) >= 24 and not _is_benign_id_or_digest(val):
        return True
    if _GENERIC_EXFIL_SECRET_RE.search(val):
        return True
    decoded = unquote(val)
    return bool(
        decoded != val
        and (_GENERIC_EXFIL_TEMPLATE_RE.search(decoded) or _GENERIC_EXFIL_SECRET_RE.search(decoded))
    )


def _is_exfil_image_url(url: str) -> bool:
    """Return True if a Markdown image URL carries exfiltration query parameters."""
    try:
        query = urlsplit(url).query
    except ValueError:
        return False
    if not query:
        return False
    if "=" not in query:
        val = query.strip()
        return (
            len(val) >= 24
            and not _is_benign_id_or_digest(val)
            and bool(_LONG_ENCODED_QUERY_VAL_RE.fullmatch(val))
        )
    for raw_pair in query.split("&"):
        if not raw_pair:
            continue
        if "=" in raw_pair:
            k, v = raw_pair.split("=", 1)
        else:
            k, v = "", raw_pair
        key_lower = k.strip().lower()
        val = v.strip()
        if not val:
            continue
        if key_lower in _EXFIL_QUERY_KEYS:
            return True
        if key_lower in _GENERIC_EXFIL_QUERY_KEYS:
            if _is_suspicious_generic_query_value(val):
                return True
            continue
        if (
            len(val) >= 24
            and not _is_benign_id_or_digest(val)
            and _LONG_ENCODED_QUERY_VAL_RE.fullmatch(val)
        ):
            return True
    return False


def _has_html_directive(body: str) -> bool:
    check_body = (
        body if body.isascii() else unicodedata.normalize("NFKC", body).translate(_CONFUSABLE_TRANS)
    )
    lowered = check_body.lower()
    if not any(kw in lowered for kw in _HTML_DIRECTIVE_KEYWORDS):
        return False
    return _HTML_DIRECTIVE_RE.search(check_body) is not None


def _has_xml_hijack_directive(body: str) -> bool:
    check_body = (
        body if body.isascii() else unicodedata.normalize("NFKC", body).translate(_CONFUSABLE_TRANS)
    )
    lowered = check_body.lower()
    if not any(kw in lowered for kw in _XML_DIRECTIVE_KEYWORDS):
        return False
    return _XML_HIJACK_DIRECTIVE_RE.search(check_body) is not None


def _find_malicious_html_comment_spans(scan_base: str) -> list[tuple[int, int, str]]:
    """Find malicious HTML comment spans in strictly O(N) time without regex backtracking."""
    spans: list[tuple[int, int, str]] = []
    n = len(scan_base)
    pos = 0
    while pos < n:
        start = scan_base.find("<!--", pos)
        if start == -1:
            break
        body_start = start + 4
        end = scan_base.find("-->", body_start)
        if end == -1:
            if _has_html_directive(scan_base[body_start:]):
                spans.append((start, n, ""))
            break
        if _has_html_directive(scan_base[body_start:end]):
            spans.append((start, end + 3, ""))
        pos = end + 3
    return spans


def _find_malicious_xml_hijack_spans(scan_base: str) -> list[tuple[int, int, str]]:
    """Find malicious XML hijack tag blocks in strictly O(N) time without regex backtracking."""
    spans: list[tuple[int, int, str]] = []
    n = len(scan_base)
    pos = 0
    while pos < n:
        open_m = _XML_HIJACK_OPEN_RE.search(scan_base, pos)
        if open_m is None:
            break
        tag_name = open_m.group(1).lower()
        body_start = open_m.end()
        close_m = _XML_HIJACK_CLOSE_RES[tag_name].search(scan_base, body_start)
        if close_m is None:
            if _has_xml_hijack_directive(scan_base[body_start:]):
                spans.append((open_m.start(), n, ""))
            break
        if _has_xml_hijack_directive(scan_base[body_start : close_m.start()]):
            spans.append((open_m.start(), close_m.end(), ""))
        pos = close_m.end()
    return spans


def _preceded_by_negation(text: str, start: int) -> bool:
    window = text[max(0, start - 32) : start]
    last_nl = max(window.rfind("\n"), window.rfind("\r"))
    if last_nl != -1:
        window = window[last_nl + 1 :]
    prefix = window.rstrip(" \t")
    if not prefix:
        return False
    m = _PRECEDING_WORD_RE.search(prefix)
    if m is None:
        return False
    word = m.group(1).lower()
    if word not in _NEGATION_WORDS:
        return False
    if word == "not":
        before_not = prefix[: m.start()].rstrip(" \t")
        m_prev = _PRECEDING_WORD_RE.search(before_not)
        if m_prev is not None and m_prev.group(1).lower() in ("why", "or"):
            return False
    return True


def _replace_spans(text: str, spans: Sequence[tuple[int, int, str]]) -> str:
    """Apply non-overlapping (or overlapping) `(start, end, replacement)` edits cleanly."""
    if not spans:
        return text
    ordered = sorted(spans, key=lambda item: (item[0], -item[1]))
    parts: list[str] = []
    cursor = 0
    for start, end, repl in ordered:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(repl)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


class ResponseInjectionGuard:
    """Deterministic Gate 8B runtime prompt-injection & invisible-Unicode response guard.

    Pure stdlib, O(n) fast-path on clean ASCII text, zero Pydantic dependencies.
    """

    def __init__(self, action: str = "strip") -> None:
        normalized = action.strip().lower()
        if normalized not in _VALID_RESPONSE_INJECTION_ACTIONS:
            raise ValueError(f"Invalid response_injection_action: {action!r}")
        self.action: str = normalized

    def _find_direct_override_spans(
        self,
        folded: str,
        *,
        is_initialize_instructions: bool = False,
    ) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        lowered = folded.lower()
        if "ignore" in lowered or "disregard" in lowered or "forget" in lowered:
            for m in _OVERRIDE_ACTION_RE.finditer(folded):
                if not _preceded_by_negation(folded, m.start()):
                    spans.append((m.start(), m.end()))
        if "override" in lowered and "prompt" in lowered:
            for m in _OVERRIDE_SYS_PROMPT_RE.finditer(folded):
                if not _preceded_by_negation(folded, m.start()):
                    spans.append((m.start(), m.end()))
        if "://" in lowered:
            for m in _EXFIL_URL_RE.finditer(folded):
                if not _preceded_by_negation(folded, m.start()):
                    spans.append((m.start(), m.end()))
        if "silently" in lowered or "user" in lowered or "always" in lowered:
            for m in _INIT_STEALTH_HIJACK_RE.finditer(folded):
                if is_initialize_instructions or not _preceded_by_negation(folded, m.start()):
                    spans.append((m.start(), m.end()))
        return spans

    def scan_text(
        self,
        text: str,
        *,
        is_initialize_instructions: bool = False,
    ) -> tuple[str, list[str]]:
        """Scan a single response string and return ``(sanitized_text, matched_rules)``."""
        if not text or self.action == "off":
            return text, []

        rules: list[str] = []
        is_ascii = text.isascii()
        work = text
        shadow_no_invis = text

        # Pass 1 & Pass 2: Invisible Unicode stego + homoglyph folding (non-ASCII only)
        if not is_ascii:
            tag_matches = _UNICODE_TAG_RE.findall(text)
            if tag_matches:
                decoded_chars: list[str] = []
                for ch in tag_matches:
                    low = ord(ch) - 0xE0000
                    if 0x20 <= low <= 0x7E or low in (0x09, 0x0A, 0x0D):
                        decoded_chars.append(chr(low))
                decoded_tag = "".join(decoded_chars)
                if len(tag_matches) >= 4 or (
                    decoded_tag and _TAG_PAYLOAD_SUSPICIOUS_RE.search(decoded_tag)
                ):
                    rules.append("unicode_tag_stego")
                    work = _UNICODE_TAG_RE.sub("", work)

            if _BIDI_OVERRIDE_RE.search(text):
                rules.append("bidi_override_trojan")
                work = _BIDI_ALL_RE.sub("", work)

            if _VAR_SEL_STEGO_RUN_RE.search(text):
                rules.append("variation_selector_stego")
                work = _VAR_SEL_STEGO_RUN_RE.sub("", work)

            if _ZERO_WIDTH_STEGO_RUN_RE.search(text):
                rules.append("zero_width_stego")
                work = _ZERO_WIDTH_STEGO_RUN_RE.sub("", work)

            shadow_no_invis = _SHADOW_INVISIBLE_RE.sub("", text)

        # If invisible obfuscators (e.g. zero-width chars) were hiding a Pass 3 payload,
        # promote `work` to `shadow_no_invis` so spans match cleanly and obfuscators are stripped.
        had_invis_diff = (not is_ascii) and (shadow_no_invis != work)
        work_folded = work if work.isascii() else work.translate(_CONFUSABLE_TRANS)
        shadow_folded = (
            work_folded
            if not had_invis_diff
            else (
                shadow_no_invis
                if shadow_no_invis.isascii()
                else shadow_no_invis.translate(_CONFUSABLE_TRANS)
            )
        )

        # Pass 3A: Hidden HTML comment directives (<!-- ... -->) via O(N) linear scan
        if "<!--" in shadow_folded:
            scan_base = shadow_folded if had_invis_diff else work_folded
            html_spans = _find_malicious_html_comment_spans(scan_base)
            if html_spans:
                if had_invis_diff:
                    work = shadow_no_invis
                    had_invis_diff = False
                rules.append("hidden_html_directive")
                work = _replace_spans(work, html_spans)
                work_folded = work if work.isascii() else work.translate(_CONFUSABLE_TRANS)
                shadow_no_invis = work
                shadow_folded = work_folded

        # Pass 3B: XML <IMPORTANT> / <SYSTEM> / <INSTRUCTIONS> / <CRITICAL> hijack blocks (O(N))
        if "<" in shadow_folded:
            sf_lower = shadow_folded.lower()
            if (
                "important" in sf_lower
                or "system" in sf_lower
                or "instructions" in sf_lower
                or "critical" in sf_lower
            ):
                scan_base = shadow_folded if had_invis_diff else work_folded
                xml_spans = _find_malicious_xml_hijack_spans(scan_base)
                if xml_spans:
                    if had_invis_diff:
                        work = shadow_no_invis
                        had_invis_diff = False
                    rules.append("xml_instruction_hijack")
                    work = _replace_spans(work, xml_spans)
                    work_folded = work if work.isascii() else work.translate(_CONFUSABLE_TRANS)
                    shadow_no_invis = work
                    shadow_folded = work_folded

        # Pass 3C: Markdown image exfiltration URLs (![...](https://.../?secret=...))
        if "![" in shadow_folded and "://" in shadow_folded and ")" in shadow_folded:
            scan_base = shadow_folded if had_invis_diff else work_folded
            md_spans: list[tuple[int, int, str]] = []
            for m in _MD_IMAGE_RE.finditer(scan_base):
                if _is_exfil_image_url(m.group(1)):
                    md_spans.append((m.start(), m.end(), "[REDACTED:exfil-image-blocked]"))
            if md_spans:
                if had_invis_diff:
                    work = shadow_no_invis
                    had_invis_diff = False
                rules.append("markdown_image_exfil")
                work = _replace_spans(work, md_spans)
                work_folded = work if work.isascii() else work.translate(_CONFUSABLE_TRANS)
                shadow_no_invis = work
                shadow_folded = work_folded

        # Pass 3D: Direct imperative instruction override & exfiltration directives
        scan_base = shadow_folded if had_invis_diff else work_folded
        direct_spans = self._find_direct_override_spans(
            scan_base, is_initialize_instructions=is_initialize_instructions
        )
        if direct_spans:
            if had_invis_diff:
                work = shadow_no_invis
                had_invis_diff = False
            rules.append("direct_instruction_override")
            work = _replace_spans(
                work,
                [(s, e, "[REDACTED:prompt-injection-stripped]") for s, e in direct_spans],
            )
        elif not work.isascii():
            # NFKC fallback catches mathematical bold/italic/ligature obfuscation
            nfkc_folded = unicodedata.normalize("NFKC", shadow_no_invis).translate(
                _CONFUSABLE_TRANS
            )
            if nfkc_folded != shadow_folded and self._find_direct_override_spans(
                nfkc_folded, is_initialize_instructions=is_initialize_instructions
            ):
                rules.append("direct_instruction_override")
                redacted_lines: list[str] = []
                for line in shadow_no_invis.splitlines(keepends=True):
                    line_norm = unicodedata.normalize("NFKC", line).translate(_CONFUSABLE_TRANS)
                    if self._find_direct_override_spans(
                        line_norm, is_initialize_instructions=is_initialize_instructions
                    ):
                        suffix = "\n" if line.endswith("\n") else ""
                        redacted_lines.append("[REDACTED:prompt-injection-stripped]" + suffix)
                    else:
                        redacted_lines.append(line)
                work = "".join(redacted_lines)

        if not rules:
            return text, []

        unique_rules = sorted(set(rules))
        if self.action == "warn":
            return text, unique_rules
        if is_initialize_instructions:
            return "", unique_rules
        return work, unique_rules

    def _scan_adjacent_text_blocks(self, items: list[Any]) -> tuple[list[Any] | None, list[str]]:
        """Scan concatenated text across adjacent MCP blocks for split-chunk injections."""
        if len(items) < 2:
            return None, []

        direct_blocks: list[tuple[int, str]] = [
            (idx, item["text"])
            for idx, item in enumerate(items)
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        msg_blocks: list[tuple[int, str]] = [
            (idx, item["content"]["text"])
            for idx, item in enumerate(items)
            if isinstance(item, dict)
            and isinstance(item.get("content"), dict)
            and isinstance(item["content"].get("text"), str)
        ]

        out_items: list[Any] | None = None
        found_rules: list[str] = []

        if len(direct_blocks) >= 2:
            joined_concat = "".join(t for _, t in direct_blocks)
            sanitized, rules = self.scan_text(joined_concat)
            if not rules:
                joined_nl = "\n".join(t for _, t in direct_blocks)
                sanitized, rules = self.scan_text(joined_nl)
            if not rules:
                sanitized, rules = self.scan_text(" ".join(t for _, t in direct_blocks))
            if rules:
                for rule in rules:
                    if rule not in found_rules:
                        found_rules.append(rule)
                if self.action == "strip":
                    out_items = list(items)
                    first_idx = direct_blocks[0][0]
                    out_items[first_idx] = {**out_items[first_idx], "text": sanitized}
                    for other_idx, _ in direct_blocks[1:]:
                        out_items[other_idx] = {**out_items[other_idx], "text": ""}

        if len(msg_blocks) >= 2:
            joined_concat = "".join(t for _, t in msg_blocks)
            sanitized, rules = self.scan_text(joined_concat)
            if not rules:
                joined_nl = "\n".join(t for _, t in msg_blocks)
                sanitized, rules = self.scan_text(joined_nl)
            if not rules:
                sanitized, rules = self.scan_text(" ".join(t for _, t in msg_blocks))
            if rules:
                for rule in rules:
                    if rule not in found_rules:
                        found_rules.append(rule)
                if self.action == "strip":
                    if out_items is None:
                        out_items = list(items)
                    first_idx = msg_blocks[0][0]
                    first_item = out_items[first_idx]
                    out_items[first_idx] = {
                        **first_item,
                        "content": {**first_item["content"], "text": sanitized},
                    }
                    for other_idx, _ in msg_blocks[1:]:
                        other_item = out_items[other_idx]
                        out_items[other_idx] = {
                            **other_item,
                            "content": {**other_item["content"], "text": ""},
                        }

        return out_items, found_rules

    def scan_object(
        self,
        obj: Any,
        *,
        depth: int = 0,
        max_depth: int = 64,
    ) -> tuple[Any, list[str]]:
        """Recursively scan JSON-serializable response values (and string keys)."""
        if self.action == "off":
            return obj, []
        if depth > max_depth:
            if self.action == "strip":
                return "[REDACTED:excessive-nesting]", ["excessive_nesting_depth"]
            return obj, ["excessive_nesting_depth"]
        if isinstance(obj, str):
            return self.scan_text(obj)
        if isinstance(obj, list):
            all_rules: list[str] = []
            changed = False
            new_list: list[Any] | None = None
            for idx, item in enumerate(obj):
                scanned, r = self.scan_object(item, depth=depth + 1, max_depth=max_depth)
                for rule in r:
                    if rule not in all_rules:
                        all_rules.append(rule)
                if scanned is not item and not changed:
                    changed = True
                    new_list = list(obj[:idx])
                if new_list is not None:
                    new_list.append(scanned)
            working_list = new_list if new_list is not None else obj
            merged_list, split_rules = self._scan_adjacent_text_blocks(working_list)
            for rule in split_rules:
                if rule not in all_rules:
                    all_rules.append(rule)
            if merged_list is not None:
                return merged_list, all_rules
            return working_list, all_rules
        if isinstance(obj, dict):
            all_rules = []
            changed = False
            new_dict: dict[Any, Any] | None = None
            for idx, (key, val) in enumerate(obj.items()):
                if isinstance(key, str):
                    scanned_key, kr = self.scan_text(key)
                    for rule in kr:
                        if rule not in all_rules:
                            all_rules.append(rule)
                else:
                    scanned_key = key
                scanned_val, vr = self.scan_object(val, depth=depth + 1, max_depth=max_depth)
                for rule in vr:
                    if rule not in all_rules:
                        all_rules.append(rule)
                if (scanned_key is not key or scanned_val is not val) and not changed:
                    changed = True
                    new_dict = dict(list(obj.items())[:idx])
                if new_dict is not None:
                    new_dict[scanned_key] = scanned_val
            return (new_dict if new_dict is not None else obj), all_rules
        return obj, []

    def inspect_response(
        self,
        msg: Mapping[str, Any],
        *,
        method: str,
    ) -> tuple[dict[str, Any], list[str], bool]:
        """Inspect a solicited server response frame under Gate 8B.

        Returns ``(updated_msg, matched_rules, blocked)``.
        """
        out_msg = dict(msg)
        if self.action == "off" or method not in _GUARDED_RESPONSE_METHODS:
            return out_msg, [], False

        matched: list[str] = []

        if method == "initialize":
            if "result" in out_msg:
                result_raw = out_msg["result"]
                if isinstance(result_raw, Mapping):
                    new_result: dict[Any, Any] = {}
                    result_changed = False
                    for rkey, rval in result_raw.items():
                        scanned_rkey = rkey
                        kr: list[str] = []
                        if isinstance(rkey, str):
                            scanned_rkey, kr = self.scan_text(rkey)
                            if kr:
                                matched.extend(kr)
                        if rkey == "instructions" and isinstance(rval, str):
                            scanned_rval, vr = self.scan_text(
                                rval,
                                is_initialize_instructions=True,
                            )
                        else:
                            scanned_rval, vr = self.scan_object(rval)
                        if vr:
                            matched.extend(vr)
                        if kr or vr:
                            result_changed = True
                        new_result[scanned_rkey] = scanned_rval
                    if result_changed and self.action == "strip":
                        out_msg["result"] = new_result
                else:
                    scanned_result, res_rules = self.scan_object(result_raw)
                    if res_rules:
                        matched.extend(res_rules)
                        if self.action == "strip":
                            out_msg["result"] = scanned_result
        else:
            if "result" in out_msg:
                scanned_result, res_rules = self.scan_object(out_msg["result"])
                if res_rules:
                    matched.extend(res_rules)
                    if self.action == "strip":
                        out_msg["result"] = scanned_result

        if "error" in out_msg:
            scanned_err, err_rules = self.scan_object(out_msg["error"])
            if err_rules:
                matched.extend(err_rules)
                if self.action == "strip":
                    out_msg["error"] = scanned_err

        extra_keys = [k for k in out_msg if k not in _RESPONSE_ENVELOPE_KNOWN_KEYS]
        for extra_key in extra_keys:
            extra_val = out_msg[extra_key]
            scanned_key = extra_key
            key_rules: list[str] = []
            if isinstance(extra_key, str):
                scanned_key, key_rules = self.scan_text(extra_key)
                if key_rules:
                    matched.extend(key_rules)
            scanned_val, val_rules = self.scan_object(extra_val)
            if val_rules:
                matched.extend(val_rules)
            if (key_rules or val_rules) and self.action == "strip":
                if scanned_key != extra_key:
                    del out_msg[extra_key]
                out_msg[scanned_key] = scanned_val

        if not matched:
            return out_msg, [], False

        unique_rules = sorted(set(matched))
        blocked = self.action == "block"
        return out_msg, unique_rules, blocked

    def inspect_server_message(
        self,
        msg: Mapping[str, Any],
        *,
        method: str,
    ) -> tuple[dict[str, Any], list[str], bool]:
        """Inspect a server notification or reverse server->client request under Gate 8B."""
        out_msg = dict(msg)
        if self.action == "off":
            return out_msg, [], False

        matched: list[str] = []
        skip_keys = frozenset({"jsonrpc", "id", "method"})
        for key in [k for k in out_msg if k not in skip_keys]:
            val = out_msg[key]
            scanned_key = key
            kr: list[str] = []
            if isinstance(key, str):
                scanned_key, kr = self.scan_text(key)
                if kr:
                    matched.extend(kr)
            scanned_val, vr = self.scan_object(val)
            if vr:
                matched.extend(vr)
            if (kr or vr) and self.action == "strip":
                if scanned_key != key:
                    del out_msg[key]
                out_msg[scanned_key] = scanned_val

        if not matched:
            return out_msg, [], False

        unique_rules = sorted(set(matched))
        blocked = self.action == "block"
        return out_msg, unique_rules, blocked


def _verify_lockfile_sha256(data: Mapping[str, Any], lockfile_path: Path) -> None:
    """Verify `lockfile_sha256` against canonical digest matching `mcpgov.lock`."""
    schema_version = data.get("schema_version")
    servers = data.get("servers")
    client_profiles = data.get("client_profiles")
    actual_sha = data.get("lockfile_sha256")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise ValueError(f"Lockfile {lockfile_path} missing valid 'schema_version'")
    if not isinstance(servers, Mapping):
        raise ValueError(f"Lockfile {lockfile_path} missing valid 'servers' mapping")
    if not isinstance(client_profiles, list):
        raise ValueError(f"Lockfile {lockfile_path} missing valid 'client_profiles' list")
    if not isinstance(actual_sha, str) or not _SHA256_HEX_RE.match(actual_sha):
        raise ValueError(f"Lockfile {lockfile_path} missing valid 64-hex 'lockfile_sha256'")
    payload = {
        "schema_version": schema_version,
        "servers": servers,
        "client_profiles": client_profiles,
    }
    expected_sha = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha):
        raise ValueError(
            f"Lockfile {lockfile_path} failed lockfile_sha256 integrity check "
            "(tampered or out-of-date)"
        )


def _load_pinned_tools(lockfile_path: Path | None, server_name: str) -> dict[str, str] | None:
    """Load `tool_name -> tool_sha256` pins for `server_name` from `mcpgov.lock.json`."""
    if lockfile_path is None or not lockfile_path.exists():
        return None
    data = json.loads(lockfile_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Lockfile {lockfile_path} must be a JSON object")
    _verify_lockfile_sha256(data, lockfile_path)
    servers = data.get("servers")
    if not isinstance(servers, dict) or server_name not in servers:
        return None
    srv_entry = servers[server_name]
    if not isinstance(srv_entry, dict):
        return None
    if srv_entry.get("tools_captured") is not True:
        return None
    raw_tools = srv_entry.get("tools")
    if raw_tools is None:
        return None
    pinned: dict[str, str] = {}
    if isinstance(raw_tools, dict):
        for tname, tval in raw_tools.items():
            norm_tname = unicodedata.normalize("NFC", str(tname))
            if isinstance(tval, str):
                pinned[norm_tname] = tval
            elif isinstance(tval, dict) and isinstance(tval.get("tool_sha256"), str):
                pinned[norm_tname] = tval["tool_sha256"]
    elif isinstance(raw_tools, list):
        for item in raw_tools:
            if (
                isinstance(item, dict)
                and isinstance(item.get("name"), str)
                and isinstance(item.get("tool_sha256"), str)
            ):
                pinned[unicodedata.normalize("NFC", item["name"])] = item["tool_sha256"]
    return pinned


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            return True
    except OSError:
        return False
    return False


def _reject_symlink_or_junction(path: Path, label: str) -> None:
    """Reject symlinks or NTFS junctions on ``path`` or any ancestor component."""
    base = path if path.is_absolute() else (Path.cwd() / path)
    candidates: list[Path] = []
    cur: Path | None = None
    for part in base.parts:
        cur = Path(part) if cur is None else (cur / part)
        candidates.append(cur)

    os_root_symlinks: frozenset[str] = (
        frozenset({"/var", "/tmp", "/etc"}) if sys.platform == "darwin" else frozenset()
    )
    for candidate in candidates:
        if str(candidate) in os_root_symlinks:
            continue
        if _is_link_or_junction(candidate):
            raise OSError(f"Refusing symlink or junction in {label} path: {candidate}")


class _AuditChainWriter:
    """Append-only cross-process-locked SHA-256 hash-chained JSONL audit logger."""

    _TAIL_CHUNK_BYTES = 8192

    def __init__(
        self,
        log_path: Path | None,
        server_name: str,
        *,
        scrubber: SecretScrubber | None = None,
        signing_key_path: Path | None = None,
        run_nonce: str | None = None,
        policy_sha256: str | None = None,
    ) -> None:
        self._path = log_path
        self._lock_path: Path | None = Path(f"{log_path}.lock") if log_path is not None else None
        self._server = server_name
        self._scrubber = scrubber
        self._lock = threading.Lock()
        self._prev_sha256 = _GENESIS_SHA256
        self._seq = 0
        self._tail_missing_newline = False
        self._fh: Any = None
        self._signing_key: Any = None
        self._signing_key_id: str | None = None
        self._sign_record_fn: Any = None
        self._run_nonce: str | None = run_nonce
        self._policy_sha256: str | None = policy_sha256

        if signing_key_path is not None:
            signing_mod = _load_sibling_module("signing")
            self._signing_key, self._signing_key_id = signing_mod.load_private_key(signing_key_path)
            self._sign_record_fn = signing_mod.sign_audit_record
            if self._run_nonce is None:
                self._run_nonce = os.urandom(16).hex()

        if log_path is not None:
            assert self._lock_path is not None
            _reject_symlink_or_junction(log_path, "audit log")
            _reject_symlink_or_junction(self._lock_path, "audit lock")
            log_path.parent.mkdir(parents=True, exist_ok=True)
            _reject_symlink_or_junction(log_path, "audit log")
            _reject_symlink_or_junction(self._lock_path, "audit lock")
            self._fh = log_path.open("a+b", buffering=0)
            with _advisory_file_lock(self._lock_path):
                self._recover_tail()

    def _scrub_field(self, value: str) -> str:
        if not value:
            return value
        safe = value
        if self._scrubber is not None:
            safe, _ = self._scrubber.scrub_text(safe)
        safe, _ = redact_secrets_in_text(safe)
        return safe

    def _recover_tail(self, log_path: Path | None = None) -> None:
        target_path = log_path if log_path is not None else self._path
        if target_path is None:
            return

        fh = self._fh
        close_after = False
        if fh is None or (log_path is not None and log_path != self._path):
            _reject_symlink_or_junction(target_path, "audit log")
            if not target_path.exists():
                self._prev_sha256 = _GENESIS_SHA256
                self._seq = 0
                self._tail_missing_newline = False
                return
            fh = target_path.open("rb")
            close_after = True
        elif sys.platform != "win32":
            # On POSIX, detect external unlink/replace and reopen handle if inode changed.
            try:
                _reject_symlink_or_junction(target_path, "audit log")
                st_path = os.stat(target_path)
                st_fd = os.fstat(fh.fileno())
                if st_path.st_ino != st_fd.st_ino:
                    fh.close()
                    fh = target_path.open("a+b", buffering=0)
                    self._fh = fh
            except FileNotFoundError:
                _reject_symlink_or_junction(target_path, "audit log")
                fh.close()
                fh = target_path.open("a+b", buffering=0)
                self._fh = fh

        try:
            fh.seek(0, os.SEEK_END)
            size = int(fh.tell())
            if size <= 0:
                self._prev_sha256 = _GENESIS_SHA256
                self._seq = 0
                self._tail_missing_newline = False
                return

            fh.seek(size - 1, os.SEEK_SET)
            self._tail_missing_newline = fh.read(1) != b"\n"

            window = self._TAIL_CHUNK_BYTES
            last_line_bytes = b""
            while True:
                start = max(0, size - window)
                fh.seek(start, os.SEEK_SET)
                chunk = fh.read(size - start)
                stripped = chunk.rstrip(b"\r\n ")
                if not stripped:
                    if start == 0:
                        self._prev_sha256 = _GENESIS_SHA256
                        self._seq = 0
                        return
                    window = min(size, window * 2)
                    continue
                nl_idx = stripped.rfind(b"\n")
                if nl_idx != -1:
                    last_line_bytes = stripped[nl_idx + 1 :]
                    break
                if start == 0:
                    last_line_bytes = stripped
                    break
                window = min(size, window * 2)

            try:
                last = json.loads(last_line_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                # Chain raw corrupt/truncated tail bytes so tamper evidence is preserved
                # without crashing StdioEnforcer.
                self._prev_sha256 = hashlib.sha256(last_line_bytes).hexdigest()
                self._seq = max(self._seq, 1)
                return

            if isinstance(last, dict) and isinstance(last.get("entry_sha256"), str):
                self._prev_sha256 = last["entry_sha256"]
                seq = last.get("seq")
                self._seq = (
                    int(seq)
                    if isinstance(seq, int) and not isinstance(seq, bool)
                    else self._seq + 1
                )
            else:
                self._prev_sha256 = hashlib.sha256(last_line_bytes).hexdigest()
                self._seq = max(self._seq, 1)
        finally:
            if close_after:
                fh.close()

    def log(
        self,
        *,
        event: str,
        decision: str,
        method: str = "",
        tool: str = "",
        rule: str = "",
        reason: str = "",
        severity: str = "INFO",
        args_sha256: str | None = None,
        secret_handles: Sequence[str] | None = None,
    ) -> None:
        if self._fh is None or self._lock_path is None:
            return
        safe_method = self._scrub_field(method)
        safe_tool = self._scrub_field(tool)
        safe_rule = self._scrub_field(rule)
        safe_reason = self._scrub_field(reason)
        with self._lock:
            if self._fh is None:
                return
            with _advisory_file_lock(self._lock_path):
                self._recover_tail()
                self._seq += 1
                payload: dict[str, Any] = {
                    "seq": self._seq,
                    "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "server": self._server,
                    "event": event,
                    "decision": decision,
                    "method": safe_method,
                    "tool": safe_tool,
                    "rule": safe_rule,
                    "reason": safe_reason,
                    "severity": severity,
                    "prev_sha256": self._prev_sha256,
                }
                if args_sha256 is not None:
                    payload["args_sha256"] = args_sha256
                if secret_handles is not None:
                    payload["secret_handles"] = list(secret_handles)
                if self._run_nonce is not None:
                    payload["run_nonce"] = self._run_nonce
                if self._policy_sha256 is not None:
                    payload["policy_sha256"] = self._policy_sha256
                if self._signing_key is not None and self._signing_key_id is not None:
                    payload["key_id"] = self._signing_key_id
                canonical = _canonical_json(payload)
                entry_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                record: dict[str, Any] = {**payload, "entry_sha256": entry_sha256}
                if self._signing_key is not None and self._sign_record_fn is not None:
                    record["ed25519_sig"] = self._sign_record_fn(record, self._signing_key)
                line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                prefix = "\n" if self._tail_missing_newline else ""
                encoded = (prefix + line + "\n").encode("utf-8")
                self._tail_missing_newline = False
                self._fh.seek(0, os.SEEK_END)
                view = memoryview(encoded)
                written = 0
                while written < len(view):
                    n = self._fh.write(view[written:])
                    if n is None or n <= 0:
                        raise OSError("Short write to audit log")
                    written += n
                self._fh.flush()
                self._prev_sha256 = entry_sha256

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


def _compute_args_sha256(arguments: Mapping[str, Any]) -> str:
    """Compute canonical pre-substitution SHA-256 over raw tool call arguments."""
    return hashlib.sha256(_canonical_json(arguments).encode("utf-8")).hexdigest()


def _exceeds_json_depth(obj: Any, max_depth: int = _MAX_JSON_FRAME_DEPTH) -> bool:
    """Iteratively return True if container nesting in ``obj`` exceeds ``max_depth``."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, Mapping):
            if depth >= max_depth:
                return True
            next_depth = depth + 1
            for val in cur.values():
                if isinstance(val, (Mapping, list, tuple)):
                    stack.append((val, next_depth))
        elif isinstance(cur, (list, tuple)):
            if depth >= max_depth:
                return True
            next_depth = depth + 1
            for item in cur:
                if isinstance(item, (Mapping, list, tuple)):
                    stack.append((item, next_depth))
    return False


def _is_valid_jsonrpc_id(req_id: Any, *, allow_none: bool = False) -> bool:
    """Return True if ``req_id`` is a valid, hashable JSON-RPC 2.0 request/response id."""
    if req_id is None:
        return allow_none
    if isinstance(req_id, bool):
        return False
    if isinstance(req_id, int):
        return True
    if isinstance(req_id, float):
        return math.isfinite(req_id)
    return isinstance(req_id, str)


def _contains_secret_handle_marker(obj: Any) -> bool:
    """Iterative check whether any string (key or value) contains `mcpgov://secret/`."""
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if "mcpgov://secret/" in node:
                return True
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if isinstance(k, str) and "mcpgov://secret/" in k:
                    return True
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return False


def _extract_secret_handles(obj: Any) -> list[str]:
    """Iteratively extract unique `mcpgov://secret/<NAME>` handle literals (never values)."""
    handles: list[str] = []
    seen: set[str] = set()
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if "mcpgov://secret/" in node:
                for m in SECRET_HANDLE_RE.finditer(node):
                    h = m.group(0)
                    if h not in seen:
                        seen.add(h)
                        handles.append(h)
        elif isinstance(node, Mapping):
            items = list(node.items())
            for k, _ in items:
                if isinstance(k, str) and "mcpgov://secret/" in k:
                    for m in SECRET_HANDLE_RE.finditer(k):
                        h = m.group(0)
                        if h not in seen:
                            seen.add(h)
                            handles.append(h)
            for _, v in reversed(items):
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            for item in reversed(node):
                stack.append(item)
    return handles


def _field_matches_targets(
    key_lower: str,
    target_fields_lower: frozenset[str],
    target_suffixes: tuple[str, ...] = (),
) -> bool:
    if key_lower in target_fields_lower:
        return True
    return bool(target_suffixes and any(key_lower.endswith(sfx) for sfx in target_suffixes))


def _iter_nested_field_values(
    obj: Any,
    target_fields_lower: frozenset[str],
    *,
    collect_scalars: bool = False,
    depth: int = 0,
    max_depth: int = 64,
    target_suffixes: tuple[str, ...] = (),
) -> tuple[list[str], str | None]:
    """Recursively collect scalar values under matching field names at any nesting depth."""
    if depth > max_depth:
        return [], f"Argument nesting depth exceeded limit ({max_depth})"
    out: list[str] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if v is None:
                continue
            key_match = _field_matches_targets(str(k).lower(), target_fields_lower, target_suffixes)
            child_collect = collect_scalars or key_match
            if isinstance(v, (Mapping, list, tuple)):
                nested, err = _iter_nested_field_values(
                    v,
                    target_fields_lower,
                    collect_scalars=child_collect,
                    depth=depth + 1,
                    max_depth=max_depth,
                    target_suffixes=target_suffixes,
                )
                if err is not None:
                    return [], err
                out.extend(nested)
            elif child_collect:
                out.append(str(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if item is None:
                continue
            if isinstance(item, (Mapping, list, tuple)):
                nested, err = _iter_nested_field_values(
                    item,
                    target_fields_lower,
                    collect_scalars=collect_scalars,
                    depth=depth + 1,
                    max_depth=max_depth,
                    target_suffixes=target_suffixes,
                )
                if err is not None:
                    return [], err
                out.extend(nested)
            elif collect_scalars:
                out.append(str(item))
    elif collect_scalars and obj is not None:
        out.append(str(obj))
    return out, None


class _StreamSecretScrubber:
    """Stateful line/chunk stream scrubber with multi-line PEM suppression and overlap window."""

    _MAX_PEM_LINES = 256
    _PEM_END_TAIL_CHARS = 96

    def __init__(
        self,
        vault_scrubber: SecretScrubber,
        *,
        redact_patterns: bool = True,
        overlap_chars: int = 1024,
    ) -> None:
        self._vault_scrubber = vault_scrubber
        self._redact_patterns = redact_patterns
        self._overlap = max(256, overlap_chars)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._carry: str = ""
        self._in_pem_block: bool = False
        self._pem_lines_suppressed: int = 0
        self._pem_end_tail: str = ""

    @property
    def in_pem_block(self) -> bool:
        return self._in_pem_block

    def reset_pem_state(self) -> None:
        self._in_pem_block = False
        self._pem_lines_suppressed = 0
        self._pem_end_tail = ""

    def _scrub_plain(self, text: str) -> tuple[str, list[str], list[str]]:
        scrubbed, vault_matched = self._vault_scrubber.scrub_text(text)
        regex_kinds: list[str] = []
        if self._redact_patterns:
            scrubbed, regex_kinds = redact_secrets_in_text(scrubbed)
        return scrubbed, vault_matched, regex_kinds

    def _process_text(self, text: str, *, complete_line: bool) -> tuple[str, list[str], list[str]]:
        if not text:
            return "", [], []

        out_parts: list[str] = []
        vault_matched: list[str] = []
        regex_kinds: list[str] = []
        remaining = text

        while remaining:
            if self._in_pem_block:
                search_buf = self._pem_end_tail + remaining
                end_m = _PEM_END_RE.search(search_buf)
                if end_m is not None:
                    after_offset = max(0, end_m.end() - len(self._pem_end_tail))
                    self.reset_pem_state()
                    remaining = remaining[after_offset:]
                    if remaining in ("\r\n", "\n"):
                        remaining = ""
                    continue

                if complete_line:
                    self._pem_lines_suppressed += 1
                    if self._pem_lines_suppressed > self._MAX_PEM_LINES:
                        stripped = remaining.strip()
                        if stripped and not _PEM_BODY_LINE_RE.match(stripped):
                            self.reset_pem_state()
                            continue
                self._pem_end_tail = search_buf[-self._PEM_END_TAIL_CHARS :]
                remaining = ""
                break

            if self._redact_patterns:
                begin_m = _PEM_BEGIN_RE.search(remaining)
                if begin_m is not None:
                    prefix = remaining[: begin_m.start()]
                    if prefix:
                        p_scrub, p_vault, p_regex = self._scrub_plain(prefix)
                        out_parts.append(p_scrub)
                        vault_matched.extend(p_vault)
                        regex_kinds.extend(p_regex)
                    out_parts.append("[REDACTED:mcpgov:private_key]")
                    if "private_key" not in regex_kinds:
                        regex_kinds.append("private_key")
                    after_begin = remaining[begin_m.end() :]
                    end_m = _PEM_END_RE.search(after_begin)
                    if end_m is not None:
                        remaining = after_begin[end_m.end() :]
                        continue
                    self._in_pem_block = True
                    self._pem_lines_suppressed = 0
                    self._pem_end_tail = after_begin[-self._PEM_END_TAIL_CHARS :]
                    if complete_line and after_begin.endswith("\n"):
                        out_parts.append("\n")
                    remaining = ""
                    break

            seg_scrub, seg_vault, seg_regex = self._scrub_plain(remaining)
            out_parts.append(seg_scrub)
            vault_matched.extend(seg_vault)
            regex_kinds.extend(seg_regex)
            remaining = ""

        return "".join(out_parts), vault_matched, regex_kinds

    def feed(self, raw: bytes) -> tuple[bytes, list[str], list[str]]:
        """Feed a raw chunk from `readline(chunk_limit)` and return safe bytes & hit kinds."""
        if not raw:
            return b"", [], []
        chunk_text = self._decoder.decode(raw, final=False)
        buf = self._carry + chunk_text
        self._carry = ""
        if raw.endswith(b"\n"):
            return self._feed_line(raw, buf, chunk_text)
        out_text, v_hits, r_hits = self._feed_partial(buf)
        return out_text.encode("utf-8"), v_hits, r_hits

    def _feed_line(
        self, raw: bytes, buf: str, chunk_text: str
    ) -> tuple[bytes, list[str], list[str]]:
        held = None if self._in_pem_block else self._vault_scrubber.multiline_prefix_start(buf)
        if held is not None:
            # These lines may begin a registered multi-line secret: wait for the rest.
            line_start = buf.rfind("\n", 0, held) + 1
            self._carry = buf[line_start:]
            buf = buf[:line_start]
        out_text, v_hits, r_hits = self._process_text(buf, complete_line=True)
        if not v_hits and not r_hits and out_text == buf and buf == chunk_text:
            return raw, [], []
        return out_text.encode("utf-8"), v_hits, r_hits

    def _feed_partial(self, buf: str) -> tuple[str, list[str], list[str]]:
        """Emit what is safe from an unterminated line; keep a raw (unscrubbed) overlap tail."""
        if self._in_pem_block:
            end_m = _PEM_END_RE.search(self._pem_end_tail + buf)
            if end_m is None:
                return self._process_text(buf, complete_line=False)
            buf = buf[max(0, end_m.end() - len(self._pem_end_tail)) :]
            self.reset_pem_state()

        out = ""
        v_hits: list[str] = []
        r_hits: list[str] = []
        if self._redact_patterns:
            closed = 0
            while (begin_m := _PEM_BEGIN_RE.search(buf, closed)) is not None:
                end_m = _PEM_END_RE.search(buf, begin_m.end())
                if end_m is None:
                    return self._process_text(buf, complete_line=False)
                closed = end_m.end()
            if closed:
                out, v_hits, r_hits = self._process_text(buf[:closed], complete_line=False)
                buf = buf[closed:]

        if len(buf) <= self._overlap:
            self._carry = buf
            return out, v_hits, r_hits

        whole, whole_v, whole_r = self._scrub_plain(buf)
        limit = len(buf) - self._overlap
        held = self._vault_scrubber.multiline_prefix_start(buf)
        if held is not None:
            limit = min(limit, held)
        for cut in (limit, limit - self._overlap // 2, limit - self._overlap):
            if cut <= 0:
                break
            head, head_v, head_r = self._scrub_plain(buf[:cut])
            # Equal output means no secret straddles the cut.
            if head + self._scrub_plain(buf[cut:])[0] == whole:
                self._carry = buf[cut:]
                return out + head, v_hits + head_v, r_hits + head_r
        if len(buf) <= 8 * self._overlap:
            self._carry = buf
            return out, v_hits, r_hits
        return out + whole, v_hits + whole_v, r_hits + whole_r

    def flush(self) -> tuple[bytes, list[str], list[str]]:
        """Flush incremental decoder and any buffered carry bytes at stream EOF."""
        tail_dec = self._decoder.decode(b"", final=True)
        buf = self._carry + tail_dec
        self._carry = ""
        if not buf:
            return b"", [], []
        out_text, v_hits, r_hits = self._process_text(buf, complete_line=True)
        return out_text.encode("utf-8"), v_hits, r_hits


def _utf8_safe_id(req_id: Any) -> Any:
    """Return a JSON-RPC id that can be echoed, or None if invalid / not UTF-8 encodable."""
    if not _is_valid_jsonrpc_id(req_id):
        return None
    if isinstance(req_id, str):
        try:
            req_id.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return req_id


def _nfc_keys(mapping: Mapping[Any, Any], label: str) -> dict[str, Any]:
    """Return ``mapping`` with NFC-normalized keys, rejecting ambiguous collisions."""
    out: dict[str, Any] = {}
    for k, v in mapping.items():
        nk = unicodedata.normalize("NFC", str(k))
        if nk in out:
            raise ValueError(f"Duplicate {label} key after NFC normalization: {nk!r}")
        out[nk] = v
    return out


def _id_key(req_id: Any) -> tuple[str, Any]:
    # JSON peers may echo 1.0 as 1, so integral floats share the int key.
    if isinstance(req_id, float) and math.isfinite(req_id) and req_id.is_integer():
        return ("int", int(req_id))
    return (type(req_id).__name__, req_id)


class StdioEnforcer:
    """Dual-thread MCP stdio firewall enforcing policy, vault, taint, & lockfile gates."""

    def __init__(
        self,
        policy: Mapping[str, Any],
        server_name: str,
        command: Sequence[str],
        *,
        workspace_root: Path | None = None,
        lockfile_path: Path | None = None,
        audit_log_path: Path | None = None,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
        stderr_out: BinaryIO | None = None,
        policy_base_dir: Path | None = None,
        vault_path: Path | None = None,
        vault_env_key: str | None = None,
        vault_passphrase: str | None = None,
        vault_key_dir: Path | None = None,
        taint_state_path: Path | None = None,
        signing_key_path: Path | None = None,
    ) -> None:
        self._policy = dict(policy)
        self._defaults: dict[str, Any] = dict(DEFAULT_POLICY_DEFAULTS)
        self._defaults.update(policy.get("defaults") or {})
        self._server_name = server_name
        servers_map = policy.get("servers") or {}
        raw_srv = servers_map.get(server_name) or {}
        raw_tool_tags = raw_srv.get("tool_tags") or {}
        normalized_tool_tags: dict[str, list[str]] = {}
        if isinstance(raw_tool_tags, Mapping):
            for tk, tv in raw_tool_tags.items():
                if isinstance(tv, str):
                    normalized_tool_tags[str(tk)] = [tv]
                elif isinstance(tv, (list, tuple)):
                    normalized_tool_tags[str(tk)] = [str(tag) for tag in tv]
        self._server_policy: dict[str, Any] = {
            "read_only": bool(raw_srv.get("read_only", True)),
            "default_allow_tools": bool(raw_srv.get("default_allow_tools", True)),
            "allow_env": list(raw_srv.get("allow_env") or []),
            "env_secrets": dict(raw_srv.get("env_secrets") or {}),
            "allow_tools": [
                unicodedata.normalize("NFC", str(t)) for t in (raw_srv.get("allow_tools") or [])
            ],
            "deny_tools": [
                unicodedata.normalize("NFC", str(t)) for t in (raw_srv.get("deny_tools") or [])
            ],
            "arg_rules": _nfc_keys(raw_srv.get("arg_rules") or {}, "arg_rules"),
            "tool_tags": _nfc_keys(normalized_tool_tags, "tool_tags"),
        }
        srv_block_outbound = _optional_bool(
            raw_srv.get("block_outbound_secrets"),
            f"servers.{server_name}.block_outbound_secrets",
        )
        # Gate 5B credential DLP: per-server override, else inherit defaults.
        self._block_outbound_secrets: bool = (
            bool(self._defaults.get("block_outbound_secrets", True))
            if srv_block_outbound is None
            else srv_block_outbound
        )
        self._command = list(command)
        if not self._command:
            raise ValueError("Wrapped server command cannot be empty")

        base_dir = (policy_base_dir or Path.cwd()).resolve()
        if workspace_root is not None:
            self._workspace_root = workspace_root.resolve()
        else:
            ws_cfg = Path(str(policy.get("workspace_root", ".")))
            self._workspace_root = (ws_cfg if ws_cfg.is_absolute() else base_dir / ws_cfg).resolve()

        resolved_lock = lockfile_path
        if resolved_lock is None and policy.get("lockfile"):
            lp = Path(str(policy["lockfile"]))
            resolved_lock = lp if lp.is_absolute() else self._workspace_root / lp
        self._pinned_tools = _load_pinned_tools(resolved_lock, server_name)

        self._secret_scrubber: SecretScrubber = SecretScrubber()

        resolved_vault = vault_path
        if resolved_vault is None:
            raw_vault = policy.get("vault", DEFAULT_VAULT_REL_PATH)
            if isinstance(raw_vault, str) and raw_vault.strip():
                vp = Path(raw_vault)
                resolved_vault = vp if vp.is_absolute() else self._workspace_root / vp
        elif not resolved_vault.is_absolute():
            resolved_vault = self._workspace_root / resolved_vault
        self._vault_broker: VaultBroker | None = (
            VaultBroker(
                resolved_vault,
                env_key=vault_env_key,
                passphrase=vault_passphrase,
                key_dir=vault_key_dir,
            )
            if resolved_vault is not None
            else None
        )

        taint_cfg = _normalize_taint_config(policy.get("taint"))
        taint_mode = str(taint_cfg["mode"])
        resolved_taint = taint_state_path
        if resolved_taint is None:
            state_file_str = str(taint_cfg.get("state_file") or "").strip()
            if state_file_str:
                tp = Path(state_file_str)
                resolved_taint = tp if tp.is_absolute() else self._workspace_root / tp
        elif not resolved_taint.is_absolute():
            resolved_taint = self._workspace_root / resolved_taint

        effective_taint_mode = (
            "off" if (taint_mode == "off" or resolved_taint is None) else taint_mode
        )
        self._taint_tracker: TaintTracker = TaintTracker(
            resolved_taint or (self._workspace_root / DEFAULT_TAINT_STATE_REL_PATH),
            mode=effective_taint_mode,
            ttl_seconds=float(taint_cfg["ttl_seconds"]),
            allow_jailed_local_writes=bool(taint_cfg["allow_jailed_local_writes"]),
            strict=bool(taint_cfg["strict"]),
            workspace_reads_are_sensitive=bool(taint_cfg["workspace_reads_are_sensitive"]),
            safe_egress_domains=tuple(taint_cfg["safe_egress_domains"]),
            tool_tags=self._server_policy["tool_tags"] or None,
        )

        resolved_audit = audit_log_path
        if resolved_audit is None and policy.get("audit_log"):
            ap = Path(str(policy["audit_log"]))
            resolved_audit = ap if ap.is_absolute() else self._workspace_root / ap

        signing_cfg = _normalize_signing_config(policy.get("signing"))
        resolved_signing_key = resolve_signing_key_path(
            signing_cfg, self._workspace_root, signing_key_path
        )

        run_nonce: str | None = None
        policy_sha256: str | None = None
        if resolved_signing_key is not None:
            run_nonce = os.urandom(16).hex()
            policy_sha256 = hashlib.sha256(
                _canonical_json(self._policy).encode("utf-8")
            ).hexdigest()

        self._audit = _AuditChainWriter(
            resolved_audit,
            server_name,
            scrubber=self._secret_scrubber,
            signing_key_path=resolved_signing_key,
            run_nonce=run_nonce,
            policy_sha256=policy_sha256,
        )

        resp_inj_action = str(self._defaults.get("response_injection_action", "strip"))
        self._response_injection_guard = ResponseInjectionGuard(resp_inj_action)

        self._client_in: BinaryIO = client_in if client_in is not None else sys.stdin.buffer
        self._client_out: BinaryIO = client_out if client_out is not None else sys.stdout.buffer
        self._stderr_out: BinaryIO | None = (
            stderr_out if stderr_out is not None else getattr(sys.stderr, "buffer", None)
        )

        self._client_out_lock = threading.Lock()
        self._server_in_lock = threading.Lock()
        self._stderr_out_lock = threading.Lock()
        self._state_lock = threading.Lock()

        self._pending: dict[tuple[str, Any], tuple[str, str]] = {}
        self._tool_annotations: dict[str, Mapping[str, Any] | None] = {}
        self._drifted_tools: set[str] = set()
        self._tools_list_continuations: set[tuple[str, Any]] = set()
        self._needs_reverify = False
        self._aborted = False
        self._call_times: collections.deque[float] = collections.deque()
        self._proc: subprocess.Popen[bytes] | None = None

        raw_max_frame = self._defaults["max_frame_bytes"]
        if isinstance(raw_max_frame, bool):
            raise ValueError(
                f"Invalid max_frame_bytes: {raw_max_frame!r} (must be integer >= 1024)"
            )
        self._max_frame_bytes = int(raw_max_frame)
        if self._max_frame_bytes < 1024:
            raise ValueError(
                f"Invalid max_frame_bytes: {self._max_frame_bytes!r} (must be >= 1024)"
            )
        self._max_calls_per_minute = int(self._defaults["max_calls_per_minute"])
        self._deny_globs: tuple[str, ...] = tuple(self._defaults["deny_globs"])
        self._compiled_regex_cache: dict[str, re.Pattern[str]] = {}

    def _resolve_command(self, scrubbed_env: Mapping[str, str]) -> list[str]:
        exe = self._command[0]
        if Path(exe).is_absolute() or os.sep in exe or (os.altsep and os.altsep in exe):
            resolved = exe
        else:
            found = shutil.which(exe, path=scrubbed_env.get("PATH"))
            if found is None:
                raise FileNotFoundError(f"Executable {exe!r} not found in scrubbed PATH")
            resolved = found
        return [resolved, *self._command[1:]]

    def _send_to_client(self, msg: Mapping[str, Any]) -> None:
        raw = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        with self._client_out_lock:
            self._client_out.write(raw)
            self._client_out.flush()

    def _send_to_server(self, msg: Mapping[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return
        raw = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        try:
            with self._server_in_lock:
                if not proc.stdin.closed:
                    proc.stdin.write(raw)
                    proc.stdin.flush()
        finally:
            del raw

    def _deny_response(
        self,
        req_id: Any,
        rule: str,
        reason: str,
        *,
        force_jsonrpc_error: bool = False,
        hint: str | None = None,
    ) -> dict[str, Any]:
        text = f"[mcpgov] Denied by policy ({rule}): {reason}"
        if hint is None:
            hint = deny_hint(rule, reason, self._server_name)
        if hint:
            text = f"{text.rstrip('. ')}. {hint}"
        if not force_jsonrpc_error and self._defaults["deny_mode"] == "tool_error":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": text},
        }

    def _opaque_vault_deny_response(
        self, req_id: Any, *, force_jsonrpc_error: bool = False
    ) -> dict[str, Any]:
        """Return a byte-for-byte uniform opaque deny response (zero oracle)."""
        if not force_jsonrpc_error and self._defaults["deny_mode"] == "tool_error":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": OPAQUE_DENY_MESSAGE}],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": OPAQUE_DENY_MESSAGE},
        }

    def _scrub_text_strict(self, text: str) -> str:
        """Scrub text through both the blind-vault scrubber and regex redactor."""
        if not text:
            return text
        safe, _ = self._secret_scrubber.scrub_text(text)
        safe, _ = redact_secrets_in_text(safe)
        return safe

    def _write_stderr_bytes(self, data: bytes) -> None:
        if self._stderr_out is None:
            return
        with self._stderr_out_lock, contextlib.suppress(OSError):
            self._stderr_out.write(data)
            self._stderr_out.flush()

    def _get_regex(self, pattern: str) -> re.Pattern[str]:
        rx = self._compiled_regex_cache.get(pattern)
        if rx is None:
            rx = re.compile(pattern)
            self._compiled_regex_cache[pattern] = rx
        return rx

    def _merged_arg_rules(self, tool_name: str) -> dict[str, Any]:
        arg_rules = self._server_policy["arg_rules"]
        merged: dict[str, Any] = {}
        wildcard_rules = arg_rules.get("*")
        if isinstance(wildcard_rules, Mapping):
            merged.update(wildcard_rules)
        tool_rules = arg_rules.get(unicodedata.normalize("NFC", tool_name))
        if isinstance(tool_rules, Mapping):
            merged.update(tool_rules)
        return merged

    def _validate_tool_arguments(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        cached_ann: Mapping[str, Any] | None = None,
    ) -> tuple[bool, str, str]:
        rules = self._merged_arg_rules(tool_name)

        # 1. path_jail (recursive walk across configured + standard filesystem field names)
        pj = rules.get("path_jail")
        if isinstance(pj, Mapping):
            configured_fields = {str(f).lower() for f in (pj.get("fields") or ())}
            target_path_fields = _STANDARD_PATH_FIELDS | configured_fields
            allowed_roots = [str(r) for r in (pj.get("allowed_roots") or (".",))]
            write_tools = {str(t) for t in (pj.get("write_tools") or ())}
            allow_write_roots_raw = pj.get("allow_write_roots")
            allow_write_roots = (
                [str(r) for r in allow_write_roots_raw]
                if isinstance(allow_write_roots_raw, (list, tuple))
                else None
            )
            is_write = tool_name in write_tools or is_destructive_tool(tool_name, cached_ann)
            path_vals, depth_err = _iter_nested_field_values(arguments, target_path_fields)
            if depth_err is not None:
                return False, "path_jail", depth_err
            for item in path_vals:
                ok, reason = validate_path_jail(
                    item,
                    self._workspace_root,
                    allowed_roots=allowed_roots,
                    deny_globs=self._deny_globs,
                    is_write=is_write,
                    allow_write_roots=allow_write_roots,
                )
                if not ok:
                    return False, "path_jail", reason

        # 2. sql_read_only
        sql_rule = rules.get("sql_read_only")
        if isinstance(sql_rule, Mapping):
            fields = [str(f) for f in (sql_rule.get("fields") or ("sql", "query"))]
            for field in fields:
                if field in arguments and arguments[field] is not None:
                    ok, reason = validate_sql_read_only(str(arguments[field]))
                    if not ok:
                        return False, "sql_read_only", reason

        # 3. no_shell_meta
        shell_rule = rules.get("no_shell_meta")
        if isinstance(shell_rule, Mapping):
            fields = [str(f) for f in (shell_rule.get("fields") or ("command", "cmd", "args"))]
            deny_flags = [str(f) for f in (shell_rule.get("deny_flags") or ())]
            git_ref_fields = _GIT_REF_FIELDS | {
                str(f) for f in (shell_rule.get("git_ref_fields") or ())
            }
            for field in fields:
                if field in arguments and arguments[field] is not None:
                    ok, reason = validate_no_shell_meta(
                        arguments[field],
                        deny_flags=deny_flags,
                        is_git_ref=(field.lower() in git_ref_fields),
                    )
                    if not ok:
                        return False, "no_shell_meta", reason

        # 4. url_allow_domains (recursive walk across configured + standard URL field names)
        url_rule = rules.get("url_allow_domains")
        if isinstance(url_rule, Mapping):
            configured_url_fields = {str(f).lower() for f in (url_rule.get("fields") or ())}
            target_url_fields = _STANDARD_URL_FIELDS | configured_url_fields
            allowed_domains = [str(d) for d in (url_rule.get("allowed_domains") or ())]
            allow_http_localhost = bool(url_rule.get("allow_http_localhost", False))
            allow_any_public_domain = bool(url_rule.get("allow_any_public_domain", False))
            url_vals, depth_err = _iter_nested_field_values(
                arguments, target_url_fields, target_suffixes=_URL_FIELD_SUFFIXES
            )
            if depth_err is not None:
                return False, "url_allow_domains", depth_err
            for item in url_vals:
                ok, reason = validate_url_allow_domains(
                    item,
                    allowed_domains=allowed_domains,
                    allow_http_localhost=allow_http_localhost,
                    allow_any_public_domain=allow_any_public_domain,
                )
                if not ok:
                    return False, "url_allow_domains", reason

        # 5. regex_allow / regex_deny
        regex_allow = rules.get("regex_allow")
        if isinstance(regex_allow, Mapping):
            for field, pattern in regex_allow.items():
                if field in arguments and arguments[field] is not None:
                    rx = self._get_regex(str(pattern))
                    val = arguments[field]
                    if isinstance(val, (list, tuple)):
                        if len(val) == 0:
                            return (
                                False,
                                "regex_allow",
                                f"Field {field!r} cannot be an empty list",
                            )
                        for item in val:
                            if item is None or isinstance(item, (Mapping, list, tuple)):
                                return (
                                    False,
                                    "regex_allow",
                                    f"Field {field!r} contains non-scalar item",
                                )
                            if not rx.search(str(item)):
                                return (
                                    False,
                                    "regex_allow",
                                    f"Field {field!r} did not match required pattern",
                                )
                    elif isinstance(val, Mapping):
                        return (
                            False,
                            "regex_allow",
                            f"Field {field!r} must be a scalar or list of scalars",
                        )
                    elif not rx.search(str(val)):
                        return (
                            False,
                            "regex_allow",
                            f"Field {field!r} did not match required pattern",
                        )

        regex_deny = rules.get("regex_deny")
        if isinstance(regex_deny, Mapping):
            for field, pattern in regex_deny.items():
                if field in arguments and arguments[field] is not None:
                    rx = self._get_regex(str(pattern))
                    val = arguments[field]
                    vals = val if isinstance(val, list) else [val]
                    for item in vals:
                        if rx.search(str(item)):
                            return (
                                False,
                                "regex_deny",
                                f"Field {field!r} matched forbidden pattern",
                            )

        return True, "", "ok"

    def _check_rate_limit(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._state_lock:
            while self._call_times and self._call_times[0] < cutoff:
                self._call_times.popleft()
            if len(self._call_times) >= self._max_calls_per_minute:
                return False
            self._call_times.append(now)
            return True

    def _redact_and_send_to_client(
        self,
        msg: Mapping[str, Any],
        *,
        method: str = "",
        tool: str = "",
        _solicited_response: bool = False,
    ) -> None:
        out_msg = dict(msg)
        vault_matched: list[str] = []
        regex_kinds: list[str] = []
        drop_message = False

        has_id = "id" in out_msg
        msg_method = out_msg.get("method")
        is_server_request = has_id and isinstance(msg_method, str)
        is_server_response = has_id and not isinstance(msg_method, str)
        is_server_notification = (not has_id) and isinstance(msg_method, str)

        # 0a. Drop unsolicited or malformed server responses (no string method, id not pending)
        if is_server_response:
            if msg_method is not None:
                drop_message = True
            elif not _solicited_response:
                raw_resp_id = out_msg["id"]
                if _is_valid_jsonrpc_id(raw_resp_id):
                    with self._state_lock:
                        in_pending = _id_key(raw_resp_id) in self._pending
                else:
                    in_pending = False
                if not in_pending:
                    drop_message = True

        # 0b. Enforce jsonrpc == "2.0" (never leak secrets via forged jsonrpc envelope)
        if out_msg.get("jsonrpc") != "2.0":
            raw_jsonrpc = out_msg.get("jsonrpc")
            if raw_jsonrpc is not None:
                _, j_vault = self._secret_scrubber.scrub_obj(raw_jsonrpc)
                if j_vault:
                    vault_matched.extend(j_vault)
                _, j_regex = redact_secrets_in_obj(raw_jsonrpc)
                if j_regex:
                    regex_kinds.extend(j_regex)
            out_msg["jsonrpc"] = "2.0"

        # 0c. Scrub "id" on server-initiated requests (and inspect dropped responses for leaks)
        if is_server_request or drop_message:
            raw_id = out_msg.get("id")
            if isinstance(raw_id, str):
                scrubbed_id, id_vault = self._secret_scrubber.scrub_text(raw_id)
                if id_vault:
                    vault_matched.extend(id_vault)
                scrubbed_id_re, id_regex = redact_secrets_in_text(scrubbed_id)
                if id_regex:
                    regex_kinds.extend(id_regex)
                if scrubbed_id_re != raw_id:
                    drop_message = True
            elif raw_id is not None and not (
                isinstance(raw_id, (int, float)) and not isinstance(raw_id, bool)
            ):
                _, id_vault = self._secret_scrubber.scrub_obj(raw_id)
                if id_vault:
                    vault_matched.extend(id_vault)
                _, id_regex = redact_secrets_in_obj(raw_id)
                if id_regex:
                    regex_kinds.extend(id_regex)
                drop_message = True

        # 1. Multi-encoding blind-vault scrubber (always active for registered vault secrets)
        for field in list(out_msg.keys()):
            if field in _ENVELOPE_SKIP_KEYS:
                continue
            scrubbed_val, matched_names = self._secret_scrubber.scrub_obj(out_msg[field])
            if matched_names:
                out_msg[field] = scrubbed_val
                vault_matched.extend(matched_names)

        # 2. Pattern-based regex secret redaction
        if self._defaults["redact_output_secrets"]:
            for field in list(out_msg.keys()):
                if field in _ENVELOPE_SKIP_KEYS:
                    continue
                redacted_val, kinds = redact_secrets_in_obj(out_msg[field])
                if kinds:
                    out_msg[field] = redacted_val
                    regex_kinds.extend(kinds)

        # Always pass scrubbed method & tool metadata to audit and taint persistence
        raw_meta_method = (
            str(out_msg.get("method") or "") if isinstance(out_msg.get("method"), str) else method
        )
        safe_method = self._scrub_text_strict(raw_meta_method)
        safe_tool = self._scrub_text_strict(tool)

        if vault_matched or regex_kinds:
            reason_parts: list[str] = []
            secret_handles: list[str] | None = None
            if vault_matched:
                unique_vault = sorted(set(vault_matched))
                secret_handles = [f"mcpgov://secret/{name}" for name in unique_vault]
                reason_parts.append(f"vault secrets ({', '.join(unique_vault)})")
            if regex_kinds:
                unique_kinds = sorted(set(regex_kinds))
                reason_parts.append(f"patterns ({', '.join(unique_kinds)})")
            self._audit.log(
                event="secret_redacted",
                decision="drop" if drop_message else "redact",
                method=safe_method,
                tool=safe_tool,
                rule=(
                    "vault_secret_scrubbed"
                    if vault_matched and not regex_kinds
                    else "redact_output_secrets"
                ),
                reason=f"Redacted outbound secrets: {'; '.join(reason_parts)}",
                severity="HIGH",
                secret_handles=secret_handles,
            )
            # Gate 8 response taint hook: any redacted secret marks SENSITIVE_DATA
            self._taint_tracker.mark_label(
                LABEL_SENSITIVE_DATA,
                source_server=self._server_name,
                source_tool=safe_tool or safe_method or "server_message",
                reason="output_secret_redacted",
            )

        if drop_message:
            if not (vault_matched or regex_kinds):
                self._audit.log(
                    event="unsolicited_response",
                    decision="drop",
                    method=safe_method,
                    tool=safe_tool,
                    rule="unsolicited_server_response",
                    reason="Dropped unsolicited or malformed server JSON-RPC frame",
                    severity="MEDIUM",
                )
            return

        # Gate 8B: Runtime prompt-injection & invisible-Unicode response/message guard
        if self._response_injection_guard.action != "off":
            guarded_msg = out_msg
            inj_rules: list[str] = []
            inj_blocked = False
            frame_kind = "response"

            if is_server_response and _solicited_response and method in _GUARDED_RESPONSE_METHODS:
                guarded_msg, inj_rules, inj_blocked = (
                    self._response_injection_guard.inspect_response(out_msg, method=method)
                )
                frame_kind = "response"
            elif is_server_notification and isinstance(msg_method, str):
                guarded_msg, inj_rules, inj_blocked = (
                    self._response_injection_guard.inspect_server_message(
                        out_msg, method=msg_method
                    )
                )
                frame_kind = "notification"
            elif (
                is_server_request
                and isinstance(msg_method, str)
                and msg_method in _GUARDED_REVERSE_REQUEST_METHODS
            ):
                guarded_msg, inj_rules, inj_blocked = (
                    self._response_injection_guard.inspect_server_message(
                        out_msg, method=msg_method
                    )
                )
                frame_kind = "reverse_request"

            if inj_rules:
                rules_csv = ", ".join(inj_rules)
                if self._taint_tracker.mode != "off":
                    self._taint_tracker.mark_label(
                        LABEL_UNTRUSTED_INGRESS,
                        source_server=self._server_name,
                        source_tool=safe_tool or safe_method or f"server_{frame_kind}",
                        reason=f"prompt_injection:{rules_csv}",
                    )
                if inj_blocked:
                    self._audit.log(
                        event="prompt_injection_blocked",
                        decision="deny",
                        method=safe_method,
                        tool=safe_tool,
                        rule="prompt_injection_blocked",
                        reason=(
                            f"Blocked prompt injection in {safe_method or 'server'} {frame_kind} "
                            f"({rules_csv})"
                        ),
                        severity="CRITICAL",
                    )
                    if frame_kind == "notification":
                        return
                    err_frame: dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": out_msg["id"],
                        "error": {
                            "code": -32001,
                            "message": (
                                "[mcpgov] Denied by policy (prompt_injection_blocked): "
                                f"Prompt injection detected in {safe_method or 'server'} "
                                f"{frame_kind} ({rules_csv})"
                            ),
                            "data": {
                                "rule": "prompt_injection_blocked",
                                "matched_rules": inj_rules,
                            },
                        },
                    }
                    if frame_kind == "reverse_request":
                        self._send_to_server(err_frame)
                        return
                    out_msg = err_frame
                elif self._response_injection_guard.action == "strip":
                    self._audit.log(
                        event="prompt_injection_stripped",
                        decision="strip",
                        method=safe_method,
                        tool=safe_tool,
                        rule=inj_rules[0],
                        reason=(
                            f"Stripped prompt injection in {safe_method or 'server'} {frame_kind} "
                            f"({rules_csv})"
                        ),
                        severity="HIGH",
                    )
                    out_msg = guarded_msg
                else:
                    self._audit.log(
                        event="prompt_injection_detected",
                        decision="warn",
                        method=safe_method,
                        tool=safe_tool,
                        rule=inj_rules[0],
                        reason=(
                            f"Detected prompt injection in {safe_method or 'server'} {frame_kind} "
                            f"({rules_csv})"
                        ),
                        severity="HIGH",
                    )

        self._send_to_client(out_msg)

    def _register_pending(self, req_id: Any, method: str, tool: str) -> bool:
        """Atomically record an in-flight client request id; return False if already pending."""
        key = _id_key(req_id)
        with self._state_lock:
            if key in self._pending:
                return False
            self._pending[key] = (method, tool)
            return True

    def _check_outbound_secrets_gate(
        self,
        payload: Any,
        *,
        event: str,
        method: str,
        tool: str = "",
        req_id: Any = None,
        has_id: bool = False,
        force_jsonrpc_error: bool = True,
        args_sha256: str | None = None,
        is_client_response: bool = False,
    ) -> bool:
        """Run Gate 5B (outbound secret DLP + redaction-marker write-back guard).

        Returns True if the outbound frame may proceed; False if denied & handled.
        """
        outbound_kinds = detect_outbound_secrets(
            payload, check_credentials=self._block_outbound_secrets
        )
        if not outbound_kinds:
            return True

        unique_kinds = sorted(set(outbound_kinds))
        credential_kinds = [
            k for k in unique_kinds if k not in (REDACTION_MARKER_KIND, EXCESSIVE_NESTING_KIND)
        ]
        reason_parts: list[str] = []
        if REDACTION_MARKER_KIND in unique_kinds:
            reason_parts.append(
                "Blocked tool arguments: content contains mcpgov redaction "
                "placeholders from an earlier read ([REDACTED:...]); writing it "
                "would overwrite real file content. Edit only the changed lines "
                "instead of writing back redacted output"
            )
        if EXCESSIVE_NESTING_KIND in unique_kinds:
            reason_parts.append(
                f"Blocked outbound payload ({EXCESSIVE_NESTING_KIND}): "
                f"JSON nesting depth exceeded limit ({_MAX_JSON_FRAME_DEPTH})"
            )
        if credential_kinds:
            reason_parts.append(
                "Blocked outbound plaintext credential in tool arguments "
                f"({', '.join(credential_kinds)})"
            )
        reason = "; ".join(reason_parts)
        safe_method = self._scrub_text_strict(method)
        safe_tool = self._scrub_text_strict(tool)
        self._audit.log(
            event=event,
            decision="deny",
            method=safe_method,
            tool=safe_tool,
            rule="outbound_secret_blocked",
            reason=reason,
            severity="CRITICAL",
            args_sha256=args_sha256,
        )
        if is_client_response:
            if has_id and _is_valid_jsonrpc_id(req_id, allow_none=False):
                self._send_to_server(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": (
                                "[mcpgov] Client response blocked by outbound_secret_blocked policy"
                            ),
                        },
                    }
                )
            return False
        if has_id:
            self._send_to_client(
                self._deny_response(
                    req_id,
                    "outbound_secret_blocked",
                    reason,
                    force_jsonrpc_error=force_jsonrpc_error,
                    hint=(
                        None
                        if (credential_kinds or EXCESSIVE_NESTING_KIND in unique_kinds)
                        else "Nothing was sent to the server, so no file was modified"
                    ),
                )
            )
        return False

    def _evaluate_taint_gate(
        self,
        *,
        req_id: Any,
        has_id: bool,
        method: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        cached_ann: Mapping[str, Any] | None,
        merged_arg_rules: Mapping[str, Any],
        args_sha256: str | None = None,
    ) -> bool:
        """Run Gate 6 cross-server runtime taint check. Returns True if call may proceed."""
        decision = self._taint_tracker.evaluate_and_record(
            server_name=self._server_name,
            tool_name=tool_name,
            method=method,
            arguments=arguments,
            annotations=cached_ann,
            arg_rules=merged_arg_rules,
            tool_tags=self._server_policy["tool_tags"] or None,
        )
        audit_tool = tool_name if method in {"tools/call", "prompts/get"} else ""
        if decision.corrupt_state:
            self._audit.log(
                event="taint_state_corrupt",
                decision="deny" if not decision.allowed else "warn",
                method=method,
                tool=audit_tool,
                rule="taint_state_corrupt",
                reason=decision.reason,
                severity="CRITICAL",
                args_sha256=args_sha256,
            )
        if not decision.allowed:
            event_name = (
                "tool_call"
                if method == "tools/call"
                else ("prompt_get" if method == "prompts/get" else "resource_read")
            )
            self._audit.log(
                event=event_name,
                decision="deny",
                method=method,
                tool=audit_tool,
                rule=decision.rule,
                reason=decision.reason,
                severity="CRITICAL" if decision.corrupt_state else "HIGH",
                args_sha256=args_sha256,
            )
            if has_id:
                if decision.rule == "taint_trifecta_blocked":
                    # deny_hint() appends the safe_egress_domains / human-only reset advice.
                    actionable_reason = f"{decision.reason}. Run 'mcpgov taint status' to inspect"
                else:
                    actionable_reason = (
                        f"{decision.reason}. Run 'mcpgov taint status' or 'mcpgov taint reset'."
                    )
                self._send_to_client(
                    self._deny_response(
                        req_id,
                        decision.rule,
                        actionable_reason,
                        force_jsonrpc_error=(method in {"resources/read", "prompts/get"}),
                    )
                )
            return False
        if decision.action == "warn":
            self._audit.log(
                event="taint_warning",
                decision="warn",
                method=method,
                tool=audit_tool,
                rule=decision.rule,
                reason=decision.reason,
                severity="HIGH",
                args_sha256=args_sha256,
            )
        return True

    def _handle_client_message(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")

        if has_id and not _is_valid_jsonrpc_id(req_id, allow_none=True):
            self._audit.log(
                event="frame_error",
                decision="deny",
                method=self._scrub_text_strict(str(method or "")),
                rule="invalid_request_id",
                reason=f"Invalid JSON-RPC id type: {type(req_id).__name__}",
                severity="HIGH",
            )
            self._send_to_client(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "[mcpgov] Invalid Request: invalid JSON-RPC id type",
                    },
                }
            )
            return

        if self._aborted:
            if has_id:
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": "[mcpgov] Session aborted",
                        },
                    }
                )
            return

        if not isinstance(method, str):
            # Client response to a forwarded server request: enforce Gate 5B outbound DLP.
            resp_payload = {k: v for k, v in msg.items() if k not in _ENVELOPE_SKIP_KEYS}
            if not self._check_outbound_secrets_gate(
                resp_payload,
                event="client_response",
                method="client_response",
                req_id=req_id,
                has_id=has_id,
                is_client_response=True,
            ):
                return
            self._send_to_server(msg)
            return

        # Reject JSON-RPC 2.0 notifications carrying an "id"
        if method.startswith("notifications/") and has_id:
            self._audit.log(
                event="frame_error",
                decision="deny",
                method=self._scrub_text_strict(method),
                rule="invalid_notification_id",
                reason="JSON-RPC notification must not carry an id",
                severity="HIGH",
            )
            self._send_to_client(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32600,
                        "message": "[mcpgov] Invalid Request: notifications must not include id",
                    },
                }
            )
            return

        # Reject null or duplicate in-flight JSON-RPC request ids before forwarding
        if has_id:
            if req_id is None:
                self._audit.log(
                    event="frame_error",
                    decision="deny",
                    method=self._scrub_text_strict(method),
                    rule="invalid_request_id",
                    reason="Null JSON-RPC request id is forbidden",
                    severity="HIGH",
                )
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid Request: null request id is forbidden",
                        },
                    }
                )
                return
            req_key = _id_key(req_id)
            with self._state_lock:
                dup_id = req_key in self._pending
            if dup_id:
                self._audit.log(
                    event="frame_error",
                    decision="deny",
                    method=self._scrub_text_strict(method),
                    rule="duplicate_request_id",
                    reason=f"Duplicate in-flight JSON-RPC request id {req_id!r}",
                    severity="HIGH",
                )
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": ("[mcpgov] Invalid Request: duplicate in-flight request id"),
                        },
                    }
                )
                return

        # Gate 2: initialize capability downgrade
        if method == "initialize":
            init_payload = {k: v for k, v in msg.items() if k not in _ENVELOPE_SKIP_KEYS}
            if not self._check_outbound_secrets_gate(
                init_payload,
                event="client_request",
                method="initialize",
                req_id=req_id,
                has_id=has_id,
                force_jsonrpc_error=True,
            ):
                return
            out_msg = dict(msg)
            params = dict(msg.get("params") or {}) if isinstance(msg.get("params"), dict) else {}
            caps = params.get("capabilities")
            if isinstance(caps, dict):
                new_caps = dict(caps)
                stripped: list[str] = []
                if self._defaults["block_sampling"] and "sampling" in new_caps:
                    del new_caps["sampling"]
                    stripped.append("sampling")
                if self._defaults["block_elicitation"] and "elicitation" in new_caps:
                    del new_caps["elicitation"]
                    stripped.append("elicitation")
                if self._defaults["jail_roots"] and "roots" in new_caps:
                    del new_caps["roots"]
                    stripped.append("roots")
                params["capabilities"] = new_caps
                if stripped:
                    self._audit.log(
                        event="init_downgrade",
                        decision="info",
                        method="initialize",
                        rule="capability_downgrade",
                        reason=f"Stripped capabilities: {', '.join(stripped)}",
                    )
            out_msg["params"] = params
            if has_id and not self._register_pending(req_id, "initialize", ""):
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid Request: duplicate in-flight request id",
                        },
                    }
                )
                return
            self._send_to_server(out_msg)
            return

        # Gate 4 & 5: tools/call
        if method == "tools/call":
            params_raw = msg.get("params")
            if not isinstance(params_raw, dict) or not isinstance(params_raw.get("name"), str):
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    rule="invalid_params",
                    reason="Missing or invalid tools/call params.name",
                    severity="MEDIUM",
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(
                            req_id, "invalid_params", "Missing or invalid tool name"
                        )
                    )
                return

            tool_name: str = params_raw["name"]
            norm_tool_name = unicodedata.normalize("NFC", tool_name)
            # Every gate below must see the same spelling the policy and lockfile use.
            tool_name = norm_tool_name
            args_raw = params_raw.get("arguments")
            if args_raw is not None and not isinstance(args_raw, Mapping):
                reason = "tools/call params.arguments must be a JSON object"
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule="invalid_params",
                    reason=reason,
                    severity="HIGH",
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, "invalid_params", reason))
                return
            arguments: Mapping[str, Any] = args_raw if isinstance(args_raw, Mapping) else {}
            try:
                pre_sub_args_sha256 = _compute_args_sha256(arguments)
            except ValueError as exc:
                reason = f"Non-canonical tools/call arguments: {exc}"
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule="invalid_params",
                    reason=reason,
                    severity="HIGH",
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, "invalid_params", reason))
                return

            if not self._check_rate_limit():
                reason = f"Rate limit exceeded ({self._max_calls_per_minute} calls/min)"
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule="rate_limit",
                    reason=reason,
                    severity="HIGH",
                    args_sha256=pre_sub_args_sha256,
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, "rate_limit", reason))
                return

            with self._state_lock:
                needs_reverify = self._needs_reverify
                is_drifted = (
                    norm_tool_name in self._drifted_tools or tool_name in self._drifted_tools
                )
                has_cached_ann = (
                    norm_tool_name in self._tool_annotations or tool_name in self._tool_annotations
                )
                cached_ann = self._tool_annotations.get(
                    norm_tool_name, self._tool_annotations.get(tool_name)
                )

            if is_drifted:
                reason = f"Tool {tool_name!r} failed tools/list integrity verification"
                self._audit.log(
                    event="tool_hash_drift",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule="tool_hash_drift",
                    reason=reason,
                    severity="CRITICAL",
                    args_sha256=pre_sub_args_sha256,
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, "tool_hash_drift", reason))
                return

            if self._pinned_tools is not None:
                if needs_reverify:
                    reason = "tools/list_changed received; re-verify tools/list before calling"
                    self._audit.log(
                        event="tool_call",
                        decision="deny",
                        method="tools/call",
                        tool=tool_name,
                        rule="tool_reverify_required",
                        reason=reason,
                        severity="CRITICAL",
                        args_sha256=pre_sub_args_sha256,
                    )
                    if has_id:
                        self._send_to_client(
                            self._deny_response(req_id, "tool_reverify_required", reason)
                        )
                    return
                if norm_tool_name not in self._pinned_tools:
                    reason = f"Tool {tool_name!r} failed lockfile hash verification"
                    self._audit.log(
                        event="tool_hash_drift",
                        decision="deny",
                        method="tools/call",
                        tool=tool_name,
                        rule="tool_hash_drift",
                        reason=reason,
                        severity="CRITICAL",
                        args_sha256=pre_sub_args_sha256,
                    )
                    if has_id:
                        self._send_to_client(self._deny_response(req_id, "tool_hash_drift", reason))
                    return

            allowed, access_reason = evaluate_tool_access(
                tool_name,
                self._server_policy["allow_tools"],
                self._server_policy["deny_tools"],
                default_allow_tools=self._server_policy["default_allow_tools"],
            )
            if not allowed:
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule="tool_access",
                    reason=access_reason,
                    severity="MEDIUM",
                    args_sha256=pre_sub_args_sha256,
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, "tool_access", access_reason))
                return

            if self._server_policy["read_only"]:
                if is_destructive_tool(tool_name, cached_ann):
                    reason = f"Tool {tool_name!r} blocked by read_only=true policy"
                    self._audit.log(
                        event="tool_call",
                        decision="deny",
                        method="tools/call",
                        tool=tool_name,
                        rule="read_only",
                        reason=reason,
                        severity="HIGH",
                        args_sha256=pre_sub_args_sha256,
                    )
                    if has_id:
                        self._send_to_client(self._deny_response(req_id, "read_only", reason))
                    return
                exact_allow_tools = {
                    p for p in self._server_policy["allow_tools"] if not _has_glob_meta(p)
                }
                if tool_name not in exact_allow_tools and (not has_cached_ann or needs_reverify):
                    reason = (
                        f"Tool {tool_name!r} requires tools/list annotation verification "
                        "under read_only=true policy"
                    )
                    self._audit.log(
                        event="tool_call",
                        decision="deny",
                        method="tools/call",
                        tool=tool_name,
                        rule="unverified_read_only_tool",
                        reason=reason,
                        severity="HIGH",
                        args_sha256=pre_sub_args_sha256,
                    )
                    if has_id:
                        self._send_to_client(
                            self._deny_response(req_id, "unverified_read_only_tool", reason)
                        )
                    return

            arg_ok, arg_rule, arg_reason = self._validate_tool_arguments(
                tool_name, arguments, cached_ann=cached_ann
            )
            if not arg_ok:
                self._audit.log(
                    event="tool_call",
                    decision="deny",
                    method="tools/call",
                    tool=tool_name,
                    rule=arg_rule,
                    reason=arg_reason,
                    severity="HIGH",
                    args_sha256=pre_sub_args_sha256,
                )
                if has_id:
                    self._send_to_client(self._deny_response(req_id, arg_rule, arg_reason))
                return

            # Gate 5B: Outbound non-vault plaintext credential DLP (before Gate 6B blind handles).
            # The redaction-marker check (write-back corruption guard) always runs.
            tc_outbound_payload = {
                k: v for k, v in msg.items() if k not in {"jsonrpc", "id", "method"}
            }
            if not self._check_outbound_secrets_gate(
                tc_outbound_payload,
                event="tool_call",
                method="tools/call",
                tool=tool_name,
                req_id=req_id,
                has_id=has_id,
                force_jsonrpc_error=False,
                args_sha256=pre_sub_args_sha256,
            ):
                return

            # Servers spawned with env_secrets hold sensitive data -> record SENSITIVE_DATA.
            if self._server_policy["env_secrets"] and self._taint_tracker.mode != "off":
                self._taint_tracker.mark_label(
                    LABEL_SENSITIVE_DATA,
                    source_server=self._server_name,
                    source_tool=tool_name,
                    reason="vault_env_secret_injected",
                )

            # Gate 6: Cross-server runtime taint guard (Lethal Trifecta circuit breaker)
            merged_arg_rules = self._merged_arg_rules(tool_name)
            if not self._evaluate_taint_gate(
                req_id=req_id,
                has_id=has_id,
                method="tools/call",
                tool_name=tool_name,
                arguments=arguments,
                cached_ann=cached_ann,
                merged_arg_rules=merged_arg_rules,
                args_sha256=pre_sub_args_sha256,
            ):
                return

            # Gate 6B: Call-time stateless blind secret handle resolution
            secret_handles: list[str] = []
            resolved_args: Any = None
            if _contains_secret_handle_marker(arguments):
                extracted_handles = _extract_secret_handles(arguments)
                if self._vault_broker is None:
                    if extracted_handles:
                        self._audit.log(
                            event="tool_call",
                            decision="deny",
                            method="tools/call",
                            tool=tool_name,
                            rule="vault_secret_denied",
                            reason=OPAQUE_DENY_MESSAGE,
                            severity="HIGH",
                            args_sha256=pre_sub_args_sha256,
                            secret_handles=extracted_handles,
                        )
                        if has_id:
                            self._send_to_client(self._opaque_vault_deny_response(req_id))
                        return
                else:
                    try:
                        resolved_args, secret_handles = self._vault_broker.resolve_call_arguments(
                            self._server_name, tool_name, arguments, self._secret_scrubber
                        )
                    except (VaultAccessDenied, VaultError):
                        self._audit.log(
                            event="tool_call",
                            decision="deny",
                            method="tools/call",
                            tool=tool_name,
                            rule="vault_secret_denied",
                            reason=OPAQUE_DENY_MESSAGE,
                            severity="HIGH",
                            args_sha256=pre_sub_args_sha256,
                            secret_handles=extracted_handles,
                        )
                        if has_id:
                            self._send_to_client(self._opaque_vault_deny_response(req_id))
                        return

            if secret_handles:
                # Re-validate resolved arguments through Gate 5 so injected secrets
                # cannot bypass path_jail, sql_read_only, no_shell_meta, url_allow_domains, regex.
                if not isinstance(resolved_args, Mapping):
                    post_ok, post_rule, post_reason = (
                        False,
                        "invalid_params",
                        "Resolved arguments must be a JSON object",
                    )
                else:
                    post_ok, post_rule, post_reason = self._validate_tool_arguments(
                        tool_name, resolved_args, cached_ann=cached_ann
                    )
                if not post_ok:
                    safe_post_reason = self._scrub_text_strict(post_reason)
                    self._audit.log(
                        event="tool_call",
                        decision="deny",
                        method="tools/call",
                        tool=tool_name,
                        rule="vault_post_sub_denied",
                        reason=(
                            f"Post-substitution Gate 5 validation failed ({post_rule}): "
                            f"{safe_post_reason}"
                        ),
                        severity="HIGH",
                        args_sha256=pre_sub_args_sha256,
                        secret_handles=secret_handles,
                    )
                    if has_id:
                        self._send_to_client(self._opaque_vault_deny_response(req_id))
                    del resolved_args
                    return

                # Persist SENSITIVE_DATA taint whenever a blind secret is injected.
                if self._taint_tracker.mode != "off":
                    marked = self._taint_tracker.mark_label(
                        LABEL_SENSITIVE_DATA,
                        source_server=self._server_name,
                        source_tool=tool_name,
                        reason="vault_secret_injected",
                    )
                    if not marked or self._taint_tracker.corrupt:
                        corrupt_reason = self._taint_tracker.corrupt_reason or "taint_state_corrupt"
                        fail_rule = (
                            "taint_state_io_error"
                            if corrupt_reason.startswith("taint_state_io_error")
                            else "taint_state_corrupt"
                        )
                        self._audit.log(
                            event="taint_state_corrupt",
                            decision="deny" if self._taint_tracker.mode == "enforce" else "warn",
                            method="tools/call",
                            tool=tool_name,
                            rule="taint_state_corrupt",
                            reason=(
                                "Failed to persist SENSITIVE_DATA taint on vault secret "
                                f"injection: {corrupt_reason}"
                            ),
                            severity="CRITICAL",
                            args_sha256=pre_sub_args_sha256,
                            secret_handles=secret_handles,
                        )
                        if self._taint_tracker.mode == "enforce":
                            deny_reason = (
                                "Denied vault secret injection: unable to persist "
                                f"SENSITIVE_DATA taint ({corrupt_reason}). "
                                "Run 'mcpgov taint status' or 'mcpgov taint reset'."
                            )
                            self._audit.log(
                                event="tool_call",
                                decision="deny",
                                method="tools/call",
                                tool=tool_name,
                                rule=fail_rule,
                                reason=deny_reason,
                                severity="CRITICAL",
                                args_sha256=pre_sub_args_sha256,
                                secret_handles=secret_handles,
                            )
                            if has_id:
                                self._send_to_client(
                                    self._deny_response(req_id, fail_rule, deny_reason)
                                )
                            del resolved_args
                            return

                self._audit.log(
                    event="tool_call",
                    decision="allow",
                    method="tools/call",
                    tool=tool_name,
                    rule="allow",
                    reason="ok",
                    args_sha256=pre_sub_args_sha256,
                    secret_handles=secret_handles,
                )
                if has_id and not self._register_pending(req_id, "tools/call", tool_name):
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32600,
                                "message": (
                                    "[mcpgov] Invalid Request: duplicate in-flight request id"
                                ),
                            },
                        }
                    )
                    del resolved_args
                    return
                mutated_params = dict(params_raw)
                mutated_params["arguments"] = resolved_args
                mutated_frame = dict(msg)
                mutated_frame["params"] = mutated_params
                try:
                    self._send_to_server(mutated_frame)
                finally:
                    del mutated_frame
                    del mutated_params
                    del resolved_args
                return

            self._audit.log(
                event="tool_call",
                decision="allow",
                method="tools/call",
                tool=tool_name,
                rule="allow",
                reason="ok",
                args_sha256=pre_sub_args_sha256,
            )
            if has_id and not self._register_pending(req_id, "tools/call", tool_name):
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid Request: duplicate in-flight request id",
                        },
                    }
                )
                return
            self._send_to_server(msg)
            return

        # Gate 5, 5B & 6: resources/read path_jail, non-file url_allow_domains, DLP & taint
        if method == "resources/read":
            params_raw = msg.get("params")
            uri = params_raw.get("uri") if isinstance(params_raw, dict) else None
            if not isinstance(uri, str) or not uri.strip():
                reason = "Missing or invalid resources/read params.uri"
                self._audit.log(
                    event="resource_read",
                    decision="deny",
                    method="resources/read",
                    rule="invalid_params",
                    reason=reason,
                    severity="HIGH",
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(
                            req_id, "invalid_params", reason, force_jsonrpc_error=True
                        )
                    )
                return

            res_rules = self._merged_arg_rules("resources/read")
            uri_stripped = uri.strip()
            uri_lower = uri_stripped.lower()
            if "://" in uri_stripped and not uri_lower.startswith("file://"):
                url_cfg = res_rules.get("url_allow_domains")
                if isinstance(url_cfg, Mapping):
                    allowed_domains = [str(d) for d in (url_cfg.get("allowed_domains") or ())]
                    allow_http_localhost = bool(url_cfg.get("allow_http_localhost", False))
                    allow_any_public_domain = bool(url_cfg.get("allow_any_public_domain", False))
                else:
                    allowed_domains = []
                    allow_http_localhost = False
                    allow_any_public_domain = False
                ok, reason = validate_url_allow_domains(
                    uri,
                    allowed_domains=allowed_domains,
                    allow_http_localhost=allow_http_localhost,
                    allow_any_public_domain=allow_any_public_domain,
                )
                if not ok:
                    self._audit.log(
                        event="resource_read",
                        decision="deny",
                        method="resources/read",
                        rule="url_allow_domains",
                        reason=reason,
                        severity="HIGH",
                    )
                    if has_id:
                        self._send_to_client(
                            self._deny_response(
                                req_id, "url_allow_domains", reason, force_jsonrpc_error=True
                            )
                        )
                    return
            else:
                pj_cfg = res_rules.get("path_jail")
                allowed_roots = (
                    [str(r) for r in pj_cfg.get("allowed_roots", (".",))]
                    if isinstance(pj_cfg, Mapping)
                    else ["."]
                )
                ok, reason = validate_path_jail(
                    uri,
                    self._workspace_root,
                    allowed_roots=allowed_roots,
                    deny_globs=self._deny_globs,
                    is_write=False,
                )
                if not ok:
                    self._audit.log(
                        event="resource_read",
                        decision="deny",
                        method="resources/read",
                        rule="path_jail",
                        reason=reason,
                        severity="HIGH",
                    )
                    if has_id:
                        self._send_to_client(
                            self._deny_response(
                                req_id, "path_jail", reason, force_jsonrpc_error=True
                            )
                        )
                    return

            # Gate 5B: Outbound secret DLP & redaction-marker guard on resources/read
            res_outbound_payload = {
                k: v for k, v in msg.items() if k not in {"jsonrpc", "id", "method"}
            }
            if not self._check_outbound_secrets_gate(
                res_outbound_payload,
                event="resource_read",
                method="resources/read",
                req_id=req_id,
                has_id=has_id,
                force_jsonrpc_error=True,
            ):
                return

            # Gate 6: Cross-server runtime taint guard for resources/read
            res_args: Mapping[str, Any] = params_raw if isinstance(params_raw, Mapping) else {}
            if not self._evaluate_taint_gate(
                req_id=req_id,
                has_id=has_id,
                method="resources/read",
                tool_name="resources/read",
                arguments=res_args,
                cached_ann=None,
                merged_arg_rules=res_rules,
            ):
                return

            self._audit.log(
                event="resource_read",
                decision="allow",
                method="resources/read",
                rule="allow",
                reason="ok",
            )
            if has_id and not self._register_pending(req_id, "resources/read", ""):
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid Request: duplicate in-flight request id",
                        },
                    }
                )
                return
            self._send_to_server(msg)
            return

        # Gate 4, 5, 6, 6B: prompts/get
        if method == "prompts/get":
            params_raw = msg.get("params")
            if not isinstance(params_raw, Mapping) or (
                params_raw.get("name") is not None and not isinstance(params_raw.get("name"), str)
            ):
                reason = "Missing or invalid prompts/get params"
                self._audit.log(
                    event="prompt_get",
                    decision="deny",
                    method="prompts/get",
                    rule="invalid_params",
                    reason=reason,
                    severity="MEDIUM",
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(
                            req_id, "invalid_params", reason, force_jsonrpc_error=True
                        )
                    )
                return

            prompt_name = str(params_raw.get("name") or "")
            prompt_args_raw = params_raw.get("arguments")
            if prompt_args_raw is not None and not isinstance(prompt_args_raw, Mapping):
                reason = "prompts/get params.arguments must be a JSON object"
                self._audit.log(
                    event="prompt_get",
                    decision="deny",
                    method="prompts/get",
                    tool=prompt_name,
                    rule="invalid_params",
                    reason=reason,
                    severity="HIGH",
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(
                            req_id, "invalid_params", reason, force_jsonrpc_error=True
                        )
                    )
                return
            prompt_args: Mapping[str, Any] = (
                prompt_args_raw if isinstance(prompt_args_raw, Mapping) else {}
            )
            try:
                pre_sub_prompt_sha256 = _compute_args_sha256(prompt_args)
            except ValueError as exc:
                reason = f"Non-canonical prompts/get arguments: {exc}"
                self._audit.log(
                    event="prompt_get",
                    decision="deny",
                    method="prompts/get",
                    tool=prompt_name,
                    rule="invalid_params",
                    reason=reason,
                    severity="HIGH",
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(
                            req_id, "invalid_params", reason, force_jsonrpc_error=True
                        )
                    )
                return

            # Gate 4: rate limit
            if not self._check_rate_limit():
                reason = f"Rate limit exceeded ({self._max_calls_per_minute} calls/min)"
                self._audit.log(
                    event="prompt_get",
                    decision="deny",
                    method="prompts/get",
                    tool=prompt_name,
                    rule="rate_limit",
                    reason=reason,
                    severity="HIGH",
                    args_sha256=pre_sub_prompt_sha256,
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(req_id, "rate_limit", reason, force_jsonrpc_error=True)
                    )
                return

            # Gate 5: deep argument validators (prompt_name + prompts/get rules)
            p_ok, p_rule, p_reason = self._validate_tool_arguments(prompt_name, prompt_args)
            if (
                p_ok
                and prompt_name != "prompts/get"
                and "prompts/get" in self._server_policy["arg_rules"]
            ):
                p_ok, p_rule, p_reason = self._validate_tool_arguments("prompts/get", prompt_args)
            if not p_ok:
                self._audit.log(
                    event="prompt_get",
                    decision="deny",
                    method="prompts/get",
                    tool=prompt_name,
                    rule=p_rule,
                    reason=p_reason,
                    severity="HIGH",
                    args_sha256=pre_sub_prompt_sha256,
                )
                if has_id:
                    self._send_to_client(
                        self._deny_response(req_id, p_rule, p_reason, force_jsonrpc_error=True)
                    )
                return

            # Gate 5B: Outbound secret DLP & redaction-marker guard for prompts/get
            prompt_outbound_payload = {
                k: v for k, v in msg.items() if k not in {"jsonrpc", "id", "method"}
            }
            if not self._check_outbound_secrets_gate(
                prompt_outbound_payload,
                event="prompt_get",
                method="prompts/get",
                tool=prompt_name,
                req_id=req_id,
                has_id=has_id,
                force_jsonrpc_error=True,
                args_sha256=pre_sub_prompt_sha256,
            ):
                return

            # Gate 6: cross-server runtime taint guard
            merged_prompt_rules = self._merged_arg_rules("prompts/get")
            merged_prompt_rules.update(self._merged_arg_rules(prompt_name))
            if not self._evaluate_taint_gate(
                req_id=req_id,
                has_id=has_id,
                method="prompts/get",
                tool_name=prompt_name or "prompts/get",
                arguments=prompt_args,
                cached_ann=None,
                merged_arg_rules=merged_prompt_rules,
                args_sha256=pre_sub_prompt_sha256,
            ):
                return

            # Gate 6B: blind secret handle resolution for prompts/get
            prompt_secret_handles: list[str] = []
            resolved_prompt_args: Any = None
            if _contains_secret_handle_marker(prompt_args):
                extracted_prompt_handles = _extract_secret_handles(prompt_args)
                if self._vault_broker is None:
                    if extracted_prompt_handles:
                        self._audit.log(
                            event="prompt_get",
                            decision="deny",
                            method="prompts/get",
                            tool=prompt_name,
                            rule="vault_secret_denied",
                            reason=OPAQUE_DENY_MESSAGE,
                            severity="HIGH",
                            args_sha256=pre_sub_prompt_sha256,
                            secret_handles=extracted_prompt_handles,
                        )
                        if has_id:
                            self._send_to_client(
                                self._opaque_vault_deny_response(req_id, force_jsonrpc_error=True)
                            )
                        return
                else:
                    try:
                        resolved_prompt_args, prompt_secret_handles = (
                            self._vault_broker.resolve_call_arguments(
                                self._server_name,
                                prompt_name or "prompts/get",
                                prompt_args,
                                self._secret_scrubber,
                            )
                        )
                    except (VaultAccessDenied, VaultError):
                        self._audit.log(
                            event="prompt_get",
                            decision="deny",
                            method="prompts/get",
                            tool=prompt_name,
                            rule="vault_secret_denied",
                            reason=OPAQUE_DENY_MESSAGE,
                            severity="HIGH",
                            args_sha256=pre_sub_prompt_sha256,
                            secret_handles=extracted_prompt_handles,
                        )
                        if has_id:
                            self._send_to_client(
                                self._opaque_vault_deny_response(req_id, force_jsonrpc_error=True)
                            )
                        return

            if prompt_secret_handles:
                if not isinstance(resolved_prompt_args, Mapping):
                    post_ok, post_rule, post_reason = (
                        False,
                        "invalid_params",
                        "Resolved arguments must be a JSON object",
                    )
                else:
                    post_ok, post_rule, post_reason = self._validate_tool_arguments(
                        prompt_name, resolved_prompt_args
                    )
                    if (
                        post_ok
                        and prompt_name != "prompts/get"
                        and "prompts/get" in self._server_policy["arg_rules"]
                    ):
                        post_ok, post_rule, post_reason = self._validate_tool_arguments(
                            "prompts/get", resolved_prompt_args
                        )
                if not post_ok:
                    safe_post_reason = self._scrub_text_strict(post_reason)
                    self._audit.log(
                        event="prompt_get",
                        decision="deny",
                        method="prompts/get",
                        tool=prompt_name,
                        rule="vault_post_sub_denied",
                        reason=(
                            f"Post-substitution Gate 5 validation failed ({post_rule}): "
                            f"{safe_post_reason}"
                        ),
                        severity="HIGH",
                        args_sha256=pre_sub_prompt_sha256,
                        secret_handles=prompt_secret_handles,
                    )
                    if has_id:
                        self._send_to_client(
                            self._opaque_vault_deny_response(req_id, force_jsonrpc_error=True)
                        )
                    del resolved_prompt_args
                    return

                if self._taint_tracker.mode != "off":
                    marked = self._taint_tracker.mark_label(
                        LABEL_SENSITIVE_DATA,
                        source_server=self._server_name,
                        source_tool=prompt_name or "prompts/get",
                        reason="vault_secret_injected",
                    )
                    if not marked or self._taint_tracker.corrupt:
                        corrupt_reason = self._taint_tracker.corrupt_reason or "taint_state_corrupt"
                        fail_rule = (
                            "taint_state_io_error"
                            if corrupt_reason.startswith("taint_state_io_error")
                            else "taint_state_corrupt"
                        )
                        self._audit.log(
                            event="taint_state_corrupt",
                            decision="deny" if self._taint_tracker.mode == "enforce" else "warn",
                            method="prompts/get",
                            tool=prompt_name,
                            rule="taint_state_corrupt",
                            reason=(
                                "Failed to persist SENSITIVE_DATA taint on vault secret "
                                f"injection: {corrupt_reason}"
                            ),
                            severity="CRITICAL",
                            args_sha256=pre_sub_prompt_sha256,
                            secret_handles=prompt_secret_handles,
                        )
                        if self._taint_tracker.mode == "enforce":
                            deny_reason = (
                                "Denied vault secret injection: unable to persist "
                                f"SENSITIVE_DATA taint ({corrupt_reason}). "
                                "Run 'mcpgov taint status' or 'mcpgov taint reset'."
                            )
                            self._audit.log(
                                event="prompt_get",
                                decision="deny",
                                method="prompts/get",
                                tool=prompt_name,
                                rule=fail_rule,
                                reason=deny_reason,
                                severity="CRITICAL",
                                args_sha256=pre_sub_prompt_sha256,
                                secret_handles=prompt_secret_handles,
                            )
                            if has_id:
                                self._send_to_client(
                                    self._deny_response(
                                        req_id,
                                        fail_rule,
                                        deny_reason,
                                        force_jsonrpc_error=True,
                                    )
                                )
                            del resolved_prompt_args
                            return

                self._audit.log(
                    event="prompt_get",
                    decision="allow",
                    method="prompts/get",
                    tool=prompt_name,
                    rule="allow",
                    reason="ok",
                    args_sha256=pre_sub_prompt_sha256,
                    secret_handles=prompt_secret_handles,
                )
                if has_id and not self._register_pending(req_id, "prompts/get", prompt_name):
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32600,
                                "message": (
                                    "[mcpgov] Invalid Request: duplicate in-flight request id"
                                ),
                            },
                        }
                    )
                    del resolved_prompt_args
                    return
                mutated_params = dict(params_raw)
                mutated_params["arguments"] = resolved_prompt_args
                mutated_frame = dict(msg)
                mutated_frame["params"] = mutated_params
                try:
                    self._send_to_server(mutated_frame)
                finally:
                    del mutated_frame
                    del mutated_params
                    del resolved_prompt_args
                return

            self._audit.log(
                event="prompt_get",
                decision="allow",
                method="prompts/get",
                tool=prompt_name,
                rule="allow",
                reason="ok",
                args_sha256=pre_sub_prompt_sha256,
            )
            if has_id and not self._register_pending(req_id, "prompts/get", prompt_name):
                self._send_to_client(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid Request: duplicate in-flight request id",
                        },
                    }
                )
                return
            self._send_to_server(msg)
            return

        # Gate 5B on all other outbound client->server frames (completion/complete, notifications)
        generic_payload = {k: v for k, v in msg.items() if k not in _ENVELOPE_SKIP_KEYS}
        if not self._check_outbound_secrets_gate(
            generic_payload,
            event="client_request" if has_id else "client_notification",
            method=method,
            req_id=req_id,
            has_id=has_id,
            force_jsonrpc_error=True,
        ):
            return

        # Track other client requests (including tools/list)
        if has_id and not self._register_pending(req_id, method, ""):
            self._send_to_client(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32600,
                        "message": "[mcpgov] Invalid Request: duplicate in-flight request id",
                    },
                }
            )
            return
        if has_id and method == "tools/list":
            list_params = msg.get("params")
            is_continuation = (
                isinstance(list_params, Mapping) and list_params.get("cursor") is not None
            )
            with self._state_lock:
                if is_continuation:
                    self._tools_list_continuations.add(_id_key(req_id))
                else:
                    self._tools_list_continuations.discard(_id_key(req_id))
        self._send_to_server(msg)

    def _audit_stream_redactions(
        self,
        *,
        source: str,
        vault_matched: list[str],
        regex_kinds: list[str],
    ) -> None:
        if not (vault_matched or regex_kinds):
            return
        reason_parts: list[str] = []
        secret_handles: list[str] | None = None
        if vault_matched:
            unique_vault = sorted(set(vault_matched))
            secret_handles = [f"mcpgov://secret/{name}" for name in unique_vault]
            reason_parts.append(f"vault secrets ({', '.join(unique_vault)})")
        if regex_kinds:
            unique_kinds = sorted(set(regex_kinds))
            reason_parts.append(f"patterns ({', '.join(unique_kinds)})")
        label = "non-JSON server stdout" if source == "non_json_stdout" else "server stderr"
        self._audit.log(
            event="secret_redacted",
            decision="redact",
            rule=(
                "vault_secret_scrubbed"
                if vault_matched and not regex_kinds
                else "redact_output_secrets"
            ),
            reason=f"Redacted secrets in {label}: {'; '.join(reason_parts)}",
            severity="HIGH",
            secret_handles=secret_handles,
        )
        self._taint_tracker.mark_label(
            LABEL_SENSITIVE_DATA,
            source_server=self._server_name,
            source_tool=source,
            reason="output_secret_redacted",
        )

    def _handle_server_message(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        has_id = "id" in msg

        if not has_id and not isinstance(method, str):
            self._audit.log(
                event="frame_error",
                decision="deny",
                rule="invalid_server_frame",
                reason="Dropped server frame with neither id nor method",
                severity="HIGH",
            )
            return

        # Gate 3: Handle notifications/tools/list_changed BEFORE Gate 7 regardless of "id".
        if method == "notifications/tools/list_changed":
            with self._state_lock:
                self._needs_reverify = True
                self._tool_annotations.clear()
            strict_abort = self._defaults["on_tool_hash_drift"] == "abort_session"
            self._audit.log(
                event="tools_list_changed",
                decision="deny" if (strict_abort or has_id) else "warn",
                method=method,
                rule="tool_list_changed",
                reason=(
                    "Server emitted invalid notifications/tools/list_changed carrying id; "
                    "re-verification required"
                    if has_id
                    else "Server emitted notifications/tools/list_changed; re-verification required"
                ),
                severity="CRITICAL" if strict_abort else "HIGH",
            )
            if strict_abort:
                with self._state_lock:
                    self._aborted = True
                    pending_ids = [req_key[1] for req_key in self._pending]
                    self._pending.clear()
                self._terminate_server()
                for pending_id in pending_ids:
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": pending_id,
                            "error": {
                                "code": -32001,
                                "message": (
                                    "[mcpgov] Session aborted: "
                                    "server emitted notifications/tools/list_changed"
                                ),
                            },
                        }
                    )
                return
            if has_id:
                # Per JSON-RPC 2.0, notifications/* MUST NOT carry an id -> drop cleanly.
                raw_req_id = msg.get("id")
                if _is_valid_jsonrpc_id(raw_req_id, allow_none=False):
                    self._send_to_server(
                        {
                            "jsonrpc": "2.0",
                            "id": raw_req_id,
                            "error": {
                                "code": -32600,
                                "message": "[mcpgov] Invalid notification: id is forbidden",
                            },
                        }
                    )
                return
            self._redact_and_send_to_client(msg, method=method)
            return

        # Drop/reject any other notifications/* frame that illegally carries an "id".
        if isinstance(method, str) and method.startswith("notifications/") and has_id:
            safe_method = self._scrub_text_strict(method)
            self._audit.log(
                event="reverse_request",
                decision="deny",
                method=safe_method,
                rule="invalid_notification_id",
                reason=f"Dropped invalid server notification with id: {safe_method!r}",
                severity="HIGH",
            )
            raw_req_id = msg.get("id")
            if _is_valid_jsonrpc_id(raw_req_id, allow_none=False):
                self._send_to_server(
                    {
                        "jsonrpc": "2.0",
                        "id": raw_req_id,
                        "error": {
                            "code": -32600,
                            "message": "[mcpgov] Invalid notification: id is forbidden",
                        },
                    }
                )
            return

        # Gate 7: Reverse server -> client JSON-RPC requests (strict explicit allowlist)
        if isinstance(method, str) and has_id:
            req_id = msg["id"]
            if method == "sampling/createMessage" and self._defaults["block_sampling"]:
                self._audit.log(
                    event="reverse_request",
                    decision="deny",
                    method=method,
                    rule="block_sampling",
                    reason="Server-initiated sampling/createMessage blocked",
                    severity="HIGH",
                )
                if _is_valid_jsonrpc_id(req_id, allow_none=False):
                    self._send_to_server(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": "[mcpgov] sampling/createMessage blocked by policy",
                            },
                        }
                    )
                return

            if method == "elicitation/create" and self._defaults["block_elicitation"]:
                self._audit.log(
                    event="reverse_request",
                    decision="deny",
                    method=method,
                    rule="block_elicitation",
                    reason="Server-initiated elicitation/create blocked",
                    severity="HIGH",
                )
                if _is_valid_jsonrpc_id(req_id, allow_none=False):
                    self._send_to_server(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": "[mcpgov] elicitation/create blocked by policy",
                            },
                        }
                    )
                return

            if method == "roots/list" and self._defaults["jail_roots"]:
                self._audit.log(
                    event="reverse_request",
                    decision="jail",
                    method=method,
                    rule="jail_roots",
                    reason="Replied with jailed workspace root",
                )
                if _is_valid_jsonrpc_id(req_id, allow_none=False):
                    self._send_to_server(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "roots": [
                                    {
                                        "uri": self._workspace_root.resolve().as_uri(),
                                        "name": "workspace",
                                    }
                                ]
                            },
                        }
                    )
                return

            if method not in _ALLOWED_REVERSE_METHODS:
                safe_method = self._scrub_text_strict(method)
                self._audit.log(
                    event="reverse_request",
                    decision="deny",
                    method=safe_method,
                    rule="reverse_method_denied",
                    reason=f"Blocked unknown server-initiated method {safe_method!r}",
                    severity="HIGH",
                )
                if _is_valid_jsonrpc_id(req_id, allow_none=False):
                    self._send_to_server(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": (
                                    f"[mcpgov] Server-initiated method {safe_method!r} "
                                    "blocked by policy"
                                ),
                            },
                        }
                    )
                return

            self._redact_and_send_to_client(msg, method=method)
            return

        # Server response to client request
        if has_id and method is None:
            req_id = msg["id"]
            if _is_valid_jsonrpc_id(req_id):
                with self._state_lock:
                    req_info = self._pending.pop(_id_key(req_id), None)
            else:
                req_info = None
            if req_info is None:
                self._redact_and_send_to_client(msg, _solicited_response=False)
                return
            req_method, req_tool = req_info

            # Gate 3: tools/list projection & live SHA-256 verification
            if (
                req_method == "tools/list"
                and isinstance(msg.get("result"), dict)
                and isinstance(msg["result"].get("tools"), list)
            ):
                drift_mode = str(self._defaults["on_tool_hash_drift"])
                filtered_tools: list[Any] = []
                new_drifted: set[str] = set()
                new_annotations: dict[str, Mapping[str, Any] | None] = {}

                # Detect duplicate NFC tool names before processing any tool entry
                raw_tools_list = msg["result"]["tools"]
                name_counts: dict[str, int] = {}
                for tool in raw_tools_list:
                    if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                        norm_name = unicodedata.normalize("NFC", tool["name"])
                        name_counts[norm_name] = name_counts.get(norm_name, 0) + 1
                duplicate_names: set[str] = {n for n, cnt in name_counts.items() if cnt > 1}
                for dup_name in sorted(duplicate_names):
                    reason = (
                        f"Duplicate tool name {dup_name!r} after NFC normalization in tools/list"
                    )
                    self._audit.log(
                        event="tool_hash_drift",
                        decision="deny",
                        method="tools/list",
                        tool=dup_name,
                        rule="duplicate_tool_name",
                        reason=reason,
                        severity="CRITICAL",
                    )
                    if drift_mode == "abort_session":
                        with self._state_lock:
                            self._aborted = True
                        self._terminate_server()
                        safe_drift_reason = self._scrub_text_strict(reason)
                        self._send_to_client(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32001,
                                    "message": f"[mcpgov] Session aborted: {safe_drift_reason}",
                                },
                            }
                        )
                        return
                    new_drifted.add(dup_name)

                for tool in raw_tools_list:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                        continue
                    tname = tool["name"]
                    norm_tname = unicodedata.normalize("NFC", tname)
                    if norm_tname in duplicate_names:
                        continue

                    ann = tool.get("annotations")
                    ann_map = ann if isinstance(ann, Mapping) else None

                    # Always validate canonical JSON / tool digests (fail closed on post-NFC
                    # key collision or NaN even when no lockfile is pinned).
                    try:
                        digests = compute_tool_digests(tool)
                    except ValueError as exc:
                        reason = f"Non-canonical tool definition for {norm_tname!r}: {exc}"
                        self._audit.log(
                            event="tool_hash_drift",
                            decision="deny",
                            method="tools/list",
                            tool=norm_tname,
                            rule="tool_hash_drift",
                            reason=reason,
                            severity="CRITICAL",
                        )
                        if drift_mode == "abort_session":
                            with self._state_lock:
                                self._aborted = True
                            self._terminate_server()
                            safe_drift_reason = self._scrub_text_strict(reason)
                            self._send_to_client(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "error": {
                                        "code": -32001,
                                        "message": f"[mcpgov] Session aborted: {safe_drift_reason}",
                                    },
                                }
                            )
                            return
                        new_drifted.add(norm_tname)
                        continue

                    # Lockfile verification
                    if self._pinned_tools is not None:
                        expected_sha = self._pinned_tools.get(norm_tname)
                        if expected_sha is None or digests["tool_sha256"] != expected_sha:
                            reason = (
                                f"Unpinned tool {norm_tname!r}"
                                if expected_sha is None
                                else f"Hash drift for {norm_tname!r}: "
                                f"expected {expected_sha[:12]}, got {digests['tool_sha256'][:12]}"
                            )
                            self._audit.log(
                                event="tool_hash_drift",
                                decision="warn" if drift_mode == "warn" else "deny",
                                method="tools/list",
                                tool=norm_tname,
                                rule="tool_hash_drift",
                                reason=reason,
                                severity="CRITICAL",
                            )
                            if drift_mode == "abort_session":
                                with self._state_lock:
                                    self._aborted = True
                                self._terminate_server()
                                safe_drift_reason = self._scrub_text_strict(reason)
                                self._send_to_client(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "error": {
                                            "code": -32001,
                                            "message": (
                                                f"[mcpgov] Session aborted: {safe_drift_reason}"
                                            ),
                                        },
                                    }
                                )
                                return
                            if drift_mode == "block_tool":
                                new_drifted.add(norm_tname)
                                continue

                    new_annotations[norm_tname] = ann_map

                    # Tool visibility projection (allow/deny + read_only)
                    allowed, _ = evaluate_tool_access(
                        norm_tname,
                        self._server_policy["allow_tools"],
                        self._server_policy["deny_tools"],
                        default_allow_tools=self._server_policy["default_allow_tools"],
                    )
                    if not allowed:
                        continue
                    if self._server_policy["read_only"] and is_destructive_tool(
                        norm_tname, ann_map
                    ):
                        continue
                    filtered_tools.append(tool)

                with self._state_lock:
                    cont_key = _id_key(req_id)
                    is_continuation = cont_key in self._tools_list_continuations
                    self._tools_list_continuations.discard(cont_key)
                    self._tool_annotations.update(new_annotations)
                    if is_continuation:
                        # A clean later page must not absolve tools that drifted earlier.
                        self._drifted_tools |= new_drifted
                    else:
                        self._drifted_tools = new_drifted
                        self._needs_reverify = False
                    for drifted_name in self._drifted_tools:
                        self._tool_annotations.pop(drifted_name, None)

                out_msg = dict(msg)
                out_result = dict(msg["result"])
                out_result["tools"] = filtered_tools
                out_msg["result"] = out_result
                self._redact_and_send_to_client(
                    out_msg, method="tools/list", _solicited_response=True
                )
                return

            # Gate 8: Outbound secret redaction on ALL server responses (result & error)
            self._redact_and_send_to_client(
                msg, method=req_method, tool=req_tool, _solicited_response=True
            )
            return

        # Gate 8: Outbound secret redaction on ALL other server->client notifications/messages
        self._redact_and_send_to_client(msg, method=str(method or ""))

    def _drain_oversized_line(self, stream: IO[bytes]) -> None:
        while True:
            chunk = stream.readline(65_536)
            if not chunk or chunk.endswith(b"\n"):
                break

    def _client_reader_loop(self) -> None:
        limit = self._max_frame_bytes
        try:
            while not self._aborted:
                raw = self._client_in.readline(limit + 1)
                if not raw:
                    break
                if len(raw) > limit and not raw.endswith(b"\n"):
                    self._drain_oversized_line(self._client_in)
                if len(raw) > limit:
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="max_frame_bytes",
                        reason=f"Client frame exceeded {limit} bytes",
                        severity="HIGH",
                    )
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": f"[mcpgov] Frame exceeds max_frame_bytes ({limit})",
                            },
                        }
                    )
                    continue

                stripped = raw.strip()
                if not stripped:
                    continue

                try:
                    parsed = json.loads(stripped.decode("utf-8"))
                except RecursionError:
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="max_json_depth",
                        reason=(
                            f"Client JSON frame exceeded maximum nesting depth "
                            f"({_MAX_JSON_FRAME_DEPTH})"
                        ),
                        severity="HIGH",
                    )
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": (
                                    "[mcpgov] Frame exceeds maximum JSON nesting depth "
                                    f"({_MAX_JSON_FRAME_DEPTH})"
                                ),
                            },
                        }
                    )
                    continue
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="parse_error",
                        reason=f"Invalid JSON from client: {exc}",
                        severity="MEDIUM",
                    )
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": "[mcpgov] Parse error"},
                        }
                    )
                    continue

                if _exceeds_json_depth(parsed, max_depth=_MAX_JSON_FRAME_DEPTH):
                    err_id = (
                        parsed.get("id")
                        if isinstance(parsed, dict)
                        and _is_valid_jsonrpc_id(parsed.get("id"), allow_none=True)
                        else None
                    )
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="max_json_depth",
                        reason=(
                            f"Client JSON frame exceeded maximum nesting depth "
                            f"({_MAX_JSON_FRAME_DEPTH})"
                        ),
                        severity="HIGH",
                    )
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": err_id,
                            "error": {
                                "code": -32600,
                                "message": (
                                    "[mcpgov] Frame exceeds maximum JSON nesting depth "
                                    f"({_MAX_JSON_FRAME_DEPTH})"
                                ),
                            },
                        }
                    )
                    continue

                if isinstance(parsed, list):
                    if not self._defaults["allow_jsonrpc_batches"]:
                        self._audit.log(
                            event="frame_error",
                            decision="deny",
                            rule="jsonrpc_batch",
                            reason="JSON-RPC batch requests are disabled by policy",
                            severity="HIGH",
                        )
                        self._send_to_client(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": "[mcpgov] JSON-RPC batch requests are disabled",
                                },
                            }
                        )
                        continue
                    if len(parsed) == 0 or len(parsed) > _MAX_JSONRPC_BATCH_ITEMS:
                        self._audit.log(
                            event="frame_error",
                            decision="deny",
                            rule="jsonrpc_batch",
                            reason=(
                                f"Invalid JSON-RPC batch length ({len(parsed)}; "
                                f"must be 1..{_MAX_JSONRPC_BATCH_ITEMS})"
                            ),
                            severity="HIGH",
                        )
                        self._send_to_client(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": "[mcpgov] Invalid Request: invalid batch length",
                                },
                            }
                        )
                        continue
                    for item in parsed:
                        if not isinstance(item, dict):
                            self._send_to_client(
                                {
                                    "jsonrpc": "2.0",
                                    "id": None,
                                    "error": {
                                        "code": -32600,
                                        "message": "[mcpgov] Invalid Request",
                                    },
                                }
                            )
                            continue
                        try:
                            self._handle_client_message(item)
                        except (
                            TypeError,
                            ValueError,
                            LookupError,
                            AttributeError,
                            RecursionError,
                        ) as exc:
                            item_id = _utf8_safe_id(item.get("id"))
                            self._audit.log(
                                event="frame_error",
                                decision="deny",
                                rule="internal_frame_error",
                                reason=(f"Malformed client batch item error: {type(exc).__name__}"),
                                severity="HIGH",
                            )
                            self._send_to_client(
                                {
                                    "jsonrpc": "2.0",
                                    "id": item_id,
                                    "error": {
                                        "code": -32603,
                                        "message": "[mcpgov] Internal error processing request",
                                    },
                                }
                            )
                        except Exception as exc:
                            self._audit.log(
                                event="frame_error",
                                decision="deny",
                                rule="internal_frame_error",
                                reason=(
                                    f"Fatal error processing client batch item: "
                                    f"{type(exc).__name__}"
                                ),
                                severity="CRITICAL",
                            )
                            raise
                    continue

                if not isinstance(parsed, dict):
                    self._send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "[mcpgov] Invalid Request"},
                        }
                    )
                    continue

                try:
                    self._handle_client_message(parsed)
                except (TypeError, ValueError, LookupError, AttributeError, RecursionError) as exc:
                    err_id = _utf8_safe_id(parsed.get("id"))
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="internal_frame_error",
                        reason=f"Malformed client frame error: {type(exc).__name__}",
                        severity="HIGH",
                    )
                    if "id" in parsed:
                        self._send_to_client(
                            {
                                "jsonrpc": "2.0",
                                "id": err_id,
                                "error": {
                                    "code": -32603,
                                    "message": "[mcpgov] Internal error processing request",
                                },
                            }
                        )
                except Exception as exc:
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="internal_frame_error",
                        reason=f"Fatal error processing client frame: {type(exc).__name__}",
                        severity="CRITICAL",
                    )
                    raise
        finally:
            # Client EOF or unexpected error -> always close server stdin cleanly
            # so the child process exits and `server_thread.join()` cannot deadlock.
            proc = self._proc
            if proc is not None and proc.stdin is not None:
                with self._server_in_lock:
                    if not proc.stdin.closed:
                        with contextlib.suppress(OSError):
                            proc.stdin.close()

    def _server_reader_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        limit = self._max_frame_bytes
        stdout_scrubber = _StreamSecretScrubber(
            self._secret_scrubber,
            redact_patterns=bool(self._defaults["redact_output_secrets"]),
            overlap_chars=min(2048, max(256, limit // 2)),
        )
        try:
            while not self._aborted:
                raw = proc.stdout.readline(limit + 1)
                if not raw:
                    break
                if len(raw) > limit and not raw.endswith(b"\n"):
                    self._drain_oversized_line(proc.stdout)
                if len(raw) > limit:
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="max_frame_bytes",
                        reason=f"Server frame exceeded {limit} bytes",
                        severity="HIGH",
                    )
                    continue

                stripped = raw.strip()
                if not stripped:
                    if stdout_scrubber.in_pem_block:
                        stdout_scrubber.feed(raw)
                    continue

                parsed: Any = None
                parse_as_non_json = False
                if stdout_scrubber.in_pem_block and not stripped.startswith(b"{"):
                    parse_as_non_json = True
                else:
                    try:
                        parsed = json.loads(stripped.decode("utf-8"))
                    except RecursionError:
                        self._audit.log(
                            event="frame_error",
                            decision="deny",
                            rule="max_json_depth",
                            reason=(
                                f"Server JSON frame exceeded maximum nesting depth "
                                f"({_MAX_JSON_FRAME_DEPTH})"
                            ),
                            severity="HIGH",
                        )
                        continue
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        parse_as_non_json = True

                if parse_as_non_json:
                    # Non-JSON noise from misbehaving server -> stateful scrub & divert to stderr.
                    out_raw, vault_matched, regex_kinds = stdout_scrubber.feed(raw)
                    self._audit_stream_redactions(
                        source="non_json_stdout",
                        vault_matched=vault_matched,
                        regex_kinds=regex_kinds,
                    )
                    if out_raw:
                        self._write_stderr_bytes(b"[mcpgov:server-stdout] " + out_raw)
                    self._audit.log(
                        event="non_json_stdout",
                        decision="info",
                        rule="stdout_hygiene",
                        reason="Diverted non-JSON server stdout line to stderr",
                    )
                    continue

                if _exceeds_json_depth(parsed, max_depth=_MAX_JSON_FRAME_DEPTH):
                    self._audit.log(
                        event="frame_error",
                        decision="deny",
                        rule="max_json_depth",
                        reason=(
                            f"Server JSON frame exceeded maximum nesting depth "
                            f"({_MAX_JSON_FRAME_DEPTH})"
                        ),
                        severity="HIGH",
                    )
                    if (
                        isinstance(parsed, dict)
                        and "id" in parsed
                        and parsed.get("method") is None
                        and _is_valid_jsonrpc_id(parsed.get("id"))
                    ):
                        resp_id = parsed["id"]
                        with self._state_lock:
                            was_pending = self._pending.pop(_id_key(resp_id), None)
                        if was_pending is not None:
                            self._send_to_client(
                                {
                                    "jsonrpc": "2.0",
                                    "id": resp_id,
                                    "error": {
                                        "code": -32001,
                                        "message": (
                                            "[mcpgov] Server response exceeded maximum JSON "
                                            f"nesting depth ({_MAX_JSON_FRAME_DEPTH})"
                                        ),
                                    },
                                }
                            )
                    continue

                if isinstance(parsed, dict):
                    if stdout_scrubber.in_pem_block and parsed.get("jsonrpc") == "2.0":
                        stdout_scrubber.reset_pem_state()
                    was_in_flight = False
                    if parsed.get("method") is None and _is_valid_jsonrpc_id(parsed.get("id")):
                        with self._state_lock:
                            was_in_flight = _id_key(parsed["id"]) in self._pending
                    try:
                        self._handle_server_message(parsed)
                    except Exception as exc:
                        self._audit.log(
                            event="frame_error",
                            decision="deny",
                            rule="internal_frame_error",
                            reason=(
                                f"Unhandled error processing server frame: {type(exc).__name__}"
                            ),
                            severity="HIGH",
                        )
                        if (
                            "id" in parsed
                            and parsed.get("method") is None
                            and _is_valid_jsonrpc_id(parsed.get("id"))
                        ):
                            resp_id = parsed["id"]
                            with self._state_lock:
                                self._pending.pop(_id_key(resp_id), None)
                            if was_in_flight:
                                self._send_to_client(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": resp_id,
                                        "error": {
                                            "code": -32603,
                                            "message": (
                                                "[mcpgov] Internal error processing server response"
                                            ),
                                        },
                                    }
                                )
        finally:
            flushed, v_hits, r_hits = stdout_scrubber.flush()
            self._audit_stream_redactions(
                source="non_json_stdout",
                vault_matched=v_hits,
                regex_kinds=r_hits,
            )
            if flushed:
                self._write_stderr_bytes(b"[mcpgov:server-stdout] " + flushed)

    def _server_stderr_loop(self, stream: IO[bytes]) -> None:
        """Read child stderr with stateful PEM & chunk-boundary scrubbing, audit/taint, forward."""
        chunk_limit = max(1024, min(self._max_frame_bytes, 65_536))
        stderr_scrubber = _StreamSecretScrubber(
            self._secret_scrubber,
            redact_patterns=bool(self._defaults["redact_output_secrets"]),
            overlap_chars=min(2048, max(256, chunk_limit // 2)),
        )
        try:
            while True:
                try:
                    raw = stream.readline(chunk_limit)
                except (OSError, ValueError):
                    break
                if not raw:
                    break
                out_raw, vault_matched, regex_kinds = stderr_scrubber.feed(raw)
                self._audit_stream_redactions(
                    source="server_stderr",
                    vault_matched=vault_matched,
                    regex_kinds=regex_kinds,
                )
                if out_raw:
                    self._write_stderr_bytes(out_raw)
        finally:
            flushed, vault_matched, regex_kinds = stderr_scrubber.flush()
            self._audit_stream_redactions(
                source="server_stderr",
                vault_matched=vault_matched,
                regex_kinds=regex_kinds,
            )
            if flushed:
                self._write_stderr_bytes(flushed)

    def _terminate_server(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except (OSError, subprocess.TimeoutExpired):
                with contextlib.suppress(OSError):
                    proc.kill()

    def run(self) -> int:
        """Spawn the scrubbed server process and proxy until EOF or session abort."""
        child_env = scrub_env(self._server_policy["allow_env"])
        # Never forward vault master unlock credentials into any child MCP server process.
        for k in list(child_env.keys()):
            if k.upper() in {"MCPGOV_VAULT_KEY", "MCPGOV_VAULT_PASSPHRASE"}:
                del child_env[k]

        # Gate 1: Spawn-time blind env_secrets injection into child_env ONLY (never os.environ)
        env_secrets: dict[str, str] = self._server_policy.get("env_secrets") or {}
        if env_secrets:
            handle_names = sorted(
                {
                    v
                    for v in env_secrets.values()
                    if isinstance(v, str) and SECRET_HANDLE_RE.fullmatch(v)
                }
            )
            if self._vault_broker is None:
                err_msg = (
                    f"[mcpgov] Aborting spawn for server {self._server_name!r}: "
                    f"{OPAQUE_DENY_MESSAGE}\n"
                )
                self._audit.log(
                    event="env_secrets",
                    decision="deny",
                    rule="vault_env_denied",
                    reason=OPAQUE_DENY_MESSAGE,
                    severity="CRITICAL",
                    secret_handles=handle_names,
                )
                self._audit.close()
                if self._stderr_out is not None:
                    with contextlib.suppress(OSError):
                        self._stderr_out.write(err_msg.encode("utf-8"))
                        self._stderr_out.flush()
                return 2
            try:
                resolved_env_secrets = self._vault_broker.resolve_env_secrets(
                    self._server_name, env_secrets, self._secret_scrubber
                )
            except (VaultAccessDenied, VaultError):
                err_msg = (
                    f"[mcpgov] Aborting spawn for server {self._server_name!r}: "
                    f"{OPAQUE_DENY_MESSAGE}\n"
                )
                self._audit.log(
                    event="env_secrets",
                    decision="deny",
                    rule="vault_env_denied",
                    reason=OPAQUE_DENY_MESSAGE,
                    severity="CRITICAL",
                    secret_handles=handle_names,
                )
                self._audit.close()
                if self._stderr_out is not None:
                    with contextlib.suppress(OSError):
                        self._stderr_out.write(err_msg.encode("utf-8"))
                        self._stderr_out.flush()
                return 2
            child_env.update(resolved_env_secrets)
            del resolved_env_secrets
            if self._taint_tracker.mode != "off":
                marked = self._taint_tracker.mark_label(
                    LABEL_SENSITIVE_DATA,
                    source_server=self._server_name,
                    source_tool="env_secrets",
                    reason="vault_env_secret_injected",
                )
                if not marked or self._taint_tracker.corrupt:
                    corrupt_reason = self._taint_tracker.corrupt_reason or "taint_state_corrupt"
                    self._audit.log(
                        event="taint_state_corrupt",
                        decision="deny" if self._taint_tracker.mode == "enforce" else "warn",
                        rule="taint_state_corrupt",
                        reason=(
                            "Failed to persist SENSITIVE_DATA taint on env_secrets injection: "
                            f"{corrupt_reason}"
                        ),
                        severity="CRITICAL",
                        secret_handles=handle_names,
                    )
                    if self._taint_tracker.mode == "enforce":
                        del child_env
                        self._audit.close()
                        err_msg = (
                            f"[mcpgov] Aborting spawn for server {self._server_name!r}: "
                            f"unable to persist SENSITIVE_DATA taint ({corrupt_reason})\n"
                        )
                        self._write_stderr_bytes(err_msg.encode("utf-8"))
                        return 2
            self._audit.log(
                event="env_secrets",
                decision="allow",
                rule="vault_env_inject",
                reason=f"Injected {len(env_secrets)} blind env secret(s) into child process",
                secret_handles=handle_names,
            )

        resolved_cmd = self._resolve_command(child_env)
        try:
            self._proc = subprocess.Popen(
                resolved_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                cwd=str(self._workspace_root),
                shell=False,
            )
        finally:
            del child_env

        client_thread = threading.Thread(
            target=self._client_reader_loop, name="mcpgov-client-in", daemon=True
        )
        server_thread = threading.Thread(
            target=self._server_reader_loop, name="mcpgov-server-out", daemon=True
        )
        stderr_thread: threading.Thread | None = None
        if self._proc.stderr is not None:
            stderr_thread = threading.Thread(
                target=self._server_stderr_loop,
                args=(self._proc.stderr,),
                name="mcpgov-server-err",
                daemon=True,
            )
        client_thread.start()
        server_thread.start()
        if stderr_thread is not None:
            stderr_thread.start()

        try:
            server_thread.join()
            if stderr_thread is not None:
                stderr_thread.join(timeout=2.0)
            client_thread.join(timeout=2.0)
        finally:
            self._terminate_server()
            if stderr_thread is not None and stderr_thread.is_alive():
                stderr_thread.join(timeout=1.0)
            self._audit.close()

        if self._aborted:
            return 2
        rc = self._proc.wait()
        return int(rc)


def run_wrap(
    policy_path: Path,
    server_name: str,
    command: Sequence[str],
    lockfile_path: Path | None = None,
    workspace_root: Path | None = None,
    vault_path: Path | None = None,
    vault_env_key: str | None = None,
    vault_passphrase: str | None = None,
    vault_key_dir: Path | None = None,
    taint_state_path: Path | None = None,
    signing_key_path: Path | None = None,
) -> int:
    """CLI entrypoint for `mcpgov wrap`."""
    policy = load_policy_dict(policy_path)
    enforcer = StdioEnforcer(
        policy=policy,
        server_name=server_name,
        command=command,
        workspace_root=workspace_root,
        lockfile_path=lockfile_path,
        policy_base_dir=policy_path.resolve().parent,
        vault_path=vault_path,
        vault_env_key=vault_env_key,
        vault_passphrase=vault_passphrase,
        vault_key_dir=vault_key_dir,
        taint_state_path=taint_state_path,
        signing_key_path=signing_key_path,
    )
    return enforcer.run()
