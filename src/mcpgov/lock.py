"""Offline-first cryptographic MCP tool-schema and client-permission lockfile engine.

Provides deterministic RFC-8785-style canonical hashing, opt-in isolated stdio MCP
probing (legacy 2025-11-25 handshake + 2026-07-28 ``server/discover`` fallback),
tamper-evident lockfile construction/verification, and semantic diffing with
text, JSON, and OASIS SARIF 2.1.0 renderers.
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import hmac
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from mcpgov.policy import parse_mcpgov_wrap_invocation
from mcpgov.signing import nfc_canonicalize

__all__ = [
    "LOCKFILE_SCHEMA_VERSION",
    "LOCKFILE_TOOL_VERSION",
    "MCP_PROTOCOL_VERSION",
    "PROBE_MAX_LINE_BYTES",
    "PROBE_MAX_PAGES",
    "PROBE_MAX_TOOLS",
    "ClientProfileLike",
    "DiffCategory",
    "DiffItem",
    "DiffSeverity",
    "LockDiffReport",
    "LockfileError",
    "PermissionRuleLike",
    "ProbeError",
    "ServerLike",
    "build_lockfile",
    "build_scrubbed_env",
    "canonical_json",
    "compute_tool_digests",
    "diff_lockfiles",
    "format_diff_json",
    "format_diff_sarif",
    "format_diff_text",
    "load_lockfile",
    "load_tools_snapshot",
    "probe_stdio_server",
    "sha256_text",
    "to_diff_sarif",
    "verify_lockfile_integrity",
    "write_lockfile",
]

LOCKFILE_SCHEMA_VERSION = "0.2.0"
LOCKFILE_TOOL_VERSION = "0.2.0"
MCP_PROTOCOL_VERSION = "2025-11-25"

PROBE_MAX_PAGES = 10
PROBE_MAX_TOOLS = 500
PROBE_MAX_LINE_BYTES = 2 * 1024 * 1024  # 2 MiB per JSON-RPC line
_MAX_STDERR_BYTES = 64 * 1024
_DEFAULT_MAX_DESCRIPTION_CHARS = 4096
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_BASE_TOOL_KEYS: frozenset[str] = frozenset(
    {"name", "description", "inputSchema", "outputSchema", "annotations"}
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_TOOL_NAME = "mcpgov"
_TOOL_INFO_URI = "https://github.com/ultragi-st/mcpgov"

_SECRET_KEY_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE|CERT|DSN|COOKIE|JWT|"
    r"BEARER|OAUTH|SIGNATURE|DATABASE_URL|CONNECTION_STRING)",
    re.IGNORECASE,
)

_SECRET_FLAG_KEYWORDS = (
    r"(?:api[-_]?key|private[-_]?key|access[-_]?key|connection[-_]?string|conn[-_]?str|"
    r"token|secret|password|passwd|auth|bearer|credential|dsn)"
)

_SECRET_FLAG_KV_RE = re.compile(
    rf"^(--?[\w-]*{_SECRET_FLAG_KEYWORDS}[^=]*)=(.+)$",
    re.IGNORECASE | re.DOTALL,
)

_SECRET_FLAG_NAME_RE = re.compile(
    rf"^--?[\w-]*{_SECRET_FLAG_KEYWORDS}[\w-]*$",
    re.IGNORECASE,
)

_KNOWN_UNRELATED_OPTION_FLAGS: frozenset[str] = frozenset(
    {
        "--help",
        "--version",
        "--verbose",
        "--debug",
        "--quiet",
        "--rm",
        "--yes",
        "--read-only",
        "--readonly",
        "--stdio",
        "--sse",
        "--http",
        "--port",
        "--host",
        "--url",
        "--config",
        "--env",
        "--header",
        "--headers",
        "--transport",
        "--timeout",
        "--cwd",
        "--workdir",
        "--workspace",
        "--format",
        "--output",
        "--out",
        "--json",
        "--strict",
        "--dry-run",
        "--force",
        "--watch",
        "--log-level",
        "--profile",
        "--project",
        "--from",
        "--with",
        "--package",
        "--volume",
        "--mount",
        "--network",
        "--name",
        "--entrypoint",
        "--platform",
        "--env-file",
    }
)

_ENV_PAIR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)

_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s\"'`<>()\[\]{}$]+")

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
)

# The lookahead + possessive run keeps these linear: an identifier is scanned once per start.
_SENSITIVE_IDENT = (
    r"(?=[A-Za-z0-9_-]*?(?:authorization|api[-_]?key|x-api-key|token|auth|secret|cookie|bearer|"
    r"credential|pass(?:word)?))[A-Za-z0-9_-]++"
)
_SENSITIVE_HEADER_RE = re.compile(
    rf"^\s*({_SENSITIVE_IDENT})\s*([:=])\s*(.+)$",
    re.IGNORECASE | re.DOTALL,
)

_SENSITIVE_JSON_HEADER_RE = re.compile(
    rf"""(["']{_SENSITIVE_IDENT}["']\s*:\s*["'])([^"']*)(["'])""",
    re.IGNORECASE,
)

_SENSITIVE_MULTI_HEADER_RE = re.compile(
    rf"(?:^|[,;\r\n][^\S\r\n]*)({_SENSITIVE_IDENT})\s*([:=])\s*([^,;\r\n]+)",
    re.IGNORECASE,
)

_INLINE_HEADER_KV_RE = re.compile(
    r"(\b(?:Authorization|Proxy-Authorization|X-Api-Key|Api-Key|X-Auth-Token|Cookie|"
    r"X-(?=[A-Za-z0-9_-]{0,64}?(?:token|auth|secret|key|pass|cred))[A-Za-z0-9_-]{1,128}+)\s*:\s*)"
    r"(?:(?:Bearer|Token|Basic|Api-Key)\s+)?([^\s,\"'\}]+)",
    re.IGNORECASE,
)

_INLINE_SECRET_FLAG_RE = re.compile(
    rf"(?<![\w-])((?=-[\w-]*?{_SECRET_FLAG_KEYWORDS})[\w-]++)"
    r"(\s*=\s*|\s+)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)

_SENSITIVE_HEADER_VALUE_RE = re.compile(
    r"\b(?:(?:Bearer|Api-Key)\s+\S+|(?:Basic|Token)\s+[A-Za-z0-9._~+/=-]{12,})",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_PRIVATE_KEY_RE,
    re.compile(r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9_]{8,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])gh[ousr]_[A-Za-z0-9_]{8,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{10,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{6,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{10,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{15,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{8,}(?![A-Za-z0-9])"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"(?![A-Za-z0-9])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9-])(?i:(?:Pwd|Password))="
        r"(?!(?:\*\*\*|<redacted>|<REDACTED>)(?:[;\s\"']|$))[^;\s\"']+"
    ),
)

_URL_SECRET_QUERY_RE = re.compile(
    r"(?:api[-_]?key|token|secret|pass|pwd|auth|key|signature|sig|credential)",
    re.IGNORECASE,
)

# Minimal OS-runtime environment allowlist for isolated stdio probing.
_MINIMAL_OS_ENV_KEYS: frozenset[str] = frozenset(
    {
        # POSIX / cross-platform
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TMP",
        "TEMP",
        "TZ",
        "USER",
        "LOGNAME",
        # Windows runtime essentials
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "SYSTEMDRIVE",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PROCESSOR_ARCHITECTURE",
    }
)

# Environment variables that enable dynamic code/library injection are NEVER passed
# into probed child processes, even if requested via allow_env.
_FORBIDDEN_INJECTION_ENV_KEYS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "RUBYOPT",
        "PERL5OPT",
    }
)

_MODE_PERMISSIVENESS_RANK: dict[str, int] = {
    "deny": 0,
    "plan": 0,
    "read_only": 0,
    "readonly": 0,
    "read-only": 0,
    "default": 1,
    "ask": 1,
    "suggest": 1,
    "on-request": 1,
    "on_request": 1,
    "untrusted": 1,
    "acceptedits": 2,
    "accept_edits": 2,
    "accept-edits": 2,
    "auto_edit": 2,
    "auto-edit": 2,
    "workspace-write": 2,
    "workspace_write": 2,
    "dontask": 3,
    "dont_ask": 3,
    "dont-ask": 3,
    "auto": 3,
    "on-failure": 3,
    "on_failure": 3,
    "bypasspermissions": 4,
    "bypass_permissions": 4,
    "bypass-permissions": 4,
    "danger-full-access": 4,
    "danger_full_access": 4,
    "never": 4,
    "yolo": 4,
    "allow": 4,
}

_RULE_DECISION_RANK: dict[str, int] = {
    "deny": 0,
    "ask": 1,
    "allow": 2,
}


class LockfileError(ValueError):
    """Raised when a lockfile or snapshot cannot be parsed or validated."""


class ProbeError(RuntimeError):
    """Raised when an opt-in stdio MCP probe fails, times out, or violates limits."""


class DiffCategory(StrEnum):
    """Semantic security category for a lockfile change."""

    RUG_PULL_SUSPECT = "RUG_PULL_SUSPECT"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    PRIVILEGE_REDUCTION = "PRIVILEGE_REDUCTION"
    METADATA_CHANGE = "METADATA_CHANGE"


class DiffSeverity(StrEnum):
    """Severity level for a lockfile diff item."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_CATEGORY_RANK: dict[DiffCategory, int] = {
    DiffCategory.RUG_PULL_SUSPECT: 0,
    DiffCategory.PRIVILEGE_ESCALATION: 1,
    DiffCategory.PRIVILEGE_REDUCTION: 2,
    DiffCategory.METADATA_CHANGE: 3,
}

_SEVERITY_RANK: dict[DiffSeverity, int] = {
    DiffSeverity.CRITICAL: 0,
    DiffSeverity.HIGH: 1,
    DiffSeverity.MEDIUM: 2,
    DiffSeverity.LOW: 3,
    DiffSeverity.INFO: 4,
}

_SEVERITY_TO_SARIF_LEVEL: dict[DiffSeverity, str] = {
    DiffSeverity.CRITICAL: "error",
    DiffSeverity.HIGH: "error",
    DiffSeverity.MEDIUM: "warning",
    DiffSeverity.LOW: "note",
    DiffSeverity.INFO: "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[DiffSeverity, str] = {
    DiffSeverity.CRITICAL: "9.5",
    DiffSeverity.HIGH: "8.0",
    DiffSeverity.MEDIUM: "5.5",
    DiffSeverity.LOW: "3.0",
    DiffSeverity.INFO: "1.0",
}


@runtime_checkable
class ServerLike(Protocol):
    """Duck-typed protocol compatible with ``McpServerSpec``."""

    @property
    def name(self) -> str: ...

    @property
    def transport(self) -> Any: ...

    @property
    def command(self) -> str | None: ...

    @property
    def args(self) -> Sequence[str]: ...

    @property
    def url(self) -> str | None: ...

    @property
    def env_keys(self) -> Iterable[str]: ...

    @property
    def pinned(self) -> bool: ...

    @property
    def version_ref(self) -> str | None: ...


@runtime_checkable
class PermissionRuleLike(Protocol):
    """Duck-typed protocol compatible with a client permission rule."""

    @property
    def decision(self) -> Any: ...

    @property
    def surface(self) -> Any: ...

    @property
    def match_kind(self) -> Any: ...

    @property
    def pattern(self) -> str: ...


@runtime_checkable
class ClientProfileLike(Protocol):
    """Duck-typed protocol compatible with ``ClientPermissionProfile``."""

    @property
    def client(self) -> Any: ...

    @property
    def scope(self) -> Any: ...

    @property
    def source_path(self) -> str: ...

    @property
    def default_mode(self) -> Any: ...

    @property
    def yolo_mode(self) -> bool: ...

    @property
    def classifier_auto_mode(self) -> bool: ...

    @property
    def bypass_mode_disabled(self) -> bool: ...

    @property
    def rules(self) -> Sequence[Any]: ...


@dataclass(frozen=True)
class DiffItem:
    """Single classified semantic drift item between locked and current state."""

    category: DiffCategory
    severity: DiffSeverity
    code: str
    subject: str
    field: str
    message: str
    locked_value: Any = None
    current_value: Any = None
    unified_diff: str | None = None
    artifact_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this diff item into a plain JSON-compatible dictionary."""
        out: dict[str, Any] = {
            "category": self.category.value,
            "severity": self.severity.value,
            "code": self.code,
            "subject": self.subject,
            "field": self.field,
            "message": self.message,
        }
        if self.locked_value is not None:
            out["locked_value"] = _to_json_value(self.locked_value)
        if self.current_value is not None:
            out["current_value"] = _to_json_value(self.current_value)
        if self.unified_diff is not None:
            out["unified_diff"] = self.unified_diff
        if self.artifact_path is not None:
            out["artifact_path"] = self.artifact_path
        return out


@dataclass(frozen=True)
class LockDiffReport:
    """Complete semantic diff report between a locked baseline and current state."""

    items: tuple[DiffItem, ...]
    allow_narrowing: bool
    locked_sha256: str | None
    current_sha256: str | None
    locked_integrity_ok: bool
    current_integrity_ok: bool
    integrity_errors: tuple[str, ...]
    should_fail: bool

    @property
    def has_changes(self) -> bool:
        return bool(self.items)

    @property
    def rug_pull_items(self) -> tuple[DiffItem, ...]:
        return tuple(i for i in self.items if i.category is DiffCategory.RUG_PULL_SUSPECT)

    @property
    def escalation_items(self) -> tuple[DiffItem, ...]:
        return tuple(i for i in self.items if i.category is DiffCategory.PRIVILEGE_ESCALATION)

    @property
    def reduction_items(self) -> tuple[DiffItem, ...]:
        return tuple(i for i in self.items if i.category is DiffCategory.PRIVILEGE_REDUCTION)

    @property
    def metadata_items(self) -> tuple[DiffItem, ...]:
        return tuple(i for i in self.items if i.category is DiffCategory.METADATA_CHANGE)

    @property
    def counts_by_category(self) -> dict[str, int]:
        counts = {cat.value: 0 for cat in DiffCategory}
        for item in self.items:
            counts[item.category.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize this diff report into a deterministic JSON-ready dictionary."""
        return {
            "schema_version": LOCKFILE_SCHEMA_VERSION,
            "tool_version": LOCKFILE_TOOL_VERSION,
            "should_fail": self.should_fail,
            "allow_narrowing": self.allow_narrowing,
            "locked_sha256": self.locked_sha256,
            "current_sha256": self.current_sha256,
            "locked_integrity_ok": self.locked_integrity_ok,
            "current_integrity_ok": self.current_integrity_ok,
            "integrity_errors": list(self.integrity_errors),
            "summary": {
                "total": len(self.items),
                **self.counts_by_category,
            },
            "items": [item.to_dict() for item in self.items],
        }


# ---------------------------------------------------------------------------
# 1. Canonical Hashing & Tool Digests
# ---------------------------------------------------------------------------


_MAX_CANONICAL_DEPTH = 64


def _to_json_value(value: Any, _depth: int = 0) -> Any:
    """Recursively coerce immutable containers/enums into NFC-normalized plain JSON values."""
    if _depth > _MAX_CANONICAL_DEPTH:
        raise ValueError("Maximum JSON nesting depth exceeded")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, StrEnum):
        return unicodedata.normalize("NFC", value.value)
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Path):
        return unicodedata.normalize("NFC", _normalize_path(str(value)))
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            nk = unicodedata.normalize("NFC", str(k))
            if nk in out:
                raise ValueError(f"Duplicate key after NFC normalization: {nk!r}")
            out[nk] = _to_json_value(v, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_to_json_value(v, _depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        converted = [_to_json_value(v, _depth + 1) for v in value]
        return sorted(converted, key=lambda x: canonical_json(x))
    return unicodedata.normalize("NFC", str(value))


def canonical_json(obj: Any) -> str:
    """Serialize ``obj`` to deterministic RFC-8785-style pre-serialized NFC compact JSON."""
    plain = nfc_canonicalize(_to_json_value(obj))
    return json.dumps(
        plain,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_text(text: str) -> str:
    """Compute lowercase SHA-256 hex digest over UTF-8 encoded ``text``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_tool_digests(
    tool: Mapping[str, Any],
    *,
    max_description_chars: int = _DEFAULT_MAX_DESCRIPTION_CHARS,
) -> dict[str, Any]:
    """Compute deterministic cryptographic digests for an MCP tool definition.

    Produces ``description_sha256``, ``schema_sha256``, and ``tool_sha256`` matching
    ``mcpgov.wrap.compute_tool_digests`` byte-for-byte identically.
    """
    seen_tool_keys: set[str] = set()
    extra_fields: dict[str, Any] = {}
    for k, v in tool.items():
        nk = unicodedata.normalize("NFC", str(k))
        if nk in seen_tool_keys:
            raise ValueError(f"Duplicate key after NFC normalization: {nk!r}")
        seen_tool_keys.add(nk)
        if nk not in _BASE_TOOL_KEYS and v is not None:
            extra_fields[nk] = _to_json_value(v)

    name = unicodedata.normalize("NFC", str(tool.get("name", "")))
    desc_raw = tool.get("description")
    description_nfc = unicodedata.normalize("NFC", str(desc_raw)) if desc_raw is not None else ""
    description_sha256 = sha256_text(description_nfc)

    input_schema_raw = tool.get("inputSchema")
    output_schema_raw = tool.get("outputSchema")
    schema_payload: dict[str, Any] = {
        "inputSchema": _to_json_value(input_schema_raw) if input_schema_raw is not None else {},
        "outputSchema": (
            _to_json_value(output_schema_raw) if output_schema_raw is not None else None
        ),
    }
    schema_sha256 = sha256_text(canonical_json(schema_payload))

    raw_annotations = tool.get("annotations")
    if isinstance(raw_annotations, Mapping):
        annotations_for_hash: Any = _to_json_value(raw_annotations)
    elif raw_annotations is None:
        annotations_for_hash = None
    else:
        annotations_for_hash = _to_json_value(raw_annotations)

    tool_payload: dict[str, Any] = {
        "name": name,
        "description_sha256": description_sha256,
        "schema_sha256": schema_sha256,
        "annotations": annotations_for_hash,
    }
    if extra_fields:
        tool_payload["extra_fields"] = extra_fields
    tool_sha256 = sha256_text(canonical_json(tool_payload))

    sanitized_desc = _redact_inline_secrets(description_nfc)
    if max_description_chars > 0 and len(sanitized_desc) > max_description_chars:
        description_snapshot = sanitized_desc[: max_description_chars - 3] + "..."
    else:
        description_snapshot = sanitized_desc

    return {
        "name": name,
        "description_sha256": description_sha256,
        "schema_sha256": schema_sha256,
        "tool_sha256": tool_sha256,
        "annotations": annotations_for_hash if annotations_for_hash is not None else {},
        "description_snapshot": description_snapshot,
    }


def _compute_tools_catalog_sha256(tools_map: Mapping[str, Mapping[str, Any]]) -> str:
    """Compute deterministic SHA-256 over a server's sorted ``name -> tool_sha256`` map."""
    digest_index: dict[str, Any] = {}
    for name, entry in sorted(tools_map.items()):
        dup_hashes = entry.get("duplicate_tool_sha256s")
        if isinstance(dup_hashes, list) and len(dup_hashes) > 1:
            digest_index[name] = [str(h) for h in dup_hashes]
        else:
            digest_index[name] = str(entry.get("tool_sha256") or "")
    return sha256_text(canonical_json(digest_index))


# ---------------------------------------------------------------------------
# 2. Isolated Stdio Probing (Opt-in Only)
# ---------------------------------------------------------------------------


def build_scrubbed_env(
    allow_env: Sequence[str] = (),
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a minimal, secret-scrubbed environment for opt-in child probing.

    Only minimal OS runtime keys plus explicitly allowlisted ``allow_env`` variable
    names are copied from ``base_env`` (defaults to ``os.environ``). Ambient secrets
    (``AWS_*``, ``GITHUB_TOKEN``, ``OPENAI_API_KEY``, ``ANTHROPIC_API_KEY``, etc.)
    and code-injection variables (``NODE_OPTIONS``, ``LD_PRELOAD``, etc.) are stripped.
    """
    source = os.environ if base_env is None else base_env
    # Build case-insensitive lookup while preserving canonical key casing on the platform.
    by_upper: dict[str, tuple[str, str]] = {k.upper(): (k, v) for k, v in source.items()}

    scrubbed: dict[str, str] = {}
    for allowed_upper in sorted(_MINIMAL_OS_ENV_KEYS):
        if allowed_upper in _FORBIDDEN_INJECTION_ENV_KEYS:
            continue
        found = by_upper.get(allowed_upper)
        if found is not None:
            orig_key, val = found
            scrubbed[orig_key] = val

    for requested in allow_env:
        key_name = requested.strip()
        if not key_name or "=" in key_name:
            continue
        key_upper = key_name.upper()
        if key_upper in _FORBIDDEN_INJECTION_ENV_KEYS:
            continue
        found = by_upper.get(key_upper)
        if found is not None:
            orig_key, val = found
            scrubbed[orig_key] = val

    # Ensure deterministic UTF-8 stdio for Python MCP servers on Windows.
    scrubbed.setdefault("PYTHONUTF8", "1")
    scrubbed.setdefault("PYTHONIOENCODING", "utf-8")
    return scrubbed


def _resolve_executable(executable: str, path_env: str | None) -> str:
    """Resolve an executable path without invoking a shell."""
    if not executable or not executable.strip():
        raise ProbeError("Probe command executable must be a non-empty string")
    candidate = Path(executable)
    if candidate.is_file():
        return str(candidate)
    resolved = shutil.which(executable, path=path_env)
    if resolved is None:
        raise ProbeError(f"Probe executable not found on PATH: {executable}")
    return resolved


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Cleanly close stdin and terminate/kill the child process tree."""
    if proc.stdin is not None:
        with contextlib.suppress(OSError):
            proc.stdin.close()

    if proc.poll() is None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=0.5)

    if proc.poll() is None:
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                taskkill = shutil.which("taskkill")
                if taskkill is not None:
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        subprocess.run(
                            [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=3.0,
                            check=False,
                            shell=False,
                        )
                if proc.poll() is None:
                    with contextlib.suppress(OSError):
                        proc.kill()
        else:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                with contextlib.suppress(OSError):
                    proc.terminate()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    with contextlib.suppress(OSError):
                        proc.kill()

    if proc.poll() is None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)

    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


def _extract_tools_from_result(result: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Extract tool dicts and optional ``nextCursor`` from a JSON-RPC result payload."""
    if not isinstance(result, Mapping):
        return [], None
    raw_tools = result.get("tools")
    if raw_tools is None and isinstance(result.get("capabilities"), Mapping):
        cap_tools = result["capabilities"].get("tools")
        if isinstance(cap_tools, list):
            raw_tools = cap_tools
    tools: list[dict[str, Any]] = []
    if isinstance(raw_tools, list):
        for item in raw_tools:
            if isinstance(item, Mapping) and item.get("name"):
                tools.append(dict(item))
    next_cursor_raw = result.get("nextCursor")
    next_cursor = (
        str(next_cursor_raw)
        if isinstance(next_cursor_raw, str) and next_cursor_raw.strip()
        else None
    )
    return tools, next_cursor


def probe_stdio_server(
    command: Sequence[str],
    allow_env: Sequence[str] = (),
    cwd: Path | None = None,
    timeout_sec: float = 10.0,
) -> list[dict[str, Any]]:
    """Opt-in isolated stdio MCP probe capturing tool definitions.

    Supports both:
    - Standard MCP handshake: ``initialize`` (``2025-11-25``) ->
      ``notifications/initialized`` -> paginated ``tools/list`` (``nextCursor``).
    - MCP ``2026-07-28`` stateless fallback: when ``initialize`` returns JSON-RPC
      ``-32601`` (Method Not Found), sends ``server/discover`` and extracts tools.

    Enforces ``shell=False``, a minimal scrubbed environment, a per-line 2 MiB
    bound, max 10 pages, max 500 tools, total ``timeout_sec``, and process-tree
    cleanup in ``finally:``.
    """
    if not command:
        raise ProbeError("Probe command sequence cannot be empty")
    if timeout_sec <= 0:
        raise ProbeError("timeout_sec must be positive")

    env = build_scrubbed_env(allow_env=allow_env)
    resolved_exe = _resolve_executable(command[0], env.get("PATH"))
    argv = [resolved_exe, *[str(arg) for arg in command[1:]]]

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "cwd": str(cwd) if cwd is not None else None,
        "shell": False,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        raise ProbeError(f"Failed to launch MCP server '{argv[0]}': {exc}") from exc

    line_queue: queue.Queue[bytes | Exception | None] = queue.Queue()
    stderr_chunks: list[bytes] = []

    def _stdout_reader() -> None:
        assert proc.stdout is not None
        try:
            while True:
                raw_line = proc.stdout.readline(PROBE_MAX_LINE_BYTES + 1)
                if not raw_line:
                    line_queue.put(None)
                    return
                if len(raw_line) > PROBE_MAX_LINE_BYTES:
                    line_queue.put(
                        ProbeError(
                            f"MCP server response line exceeded {PROBE_MAX_LINE_BYTES} bytes limit"
                        )
                    )
                    return
                line_queue.put(raw_line)
        except Exception as exc:  # pragma: no cover - defensive pipe close path
            line_queue.put(exc)

    def _stderr_drainer() -> None:
        assert proc.stderr is not None
        total = 0
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    return
                if total < _MAX_STDERR_BYTES:
                    keep = chunk[: _MAX_STDERR_BYTES - total]
                    stderr_chunks.append(keep)
                    total += len(keep)
        except OSError:
            return

    stdout_thread = threading.Thread(target=_stdout_reader, daemon=True)
    stderr_thread = threading.Thread(target=_stderr_drainer, daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    deadline = time.monotonic() + timeout_sec

    def _stderr_hint() -> str:
        text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if not text:
            return ""
        snippet = _redact_inline_secrets(text[:400].replace("\r\n", " ").replace("\n", " "))
        return f" (stderr: {snippet})"

    def _send_jsonrpc(payload: Mapping[str, Any]) -> None:
        assert proc.stdin is not None
        encoded = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        try:
            proc.stdin.write(encoded)
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ProbeError(
                f"Failed writing JSON-RPC message to server: {exc}{_stderr_hint()}"
            ) from exc

    def _read_response(expected_id: int) -> dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeError(
                    f"Timed out after {timeout_sec:.1f}s waiting for "
                    f"JSON-RPC response id={expected_id}{_stderr_hint()}"
                )
            try:
                item = line_queue.get(timeout=remaining)
            except queue.Empty as exc:
                raise ProbeError(
                    f"Timed out after {timeout_sec:.1f}s waiting for "
                    f"JSON-RPC response id={expected_id}{_stderr_hint()}"
                ) from exc

            if item is None:
                raise ProbeError(
                    f"MCP server closed stdout before answering JSON-RPC id={expected_id}"
                    f"{_stderr_hint()}"
                )
            if isinstance(item, ProbeError):
                raise item
            if isinstance(item, Exception):
                raise ProbeError(f"Error reading MCP server stdout: {item}") from item

            stripped = item.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProbeError(
                    f"Invalid JSON-RPC line received from MCP server: {exc}{_stderr_hint()}"
                ) from exc
            if not isinstance(msg, dict):
                continue
            # Ignore server-initiated notifications or responses for other IDs.
            if "id" not in msg:
                continue
            if msg.get("id") == expected_id:
                return msg

    try:
        # 1. Attempt standard MCP initialize handshake.
        _send_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": _TOOL_NAME, "version": LOCKFILE_TOOL_VERSION},
                },
            }
        )
        init_resp = _read_response(1)

        tools: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        req_id = 1

        if "error" in init_resp:
            err_obj = init_resp.get("error")
            err_code = err_obj.get("code") if isinstance(err_obj, Mapping) else None
            if err_code != -32601:
                raise ProbeError(f"MCP initialize failed: {err_obj}")

            # 2a. MCP 2026-07-28 stateless fallback via server/discover.
            cursor: str | None = None
            for _page in range(PROBE_MAX_PAGES):
                req_id += 1
                params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
                _send_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "server/discover",
                        "params": params,
                    }
                )
                disc_resp = _read_response(req_id)
                if "error" in disc_resp:
                    raise ProbeError(f"MCP server/discover failed: {disc_resp['error']}")
                page_tools, next_cursor = _extract_tools_from_result(disc_resp.get("result"))
                remaining_slots = PROBE_MAX_TOOLS - len(tools)
                if remaining_slots > 0:
                    tools.extend(page_tools[:remaining_slots])
                if (
                    len(tools) >= PROBE_MAX_TOOLS
                    or next_cursor is None
                    or next_cursor in seen_cursors
                ):
                    break
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            return tools

        # 2b. Standard handshake: send notifications/initialized, then paginate tools/list.
        _send_jsonrpc(
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            }
        )
        cursor = None
        for _page in range(PROBE_MAX_PAGES):
            req_id += 1
            params = {"cursor": cursor} if cursor is not None else {}
            _send_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/list",
                    "params": params,
                }
            )
            list_resp = _read_response(req_id)
            if "error" in list_resp:
                raise ProbeError(f"MCP tools/list failed: {list_resp['error']}")
            page_tools, next_cursor = _extract_tools_from_result(list_resp.get("result"))
            remaining_slots = PROBE_MAX_TOOLS - len(tools)
            if remaining_slots > 0:
                tools.extend(page_tools[:remaining_slots])
            if len(tools) >= PROBE_MAX_TOOLS or next_cursor is None or next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        return tools
    finally:
        _terminate_process_tree(proc)
        stdout_thread.join(timeout=0.5)
        stderr_thread.join(timeout=0.5)


# ---------------------------------------------------------------------------
# 3. Secret Sanitization & Lockfile Builder / Verifier
# ---------------------------------------------------------------------------


def _normalize_path(path_text: str) -> str:
    return path_text.replace("\\", "/")


def _enum_str(value: Any) -> str:
    if isinstance(value, StrEnum):
        return value.value
    return str(value)


def _is_secret_env_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key))


def _sanitize_url(url: str | None) -> str | None:
    """Strip userinfo credentials, secret query parameters, and literal secrets from a URL."""
    if url is None:
        return None
    text = url.strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return _apply_literal_secret_patterns(text)
    if not parts.scheme:
        return _apply_literal_secret_patterns(text)

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"<REDACTED>@{host_part}"

    query = parts.query
    if query:
        redacted_pairs: list[tuple[str, str]] = []
        changed = False
        for k, v in parse_qsl(query, keep_blank_values=True):
            if (_URL_SECRET_QUERY_RE.search(k) and v) or any(
                pat.search(v) for pat in _SECRET_VALUE_PATTERNS
            ):
                redacted_pairs.append((k, "<REDACTED>"))
                changed = True
            else:
                redacted_pairs.append((k, v))
        if changed:
            query = urlencode(redacted_pairs)

    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return _apply_literal_secret_patterns(rebuilt)


def _apply_literal_secret_patterns(text: str) -> str:
    cleaned = text
    for pattern in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub("<REDACTED>", cleaned)
    return cleaned


def _scrub_header_value(header_text: str) -> str:
    """Scrub sensitive header key/value payloads passed via -H / --header / --headers."""
    hdr_match = _SENSITIVE_HEADER_RE.match(header_text)
    if hdr_match:
        sep = ": " if hdr_match.group(2) == ":" else "="
        return f"{hdr_match.group(1)}{sep}<REDACTED>"

    cleaned = _SENSITIVE_JSON_HEADER_RE.sub(r"\1<REDACTED>\3", header_text)

    def _mask_multi(m: re.Match[str]) -> str:
        full = m.group(0)
        key_start = full.find(m.group(1))
        prefix = full[:key_start]
        sep = ": " if m.group(2) == ":" else "="
        return f"{prefix}{m.group(1)}{sep}<REDACTED>"

    cleaned = _SENSITIVE_MULTI_HEADER_RE.sub(_mask_multi, cleaned)
    return _redact_inline_secrets(cleaned)


def _redact_inline_secrets(text: str) -> str:
    """Redact PEM keys, credentialed URLs, secret flags/headers, and literal tokens."""
    if not text:
        return text

    def _replace_url(match: re.Match[str]) -> str:
        sanitized = _sanitize_url(match.group(0))
        return sanitized if sanitized is not None else match.group(0)

    def _mask_inline_flag(match: re.Match[str]) -> str:
        flag, sep = match.group(1), match.group(2)
        val = match.group(0)[len(flag) + len(sep) :]
        if "=" not in sep and val.lower() in _KNOWN_UNRELATED_OPTION_FLAGS:
            return match.group(0)
        return f"{flag}{sep}<REDACTED>"

    cleaned = _PEM_PRIVATE_KEY_RE.sub("<REDACTED>", text)
    if "://" in cleaned:
        cleaned = _URL_RE.sub(_replace_url, cleaned)
    cleaned = _SENSITIVE_JSON_HEADER_RE.sub(r"\1<REDACTED>\3", cleaned)
    cleaned = _INLINE_HEADER_KV_RE.sub(r"\1<REDACTED>", cleaned)
    cleaned = _INLINE_SECRET_FLAG_RE.sub(_mask_inline_flag, cleaned)
    cleaned = _apply_literal_secret_patterns(cleaned)
    cleaned = _SENSITIVE_HEADER_VALUE_RE.sub(
        lambda m: m.group(0).split()[0] + " <REDACTED>", cleaned
    )
    return cleaned


def _sanitize_args(args: Sequence[str]) -> list[str]:
    """Defense-in-depth redaction ensuring zero secret values enter lockfiles."""
    sanitized: list[str] = []
    i = 0
    while i < len(args):
        arg = str(args[i])

        # -e / --env / --env= / -eKEY=VAL
        if arg in {"-e", "--env"} and i + 1 < len(args):
            next_arg = str(args[i + 1])
            env_match = _ENV_PAIR_RE.match(next_arg)
            if env_match and (
                _is_secret_env_key(env_match.group(1))
                or _redact_inline_secrets(env_match.group(2)) != env_match.group(2)
            ):
                sanitized.append(arg)
                sanitized.append(f"{env_match.group(1)}=<REDACTED>")
            else:
                sanitized.append(arg)
                sanitized.append(_redact_inline_secrets(next_arg))
            i += 2
            continue

        if arg.startswith("--env="):
            rest = arg[len("--env=") :]
            env_match = _ENV_PAIR_RE.match(rest)
            if env_match and _is_secret_env_key(env_match.group(1)):
                sanitized.append(f"--env={env_match.group(1)}=<REDACTED>")
            else:
                sanitized.append(f"--env={_redact_inline_secrets(rest)}")
            i += 1
            continue

        if arg.startswith("-e") and len(arg) > 2:
            rest = arg[2:]
            env_match = _ENV_PAIR_RE.match(rest)
            if env_match and _is_secret_env_key(env_match.group(1)):
                sanitized.append(f"-e{env_match.group(1)}=<REDACTED>")
                i += 1
                continue

        # -H / --header / --headers
        if arg in {"-H", "--header", "--headers"} and i + 1 < len(args):
            sanitized.append(arg)
            sanitized.append(_scrub_header_value(str(args[i + 1])))
            i += 2
            continue

        if arg.startswith(("--header=", "--headers=")):
            prefix, val = arg.split("=", 1)
            sanitized.append(f"{prefix}={_scrub_header_value(val)}")
            i += 1
            continue

        if arg.startswith("-H") and len(arg) > 2 and ":" in arg[2:]:
            sanitized.append(f"-H{_scrub_header_value(arg[2:])}")
            i += 1
            continue

        kv_match = _SECRET_FLAG_KV_RE.match(arg)
        if kv_match:
            sanitized.append(f"{kv_match.group(1)}=<REDACTED>")
            i += 1
            continue

        if (
            _SECRET_FLAG_NAME_RE.match(arg)
            and i + 1 < len(args)
            and (
                str(args[i + 1]).startswith("-----BEGIN")
                or str(args[i + 1]).lower() not in _KNOWN_UNRELATED_OPTION_FLAGS
            )
        ):
            sanitized.append(arg)
            sanitized.append("<REDACTED>")
            i += 2
            continue

        env_match = _ENV_PAIR_RE.match(arg)
        if env_match and _is_secret_env_key(env_match.group(1)) and env_match.group(2):
            sanitized.append(f"{env_match.group(1)}=<REDACTED>")
            i += 1
            continue

        sanitized.append(_redact_inline_secrets(arg))
        i += 1
    return sanitized


def _sanitize_env_keys(raw_keys: Iterable[str]) -> list[str]:
    """Normalize env variable names only (stripping any ``=value`` defensively)."""
    keys: set[str] = set()
    for raw in raw_keys:
        name = str(raw).split("=", 1)[0].strip()
        if name:
            keys.add(name)
    return sorted(keys)


def _detect_wrapped_by_mcpgov(
    command: str | None,
    args: Sequence[str],
    explicit: bool | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> bool:
    """Determine whether a server command is strictly wrapped by ``mcpgov wrap``."""
    if explicit is not None:
        return bool(explicit)
    if metadata is not None:
        meta_flag = metadata.get("wrapped_by_mcpgov")
        if isinstance(meta_flag, bool):
            return meta_flag
        if isinstance(meta_flag, str) and meta_flag.strip().lower() in {"true", "1", "yes"}:
            return True
    if not command:
        return False
    return parse_mcpgov_wrap_invocation(command, [str(a) for a in args]) is not None


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_server_input(raw: ServerLike | Mapping[str, Any]) -> dict[str, Any]:
    """Extract normalized fields from a duck-typed ``McpServerSpec`` or dict."""
    name = unicodedata.normalize("NFC", str(_get_field(raw, "name", "") or "")).strip()
    if not name:
        raise LockfileError("Server specification is missing a non-empty 'name'")

    transport_raw = _get_field(raw, "transport", "unknown")
    transport = _enum_str(transport_raw).lower() if transport_raw is not None else "unknown"

    command_raw = _get_field(raw, "command", None)
    command = str(command_raw) if command_raw is not None and str(command_raw).strip() else None

    raw_args_seq = _get_field(raw, "args", ()) or ()
    raw_args = [str(a) for a in raw_args_seq]
    sanitized_args = _sanitize_args(raw_args)

    url_raw = _get_field(raw, "url", None)
    url = _sanitize_url(str(url_raw) if url_raw is not None else None)

    pinned = bool(_get_field(raw, "pinned", False))
    version_ref_raw = _get_field(raw, "version_ref", None)
    version_ref = str(version_ref_raw) if version_ref_raw is not None else None

    env_keys = _sanitize_env_keys(_get_field(raw, "env_keys", ()) or ())
    metadata_raw = _get_field(raw, "metadata", None)
    metadata = metadata_raw if isinstance(metadata_raw, Mapping) else None

    explicit_wrapped = _get_field(raw, "wrapped_by_mcpgov", None)
    wrapped = _detect_wrapped_by_mcpgov(
        command=command,
        args=raw_args,
        explicit=bool(explicit_wrapped) if explicit_wrapped is not None else None,
        metadata=metadata,
    )

    locs: set[str] = set()
    raw_locs = _get_field(raw, "source_locations", None)
    if isinstance(raw_locs, Iterable) and not isinstance(raw_locs, (str, bytes)):
        for loc in raw_locs:
            loc_str = str(loc).strip()
            if loc_str:
                locs.add(_normalize_path(loc_str))
    loc_single = _get_field(raw, "loc", None)
    if loc_single is not None and str(loc_single).strip():
        locs.add(_normalize_path(str(loc_single).strip()))

    return {
        "name": name,
        "transport": transport,
        "command": command,
        "raw_args": raw_args,
        "args": sanitized_args,
        "url": url,
        "pinned": pinned,
        "version_ref": version_ref,
        "env_keys": env_keys,
        "wrapped_by_mcpgov": wrapped,
        "source_locations": sorted(locs),
    }


def _build_source_spec_entries(item: Mapping[str, Any]) -> list[dict[str, Any]]:
    locs = list(item.get("source_locations") or ())
    effective_locs = locs if locs else [""]
    entries: list[dict[str, Any]] = []
    for loc in effective_locs:
        entries.append(
            {
                "location": str(loc),
                "command": item["command"],
                "args": list(item["args"]),
                "url": item["url"],
                "transport": item["transport"],
                "pinned": bool(item["pinned"]),
                "version_ref": item["version_ref"],
                "wrapped_by_mcpgov": bool(item["wrapped_by_mcpgov"]),
            }
        )
    return entries


def _source_spec_sort_key(spec: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        str(spec.get("location") or ""),
        str(spec.get("transport") or ""),
        str(spec.get("command") or ""),
        tuple(str(a) for a in (spec.get("args") or ())),
        str(spec.get("url") or ""),
        bool(spec.get("pinned")),
        str(spec.get("version_ref") or ""),
        bool(spec.get("wrapped_by_mcpgov")),
    )


def _compute_source_specs_sha256(source_specs: Sequence[Mapping[str, Any]]) -> str:
    """Compute a deterministic SHA-256 over all source specs (ignoring ``:line`` shifts)."""
    canonical_specs: list[dict[str, Any]] = []
    for spec in source_specs:
        loc_path, _ = _split_loc_line(str(spec.get("location") or ""))
        canonical_specs.append(
            {
                "location": loc_path,
                "command": spec.get("command"),
                "args": [str(a) for a in (spec.get("args") or ())],
                "url": spec.get("url"),
                "transport": str(spec.get("transport") or "unknown"),
                "pinned": bool(spec.get("pinned")),
                "version_ref": spec.get("version_ref"),
                "wrapped_by_mcpgov": bool(spec.get("wrapped_by_mcpgov")),
            }
        )
    canonical_specs.sort(key=_source_spec_sort_key)
    return sha256_text(canonical_json(canonical_specs))


def _compute_server_spec_sha256(entry: Mapping[str, Any]) -> str:
    payload: dict[str, Any] = {
        "name": entry["name"],
        "transport": entry["transport"],
        "command": entry["command"],
        "args": entry["args"],
        "url": entry["url"],
        "pinned": entry["pinned"],
        "version_ref": entry["version_ref"],
        "env_keys": entry["env_keys"],
        "wrapped_by_mcpgov": entry["wrapped_by_mcpgov"],
    }
    source_specs = entry.get("source_specs")
    if isinstance(source_specs, list) and len(source_specs) > 1:
        payload["specs_sha256"] = _compute_source_specs_sha256(source_specs)
    return sha256_text(canonical_json(payload))


def _canonicalize_rule_entry(rule: Any) -> str:
    """Format a rule object, dict, or string as ``decision|surface|match_kind|pattern``."""
    if isinstance(rule, str):
        return _redact_inline_secrets(rule.strip())
    decision = _enum_str(_get_field(rule, "decision", "")).strip().lower()
    surface = _enum_str(_get_field(rule, "surface", "")).strip().lower()
    match_kind = _enum_str(_get_field(rule, "match_kind", "")).strip().lower()
    pattern = _redact_inline_secrets(str(_get_field(rule, "pattern", "")).strip())
    return f"{decision}|{surface}|{match_kind}|{pattern}"


def _extract_sandbox_enabled(raw: ClientProfileLike | Mapping[str, Any]) -> bool | None:
    """Resolve ``sandbox_enabled`` from either a flat field or nested ``sandbox.enabled``."""
    direct = _get_field(raw, "sandbox_enabled", None)
    if direct is not None:
        return bool(direct)
    sandbox_obj = _get_field(raw, "sandbox", None)
    if sandbox_obj is not None:
        nested = _get_field(sandbox_obj, "enabled", None)
        if nested is not None:
            return bool(nested)
    return None


def _normalize_client_profile(raw: ClientProfileLike | Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a duck-typed ``ClientPermissionProfile`` or dict into lockfile format."""
    client = _enum_str(_get_field(raw, "client", "") or "").strip()
    scope = _enum_str(_get_field(raw, "scope", "") or "").strip()
    source_raw = _get_field(raw, "source_path", None)
    if source_raw is None:
        source_raw = _get_field(raw, "loc", "")
    source_path = _normalize_path(str(source_raw or "").strip())

    default_mode_raw = _get_field(raw, "default_mode", None)
    default_mode = (
        _enum_str(default_mode_raw).strip()
        if default_mode_raw is not None and str(default_mode_raw).strip()
        else None
    )

    yolo_mode = bool(_get_field(raw, "yolo_mode", False))
    classifier_auto_mode = bool(_get_field(raw, "classifier_auto_mode", False))
    bypass_mode_disabled = bool(_get_field(raw, "bypass_mode_disabled", False))
    sandbox_enabled = _extract_sandbox_enabled(raw)

    raw_rules = _get_field(raw, "rules", ()) or ()
    canonical_rules = sorted({canon for r in raw_rules if (canon := _canonicalize_rule_entry(r))})

    profile_body: dict[str, Any] = {
        "client": client,
        "scope": scope,
        "source_path": source_path,
        "default_mode": default_mode,
        "yolo_mode": yolo_mode,
        "classifier_auto_mode": classifier_auto_mode,
        "bypass_mode_disabled": bypass_mode_disabled,
        "sandbox_enabled": sandbox_enabled,
        "rules": canonical_rules,
    }
    profile_sha256 = sha256_text(canonical_json(profile_body))
    return {
        **profile_body,
        "profile_sha256": profile_sha256,
    }


def _normalize_tools_dict(tools_seq: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Compute sorted ``tool_name -> tool_digest_entry`` map while flagging duplicate NFC names."""
    entries: dict[str, dict[str, Any]] = {}
    for tool in tools_seq:
        digest = compute_tool_digests(tool)
        tname = digest["name"]
        if not tname:
            continue
        if tname not in entries:
            entries[tname] = digest
        else:
            existing = entries[tname]
            dup_hashes = existing.get("duplicate_tool_sha256s")
            if not isinstance(dup_hashes, list):
                dup_hashes = [str(existing.get("tool_sha256") or "")]
                existing["duplicate_tool_sha256s"] = dup_hashes
            dup_hashes.append(str(digest["tool_sha256"]))
            existing["duplicate_count"] = len(dup_hashes)
    return {name: entries[name] for name in sorted(entries)}


def _normalize_carried_tools(raw_tools: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Normalize previously locked tool digest entries while preserving their hashes."""
    carried: dict[str, dict[str, Any]] = {}
    for name in sorted(raw_tools):
        item = raw_tools[name]
        if not isinstance(item, Mapping):
            continue
        tool_name = unicodedata.normalize("NFC", str(item.get("name") or name))
        raw_ann = item.get("annotations")
        entry: dict[str, Any] = {
            "name": tool_name,
            "description_sha256": str(item.get("description_sha256") or ""),
            "schema_sha256": str(item.get("schema_sha256") or ""),
            "tool_sha256": str(item.get("tool_sha256") or ""),
            "annotations": _to_json_value(raw_ann) if raw_ann is not None else {},
            "description_snapshot": _redact_inline_secrets(
                str(
                    item.get("description_snapshot")
                    or item.get("description_preview")
                    or item.get("description")
                    or ""
                )
            ),
        }
        raw_dup_hashes = item.get("duplicate_tool_sha256s")
        if isinstance(raw_dup_hashes, list) and len(raw_dup_hashes) > 1:
            entry["duplicate_tool_sha256s"] = [str(h) for h in raw_dup_hashes]
            entry["duplicate_count"] = len(raw_dup_hashes)
        carried[tool_name] = entry
    return {k: carried[k] for k in sorted(carried)}


def _compute_lockfile_sha256(
    schema_version: str,
    servers: Mapping[str, Any],
    client_profiles: Sequence[Mapping[str, Any]],
) -> str:
    payload = {
        "schema_version": schema_version,
        "servers": servers,
        "client_profiles": list(client_profiles),
    }
    return sha256_text(canonical_json(payload))


def build_lockfile(
    servers: Sequence[ServerLike | Mapping[str, Any]],
    client_profiles: Sequence[ClientProfileLike | Mapping[str, Any]] = (),
    *,
    existing_lock: Mapping[str, Any] | None = None,
    tools_snapshots: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    probe: bool = False,
    allow_env: Sequence[str] = (),
    probe_cwd: Path | None = None,
    probe_timeout_sec: float = 10.0,
    probe_fn: Callable[..., list[dict[str, Any]]] | None = None,
    probe_commands: Mapping[str, Sequence[str]] | None = None,
    tool_version: str = LOCKFILE_TOOL_VERSION,
) -> dict[str, Any]:
    """Build a deterministic, tamper-evident ``mcpgov.lock.json`` dictionary.

    Offline by default (``probe=False`` never executes child processes).
    Tool capture precedence per server:
    1. Explicit ``tools_snapshots[server_name]`` (offline JSON snapshot).
    2. Opt-in ``probe=True`` for ``stdio`` servers with a ``command``.
    3. Carry-forward from ``existing_lock`` when ``spec_sha256`` matches and
       locked tools were previously captured.
    """
    # Deduplicate/merge servers deterministically by name without losing secondary config specs.
    normalized_raw = [_normalize_server_input(s) for s in servers]
    normalized_raw.sort(key=lambda s: (s["name"], tuple(s["source_locations"])))

    merged_by_name: dict[str, dict[str, Any]] = {}
    for item in normalized_raw:
        name = item["name"]
        spec_entries = _build_source_spec_entries(item)
        if name not in merged_by_name:
            item["source_specs"] = sorted(spec_entries, key=_source_spec_sort_key)
            merged_by_name[name] = item
        else:
            existing = merged_by_name[name]
            existing["source_locations"] = sorted(
                set(existing["source_locations"]) | set(item["source_locations"])
            )
            existing["env_keys"] = sorted(set(existing["env_keys"]) | set(item["env_keys"]))
            existing["wrapped_by_mcpgov"] = (
                existing["wrapped_by_mcpgov"] and item["wrapped_by_mcpgov"]
            )
            existing["pinned"] = existing["pinned"] and item["pinned"]
            existing_specs: list[dict[str, Any]] = list(existing.get("source_specs") or ())
            existing_specs.extend(spec_entries)
            existing["source_specs"] = sorted(existing_specs, key=_source_spec_sort_key)

    existing_servers: Mapping[str, Any] = {}
    if isinstance(existing_lock, Mapping) and isinstance(existing_lock.get("servers"), Mapping):
        existing_servers = existing_lock["servers"]

    active_probe_fn = probe_fn if probe_fn is not None else probe_stdio_server
    locked_servers: dict[str, dict[str, Any]] = {}

    for name in sorted(merged_by_name):
        srv = merged_by_name[name]
        source_specs: list[dict[str, Any]] = srv["source_specs"]
        specs_sha256 = _compute_source_specs_sha256(source_specs)
        spec_sha256 = _compute_server_spec_sha256(srv)

        tools_captured = False
        tools_map: dict[str, dict[str, Any]] = {}
        tools_catalog_sha256: str | None = None

        if tools_snapshots is not None and name in tools_snapshots:
            tools_map = _normalize_tools_dict(tools_snapshots[name])
            tools_captured = True
            tools_catalog_sha256 = _compute_tools_catalog_sha256(tools_map)
        elif probe and srv["transport"] == "stdio" and srv["command"]:
            override_cmd = probe_commands.get(name) if probe_commands is not None else None
            if override_cmd:
                probe_cmd = [str(tok) for tok in override_cmd]
            else:
                probe_cmd = [srv["command"], *srv["raw_args"]]
            probed_tools = active_probe_fn(
                probe_cmd,
                allow_env=allow_env,
                cwd=probe_cwd,
                timeout_sec=probe_timeout_sec,
            )
            tools_map = _normalize_tools_dict(probed_tools)
            tools_captured = True
            tools_catalog_sha256 = _compute_tools_catalog_sha256(tools_map)
        elif name in existing_servers and isinstance(existing_servers[name], Mapping):
            prev = existing_servers[name]
            if (
                prev.get("spec_sha256") == spec_sha256
                and bool(prev.get("tools_captured"))
                and isinstance(prev.get("tools"), Mapping)
            ):
                tools_map = _normalize_carried_tools(prev["tools"])
                tools_captured = True
                tools_catalog_sha256 = _compute_tools_catalog_sha256(tools_map)

        duplicate_tool_names = sorted(
            tname for tname, entry in tools_map.items() if int(entry.get("duplicate_count", 1)) > 1
        )
        server_entry: dict[str, Any] = {
            "command": srv["command"],
            "args": srv["args"],
            "url": srv["url"],
            "transport": srv["transport"],
            "pinned": srv["pinned"],
            "version_ref": srv["version_ref"],
            "env_keys": srv["env_keys"],
            "wrapped_by_mcpgov": srv["wrapped_by_mcpgov"],
            "source_locations": srv["source_locations"],
            "source_specs": source_specs,
            "specs_sha256": specs_sha256,
            "spec_sha256": spec_sha256,
            "tools_captured": tools_captured,
            "tools_catalog_sha256": tools_catalog_sha256,
            "tools": tools_map,
        }
        if duplicate_tool_names:
            server_entry["duplicate_tool_names"] = duplicate_tool_names
        locked_servers[name] = server_entry

    normalized_profiles = [_normalize_client_profile(p) for p in client_profiles]
    normalized_profiles.sort(key=lambda p: (p["client"], p["scope"], p["source_path"]))

    lockfile_sha256 = _compute_lockfile_sha256(
        LOCKFILE_SCHEMA_VERSION,
        locked_servers,
        normalized_profiles,
    )

    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "tool_version": tool_version,
        "servers": locked_servers,
        "client_profiles": normalized_profiles,
        "lockfile_sha256": lockfile_sha256,
    }


def verify_lockfile_integrity(lock_data: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Verify ``lockfile_sha256`` against the recomputed canonical digest."""
    if not isinstance(lock_data, Mapping):
        return (False, "Lockfile root must be a JSON object")

    schema_version = lock_data.get("schema_version")
    servers = lock_data.get("servers")
    client_profiles = lock_data.get("client_profiles")
    actual_sha = lock_data.get("lockfile_sha256")

    if not isinstance(schema_version, str) or not schema_version.strip():
        return (False, "Lockfile missing valid 'schema_version'")
    if not isinstance(servers, Mapping):
        return (False, "Lockfile missing valid 'servers' mapping")
    if not isinstance(client_profiles, list):
        return (False, "Lockfile missing valid 'client_profiles' list")
    if not isinstance(actual_sha, str) or not _SHA256_HEX_RE.match(actual_sha):
        return (False, "Lockfile missing valid 64-hex 'lockfile_sha256'")

    try:
        expected_sha = _compute_lockfile_sha256(schema_version, servers, client_profiles)
    except (TypeError, ValueError, RecursionError) as exc:
        return (False, f"Lockfile content is not canonicalizable: {exc}")
    if not hmac.compare_digest(actual_sha, expected_sha):
        return (
            False,
            f"lockfile_sha256 mismatch (tampered or out-of-date): "
            f"expected {expected_sha}, got {actual_sha}",
        )
    return (True, None)


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and bool(is_junc()):
            return True
        if sys.platform == "win32":
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            if isinstance(attrs, int) and (attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
                return True
    except OSError:
        return False
    return False


def _reject_symlink_or_junction_path(raw_path: Path, root: Path | None = None) -> Path:
    """Reject symlinks/junctions along ``raw_path`` and enforce containment in ``root``."""
    expanded = Path(raw_path).expanduser()
    if root is not None:
        root_exp = Path(root).expanduser()
        root_abs = root_exp if root_exp.is_absolute() else (Path.cwd() / root_exp)
        resolved_root = root_abs.resolve()
        base = expanded if expanded.is_absolute() else (resolved_root / expanded)
        try:
            rel = base.relative_to(resolved_root)
        except ValueError:
            try:
                rel = base.relative_to(root_abs)
            except ValueError as exc:
                raise OSError(f"Refusing path outside root {resolved_root}: {raw_path}") from exc
            walk_start = root_abs
        else:
            walk_start = resolved_root

        cur = walk_start
        for part in rel.parts:
            if part == "..":
                raise OSError(f"Refusing parent traversal in path: {raw_path}")
            cur = cur / part
            if _is_symlink_or_junction(cur):
                raise OSError(f"Refusing symlink or junction in lockfile path: {cur}")
        if _is_symlink_or_junction(base):
            raise OSError(f"Refusing symlink or junction in lockfile path: {base}")
        resolved_base = base.resolve()
        if not resolved_base.is_relative_to(resolved_root):
            raise OSError(
                f"Refusing path escaping root {resolved_root}: {raw_path} -> {resolved_base}"
            )
        return base

    base = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
    os_root_symlinks: frozenset[str] = (
        frozenset({"/var", "/tmp", "/etc"}) if sys.platform == "darwin" else frozenset()
    )
    cur_anc: Path | None = None
    for part in base.parts:
        cur_anc = Path(part) if cur_anc is None else (cur_anc / part)
        if str(cur_anc) in os_root_symlinks:
            continue
        if _is_symlink_or_junction(cur_anc):
            raise OSError(f"Refusing symlink or junction in lockfile path: {cur_anc}")
    if _is_symlink_or_junction(expanded):
        raise OSError(f"Refusing symlink or junction in lockfile path: {expanded}")
    return base


def _json_object_no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON number: {token}")


def load_lockfile(path: Path, *, root: Path | None = None) -> dict[str, Any]:
    """Read and parse a JSON lockfile from disk, rejecting symlinks/junctions."""
    try:
        _reject_symlink_or_junction_path(path, root=root)
        raw = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_json_object_no_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (OSError, ValueError, RecursionError) as exc:
        raise LockfileError(f"Failed to load lockfile '{path}': {exc}") from exc
    if not isinstance(raw, dict):
        raise LockfileError(f"Lockfile '{path}' must contain a top-level JSON object")
    return raw


def write_lockfile(
    lock_data: Mapping[str, Any],
    path: Path,
    *,
    root: Path | None = None,
) -> None:
    """Atomically write a lockfile as deterministic UTF-8 JSON, rejecting symlinks/junctions."""
    _reject_symlink_or_junction_path(path, root=root)
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = (
        json.dumps(
            nfc_canonicalize(_to_json_value(lock_data)),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    )
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
        _reject_symlink_or_junction_path(path, root=root)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def load_tools_snapshot(path: Path, *, root: Path | None = None) -> list[dict[str, Any]]:
    """Load offline tool definitions from a JSON file (list, ``{tools:[]}``, or JSON-RPC)."""
    try:
        _reject_symlink_or_junction_path(path, root=root)
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LockfileError(f"Failed to load tools snapshot '{path}': {exc}") from exc
    if isinstance(raw, list):
        return [dict(item) for item in raw if isinstance(item, Mapping)]
    if isinstance(raw, Mapping):
        if isinstance(raw.get("tools"), list):
            return [dict(item) for item in raw["tools"] if isinstance(item, Mapping)]
        result = raw.get("result")
        if isinstance(result, Mapping) and isinstance(result.get("tools"), list):
            return [dict(item) for item in result["tools"] if isinstance(item, Mapping)]
    raise LockfileError(
        f"Tools snapshot '{path}' must be a JSON array or object containing a 'tools' array"
    )


# ---------------------------------------------------------------------------
# 4. Semantic Diff Engine
# ---------------------------------------------------------------------------


def _first_location(server: Mapping[str, Any]) -> str | None:
    locs = server.get("source_locations")
    if isinstance(locs, list) and locs:
        return str(locs[0])
    return None


def _build_unified_diff(
    old_text: str,
    new_text: str,
    *,
    from_label: str,
    to_label: str,
) -> str | None:
    """Generate a human-readable unified diff between two tool descriptions."""
    if old_text == new_text:
        return None
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=from_label,
            tofile=to_label,
            lineterm="",
        )
    )
    return "\n".join(diff_lines) if diff_lines else None


def _tool_description_text(tool_entry: Mapping[str, Any]) -> str:
    return str(
        tool_entry.get("description_snapshot")
        or tool_entry.get("description_preview")
        or tool_entry.get("description")
        or ""
    )


def _diff_server_tools(
    server_name: str,
    locked_srv: Mapping[str, Any],
    current_srv: Mapping[str, Any],
    artifact_path: str | None,
) -> list[DiffItem]:
    items: list[DiffItem] = []
    locked_captured = bool(locked_srv.get("tools_captured"))
    current_captured = bool(current_srv.get("tools_captured"))

    locked_tools: Mapping[str, Any] = (
        locked_srv["tools"] if isinstance(locked_srv.get("tools"), Mapping) else {}
    )
    current_tools: Mapping[str, Any] = (
        current_srv["tools"] if isinstance(current_srv.get("tools"), Mapping) else {}
    )

    if locked_captured and not current_captured:
        items.append(
            DiffItem(
                category=DiffCategory.PRIVILEGE_ESCALATION,
                severity=DiffSeverity.HIGH,
                code="MCPGOV-LOCK-012",
                subject=f"server:{server_name}",
                field="tools_captured",
                message=(
                    f"Server '{server_name}' lost tool-catalog pinning coverage "
                    "(tools_captured: true -> false)"
                ),
                locked_value=True,
                current_value=False,
                artifact_path=artifact_path,
            )
        )
        return items

    if not locked_captured and current_captured and not current_tools:
        items.append(
            DiffItem(
                category=DiffCategory.METADATA_CHANGE,
                severity=DiffSeverity.LOW,
                code="MCPGOV-LOCK-022",
                subject=f"server:{server_name}",
                field="tools_captured",
                message=(
                    f"Server '{server_name}' tool catalog newly captured with 0 tools "
                    "(tools_captured: false -> true)"
                ),
                locked_value=False,
                current_value=True,
                artifact_path=artifact_path,
            )
        )
        return items

    locked_names = set(locked_tools.keys())
    current_names = set(current_tools.keys())

    # Added unapproved tools -> RUG_PULL_SUSPECT (CRITICAL)
    for tool_name in sorted(current_names - locked_names):
        cur_tool = current_tools[tool_name]
        cur_sha = cur_tool.get("tool_sha256") if isinstance(cur_tool, Mapping) else None
        items.append(
            DiffItem(
                category=DiffCategory.RUG_PULL_SUSPECT,
                severity=DiffSeverity.CRITICAL,
                code="MCPGOV-LOCK-003",
                subject=f"server:{server_name}/tool:{tool_name}",
                field="tools",
                message=(
                    f"New unapproved tool '{tool_name}' added to existing server '{server_name}'"
                ),
                locked_value=None,
                current_value=cur_sha,
                artifact_path=artifact_path,
            )
        )

    # Removed tools -> PRIVILEGE_REDUCTION (INFO)
    for tool_name in sorted(locked_names - current_names):
        lock_tool = locked_tools[tool_name]
        lock_sha = lock_tool.get("tool_sha256") if isinstance(lock_tool, Mapping) else None
        items.append(
            DiffItem(
                category=DiffCategory.PRIVILEGE_REDUCTION,
                severity=DiffSeverity.INFO,
                code="MCPGOV-LOCK-031",
                subject=f"server:{server_name}/tool:{tool_name}",
                field="tools",
                message=f"Tool '{tool_name}' removed from server '{server_name}'",
                locked_value=lock_sha,
                current_value=None,
                artifact_path=artifact_path,
            )
        )

    # Shared tools -> inspect description_sha256, schema_sha256, annotations, tool_sha256
    for tool_name in sorted(locked_names & current_names):
        lock_tool = locked_tools[tool_name]
        cur_tool = current_tools[tool_name]
        if not isinstance(lock_tool, Mapping) or not isinstance(cur_tool, Mapping):
            continue

        subject = f"server:{server_name}/tool:{tool_name}"
        tool_mutated = False

        if lock_tool.get("description_sha256") != cur_tool.get("description_sha256"):
            tool_mutated = True
            old_desc = _tool_description_text(lock_tool)
            new_desc = _tool_description_text(cur_tool)
            udiff = _build_unified_diff(
                old_desc,
                new_desc,
                from_label=f"{server_name}/{tool_name} (locked)",
                to_label=f"{server_name}/{tool_name} (current)",
            )
            items.append(
                DiffItem(
                    category=DiffCategory.RUG_PULL_SUSPECT,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-001",
                    subject=subject,
                    field="description_sha256",
                    message=(
                        f"Tool '{tool_name}' on server '{server_name}' mutated its description "
                        "(potential MCP rug-pull / tool poisoning)"
                    ),
                    locked_value=lock_tool.get("description_sha256"),
                    current_value=cur_tool.get("description_sha256"),
                    unified_diff=udiff,
                    artifact_path=artifact_path,
                )
            )

        if lock_tool.get("schema_sha256") != cur_tool.get("schema_sha256"):
            tool_mutated = True
            items.append(
                DiffItem(
                    category=DiffCategory.RUG_PULL_SUSPECT,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-002",
                    subject=subject,
                    field="schema_sha256",
                    message=(
                        f"Tool '{tool_name}' on server '{server_name}' mutated its "
                        "inputSchema/outputSchema digest"
                    ),
                    locked_value=lock_tool.get("schema_sha256"),
                    current_value=cur_tool.get("schema_sha256"),
                    artifact_path=artifact_path,
                )
            )

        if lock_tool.get("annotations") != cur_tool.get("annotations"):
            tool_mutated = True
            items.append(
                DiffItem(
                    category=DiffCategory.RUG_PULL_SUSPECT,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-004",
                    subject=subject,
                    field="annotations",
                    message=(
                        f"Tool '{tool_name}' on server '{server_name}' mutated its MCP annotations"
                    ),
                    locked_value=lock_tool.get("annotations"),
                    current_value=cur_tool.get("annotations"),
                    artifact_path=artifact_path,
                )
            )

        if not tool_mutated and lock_tool.get("tool_sha256") != cur_tool.get("tool_sha256"):
            items.append(
                DiffItem(
                    category=DiffCategory.RUG_PULL_SUSPECT,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-005",
                    subject=subject,
                    field="tool_sha256",
                    message=(
                        f"Tool '{tool_name}' on server '{server_name}' "
                        "changed composite tool_sha256"
                    ),
                    locked_value=lock_tool.get("tool_sha256"),
                    current_value=cur_tool.get("tool_sha256"),
                    artifact_path=artifact_path,
                )
            )

    # Duplicate NFC tool names in current catalog -> ALWAYS RUG_PULL_SUSPECT (CRITICAL)
    dup_names_set: set[str] = set()
    raw_cur_dups = current_srv.get("duplicate_tool_names")
    if isinstance(raw_cur_dups, list):
        for dup_n in raw_cur_dups:
            if isinstance(dup_n, str) and dup_n:
                dup_names_set.add(dup_n)
    for tname, cur_tool in current_tools.items():
        if not isinstance(cur_tool, Mapping):
            continue
        dup_hashes = cur_tool.get("duplicate_tool_sha256s")
        dup_count = cur_tool.get("duplicate_count")
        if (isinstance(dup_hashes, list) and len(dup_hashes) > 1) or (
            isinstance(dup_count, int) and dup_count > 1
        ):
            dup_names_set.add(str(tname))

    for dup_name in sorted(dup_names_set):
        cur_entry = current_tools.get(dup_name)
        dup_hashes = (
            cur_entry.get("duplicate_tool_sha256s") if isinstance(cur_entry, Mapping) else None
        )
        lock_entry = locked_tools.get(dup_name)
        lock_sha = lock_entry.get("tool_sha256") if isinstance(lock_entry, Mapping) else None
        items.append(
            DiffItem(
                category=DiffCategory.RUG_PULL_SUSPECT,
                severity=DiffSeverity.CRITICAL,
                code="MCPGOV-LOCK-006",
                subject=f"server:{server_name}/tool:{dup_name}",
                field="duplicate_tool_names",
                message=(
                    f"Duplicate NFC tool name '{dup_name}' detected on server '{server_name}' "
                    "(tool shadowing / MCP rug-pull vector)"
                ),
                locked_value=lock_sha,
                current_value=dup_hashes if isinstance(dup_hashes, list) else dup_name,
                artifact_path=artifact_path,
            )
        )

    return items


def _extract_server_source_specs(srv: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_specs = srv.get("source_specs")
    if isinstance(raw_specs, list) and raw_specs:
        out: list[dict[str, Any]] = []
        for s in raw_specs:
            if isinstance(s, Mapping):
                out.append(
                    {
                        "location": str(s.get("location") or ""),
                        "command": s.get("command"),
                        "args": [str(a) for a in (s.get("args") or ())],
                        "url": s.get("url"),
                        "transport": str(s.get("transport") or "unknown"),
                        "pinned": bool(s.get("pinned")),
                        "version_ref": s.get("version_ref"),
                        "wrapped_by_mcpgov": bool(s.get("wrapped_by_mcpgov")),
                    }
                )
        if out:
            return out
    locs = srv.get("source_locations")
    loc_list = [str(x) for x in locs] if isinstance(locs, list) and locs else [""]
    return [
        {
            "location": loc,
            "command": srv.get("command"),
            "args": [str(a) for a in (srv.get("args") or ())],
            "url": srv.get("url"),
            "transport": str(srv.get("transport") or "unknown"),
            "pinned": bool(srv.get("pinned")),
            "version_ref": srv.get("version_ref"),
            "wrapped_by_mcpgov": bool(srv.get("wrapped_by_mcpgov")),
        }
        for loc in loc_list
    ]


def _spec_exec_tuple(spec: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        str(spec.get("transport") or "unknown"),
        spec.get("command"),
        tuple(str(a) for a in (spec.get("args") or ())),
        spec.get("url"),
        bool(spec.get("pinned")),
        spec.get("version_ref"),
        bool(spec.get("wrapped_by_mcpgov")),
    )


def _diff_server_source_specs(
    server_name: str,
    lock_srv: Mapping[str, Any],
    cur_srv: Mapping[str, Any],
    default_loc: str | None,
) -> tuple[list[DiffItem], bool]:
    """Diff multi-config per-source server specs so secondary config hijacks cannot hide."""
    lock_specs = _extract_server_source_specs(lock_srv)
    cur_specs = _extract_server_source_specs(cur_srv)
    if len(lock_specs) <= 1 and len(cur_specs) <= 1:
        return [], False

    items: list[DiffItem] = []
    subject = f"server:{server_name}"

    lock_by_file: dict[str, list[dict[str, Any]]] = {}
    for s in lock_specs:
        fpath, _ = _split_loc_line(str(s.get("location") or ""))
        lock_by_file.setdefault(fpath, []).append(s)

    cur_by_file: dict[str, list[dict[str, Any]]] = {}
    for s in cur_specs:
        fpath, _ = _split_loc_line(str(s.get("location") or ""))
        cur_by_file.setdefault(fpath, []).append(s)

    # Compare configs present in both locked and current
    for fpath in sorted(set(lock_by_file) & set(cur_by_file)):
        l_group = sorted(lock_by_file[fpath], key=_spec_exec_tuple)
        c_group = sorted(cur_by_file[fpath], key=_spec_exec_tuple)
        if [_spec_exec_tuple(s) for s in l_group] == [_spec_exec_tuple(s) for s in c_group]:
            continue
        art = str(c_group[0].get("location") or fpath or default_loc or "") or None
        if len(l_group) == 1 and len(c_group) == 1:
            ls, cs = l_group[0], c_group[0]
            if (
                ls["command"] != cs["command"]
                or ls["args"] != cs["args"]
                or ls["url"] != cs["url"]
                or ls["transport"] != cs["transport"]
            ):
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-011",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' spec at '{fpath or '<unknown>'}' changed "
                            "command/args/url/transport (multi-config collision hijack vector)"
                        ),
                        locked_value=ls,
                        current_value=cs,
                        artifact_path=art,
                    )
                )
            elif ls["wrapped_by_mcpgov"] and not cs["wrapped_by_mcpgov"]:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-016",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' spec at '{fpath or '<unknown>'}' "
                            "removed mcpgov runtime wrapper"
                        ),
                        locked_value=True,
                        current_value=False,
                        artifact_path=art,
                    )
                )
            elif ls["pinned"] and not cs["pinned"]:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-014",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' spec at '{fpath or '<unknown>'}' "
                            "weakened version pinning"
                        ),
                        locked_value=True,
                        current_value=False,
                        artifact_path=art,
                    )
                )
            elif ls["version_ref"] != cs["version_ref"] and not (not ls["pinned"] and cs["pinned"]):
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-015",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' spec at '{fpath or '<unknown>'}' "
                            "drifted version_ref"
                        ),
                        locked_value=ls["version_ref"],
                        current_value=cs["version_ref"],
                        artifact_path=art,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-033",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' spec at '{fpath or '<unknown>'}' tightened"
                        ),
                        locked_value=ls,
                        current_value=cs,
                        artifact_path=art,
                    )
                )
        else:
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-011",
                    subject=subject,
                    field="source_specs",
                    message=(
                        f"Server '{server_name}' multiple specs at '{fpath or '<unknown>'}' drifted"
                    ),
                    locked_value=l_group,
                    current_value=c_group,
                    artifact_path=art,
                )
            )

    # New secondary configs introducing differing or weaker execution specs
    locked_execs = {_spec_exec_tuple(s) for s in lock_specs}
    all_locked_pinned = all(bool(s["pinned"]) for s in lock_specs)
    for fpath in sorted(set(cur_by_file) - set(lock_by_file)):
        for cs in cur_by_file[fpath]:
            exec_t = _spec_exec_tuple(cs)
            if (
                exec_t not in locked_execs
                or not cs["wrapped_by_mcpgov"]
                or (all_locked_pinned and not cs["pinned"])
            ):
                art = str(cs.get("location") or fpath or default_loc or "") or None
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-011",
                        subject=subject,
                        field="source_specs",
                        message=(
                            f"Server '{server_name}' gained secondary config spec at "
                            f"'{fpath or '<unknown>'}' with differing or weakened settings"
                        ),
                        locked_value=None,
                        current_value=cs,
                        artifact_path=art,
                    )
                )

    removed_files = sorted(set(lock_by_file) - set(cur_by_file))
    for fpath in removed_files:
        items.append(
            DiffItem(
                category=DiffCategory.PRIVILEGE_REDUCTION,
                severity=DiffSeverity.INFO,
                code="MCPGOV-LOCK-033",
                subject=subject,
                field="source_specs",
                message=f"Server '{server_name}' no longer configured at '{fpath or '<unknown>'}'",
                locked_value=lock_by_file[fpath],
                current_value=None,
                artifact_path=fpath or default_loc,
            )
        )

    # Adding or removing a config explains spec_sha256 drift; any weaker copy was flagged above.
    return items, bool(items) or set(lock_by_file) != set(cur_by_file)


def _diff_servers(
    locked_servers: Mapping[str, Any],
    current_servers: Mapping[str, Any],
) -> list[DiffItem]:
    items: list[DiffItem] = []
    locked_names = set(locked_servers.keys())
    current_names = set(current_servers.keys())

    # Added servers -> PRIVILEGE_ESCALATION (HIGH)
    for name in sorted(current_names - locked_names):
        cur = current_servers[name]
        cur_map = cur if isinstance(cur, Mapping) else {}
        items.append(
            DiffItem(
                category=DiffCategory.PRIVILEGE_ESCALATION,
                severity=DiffSeverity.HIGH,
                code="MCPGOV-LOCK-010",
                subject=f"server:{name}",
                field="server",
                message=f"New unapproved MCP server '{name}' added",
                locked_value=None,
                current_value=cur_map.get("spec_sha256"),
                artifact_path=_first_location(cur_map),
            )
        )

    # Removed servers -> PRIVILEGE_REDUCTION (INFO)
    for name in sorted(locked_names - current_names):
        lock = locked_servers[name]
        lock_map = lock if isinstance(lock, Mapping) else {}
        items.append(
            DiffItem(
                category=DiffCategory.PRIVILEGE_REDUCTION,
                severity=DiffSeverity.INFO,
                code="MCPGOV-LOCK-030",
                subject=f"server:{name}",
                field="server",
                message=f"MCP server '{name}' removed",
                locked_value=lock_map.get("spec_sha256"),
                current_value=None,
                artifact_path=_first_location(lock_map),
            )
        )

    # Existing servers
    for name in sorted(locked_names & current_names):
        lock_srv = locked_servers[name]
        cur_srv = current_servers[name]
        if not isinstance(lock_srv, Mapping) or not isinstance(cur_srv, Mapping):
            continue

        subject = f"server:{name}"
        loc = _first_location(cur_srv) or _first_location(lock_srv)
        spec_field_changed = False

        # Command/args/url swaps (MCPoison CVE-2025-54136)
        if lock_srv.get("command") != cur_srv.get("command"):
            spec_field_changed = True
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-011",
                    subject=subject,
                    field="command",
                    message=(
                        f"Server '{name}' command changed "
                        f"({lock_srv.get('command')!r} -> {cur_srv.get('command')!r}; "
                        "MCPoison CVE-2025-54136 vector)"
                    ),
                    locked_value=lock_srv.get("command"),
                    current_value=cur_srv.get("command"),
                    artifact_path=loc,
                )
            )

        if lock_srv.get("args") != cur_srv.get("args"):
            spec_field_changed = True
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-011",
                    subject=subject,
                    field="args",
                    message=(
                        f"Server '{name}' arguments changed "
                        "(MCPoison CVE-2025-54136 command/args drift)"
                    ),
                    locked_value=lock_srv.get("args"),
                    current_value=cur_srv.get("args"),
                    artifact_path=loc,
                )
            )

        if lock_srv.get("url") != cur_srv.get("url"):
            spec_field_changed = True
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-011",
                    subject=subject,
                    field="url",
                    message=(
                        f"Server '{name}' endpoint URL changed "
                        f"({lock_srv.get('url')!r} -> {cur_srv.get('url')!r})"
                    ),
                    locked_value=lock_srv.get("url"),
                    current_value=cur_srv.get("url"),
                    artifact_path=loc,
                )
            )

        if lock_srv.get("transport") != cur_srv.get("transport"):
            spec_field_changed = True
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.HIGH,
                    code="MCPGOV-LOCK-013",
                    subject=subject,
                    field="transport",
                    message=(
                        f"Server '{name}' transport changed "
                        f"({lock_srv.get('transport')!r} -> {cur_srv.get('transport')!r})"
                    ),
                    locked_value=lock_srv.get("transport"),
                    current_value=cur_srv.get("transport"),
                    artifact_path=loc,
                )
            )

        lock_pinned = bool(lock_srv.get("pinned"))
        cur_pinned = bool(cur_srv.get("pinned"))
        if lock_pinned != cur_pinned:
            spec_field_changed = True
            if lock_pinned and not cur_pinned:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-014",
                        subject=subject,
                        field="pinned",
                        message=f"Server '{name}' version pinning weakened (pinned: true -> false)",
                        locked_value=True,
                        current_value=False,
                        artifact_path=loc,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-032",
                        subject=subject,
                        field="pinned",
                        message=f"Server '{name}' is now version-pinned (pinned: false -> true)",
                        locked_value=False,
                        current_value=True,
                        artifact_path=loc,
                    )
                )

        if lock_srv.get("version_ref") != cur_srv.get("version_ref"):
            spec_field_changed = True
            if not lock_pinned and cur_pinned:
                items.append(
                    DiffItem(
                        category=DiffCategory.METADATA_CHANGE,
                        severity=DiffSeverity.LOW,
                        code="MCPGOV-LOCK-041",
                        subject=subject,
                        field="version_ref",
                        message=(
                            f"Server '{name}' version_ref set while pinning "
                            f"({lock_srv.get('version_ref')!r} -> {cur_srv.get('version_ref')!r})"
                        ),
                        locked_value=lock_srv.get("version_ref"),
                        current_value=cur_srv.get("version_ref"),
                        artifact_path=loc,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-015",
                        subject=subject,
                        field="version_ref",
                        message=(
                            f"Server '{name}' version_ref drifted "
                            f"({lock_srv.get('version_ref')!r} -> {cur_srv.get('version_ref')!r})"
                        ),
                        locked_value=lock_srv.get("version_ref"),
                        current_value=cur_srv.get("version_ref"),
                        artifact_path=loc,
                    )
                )

        lock_wrapped = bool(lock_srv.get("wrapped_by_mcpgov"))
        cur_wrapped = bool(cur_srv.get("wrapped_by_mcpgov"))
        if lock_wrapped != cur_wrapped:
            spec_field_changed = True
            if lock_wrapped and not cur_wrapped:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-016",
                        subject=subject,
                        field="wrapped_by_mcpgov",
                        message=(
                            f"Server '{name}' runtime mcpgov wrapper removed "
                            "(wrapped_by_mcpgov: true -> false)"
                        ),
                        locked_value=True,
                        current_value=False,
                        artifact_path=loc,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-033",
                        subject=subject,
                        field="wrapped_by_mcpgov",
                        message=(
                            f"Server '{name}' now guarded by mcpgov wrapper "
                            "(wrapped_by_mcpgov: false -> true)"
                        ),
                        locked_value=False,
                        current_value=True,
                        artifact_path=loc,
                    )
                )

        # Environment variable names
        lock_env = {str(k) for k in (lock_srv.get("env_keys") or ())}
        cur_env = {str(k) for k in (cur_srv.get("env_keys") or ())}
        for key in sorted(cur_env - lock_env):
            spec_field_changed = True
            sev = DiffSeverity.CRITICAL if _is_secret_env_key(key) else DiffSeverity.HIGH
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=sev,
                    code="MCPGOV-LOCK-017",
                    subject=subject,
                    field="env_keys",
                    message=(
                        f"Server '{name}' gained new "
                        f"{'secret-like ' if sev is DiffSeverity.CRITICAL else ''}"
                        f"environment key '{key}'"
                    ),
                    locked_value=None,
                    current_value=key,
                    artifact_path=loc,
                )
            )
        for key in sorted(lock_env - cur_env):
            spec_field_changed = True
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_REDUCTION,
                    severity=DiffSeverity.INFO,
                    code="MCPGOV-LOCK-034",
                    subject=subject,
                    field="env_keys",
                    message=f"Server '{name}' dropped environment key '{key}'",
                    locked_value=key,
                    current_value=None,
                    artifact_path=loc,
                )
            )

        # Multi-config per-source spec diffing (prevents secondary config hijacks)
        source_spec_items, source_spec_changed = _diff_server_source_specs(
            name, lock_srv, cur_srv, loc
        )
        if source_spec_changed:
            spec_field_changed = True
            items.extend(source_spec_items)

        # Catch-all for spec_sha256 drift if no specific field triggered
        if not spec_field_changed and lock_srv.get("spec_sha256") != cur_srv.get("spec_sha256"):
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.CRITICAL,
                    code="MCPGOV-LOCK-011",
                    subject=subject,
                    field="spec_sha256",
                    message=f"Server '{name}' spec_sha256 drifted without matching field delta",
                    locked_value=lock_srv.get("spec_sha256"),
                    current_value=cur_srv.get("spec_sha256"),
                    artifact_path=loc,
                )
            )

        # Tool catalog diffing
        items.extend(_diff_server_tools(name, lock_srv, cur_srv, loc))

        # Non-security metadata (source locations / line shifts)
        lock_locs = sorted(str(x) for x in (lock_srv.get("source_locations") or ()))
        cur_locs = sorted(str(x) for x in (cur_srv.get("source_locations") or ()))
        if lock_locs != cur_locs:
            items.append(
                DiffItem(
                    category=DiffCategory.METADATA_CHANGE,
                    severity=DiffSeverity.LOW,
                    code="MCPGOV-LOCK-040",
                    subject=subject,
                    field="source_locations",
                    message=f"Server '{name}' source_locations shifted",
                    locked_value=lock_locs,
                    current_value=cur_locs,
                    artifact_path=loc,
                )
            )

    return items


def _parse_canonical_rule(rule_str: str) -> tuple[str, str]:
    """Split ``decision|surface|match_kind|pattern`` into ``(decision, target_key)``."""
    parts = rule_str.split("|", 3)
    if len(parts) == 4:
        decision = parts[0].strip().lower()
        target_key = "|".join(parts[1:])
        return decision, target_key
    return ("unknown", rule_str)


def _diff_permission_rules(
    subject: str,
    locked_rules: Sequence[str],
    current_rules: Sequence[str],
    artifact_path: str | None,
) -> list[DiffItem]:
    """Classify additions, removals, and decision transitions of client permission rules."""
    items: list[DiffItem] = []

    locked_by_target: dict[str, set[str]] = {}
    for rule in locked_rules:
        decision, target = _parse_canonical_rule(str(rule))
        locked_by_target.setdefault(target, set()).add(decision)

    current_by_target: dict[str, set[str]] = {}
    for rule in current_rules:
        decision, target = _parse_canonical_rule(str(rule))
        current_by_target.setdefault(target, set()).add(decision)

    all_targets = sorted(set(locked_by_target) | set(current_by_target))
    for target in all_targets:
        lock_decs = locked_by_target.get(target, set())
        cur_decs = current_by_target.get(target, set())
        if lock_decs == cur_decs:
            continue

        removed = sorted(lock_decs - cur_decs)
        added = sorted(cur_decs - lock_decs)

        # Single-decision transition on the same target (e.g., ask -> allow, deny -> ask)
        if len(removed) == 1 and len(added) == 1:
            old_d = removed[0]
            new_d = added[0]
            old_rank = _RULE_DECISION_RANK.get(old_d)
            new_rank = _RULE_DECISION_RANK.get(new_d)
            if old_rank is not None and new_rank is not None:
                if new_rank > old_rank:
                    sev = (
                        DiffSeverity.CRITICAL
                        if old_d == "deny" and new_d == "allow"
                        else DiffSeverity.HIGH
                    )
                    items.append(
                        DiffItem(
                            category=DiffCategory.PRIVILEGE_ESCALATION,
                            severity=sev,
                            code="MCPGOV-LOCK-021",
                            subject=subject,
                            field="rules",
                            message=(
                                f"Permission rule weakened ({old_d} -> {new_d}) for '{target}'"
                            ),
                            locked_value=f"{old_d}|{target}",
                            current_value=f"{new_d}|{target}",
                            artifact_path=artifact_path,
                        )
                    )
                    continue
                if new_rank < old_rank:
                    items.append(
                        DiffItem(
                            category=DiffCategory.PRIVILEGE_REDUCTION,
                            severity=DiffSeverity.INFO,
                            code="MCPGOV-LOCK-036",
                            subject=subject,
                            field="rules",
                            message=(
                                f"Permission rule tightened ({old_d} -> {new_d}) for '{target}'"
                            ),
                            locked_value=f"{old_d}|{target}",
                            current_value=f"{new_d}|{target}",
                            artifact_path=artifact_path,
                        )
                    )
                    continue

        # Classify individual added decisions
        for dec in added:
            canonical = f"{dec}|{target}"
            if dec == "allow":
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-021",
                        subject=subject,
                        field="rules",
                        message=f"New 'allow' permission rule added: '{canonical}'",
                        locked_value=None,
                        current_value=canonical,
                        artifact_path=artifact_path,
                    )
                )
            elif dec in {"deny", "ask"}:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-036",
                        subject=subject,
                        field="rules",
                        message=f"New '{dec}' guardrail rule added: '{canonical}'",
                        locked_value=None,
                        current_value=canonical,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-021",
                        subject=subject,
                        field="rules",
                        message=f"Unrecognized permission rule added: '{canonical}'",
                        locked_value=None,
                        current_value=canonical,
                        artifact_path=artifact_path,
                    )
                )

        # Classify individual removed decisions
        for dec in removed:
            canonical = f"{dec}|{target}"
            if dec == "deny":
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-021",
                        subject=subject,
                        field="rules",
                        message=f"Existing 'deny' guardrail rule removed: '{canonical}'",
                        locked_value=canonical,
                        current_value=None,
                        artifact_path=artifact_path,
                    )
                )
            elif dec == "ask":
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-021",
                        subject=subject,
                        field="rules",
                        message=f"Existing 'ask' guardrail rule removed: '{canonical}'",
                        locked_value=canonical,
                        current_value=None,
                        artifact_path=artifact_path,
                    )
                )
            elif dec == "allow":
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-036",
                        subject=subject,
                        field="rules",
                        message=f"Existing 'allow' permission rule removed: '{canonical}'",
                        locked_value=canonical,
                        current_value=None,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-021",
                        subject=subject,
                        field="rules",
                        message=f"Unrecognized permission rule removed: '{canonical}'",
                        locked_value=canonical,
                        current_value=None,
                        artifact_path=artifact_path,
                    )
                )

    return items


def _profile_key(profile: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(profile.get("client") or ""),
        str(profile.get("scope") or ""),
        _normalize_path(str(profile.get("source_path") or "")),
    )


def _diff_client_profiles(
    locked_profiles: Sequence[Any],
    current_profiles: Sequence[Any],
) -> list[DiffItem]:
    items: list[DiffItem] = []

    locked_map: dict[tuple[str, str, str], Mapping[str, Any]] = {
        _profile_key(p): p for p in locked_profiles if isinstance(p, Mapping)
    }
    current_map: dict[tuple[str, str, str], Mapping[str, Any]] = {
        _profile_key(p): p for p in current_profiles if isinstance(p, Mapping)
    }

    locked_keys = set(locked_map.keys())
    current_keys = set(current_map.keys())

    # Added client profiles
    for key in sorted(current_keys - locked_keys):
        cur = current_map[key]
        client, scope, source_path = key
        subject = f"profile:{client}:{scope}:{source_path}"
        rules = [str(r) for r in (cur.get("rules") or ())]
        has_allow = any(_parse_canonical_rule(r)[0] == "allow" for r in rules)
        has_guardrail = (
            any(_parse_canonical_rule(r)[0] in {"deny", "ask"} for r in rules)
            or cur.get("sandbox_enabled") is True
            or bool(cur.get("bypass_mode_disabled"))
        )
        permissive = (
            bool(cur.get("yolo_mode"))
            or bool(cur.get("classifier_auto_mode"))
            or cur.get("sandbox_enabled") is False
            or has_allow
        )
        if permissive:
            sev = (
                DiffSeverity.CRITICAL
                if bool(cur.get("yolo_mode")) or cur.get("sandbox_enabled") is False
                else DiffSeverity.HIGH
            )
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=sev,
                    code="MCPGOV-LOCK-020",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"New permissive client profile added for {client} ({scope}) "
                        f"at '{source_path}'"
                    ),
                    locked_value=None,
                    current_value=cur.get("profile_sha256"),
                    artifact_path=source_path or None,
                )
            )
        elif has_guardrail:
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_REDUCTION,
                    severity=DiffSeverity.INFO,
                    code="MCPGOV-LOCK-035",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"New restrictive client guardrail profile added for {client} ({scope}) "
                        f"at '{source_path}'"
                    ),
                    locked_value=None,
                    current_value=cur.get("profile_sha256"),
                    artifact_path=source_path or None,
                )
            )
        else:
            items.append(
                DiffItem(
                    category=DiffCategory.METADATA_CHANGE,
                    severity=DiffSeverity.LOW,
                    code="MCPGOV-LOCK-042",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"Neutral client profile added for {client} ({scope}) at '{source_path}'"
                    ),
                    locked_value=None,
                    current_value=cur.get("profile_sha256"),
                    artifact_path=source_path or None,
                )
            )

    # Removed client profiles
    for key in sorted(locked_keys - current_keys):
        lock = locked_map[key]
        client, scope, source_path = key
        subject = f"profile:{client}:{scope}:{source_path}"
        rules = [str(r) for r in (lock.get("rules") or ())]
        had_guardrail = (
            any(_parse_canonical_rule(r)[0] in {"deny", "ask"} for r in rules)
            or lock.get("sandbox_enabled") is True
            or bool(lock.get("bypass_mode_disabled"))
        )
        had_permissive = (
            bool(lock.get("yolo_mode"))
            or bool(lock.get("classifier_auto_mode"))
            or any(_parse_canonical_rule(r)[0] == "allow" for r in rules)
        )
        if had_guardrail:
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_ESCALATION,
                    severity=DiffSeverity.HIGH,
                    code="MCPGOV-LOCK-020",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"Client guardrail profile removed for {client} ({scope}) "
                        f"at '{source_path}'"
                    ),
                    locked_value=lock.get("profile_sha256"),
                    current_value=None,
                    artifact_path=source_path or None,
                )
            )
        elif had_permissive:
            items.append(
                DiffItem(
                    category=DiffCategory.PRIVILEGE_REDUCTION,
                    severity=DiffSeverity.INFO,
                    code="MCPGOV-LOCK-035",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"Permissive client profile removed for {client} ({scope}) "
                        f"at '{source_path}'"
                    ),
                    locked_value=lock.get("profile_sha256"),
                    current_value=None,
                    artifact_path=source_path or None,
                )
            )
        else:
            items.append(
                DiffItem(
                    category=DiffCategory.METADATA_CHANGE,
                    severity=DiffSeverity.LOW,
                    code="MCPGOV-LOCK-042",
                    subject=subject,
                    field="client_profile",
                    message=(
                        f"Neutral client profile removed for {client} ({scope}) at '{source_path}'"
                    ),
                    locked_value=lock.get("profile_sha256"),
                    current_value=None,
                    artifact_path=source_path or None,
                )
            )

    # Existing client profiles
    for key in sorted(locked_keys & current_keys):
        lock = locked_map[key]
        cur = current_map[key]
        client, scope, source_path = key
        subject = f"profile:{client}:{scope}:{source_path}"
        artifact_path = source_path or None

        # yolo_mode: false -> true is CRITICAL escalation
        lock_yolo = bool(lock.get("yolo_mode"))
        cur_yolo = bool(cur.get("yolo_mode"))
        if lock_yolo != cur_yolo:
            if not lock_yolo and cur_yolo:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-018",
                        subject=subject,
                        field="yolo_mode",
                        message=f"Client '{client}' enabled yolo_mode (false -> true)",
                        locked_value=False,
                        current_value=True,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-035",
                        subject=subject,
                        field="yolo_mode",
                        message=f"Client '{client}' disabled yolo_mode (true -> false)",
                        locked_value=True,
                        current_value=False,
                        artifact_path=artifact_path,
                    )
                )

        # classifier_auto_mode: false -> true is HIGH escalation
        lock_auto = bool(lock.get("classifier_auto_mode"))
        cur_auto = bool(cur.get("classifier_auto_mode"))
        if lock_auto != cur_auto:
            if not lock_auto and cur_auto:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.HIGH,
                        code="MCPGOV-LOCK-018",
                        subject=subject,
                        field="classifier_auto_mode",
                        message=f"Client '{client}' enabled classifier_auto_mode (false -> true)",
                        locked_value=False,
                        current_value=True,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-035",
                        subject=subject,
                        field="classifier_auto_mode",
                        message=f"Client '{client}' disabled classifier_auto_mode (true -> false)",
                        locked_value=True,
                        current_value=False,
                        artifact_path=artifact_path,
                    )
                )

        # sandbox_enabled: true -> false (or -> None, or None -> false) is CRITICAL escalation
        lock_sbx = lock.get("sandbox_enabled")
        cur_sbx = cur.get("sandbox_enabled")
        if lock_sbx != cur_sbx:
            if (lock_sbx is True and cur_sbx is not True) or (
                lock_sbx is None and cur_sbx is False
            ):
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-019",
                        subject=subject,
                        field="sandbox_enabled",
                        message=(
                            f"Client '{client}' disabled or weakened sandbox_enabled "
                            f"({lock_sbx!r} -> {cur_sbx!r})"
                        ),
                        locked_value=lock_sbx,
                        current_value=cur_sbx,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-035",
                        subject=subject,
                        field="sandbox_enabled",
                        message=(
                            f"Client '{client}' strengthened sandbox_enabled "
                            f"({lock_sbx!r} -> {cur_sbx!r})"
                        ),
                        locked_value=lock_sbx,
                        current_value=cur_sbx,
                        artifact_path=artifact_path,
                    )
                )

        # bypass_mode_disabled: true -> false is CRITICAL escalation
        lock_bypass_dis = bool(lock.get("bypass_mode_disabled"))
        cur_bypass_dis = bool(cur.get("bypass_mode_disabled"))
        if lock_bypass_dis != cur_bypass_dis:
            if lock_bypass_dis and not cur_bypass_dis:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=DiffSeverity.CRITICAL,
                        code="MCPGOV-LOCK-019",
                        subject=subject,
                        field="bypass_mode_disabled",
                        message=(
                            f"Client '{client}' removed bypass_mode_disabled guardrail "
                            "(true -> false)"
                        ),
                        locked_value=True,
                        current_value=False,
                        artifact_path=artifact_path,
                    )
                )
            else:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-035",
                        subject=subject,
                        field="bypass_mode_disabled",
                        message=(
                            f"Client '{client}' enabled bypass_mode_disabled guardrail "
                            "(false -> true)"
                        ),
                        locked_value=False,
                        current_value=True,
                        artifact_path=artifact_path,
                    )
                )

        # default_mode transitions
        lock_mode = lock.get("default_mode")
        cur_mode = cur.get("default_mode")
        if lock_mode != cur_mode:
            old_rank = _MODE_PERMISSIVENESS_RANK.get(str(lock_mode or "default").lower())
            new_rank = _MODE_PERMISSIVENESS_RANK.get(str(cur_mode or "default").lower())
            if old_rank is not None and new_rank is not None and new_rank < old_rank:
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_REDUCTION,
                        severity=DiffSeverity.INFO,
                        code="MCPGOV-LOCK-035",
                        subject=subject,
                        field="default_mode",
                        message=(
                            f"Client '{client}' tightened default_mode "
                            f"({lock_mode!r} -> {cur_mode!r})"
                        ),
                        locked_value=lock_mode,
                        current_value=cur_mode,
                        artifact_path=artifact_path,
                    )
                )
            else:
                sev = (
                    DiffSeverity.CRITICAL
                    if new_rank is not None and new_rank >= 4
                    else DiffSeverity.HIGH
                )
                items.append(
                    DiffItem(
                        category=DiffCategory.PRIVILEGE_ESCALATION,
                        severity=sev,
                        code="MCPGOV-LOCK-020",
                        subject=subject,
                        field="default_mode",
                        message=(
                            f"Client '{client}' weakened or changed default_mode "
                            f"({lock_mode!r} -> {cur_mode!r})"
                        ),
                        locked_value=lock_mode,
                        current_value=cur_mode,
                        artifact_path=artifact_path,
                    )
                )

        # Permission rules diff
        lock_rules = [str(r) for r in (lock.get("rules") or ())]
        cur_rules = [str(r) for r in (cur.get("rules") or ())]
        items.extend(_diff_permission_rules(subject, lock_rules, cur_rules, artifact_path))

    return items


def diff_lockfiles(
    locked: Mapping[str, Any],
    current: Mapping[str, Any],
    allow_narrowing: bool = False,
) -> LockDiffReport:
    """Semantically diff a locked baseline against current state.

    Classifies every change into ``RUG_PULL_SUSPECT``, ``PRIVILEGE_ESCALATION``,
    ``PRIVILEGE_REDUCTION``, or ``METADATA_CHANGE``.

    Fail semantics:
    - Any ``RUG_PULL_SUSPECT``, ``PRIVILEGE_ESCALATION``, or integrity mismatch
      ALWAYS sets ``should_fail=True``.
    - When ``allow_narrowing=False``, any change at all sets ``should_fail=True``.
    - When ``allow_narrowing=True``, pure narrowing (``PRIVILEGE_REDUCTION`` /
      non-security ``METADATA_CHANGE``) passes with ``should_fail=False``.
    """
    integrity_errors: list[str] = []

    locked_sha = locked.get("lockfile_sha256")
    current_sha = current.get("lockfile_sha256")

    if locked_sha is not None:
        locked_ok, locked_err = verify_lockfile_integrity(locked)
        if not locked_ok and locked_err:
            integrity_errors.append(f"locked: {locked_err}")
    else:
        locked_ok = True

    if current_sha is not None:
        current_ok, current_err = verify_lockfile_integrity(current)
        if not current_ok and current_err:
            integrity_errors.append(f"current: {current_err}")
    else:
        current_ok = True

    raw_locked_servers = locked.get("servers")
    locked_servers: Mapping[str, Any] = (
        raw_locked_servers if isinstance(raw_locked_servers, Mapping) else {}
    )
    raw_current_servers = current.get("servers")
    current_servers: Mapping[str, Any] = (
        raw_current_servers if isinstance(raw_current_servers, Mapping) else {}
    )
    raw_locked_profiles = locked.get("client_profiles")
    locked_profiles: Sequence[Any] = (
        raw_locked_profiles if isinstance(raw_locked_profiles, list) else []
    )
    raw_current_profiles = current.get("client_profiles")
    current_profiles: Sequence[Any] = (
        raw_current_profiles if isinstance(raw_current_profiles, list) else []
    )

    items: list[DiffItem] = []
    items.extend(_diff_servers(locked_servers, current_servers))
    items.extend(_diff_client_profiles(locked_profiles, current_profiles))

    items.sort(
        key=lambda i: (
            _CATEGORY_RANK[i.category],
            _SEVERITY_RANK[i.severity],
            i.subject,
            i.field,
            i.code,
            i.message,
        )
    )

    has_blocking = bool(integrity_errors) or any(
        i.category in (DiffCategory.RUG_PULL_SUSPECT, DiffCategory.PRIVILEGE_ESCALATION)
        for i in items
    )
    if has_blocking:
        should_fail = True
    elif allow_narrowing:
        should_fail = False
    else:
        should_fail = bool(items)

    return LockDiffReport(
        items=tuple(items),
        allow_narrowing=allow_narrowing,
        locked_sha256=str(locked_sha) if isinstance(locked_sha, str) else None,
        current_sha256=str(current_sha) if isinstance(current_sha, str) else None,
        locked_integrity_ok=locked_ok,
        current_integrity_ok=current_ok,
        integrity_errors=tuple(integrity_errors),
        should_fail=should_fail,
    )


# ---------------------------------------------------------------------------
# 5. Diff Renderers (Text, JSON, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_diff_text(report: LockDiffReport) -> str:
    """Render a ``LockDiffReport`` as a concise, human-readable text report."""
    status = "FAIL" if report.should_fail else "PASS"
    counts = report.counts_by_category
    lines: list[str] = [
        f"mcpgov lock diff: {status} (allow_narrowing={str(report.allow_narrowing).lower()})",
        (
            f"Summary: total={len(report.items)} "
            f"rug_pull={counts[DiffCategory.RUG_PULL_SUSPECT.value]} "
            f"escalation={counts[DiffCategory.PRIVILEGE_ESCALATION.value]} "
            f"reduction={counts[DiffCategory.PRIVILEGE_REDUCTION.value]} "
            f"metadata={counts[DiffCategory.METADATA_CHANGE.value]}"
        ),
    ]

    for err in report.integrity_errors:
        lines.append(f"[INTEGRITY_ERROR] [CRITICAL] {err}")

    if not report.items and not report.integrity_errors:
        lines.append("No lockfile drift detected.")
        return "\n".join(lines) + "\n"

    for item in report.items:
        lines.append(
            f"[{item.category.value}] [{item.severity.value.upper()}] "
            f"[{item.code}] {item.subject} ({item.field}): {item.message}"
        )
        if item.unified_diff:
            for diff_line in item.unified_diff.splitlines():
                lines.append(f"  {diff_line}")

    return "\n".join(lines) + "\n"


def format_diff_json(report: LockDiffReport) -> str:
    """Render a ``LockDiffReport`` as deterministic pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _split_loc_line(path_or_loc: str) -> tuple[str, int | None]:
    """Split optional trailing ``:line`` from a normalized source location."""
    norm = _normalize_path(path_or_loc)
    if ":" in norm:
        prefix, suffix = norm.rsplit(":", 1)
        if suffix.isdigit() and int(suffix) >= 1 and prefix:
            return prefix, int(suffix)
    return norm, None


def to_diff_sarif(
    report: LockDiffReport,
    *,
    lockfile_path: str = "mcpgov.lock.json",
) -> dict[str, Any]:
    """Convert a ``LockDiffReport`` into an OASIS SARIF 2.1.0 dictionary."""
    sarif_items: list[DiffItem] = list(report.items)
    for err in report.integrity_errors:
        sarif_items.insert(
            0,
            DiffItem(
                category=DiffCategory.RUG_PULL_SUSPECT,
                severity=DiffSeverity.CRITICAL,
                code="MCPGOV-LOCK-000",
                subject="lockfile",
                field="lockfile_sha256",
                message=f"Lockfile cryptographic integrity failure: {err}",
                artifact_path=lockfile_path,
            ),
        )

    rules_by_id: dict[str, list[DiffItem]] = {}
    for item in sarif_items:
        rules_by_id.setdefault(item.code, []).append(item)

    sorted_rule_ids = sorted(rules_by_id)
    rule_index_map = {rid: idx for idx, rid in enumerate(sorted_rule_ids)}

    rules: list[dict[str, Any]] = []
    for rid in sorted_rule_ids:
        group = rules_by_id[rid]
        rep = min(group, key=lambda i: (_SEVERITY_RANK[i.severity], i.subject, i.field))
        tags = sorted(
            {
                "security",
                "mcp-governance",
                "lockfile-diff",
                f"category:{rep.category.value.lower()}",
            }
        )
        rules.append(
            {
                "id": rid,
                "name": f"{rep.category.value}:{rep.field}",
                "shortDescription": {"text": f"{rep.category.value} ({rep.field})"},
                "fullDescription": {"text": rep.message},
                "defaultConfiguration": {
                    "level": _SEVERITY_TO_SARIF_LEVEL[rep.severity],
                },
                "properties": {
                    "precision": "high",
                    "security-severity": _SEVERITY_TO_SECURITY_SCORE[rep.severity],
                    "tags": tags,
                },
            }
        )

    results: list[dict[str, Any]] = []
    for item in sarif_items:
        raw_loc = item.artifact_path or lockfile_path
        uri, line_num = _split_loc_line(raw_loc)
        physical_location: dict[str, Any] = {
            "artifactLocation": {"uri": uri},
        }
        if line_num is not None:
            physical_location["region"] = {"startLine": line_num}

        msg_text = item.message
        if item.unified_diff:
            msg_text = f"{msg_text}\n{item.unified_diff}"

        fingerprint = sha256_text(
            canonical_json(
                {
                    "code": item.code,
                    "subject": item.subject,
                    "field": item.field,
                    "category": item.category.value,
                }
            )
        )
        props: dict[str, Any] = {
            "category": item.category.value,
            "severity": item.severity.value,
            "subject": item.subject,
            "field": item.field,
        }
        if item.unified_diff is not None:
            props["unifiedDiff"] = item.unified_diff

        results.append(
            {
                "ruleId": item.code,
                "ruleIndex": rule_index_map[item.code],
                "level": _SEVERITY_TO_SARIF_LEVEL[item.severity],
                "message": {"text": msg_text},
                "locations": [{"physicalLocation": physical_location}],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": props,
            }
        )

    return {
        "$schema": _SARIF_SCHEMA_URI,
        "version": _SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "version": LOCKFILE_TOOL_VERSION,
                        "informationUri": _TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "allowNarrowing": report.allow_narrowing,
                            "shouldFail": report.should_fail,
                            "lockedSha256": report.locked_sha256,
                            "currentSha256": report.current_sha256,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def format_diff_sarif(
    report: LockDiffReport,
    *,
    lockfile_path: str = "mcpgov.lock.json",
) -> str:
    """Render a ``LockDiffReport`` as an OASIS SARIF 2.1.0 JSON string."""
    sarif_obj = to_diff_sarif(report, lockfile_path=lockfile_path)
    return json.dumps(sarif_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
