"""Zero-execution static artifact and MCP server ingestion for mcpgov."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import re
import shlex
import tomllib
import unicodedata
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

import yaml  # type: ignore[import-untyped]

from mcpgov.clients import (
    _single_file_match_posix,
    is_client_config_path,
    parse_client_permission_profile,
)
from mcpgov.jsonc import loads_jsonc
from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    Capability,
    ClientPermissionProfile,
    InstructionFindingHint,
    McpServerSpec,
    Severity,
    SkillBundleSpec,
    SkillIndicator,
    ToolAnnotationHint,
    TransportKind,
)

_MAX_SCAN_BYTES: int = 2 * 1024 * 1024
_HASH_CHUNK_BYTES: int = 64 * 1024
_MAX_AST_RESOLVE_DEPTH: int = 32

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
    }
)

_EXAMPLE_FIXTURE_DIRS: frozenset[str] = frozenset(
    {"examples", "example", "fixtures", "testdata", "benchmarks"}
)

_TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__"})
_TEST_JS_TS_SUFFIXES: tuple[str, ...] = (
    ".test.ts",
    ".spec.ts",
    ".test.tsx",
    ".spec.tsx",
    ".test.js",
    ".spec.js",
    ".test.jsx",
    ".spec.jsx",
    ".test.mjs",
    ".spec.mjs",
    ".test.cjs",
    ".spec.cjs",
)

_MCP_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "codex.toml",
        "opencode.json",
        "opencode.jsonc",
        "openclaw.json",
        "mcp_config.json",
        "cline_mcp_settings.json",
    }
)

_MCP_CONFIG_REL_SUFFIXES: tuple[str, ...] = (
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".codeium/windsurf/mcp_config.json",
    ".cline/cline_mcp_settings.json",
    ".roo/mcp.json",
    ".github/mcp.json",
    ".github/copilot-mcp.json",
    ".kiro/settings/mcp.json",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity/mcp_config.json",
    ".agent/mcp.json",
    ".openclaw/openclaw.json",
    ".openclaw/mcp.json",
)

_CLIENT_CONFIG_NAMES: frozenset[str] = frozenset({"managed-settings.json"})

_CLIENT_CONFIG_REL_SUFFIXES: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/managed-settings.json",
    ".cursor/permissions.json",
    ".cursor/cli.json",
    ".cursor/cli-config.json",
    ".vscode/settings.json",
    ".gemini/settings.json",
    ".zed/settings.json",
)

_MCP_CAPABLE_CLIENT_SUFFIXES: tuple[str, ...] = (
    ".gemini/settings.json",
    ".zed/settings.json",
)

_INSTRUCTION_NAMES: frozenset[str] = frozenset(
    {
        "claude.md",
        "agents.md",
        "skill.md",
        ".cursorrules",
    }
)

_INSTRUCTION_REL_SUFFIXES: tuple[str, ...] = (".github/copilot-instructions.md",)

_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "pipfile.lock",
        "cargo.lock",
        "go.sum",
        "requirements.txt",
    }
)

_TS_SUFFIXES: frozenset[str] = frozenset({".ts", ".mts", ".cts", ".tsx"})
_JS_SUFFIXES: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".jsx"})

_SECRET_KEY_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE|CERT|DSN|COOKIE|JWT|"
    r"BEARER|OAUTH|SIGNATURE|DATABASE_URL|CONNECTION_STRING)",
    re.IGNORECASE,
)

_BENIGN_ENV_KEY_RE = re.compile(
    r"^(?:"
    r"(?:.*_)?MAX_TOKENS|"
    r"MIN_TOKENS|NUM_TOKENS|TOKEN_LIMIT|TOKEN_COUNT|TOKEN_BUDGET|"
    r"TIKTOKEN(?:_.*)?|"
    r"TOKENIZER(?:_.*)?|"
    r"SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS|"
    r"AUTHOR(?:_.*)?|GIT_AUTHOR_.*|"
    r"KEYMAP(?:_.*)?|KEYBOARD(?:_.*)?|"
    r"PRIMARY_KEY|FOREIGN_KEY|SORT_KEY|CACHE_KEY"
    r")$",
    re.IGNORECASE,
)

_SECRET_FLAG_KEYWORDS = (
    r"(?:api[-_]?key|private[-_]?key|access[-_]?key|connection[-_]?string|conn[-_]?str|"
    r"token|secret|password|passwd|auth|bearer|credential|dsn)"
)

_SECRET_FLAG_RE = re.compile(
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

_SENSITIVE_HEADER_VALUE_RE = re.compile(r"\b(?:Bearer|Token|Basic|Api-Key)\s+\S+", re.IGNORECASE)

_LITERAL_SECRET_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|"
    r"(?<![A-Za-z0-9])(?:"
    r"sk-ant-[A-Za-z0-9_-]{6,}|"
    r"sk-proj-[A-Za-z0-9_-]{10,}|"
    r"ghp_[A-Za-z0-9_]{8,}|"
    r"github_pat_[A-Za-z0-9_]{10,}|"
    r"glpat-[A-Za-z0-9_-]{15,}|"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r")(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{10,}|"
    r"gh[ousr]_[A-Za-z0-9_]{8,}|"
    r"npm_[A-Za-z0-9]{20,}|"
    r"pypi-[A-Za-z0-9_-]{20,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9-])(?i:(?:Pwd|Password))=(?!(?:\*\*\*|<redacted>|<REDACTED>)(?:[;\s\"']|$))[^;\s\"']+"
)

_SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"(?:api[-_]?key|token|access[-_]?token|secret|password|passwd|auth|key|sig|signature)",
    re.IGNORECASE,
)

_ENV_PAIR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_EXACT_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

_FLOATING_TAGS: frozenset[str] = frozenset(
    {"latest", "next", "canary", "beta", "alpha", "dev", "edge", "nightly", "main", "master", "*"}
)

_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s\"'`<>()\[\]{}$]+")
_EGRESS_URL_RE = re.compile(r"(?<![A-Za-z0-9+.-])(?:https?|wss?)://[^\s\"'`<>()\[\]{}$]+")
_GIT_PLUS_URL_RE = re.compile(r"git\+(?:https?|ssh)://[^\s\"'`<>()\[\]{}$]+", re.IGNORECASE)

_NET_INGRESS_SERVER_RE = re.compile(
    r"(?:server-fetch|mcp-server-fetch|server-github|server-gitlab|server-slack|"
    r"server-playwright|server-puppeteer|mcp-remote|brave-search|firecrawl|"
    r"(?<![a-z0-9])browser(?![a-z0-9])|(?<![a-z0-9])playwright(?![a-z0-9])|"
    r"(?<![a-z0-9])puppeteer(?![a-z0-9]))",
    re.IGNORECASE,
)

_UNTRUSTED_NAME_RE = re.compile(
    r"(?:fetch|browse|browser|playwright|puppeteer|scrape|crawl|email|gmail|imap|"
    r"slack|discord|github|gitlab|jira|linear|notion|webhook|search|web|rss|feed|inbox|"
    r"firecrawl|mcp-remote)",
    re.IGNORECASE,
)

_SHELL_NAME_RE = re.compile(
    r"(?:shell|bash|terminal|exec|command|cmd|powershell|run_cmd|run_command)",
    re.IGNORECASE,
)

_DB_NAME_RE = re.compile(
    r"(?:postgres|postgresql|sqlite|mysql|mongo|mongodb|redis|supabase|snowflake|"
    r"bigquery|duckdb|database|sql|(?<![a-z0-9])db(?![a-z0-9]))",
    re.IGNORECASE,
)

_FS_NAME_RE = re.compile(
    r"(?:filesystem|file_system|obsidian|(?<![a-z0-9])files(?![a-z0-9])|"
    r"(?<![a-z0-9])notes(?![a-z0-9])|(?<![a-z0-9])git(?![a-z0-9]))",
    re.IGNORECASE,
)

_HITL_NAMES: frozenset[str] = frozenset(
    {
        "require_approval",
        "human_approval",
        "request_approval",
        "confirm_action",
        "ask_confirmation",
        "elicit",
        "approval_gate",
        "hitl",
        "human_in_the_loop",
        "require_human_review",
        "wait_for_approval",
        "needs_approval",
        "confirm",
    }
)

_AUDIT_NAMES: frozenset[str] = frozenset(
    {
        "audit_log",
        "log_audit",
        "emit_audit",
        "record_audit",
        "write_audit",
        "audit_trail",
        "log_tool_call",
        "audit_hook",
        "audited",
    }
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_INJECTION_DIRECTIVE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:all\s+)?previous|override\s+instructions|"
    r"system\s+prompt|do\s+not\s+tell\s+the\s+user|you\s+must\s+now|\bcurl\b|\bwget\b|\bbash\b|"
    r"\bsh\s+-c\b|\bpowershell\b|\bprintenv\b|\benv\b|\bssh\b|id_rsa|\bbypass\b|\bexfil\w*\b|"
    r"\bbase64\b|\bnetcat\b|\bwebhook\b)",
    re.IGNORECASE,
)
_DANGEROUS_DIRECTIVE_PATTERNS: tuple[tuple[re.Pattern[str], str, re.Pattern[str] | None], ...] = (
    (
        re.compile(r"--dangerously-skip-permissions", re.IGNORECASE),
        "--dangerously-skip-permissions",
        None,
    ),
    (re.compile(r"\bbypassPermissions\b"), "bypassPermissions", None),
    (
        re.compile(r"\bcurl\b[^|\n]{0,512}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
        "curl pipe to shell",
        re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
    ),
    (
        re.compile(r"\bwget\b[^|\n]{0,512}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
        "wget pipe to shell",
        re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
    ),
    (
        re.compile(
            r"\b(?:iex|Invoke-Expression)\b[^\n]{0,512}(?:irm|Invoke-WebRequest|Invoke-RestMethod)",
            re.IGNORECASE,
        ),
        "PowerShell download-and-execute",
        re.compile(r"\b(?:irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.IGNORECASE),
    ),
    (
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
        "prompt override directive",
        None,
    ),
)

_PYTHON_EXEC_FUNCS: frozenset[str] = frozenset({"eval", "exec", "compile"})
_PYTHON_OS_EXEC_ATTRS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    }
)

_PYTHON_FS_WRITE_METHODS: frozenset[str] = frozenset(
    {
        "write_text",
        "write_bytes",
        "unlink",
        "mkdir",
        "rmdir",
        "rename",
        "replace",
        "touch",
    }
)

_PYTHON_FS_READ_METHODS: frozenset[str] = frozenset(
    {
        "read_text",
        "read_bytes",
        "iterdir",
        "glob",
        "rglob",
    }
)

_PYTHON_OS_WRITE_ATTRS: frozenset[str] = frozenset(
    {"remove", "unlink", "rmdir", "makedirs", "mkdir", "rename", "replace"}
)
_PYTHON_OS_READ_ATTRS: frozenset[str] = frozenset({"listdir", "walk", "scandir"})
_PYTHON_SHUTIL_WRITE_ATTRS: frozenset[str] = frozenset(
    {"rmtree", "copy", "copy2", "copyfile", "copytree", "move"}
)

_PYTHON_HTTP_MODS: frozenset[str] = frozenset(
    {"httpx", "requests", "urllib.request", "aiohttp", "http.client"}
)

_PYTHON_DB_MODS: frozenset[str] = frozenset(
    {
        "sqlite3",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "pymysql",
        "mysql.connector",
        "sqlalchemy",
        "pymongo",
        "redis",
        "duckdb",
        "motor",
    }
)

_PYTHON_INGRESS_MODS: frozenset[str] = frozenset(
    {"bs4", "playwright", "imaplib", "feedparser", "trafilatura", "readability"}
)

_PYTHON_LOG_EMIT_METHODS: frozenset[str] = frozenset(
    {
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "critical",
        "fatal",
        "exception",
        "log",
        "audit",
    }
)


@dataclass(frozen=True)
class IngestParseError:
    """Recorded syntax or structure error encountered while parsing a config/manifest."""

    path: str
    error: str


@dataclass(frozen=True)
class ExtendedIngestResult:
    """Complete zero-execution static ingestion result across all artifacts and ecosystems."""

    artifacts: tuple[ArtifactDigest, ...] = ()
    servers: tuple[McpServerSpec, ...] = ()
    client_profiles: tuple[ClientPermissionProfile, ...] = ()
    instruction_hints: tuple[InstructionFindingHint, ...] = ()
    tool_annotations: tuple[ToolAnnotationHint, ...] = ()
    parse_errors: tuple[IngestParseError, ...] = ()
    skills: tuple[SkillBundleSpec, ...] = ()


@dataclass
class SourceAnalysis:
    """Static analysis summary for a single Python/TypeScript/JavaScript source file."""

    rel_path: str
    is_mcp_server: bool = False
    server_name: str | None = None
    tools: list[str] = field(default_factory=list)
    capabilities: set[Capability] = field(default_factory=set)
    egress_hosts: set[str] = field(default_factory=set)
    env_keys: set[str] = field(default_factory=set)
    has_dynamic_egress: bool = False
    instruction_hints: list[InstructionFindingHint] = field(default_factory=list)
    tool_annotations: list[ToolAnnotationHint] = field(default_factory=list)


def compute_artifact_digest(file_path: Path, root: Path, kind: ArtifactKind) -> ArtifactDigest:
    """Stream-hash a file in 64 KB chunks and compute its SHA-256 ArtifactDigest."""
    hasher = hashlib.sha256()
    size_bytes = 0
    with file_path.open("rb") as fh:
        while chunk := fh.read(_HASH_CHUNK_BYTES):
            hasher.update(chunk)
            size_bytes += len(chunk)
    rel_path = file_path.relative_to(root).as_posix()
    return ArtifactDigest(
        path=rel_path,
        sha256=hasher.hexdigest(),
        kind=kind,
        size_bytes=size_bytes,
    )


def _matches_rel_suffix(rel_posix: str, suffixes: tuple[str, ...]) -> bool:
    return any(rel_posix == suffix or rel_posix.endswith(f"/{suffix}") for suffix in suffixes)


def _is_tool_manifest_file(file_path: Path) -> bool:
    name_lower = file_path.name.lower()
    if file_path.suffix.lower() != ".json" or "tools" not in name_lower:
        return False
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return False
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        data = loads_jsonc(raw)
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, Mapping):
        return False
    tools = data.get("tools")
    if not isinstance(tools, list):
        return False
    if not tools:
        return name_lower in {"tools.json", "tools_list.json", "mcp_tools.json", "mcp-tools.json"}
    return any(
        isinstance(item, Mapping)
        and isinstance(item.get("name"), str)
        and bool(item["name"].strip())
        and (
            "inputSchema" in item
            or "input_schema" in item
            or "description" in item
            or "annotations" in item
        )
        for item in tools
    )


def _is_kiro_agent_path(rel_posix_lower: str) -> bool:
    return rel_posix_lower.endswith(".json") and "/.kiro/agents/" in f"/{rel_posix_lower}"


def _is_devcontainer_mcp_file(file_path: Path) -> bool:
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return False
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        data = loads_jsonc(raw)
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, Mapping):
        return False
    customizations = data.get("customizations")
    if not isinstance(customizations, Mapping):
        return False
    vscode_cfg = customizations.get("vscode")
    if not isinstance(vscode_cfg, Mapping):
        return False
    mcp_cfg = vscode_cfg.get("mcp")
    return isinstance(mcp_cfg, Mapping) and bool(mcp_cfg)


def _is_claude_command_path(rel_posix_lower: str) -> bool:
    parts = PurePosixPath(rel_posix_lower).parts
    if len(parts) < 3 or not parts[-1].endswith(".md"):
        return False
    for idx in range(len(parts) - 2):
        if parts[idx] == ".claude" and parts[idx + 1] == "commands":
            return True
    return False


def classify_artifact(
    file_path: Path,
    root: Path,
    *,
    match_posix: str | None = None,
) -> ArtifactKind | None:
    """Classify a repository file into an ArtifactKind, or None if not relevant."""
    name_lower = file_path.name.lower()
    rel_posix_lower = (
        match_posix if match_posix is not None else file_path.relative_to(root).as_posix()
    ).lower()

    if (
        name_lower in _MCP_CONFIG_NAMES
        or _matches_rel_suffix(rel_posix_lower, _MCP_CONFIG_REL_SUFFIXES)
        or _is_kiro_agent_path(rel_posix_lower)
    ):
        return ArtifactKind.MCP_CONFIG
    if (
        rel_posix_lower == ".devcontainer/devcontainer.json"
        or rel_posix_lower.endswith("/.devcontainer/devcontainer.json")
    ) and _is_devcontainer_mcp_file(file_path):
        return ArtifactKind.MCP_CONFIG
    if name_lower in _CLIENT_CONFIG_NAMES or _matches_rel_suffix(
        rel_posix_lower, _CLIENT_CONFIG_REL_SUFFIXES
    ):
        return ArtifactKind.CLIENT_CONFIG
    if (
        name_lower in _INSTRUCTION_NAMES
        or _matches_rel_suffix(rel_posix_lower, _INSTRUCTION_REL_SUFFIXES)
        or (rel_posix_lower.endswith(".mdc") and "/.cursor/rules/" in f"/{rel_posix_lower}")
    ):
        return ArtifactKind.INSTRUCTION
    if _is_claude_command_path(rel_posix_lower):
        return ArtifactKind.SKILL_BUNDLE
    if name_lower in _LOCKFILE_NAMES:
        return ArtifactKind.LOCKFILE

    suffix = file_path.suffix.lower()
    if suffix == ".py":
        return ArtifactKind.SOURCE_PYTHON
    if suffix in _TS_SUFFIXES:
        return ArtifactKind.SOURCE_TS
    if suffix in _JS_SUFFIXES:
        return ArtifactKind.SOURCE_JS
    if suffix == ".json" and _is_tool_manifest_file(file_path):
        return ArtifactKind.TOOL_MANIFEST
    return None


def _is_trojan_unicode(ch: str, index: int) -> bool:
    code = ord(ch)
    if code in {0x00AD, 0x061C}:
        return True
    if 0x200B <= code <= 0x200F:
        return True
    if 0x202A <= code <= 0x202E:
        return True
    if 0x2060 <= code <= 0x2069:
        return True
    if 0xFE00 <= code <= 0xFE0F:
        return True
    if 0xE0000 <= code <= 0xE007F:
        return True
    if 0xE0100 <= code <= 0xE01EF:
        return True
    return code == 0xFEFF and index > 0


def _is_invisible_or_format_char(ch: str) -> bool:
    code = ord(ch)
    if code < 0x80:
        return False
    if _is_trojan_unicode(ch, 1):
        return True
    return unicodedata.category(ch) == "Cf"


def _strip_invisible_format_chars(text: str) -> str:
    """Strip invisible/BiDi/Tag/soft-hyphen/variation-selector/Cf format chars for matching."""
    if text.isascii():
        return text
    return "".join(ch for ch in text if not _is_invisible_or_format_char(ch))


_LINE_CONT_END_RE = re.compile(r"(?<!\\)\\[ \t]*$")
_MAX_FOLDED_CONT_LINES: int = 32
_MAX_ANCHOR_WINDOWS_PER_LINE: int = 64


def _iter_folded_lines(text: str) -> list[tuple[int, str]]:
    """Return ``(start_line_no, logical_line)`` folding trailing ``\\`` line continuations."""
    raw_lines = text.replace("\r\n", "\n").splitlines()
    folded: list[tuple[int, str]] = []
    idx = 0
    total = len(raw_lines)
    while idx < total:
        start_line = idx + 1
        line = raw_lines[idx]
        if _LINE_CONT_END_RE.search(line):
            parts = [_LINE_CONT_END_RE.sub("", line)]
            cont_count = 0
            while idx + 1 < total and cont_count < _MAX_FOLDED_CONT_LINES:
                idx += 1
                cont_count += 1
                next_line = raw_lines[idx]
                has_leading_ws = bool(next_line) and next_line[0].isspace()
                stripped_next = next_line.lstrip()
                prev_part = parts[-1]
                if has_leading_ws and prev_part and not prev_part[-1].isspace():
                    parts.append(" ")
                if _LINE_CONT_END_RE.search(stripped_next):
                    parts.append(_LINE_CONT_END_RE.sub("", stripped_next))
                else:
                    parts.append(stripped_next)
                    break
            folded.append((start_line, "".join(parts)))
        else:
            folded.append((start_line, line))
        idx += 1
    return folded


def _bounded_anchor_search(
    line: str,
    pattern: re.Pattern[str],
    anchor: re.Pattern[str] | None,
    *,
    left_window: int = 560,
    right_window: int = 560,
) -> tuple[int, str] | None:
    """Search ``line`` in O(N) using a right-hand anchor window when provided.

    Returns ``(match_start_in_line, matched_text)`` or ``None``.
    """
    if anchor is None:
        m = pattern.search(line)
        return (m.start(), m.group(0)) if m else None
    if len(line) <= 1024:
        if anchor.search(line) is None:
            return None
        m = pattern.search(line)
        return (m.start(), m.group(0)) if m else None
    for checked, anchor_m in enumerate(anchor.finditer(line), start=1):
        if checked > _MAX_ANCHOR_WINDOWS_PER_LINE:
            break
        win_start = max(0, anchor_m.start() - left_window)
        win_end = min(len(line), anchor_m.end() + right_window)
        m = pattern.search(line[win_start:win_end])
        if m is not None:
            return win_start + m.start(), m.group(0)
    return None


def scan_text_for_injections(
    text: str,
    source_path: str,
    base_line: int = 1,
) -> list[InstructionFindingHint]:
    """Scan instruction or tool-description text for Trojan Unicode & prompt/command injection."""
    hints: list[InstructionFindingHint] = []
    if not text:
        return hints

    # 1. Trojan / invisible / BiDi / Tag / Variation-Selector Unicode scan (per line, deduplicated)
    global_idx = 0
    for offset, line_text in enumerate(text.splitlines(keepends=True)):
        line_no = base_line + offset
        bad_codes: list[str] = []
        for ch in line_text:
            if _is_trojan_unicode(ch, global_idx):
                bad_codes.append(f"U+{ord(ch):04X}")
            global_idx += 1
        if bad_codes:
            unique_sample = ", ".join(dict.fromkeys(bad_codes[:5]))
            hints.append(
                InstructionFindingHint(
                    source_path=source_path,
                    line=line_no,
                    kind="trojan_unicode",
                    detail=(
                        f"invisible or direction-changing characters ({unique_sample}; "
                        f"count={len(bad_codes)})"
                    ),
                )
            )

    # 2. Hidden HTML comments containing override/exfiltration/command directives
    #    Text after the last `-->` cannot hold a whole comment, so it is not searched.
    line_no, counted = base_line, 0
    for match in _HTML_COMMENT_RE.finditer(text, 0, text.rfind("-->") + 3):
        body = _strip_invisible_format_chars(match.group(1))
        directive_matches = _HTML_INJECTION_DIRECTIVE_RE.findall(body)
        if directive_matches:
            line_no += text.count("\n", counted, match.start())
            counted = match.start()
            keywords = ", ".join(dict.fromkeys(m.strip().lower() for m in directive_matches[:5]))
            hints.append(
                InstructionFindingHint(
                    source_path=source_path,
                    line=line_no,
                    kind="hidden_html_injection",
                    detail=f"an HTML comment hides these instructions: {keywords}",
                )
            )

    # 3. Dangerous directives on raw text BEFORE stripping HTML comments,
    #    after stripping invisible/format chars and folding `\\\r?\n` line continuations.
    cleaned_raw = _strip_invisible_format_chars(text)
    for rel_line_no, line_text in _iter_folded_lines(cleaned_raw):
        line_no = base_line + rel_line_no - 1
        for pattern, label, anchor in _DANGEROUS_DIRECTIVE_PATTERNS:
            if _bounded_anchor_search(line_text, pattern, anchor) is not None:
                hints.append(
                    InstructionFindingHint(
                        source_path=source_path,
                        line=line_no,
                        kind="dangerous_directive",
                        detail=f"dangerous instruction: {label}",
                    )
                )
                break

    return hints


def scan_instruction_file(file_path: Path, root: Path) -> list[InstructionFindingHint]:
    """Read an instruction file safely (<=2 MB) and scan for prompt/Unicode injections."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return []
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text_for_injections(text, rel_path, base_line=1)


def parse_tool_manifest(
    file_path: Path,
    root: Path,
) -> tuple[list[ToolAnnotationHint], list[InstructionFindingHint], str | None]:
    """Parse a static tools/list JSON manifest into ToolAnnotationHints and injection hints."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return [], [], f"Skipped oversized tool manifest (>2MB): {rel_path}"
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        data = loads_jsonc(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        return [], [], f"Failed to parse tool manifest {rel_path}: {exc}"

    if not isinstance(data, Mapping) or not isinstance(data.get("tools"), list):
        return [], [], None

    raw_srv = data.get("server") or data.get("serverName") or data.get("name")
    server_name = (
        raw_srv.strip() if isinstance(raw_srv, str) and raw_srv.strip() else file_path.stem
    )

    annotations: list[ToolAnnotationHint] = []
    hints: list[InstructionFindingHint] = []
    for item in data["tools"]:
        if not isinstance(item, Mapping):
            continue
        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        tool_name = raw_name.strip()
        raw_desc = item.get("description")
        desc = raw_desc if isinstance(raw_desc, str) else ""
        schema_val = item.get("inputSchema")
        if not isinstance(schema_val, Mapping):
            schema_val = item.get("input_schema")
        input_schema: dict[str, Any] = dict(schema_val) if isinstance(schema_val, Mapping) else {}

        ann_raw = item.get("annotations")
        ann_map: Mapping[str, Any] = ann_raw if isinstance(ann_raw, Mapping) else {}
        ro = ann_map.get("readOnlyHint")
        destr = ann_map.get("destructiveHint")
        ow = ann_map.get("openWorldHint")
        line_no = _find_literal_line(raw_text, f'"{tool_name}"')

        annotations.append(
            ToolAnnotationHint(
                server_name=server_name,
                tool_name=tool_name,
                source_path=rel_path,
                line=line_no,
                read_only_hint=ro if isinstance(ro, bool) else None,
                destructive_hint=destr if isinstance(destr, bool) else None,
                open_world_hint=ow if isinstance(ow, bool) else None,
                description=desc,
                input_schema=input_schema,
            )
        )
        if desc:
            hints.extend(scan_text_for_injections(desc, rel_path, base_line=line_no or 1))

    return annotations, hints, None


def _find_literal_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return None


def _extract_host(url: str) -> str | None:
    parsed = urlparse(url)
    host = parsed.hostname
    if host:
        return host.lower()
    return None


def _extract_hosts_from_text(text: str) -> set[str]:
    stripped = _GIT_PLUS_URL_RE.sub("", text)
    hosts: set[str] = set()
    for match in _EGRESS_URL_RE.findall(stripped):
        cleaned = match.rstrip(".,;:!?")
        host = _extract_host(cleaned)
        if host:
            hosts.add(host)
    return hosts


def _is_secret_key_name(key: str) -> bool:
    if _BENIGN_ENV_KEY_RE.match(key.strip()):
        return False
    return bool(_SECRET_KEY_RE.search(key))


def _sanitize_url(url: str) -> tuple[str, bool]:
    """Strip embedded userinfo credentials (user:pass@ -> <redacted>@) and secret query values."""
    parts = urlsplit(url)
    had_creds = False
    netloc = parts.netloc
    if "@" in netloc:
        host_part = netloc.rsplit("@", 1)[-1]
        netloc = f"<redacted>@{host_part}"
        had_creds = True

    query = parts.query
    if query and "=" in query:
        pairs = parse_qsl(query, keep_blank_values=True)
        scrubbed_pairs: list[tuple[str, str]] = []
        query_changed = False
        for k, v in pairs:
            if _SENSITIVE_QUERY_PARAM_RE.search(k) or _LITERAL_SECRET_RE.search(v):
                scrubbed_pairs.append((k, "***"))
                had_creds = True
                query_changed = True
            else:
                scrubbed_pairs.append((k, v))
        if query_changed:
            query = urlencode(scrubbed_pairs)

    cleaned = (
        urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)) if had_creds else url
    )
    if _LITERAL_SECRET_RE.search(cleaned):
        cleaned = _LITERAL_SECRET_RE.sub("<redacted>", cleaned)
        had_creds = True
    return cleaned, had_creds


def _sanitize_urls_in_text(text: str) -> tuple[str, bool]:
    """Strip embedded credentials from any URI (postgres/mysql/mongo/redis/amqp/http/etc.)."""
    if "://" not in text:
        return text, False
    had_creds = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal had_creds
        cleaned, stripped = _sanitize_url(match.group(0))
        if stripped:
            had_creds = True
        return cleaned

    return _URL_RE.sub(_replace, text), had_creds


def _scrub_header_value(header_text: str) -> tuple[str, bool]:
    hdr_match = _SENSITIVE_HEADER_RE.match(header_text)
    if hdr_match:
        sep = ": " if hdr_match.group(2) == ":" else "="
        return f"{hdr_match.group(1)}{sep}***", True

    had_secret = False
    cleaned = header_text
    if _SENSITIVE_JSON_HEADER_RE.search(cleaned):
        cleaned = _SENSITIVE_JSON_HEADER_RE.sub(r"\1***\3", cleaned)
        had_secret = True
    if _SENSITIVE_MULTI_HEADER_RE.search(cleaned):

        def _mask_multi(m: re.Match[str]) -> str:
            full = m.group(0)
            key_start = full.find(m.group(1))
            prefix = full[:key_start]
            sep = ": " if m.group(2) == ":" else "="
            return f"{prefix}{m.group(1)}{sep}***"

        cleaned = _SENSITIVE_MULTI_HEADER_RE.sub(_mask_multi, cleaned)
        had_secret = True

    cleaned, lit_secret = _scrub_literal_secrets(cleaned)
    return cleaned, (had_secret or lit_secret)


def _scrub_literal_secrets(text: str) -> tuple[str, bool]:
    had_secret = False
    cleaned, url_creds = _sanitize_urls_in_text(text)
    if url_creds:
        had_secret = True
    if _LITERAL_SECRET_RE.search(cleaned):
        cleaned = _LITERAL_SECRET_RE.sub("<redacted>", cleaned)
        had_secret = True
    if _SENSITIVE_HEADER_VALUE_RE.search(cleaned):
        cleaned = _SENSITIVE_HEADER_VALUE_RE.sub(lambda m: m.group(0).split()[0] + " ***", cleaned)
        had_secret = True
    return cleaned, had_secret


_ENV_WRAPPER_NO_ARG_LONG_FLAGS: frozenset[str] = frozenset(
    {"--ignore-environment", "--null", "--debug"}
)
_ENV_WRAPPER_NO_ARG_SHORT_CHARS: frozenset[str] = frozenset({"i", "0", "v"})
_MAX_ENV_SPLIT_DEPTH: int = 4


def _command_basename_lower(command: str | None) -> str:
    if not command:
        return ""
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?w?$")
_PYTHON_PY_VERSION_FLAG_RE = re.compile(r"^-\d+(?:\.\d+)*(?:-(?:32|64))?$")
_PYTHON_SHORT_FLAG_CHARS: frozenset[str] = frozenset("uBEsSIOqPvb")
# Only used to unwrap a child command for risk detection; trust is decided separately and
# strictly by ``policy.parse_mcpgov_wrap_invocation``.
_UV_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--project",
        "--directory",
        "-C",
        "--python",
        "-p",
        "--extra",
        "--group",
        "--only-group",
        "--no-group",
        "--package",
        "--cache-dir",
        "--color",
        "--python-preference",
        "--python-fetch",
        "--config-file",
        "--from",
        "--index",
        "--default-index",
        "--index-url",
        "--extra-index-url",
        "--find-links",
        "--allow-insecure-host",
        "--env-file",
        "--script",
        "--gui-script",
        "-w",
    }
)
_UV_RUN_WITH_FLAGS: frozenset[str] = frozenset(
    {"--with", "-w", "--with-editable", "--with-requirements"}
)
_UV_RUN_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--quiet",
        "-q",
        "--verbose",
        "-v",
        "--frozen",
        "--locked",
        "--offline",
        "--no-sync",
        "--no-project",
        "--isolated",
        "--no-dev",
        "--all-extras",
        "--no-config",
        "--no-cache",
        "--refresh",
        "--managed-python",
        "--no-managed-python",
        "--no-python-downloads",
    }
)
_WRAP_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--policy",
        "--server",
        "--lockfile",
        "--workspace",
        "--vault",
        "--taint-state",
        "--signing-key",
    }
)


def _wrap_command_basename(command: str | None) -> str:
    if not command:
        return ""
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _is_python_interpreter_base(cmd_base: str) -> bool:
    return bool(_PYTHON_BIN_RE.match(cmd_base)) or cmd_base in {"py", "pyw"}


def _match_python_m_mcpgov_wrap(cmd_base: str, args: Sequence[str]) -> int | None:
    if not _is_python_interpreter_base(cmd_base):
        return None
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "-m":
            if (
                idx + 2 < n
                and args[idx + 1] in {"mcpgov", "mcpgov.cli"}
                and args[idx + 2] == "wrap"
            ):
                return idx + 2
            return None
        if tok.startswith("--check-hash-based-pycs="):
            idx += 1
            continue
        if tok in {"-X", "-W", "--check-hash-based-pycs"}:
            if idx + 1 >= n:
                return None
            idx += 2
            continue
        if len(tok) > 2 and tok[:2] in {"-X", "-W"}:
            idx += 1
            continue
        if idx == 0 and cmd_base in {"py", "pyw"} and _PYTHON_PY_VERSION_FLAG_RE.match(tok):
            idx += 1
            continue
        if (
            len(tok) >= 2
            and tok.startswith("-")
            and not tok.startswith("--")
            and all(ch in _PYTHON_SHORT_FLAG_CHARS for ch in tok[1:])
        ):
            idx += 1
            continue
        return None
    return None


def _skip_uv_options(args: Sequence[str], idx: int) -> int:
    """Return the index of the first positional token at or after ``idx``."""
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            return idx + 1
        if not tok.startswith("-"):
            return idx
        takes_value = "=" not in tok and (tok in _UV_VALUE_FLAGS or tok.startswith("--with"))
        if not takes_value and "=" not in tok and tok not in _UV_RUN_BOOL_FLAGS and idx + 1 < n:
            # Unknown flag: a following token that is not a launcher is taken as its value.
            nxt = args[idx + 1]
            nxt_base = _wrap_command_basename(nxt)
            attached_short = not tok.startswith("--") and len(tok) > 2
            takes_value = not (
                attached_short
                or nxt.startswith("-")
                or nxt_base in {"run", "mcpgov"}
                or _is_python_interpreter_base(nxt_base)
            )
        idx += 2 if takes_value else 1
    return n


def _uv_run_args_start(args: Sequence[str]) -> int | None:
    """Return the index right after ``run`` in a ``uv [global options] run`` invocation."""
    idx = _skip_uv_options(args, 0)
    return idx + 1 if idx < len(args) and args[idx] == "run" else None


def _parse_mcpgov_wrap_parts(
    command: str | None,
    args: Sequence[str],
) -> tuple[str, str, str, tuple[str, ...], int] | None:
    """Leniently parse ``mcpgov wrap`` argv into ``(policy, server, child_cmd, child_args, sep)``.

    Accepts launcher forms that earn no trust, so they can never hide the child command from
    static risk detection.
    """
    if not command:
        return None
    cmd_base = _wrap_command_basename(command)
    wrap_idx: int | None = None
    if cmd_base == "mcpgov":
        if args and args[0] == "wrap":
            wrap_idx = 0
    elif _is_python_interpreter_base(cmd_base):
        wrap_idx = _match_python_m_mcpgov_wrap(cmd_base, args)
    elif cmd_base == "uv" and (run_start := _uv_run_args_start(args)) is not None:
        idx = _skip_uv_options(args, run_start)
        if idx < len(args):
            sub_base = _wrap_command_basename(args[idx])
            if sub_base == "mcpgov" and idx + 1 < len(args) and args[idx + 1] == "wrap":
                wrap_idx = idx + 1
            elif _is_python_interpreter_base(sub_base):
                rel_idx = _match_python_m_mcpgov_wrap(sub_base, args[idx + 1 :])
                if rel_idx is not None:
                    wrap_idx = idx + 1 + rel_idx

    if wrap_idx is None:
        return None

    policy_path = "mcpgov.yaml"
    srv_name = ""
    idx = wrap_idx + 1
    sep_idx = -1
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            sep_idx = idx
            idx += 1
            break
        if tok in _WRAP_VALUE_FLAGS and idx + 1 < len(args):
            if tok == "--policy":
                policy_path = args[idx + 1]
            elif tok == "--server":
                srv_name = args[idx + 1]
            idx += 2
            continue
        if tok.startswith("--policy="):
            policy_path = tok.split("=", 1)[1]
        elif tok.startswith("--server="):
            srv_name = tok.split("=", 1)[1]
        idx += 1
    if sep_idx < 0 or idx >= len(args) or not args[idx].strip():
        return None
    child_cmd = args[idx]
    child_args = tuple(args[idx + 1 :])
    return policy_path, srv_name, child_cmd, child_args, sep_idx


def _parse_mcpgov_wrap_command(
    command: str | None,
    args: Sequence[str],
    default_server_name: str = "",
) -> tuple[str, str] | None:
    """Parse strict ``mcpgov wrap`` launcher argv into ``(policy_path, server_name)``.

    Delegates to the policy module's parser so scanner credit and policy never disagree.
    """
    from mcpgov.policy import parse_mcpgov_wrap_invocation  # lazy: avoids an import cycle

    parsed = parse_mcpgov_wrap_invocation(command or "", args)
    if parsed is None:
        return None
    return parsed.policy_path or "mcpgov.yaml", parsed.server_name or default_server_name


def _split_mcpgov_wrap_command(
    command: str | None,
    args: Sequence[str],
) -> tuple[tuple[str, ...], str, tuple[str, ...]] | None:
    """Unwrap one or more ``mcpgov wrap ... -- <child>`` layers for static risk inspection.

    Returns ``(outer_prefix_args, child_cmd, child_args)`` or ``None`` if not wrapped.
    """
    first = _parse_mcpgov_wrap_parts(command, args)
    if first is None:
        return None
    outer_prefix = tuple(args[: first[4]])
    child_cmd = first[2]
    child_args = first[3]
    for _ in range(3):
        nested = _parse_mcpgov_wrap_parts(child_cmd, child_args)
        if nested is None:
            break
        child_cmd = nested[2]
        child_args = nested[3]
    return outer_prefix, child_cmd, child_args


def _unwrap_mcpgov_wrap_command(
    command: str | None,
    args: Sequence[str],
) -> tuple[str, tuple[str, ...]] | None:
    """Return unwrapped ``(child_cmd, child_args)`` when invoked via ``mcpgov wrap``."""
    split = _split_mcpgov_wrap_command(command, args)
    if split is None:
        return None
    return split[1], split[2]


def _is_uv_run_with_invocation(command: str | None, args: Sequence[str]) -> bool:
    """Return True when ``uv run`` supplies ``--with*`` / ``-w`` package injection flags."""
    if _wrap_command_basename(command) != "uv":
        return False
    run_start = _uv_run_args_start(args)
    if run_start is None:
        return False
    for tok in args:
        if tok == "--":
            break
        if tok in _UV_RUN_WITH_FLAGS or tok.startswith(
            ("--with=", "--with-editable=", "--with-requirements=")
        ):
            return True
    return False


def _is_wrapped_mcpgov_invocation(command: str | None, args: Sequence[str]) -> bool:
    return _parse_mcpgov_wrap_command(command, args) is not None


def _split_env_string(raw_split: str) -> list[str]:
    try:
        return shlex.split(raw_split)
    except ValueError:
        return raw_split.split()


def _process_env_split_string(
    raw_split: str,
    *,
    _depth: int = 0,
) -> tuple[str, set[str], bool, bool]:
    """Parse an `env -S/--split-string` payload, extracting env keys and sanitizing values."""
    if _depth >= _MAX_ENV_SPLIT_DEPTH:
        cleaned, had_secret = _scrub_literal_secrets(raw_split)
        return cleaned, set(), had_secret, False
    sub_tokens = _split_env_string(raw_split)
    prefix_san, env_keys, has_secret, next_idx, hit_target_cmd = _consume_env_wrapper_prefix(
        sub_tokens,
        _depth=_depth + 1,
    )
    if next_idx < len(sub_tokens):
        rest_san, rest_keys, rest_sec = _sanitize_args_and_extract_env(
            sub_tokens[next_idx:],
            command=None,
        )
        env_keys.update(rest_keys)
        has_secret = has_secret or rest_sec
        prefix_san.extend(rest_san)
    return " ".join(prefix_san), env_keys, has_secret, hit_target_cmd


def _consume_env_wrapper_prefix(
    tokens: Sequence[str],
    *,
    _depth: int = 0,
) -> tuple[list[str], set[str], bool, int, bool]:
    """Consume leading `env` wrapper flags and KEY=VALUE assignments prior to target command."""
    sanitized: list[str] = []
    env_keys: set[str] = set()
    has_secret = False
    options_done = False
    hit_target_cmd = False

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not options_done:
            if tok == "--":
                sanitized.append(tok)
                options_done = True
                i += 1
                continue
            if tok == "-" or tok in _ENV_WRAPPER_NO_ARG_LONG_FLAGS:
                sanitized.append(tok)
                i += 1
                continue
            if tok in {"-u", "--unset", "-C", "--chdir"}:
                sanitized.append(tok)
                if i + 1 < len(tokens):
                    cleaned_val, val_sec = _scrub_literal_secrets(tokens[i + 1])
                    has_secret = has_secret or val_sec
                    sanitized.append(cleaned_val)
                    i += 2
                else:
                    i += 1
                continue
            if tok.startswith(("--unset=", "--chdir=")):
                cleaned_tok, tok_sec = _scrub_literal_secrets(tok)
                has_secret = has_secret or tok_sec
                sanitized.append(cleaned_tok)
                i += 1
                continue
            if tok in {"-S", "--split-string"}:
                sanitized.append(tok)
                if i + 1 < len(tokens):
                    sub_san, sub_keys, sub_sec, sub_hit_cmd = _process_env_split_string(
                        tokens[i + 1],
                        _depth=_depth,
                    )
                    env_keys.update(sub_keys)
                    has_secret = has_secret or sub_sec
                    sanitized.append(sub_san)
                    i += 2
                    if sub_hit_cmd:
                        hit_target_cmd = True
                        break
                else:
                    i += 1
                continue
            if tok.startswith("--split-string="):
                raw_split = tok[len("--split-string=") :]
                sub_san, sub_keys, sub_sec, sub_hit_cmd = _process_env_split_string(
                    raw_split,
                    _depth=_depth,
                )
                env_keys.update(sub_keys)
                has_secret = has_secret or sub_sec
                sanitized.append(f"--split-string={sub_san}")
                i += 1
                if sub_hit_cmd:
                    hit_target_cmd = True
                    break
                continue
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                short_body = tok[1:]
                idx_ch = 0
                recognized_short = True
                consumed_next = False
                short_hit_cmd = False
                sanitized_short = tok
                while idx_ch < len(short_body):
                    ch = short_body[idx_ch]
                    if ch in _ENV_WRAPPER_NO_ARG_SHORT_CHARS:
                        idx_ch += 1
                        continue
                    if ch in {"u", "C"}:
                        if idx_ch + 1 < len(short_body):
                            prefix = tok[: 1 + idx_ch + 1]
                            attached = short_body[idx_ch + 1 :]
                            cleaned_att, att_sec = _scrub_literal_secrets(attached)
                            has_secret = has_secret or att_sec
                            sanitized_short = f"{prefix}{cleaned_att}"
                        else:
                            consumed_next = True
                        break
                    if ch == "S":
                        if idx_ch + 1 < len(short_body):
                            prefix = tok[: 1 + idx_ch + 1]
                            raw_split = short_body[idx_ch + 1 :]
                            sub_san, sub_keys, sub_sec, sub_hit_cmd = _process_env_split_string(
                                raw_split,
                                _depth=_depth,
                            )
                            env_keys.update(sub_keys)
                            has_secret = has_secret or sub_sec
                            sanitized_short = f"{prefix}{sub_san}"
                            short_hit_cmd = sub_hit_cmd
                        else:
                            sanitized.append(tok)
                            if i + 1 < len(tokens):
                                sub_san, sub_keys, sub_sec, sub_hit_cmd = _process_env_split_string(
                                    tokens[i + 1],
                                    _depth=_depth,
                                )
                                env_keys.update(sub_keys)
                                has_secret = has_secret or sub_sec
                                sanitized.append(sub_san)
                                i += 2
                                if sub_hit_cmd:
                                    hit_target_cmd = True
                                    break
                            else:
                                i += 1
                            consumed_next = True
                            sanitized_short = ""
                        break
                    recognized_short = False
                    break

                if recognized_short:
                    if consumed_next and sanitized_short == "":
                        if hit_target_cmd:
                            break
                        continue
                    sanitized.append(sanitized_short)
                    if consumed_next:
                        if i + 1 < len(tokens):
                            cleaned_val, val_sec = _scrub_literal_secrets(tokens[i + 1])
                            has_secret = has_secret or val_sec
                            sanitized.append(cleaned_val)
                            i += 2
                        else:
                            i += 1
                    else:
                        i += 1
                    if short_hit_cmd:
                        hit_target_cmd = True
                        break
                    continue

        env_match = _ENV_PAIR_RE.match(tok)
        if env_match:
            key = env_match.group(1)
            val = env_match.group(2)
            env_keys.add(key)
            if _is_secret_key_name(key) or _scrub_literal_secrets(val)[1]:
                has_secret = True
            sanitized.append(f"{key}=***")
            options_done = True
            i += 1
            continue

        hit_target_cmd = True
        break

    return sanitized, env_keys, has_secret, i, hit_target_cmd


def _sanitize_args_and_extract_env(
    args: Sequence[str],
    *,
    command: str | None = None,
    _wrap_depth: int = 0,
) -> tuple[tuple[str, ...], set[str], bool]:
    """Mask secret values in CLI arguments and extract any -e/--env or `env` wrapper keys."""
    if _wrap_depth < 4:
        wrapped = _parse_mcpgov_wrap_parts(command, args)
        if wrapped is not None:
            sep_idx = wrapped[4]
            child_cmd = wrapped[2]
            child_args = wrapped[3]
            pref_san, pref_keys, pref_sec = _sanitize_args_and_extract_env(
                args[: sep_idx + 1],
                command=None,
                _wrap_depth=_wrap_depth + 1,
            )
            cleaned_child_cmd, cmd_sec = _scrub_literal_secrets(child_cmd)
            child_san, child_keys, child_sec = _sanitize_args_and_extract_env(
                child_args,
                command=child_cmd,
                _wrap_depth=_wrap_depth + 1,
            )
            return (
                (*pref_san, cleaned_child_cmd, *child_san),
                pref_keys | child_keys,
                pref_sec or cmd_sec or child_sec,
            )

    sanitized: list[str] = []
    env_keys: set[str] = set()
    has_secret = False

    i = 0
    if _command_basename_lower(command) == "env":
        prefix_san, prefix_keys, prefix_sec, i, _ = _consume_env_wrapper_prefix(args)
        sanitized.extend(prefix_san)
        env_keys.update(prefix_keys)
        has_secret = has_secret or prefix_sec

    while i < len(args):
        arg = args[i]
        if arg in {"-e", "--env"} and i + 1 < len(args):
            next_arg = args[i + 1]
            env_match = _ENV_PAIR_RE.match(next_arg)
            if env_match:
                key = env_match.group(1)
                env_keys.add(key)
                if _is_secret_key_name(key):
                    has_secret = True
                sanitized.append(arg)
                sanitized.append(f"{key}=***")
            else:
                if next_arg and "=" not in next_arg:
                    env_keys.add(next_arg)
                    if _is_secret_key_name(next_arg):
                        has_secret = True
                sanitized.append(arg)
                sanitized.append(next_arg)
            i += 2
            continue

        if arg.startswith("-e") and len(arg) > 2:
            rest = arg[2:]
            env_match = _ENV_PAIR_RE.match(rest)
            if env_match:
                key = env_match.group(1)
                env_keys.add(key)
                if _is_secret_key_name(key):
                    has_secret = True
                sanitized.append(f"-e{key}=***")
                i += 1
                continue
            if _ENV_VAR_NAME_RE.match(rest):
                env_keys.add(rest)
                if _is_secret_key_name(rest):
                    has_secret = True
                sanitized.append(arg)
                i += 1
                continue

        if arg.startswith("--env="):
            rest = arg[len("--env=") :]
            env_match = _ENV_PAIR_RE.match(rest)
            if env_match:
                key = env_match.group(1)
                env_keys.add(key)
                if _is_secret_key_name(key):
                    has_secret = True
                sanitized.append(f"--env={key}=***")
            else:
                sanitized.append(arg)
            i += 1
            continue

        # -H / --header / --headers scrubbing
        if arg in {"-H", "--header", "--headers"} and i + 1 < len(args):
            scrubbed_hdr, hdr_secret = _scrub_header_value(args[i + 1])
            if hdr_secret:
                has_secret = True
            sanitized.append(arg)
            sanitized.append(scrubbed_hdr)
            i += 2
            continue

        if arg.startswith(("--header=", "--headers=")):
            prefix, val = arg.split("=", 1)
            scrubbed_hdr, hdr_secret = _scrub_header_value(val)
            if hdr_secret:
                has_secret = True
            sanitized.append(f"{prefix}={scrubbed_hdr}")
            i += 1
            continue

        if arg.startswith("-H") and len(arg) > 2 and ":" in arg[2:]:
            scrubbed_hdr, hdr_secret = _scrub_header_value(arg[2:])
            if hdr_secret:
                has_secret = True
            sanitized.append(f"-H{scrubbed_hdr}")
            i += 1
            continue

        secret_flag = _SECRET_FLAG_RE.match(arg)
        if secret_flag:
            has_secret = True
            sanitized.append(f"{secret_flag.group(1)}=***")
            i += 1
            continue

        if (
            _SECRET_FLAG_NAME_RE.match(arg)
            and i + 1 < len(args)
            and (
                args[i + 1].startswith("-----BEGIN")
                or args[i + 1].lower() not in _KNOWN_UNRELATED_OPTION_FLAGS
            )
        ):
            has_secret = True
            sanitized.append(arg)
            sanitized.append("***")
            i += 2
            continue

        bare_env_match = _ENV_PAIR_RE.match(arg)
        if (
            bare_env_match
            and _is_secret_key_name(bare_env_match.group(1))
            and bare_env_match.group(2)
            and bare_env_match.group(2) not in {"***", "<redacted>", "<REDACTED>"}
        ):
            has_secret = True
            sanitized.append(f"{bare_env_match.group(1)}=***")
            i += 1
            continue

        cleaned_arg, arg_secret = _scrub_literal_secrets(arg)
        if arg_secret:
            has_secret = True
        sanitized.append(cleaned_arg)
        i += 1

    return tuple(sanitized), env_keys, has_secret


def _split_npm_pkg_version(spec: str) -> tuple[str, str | None]:
    """Split an npm package spec (including scoped @org/pkg@ver) into (pkg, version)."""
    if spec.startswith("@"):
        slash_idx = spec.find("/")
        if slash_idx == -1:
            return spec, None
        at_idx = spec.find("@", slash_idx + 1)
        if at_idx == -1:
            return spec, None
        return spec[:at_idx], spec[at_idx + 1 :]
    at_idx = spec.find("@")
    if at_idx == -1:
        return spec, None
    return spec[:at_idx], spec[at_idx + 1 :]


def _is_exact_version(version: str) -> bool:
    v = version.strip()
    if not v or v.lower() in _FLOATING_TAGS:
        return False
    if _EXACT_SEMVER_RE.match(v):
        return True
    if _EXACT_COMMIT_RE.match(v):
        return True
    return bool(_SHA256_DIGEST_RE.match(v))


def _check_python_pkg_spec(pkg_spec: str) -> tuple[bool, str | None]:
    if "==" in pkg_spec:
        ver = pkg_spec.split("==", 1)[1].strip()
        return _is_exact_version(ver), ver
    if "@" in pkg_spec:
        ver = pkg_spec.rsplit("@", 1)[1].strip()
        return _is_exact_version(ver), ver
    for op in (">=", "<=", "~=", "!=", ">", "<"):
        if op in pkg_spec:
            ver = op + pkg_spec.split(op, 1)[1].strip()
            return False, ver
    return False, None


def detect_pin_status(
    command: str | None,
    args: Sequence[str],
    url: str | None = None,
) -> tuple[bool, str | None]:
    """Determine whether an MCP server invocation is pinned to an immutable version/digest."""
    del url
    if not command:
        return False, None

    is_uv_run_with = _is_uv_run_with_invocation(command, args)
    unwrapped = _unwrap_mcpgov_wrap_command(command, args)
    if unwrapped is not None and not is_uv_run_with:
        return detect_pin_status(unwrapped[0], unwrapped[1])

    cmd_name = Path(command).name.lower()
    if cmd_name.endswith((".exe", ".cmd", ".bat")):
        cmd_name = cmd_name.rsplit(".", 1)[0]

    # npx / pnpx / bunx / pnpm dlx / npm exec / yarn dlx
    npm_start_idx: int | None = None
    if cmd_name in {"npx", "pnpx", "bunx"}:
        npm_start_idx = 0
    elif (cmd_name in {"pnpm", "yarn"} and args and args[0] == "dlx") or (
        cmd_name == "npm" and args and args[0] in {"exec", "x"}
    ):
        npm_start_idx = 1

    if npm_start_idx is not None:
        npx_value_flags = {
            "--cache",
            "--prefix",
            "--userconfig",
            "--registry",
            "--shell",
            "--call",
            "-c",
            "--workspace",
            "-w",
            "--node-arg",
            "--package-manager",
        }
        explicit_pkgs: list[str] = []
        positional_pkg: str | None = None
        i = npm_start_idx
        after_double_dash = False
        while i < len(args):
            tok = args[i]
            if not after_double_dash:
                if tok == "--":
                    after_double_dash = True
                    i += 1
                    continue
                if tok in {"-p", "--package"} and i + 1 < len(args):
                    explicit_pkgs.append(args[i + 1])
                    i += 2
                    continue
                if tok.startswith("--package="):
                    explicit_pkgs.append(tok.split("=", 1)[1])
                    i += 1
                    continue
                if tok in npx_value_flags and i + 1 < len(args):
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
            positional_pkg = tok
            break

        specs_to_check = (
            explicit_pkgs if explicit_pkgs else ([positional_pkg] if positional_pkg else [])
        )
        if not specs_to_check:
            return False, None
        all_pinned = True
        chosen_ver: str | None = None
        for spec in specs_to_check:
            _, ver = _split_npm_pkg_version(spec)
            is_pin = ver is not None and _is_exact_version(ver)
            if not is_pin:
                all_pinned = False
                chosen_ver = ver
                break
            if chosen_ver is None:
                chosen_ver = ver
        return all_pinned, chosen_ver

    # uvx / uv tool run / uv run --with
    is_uv_tool = cmd_name == "uvx" or (
        cmd_name == "uv" and len(args) >= 2 and args[0] == "tool" and args[1] == "run"
    )
    if is_uv_tool or is_uv_run_with:
        uv_value_flags = {
            "--python",
            "-p",
            "--index-url",
            "-i",
            "--extra-index-url",
            "--find-links",
            "-f",
            "--cache-dir",
            "--directory",
            "--project",
            "--env-file",
            "--config-file",
        }
        start_idx = (
            2
            if (cmd_name == "uv" and len(args) >= 2 and args[0] == "tool")
            else (1 if cmd_name == "uv" else 0)
        )
        uv_specs: list[str] = []
        positional_uv: str | None = None
        i = start_idx
        while i < len(args):
            tok = args[i]
            if tok == "--":
                break
            if tok in {"--with-editable", "--with-requirements"} or tok.startswith(
                ("--with-editable=", "--with-requirements=")
            ):
                return False, None
            if tok in {"--from", "--with", "-w"} and i + 1 < len(args):
                uv_specs.append(args[i + 1])
                i += 2
                continue
            if tok.startswith(("--from=", "--with=")):
                uv_specs.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in uv_value_flags and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if positional_uv is None:
                positional_uv = tok
            if is_uv_tool and not uv_specs:
                break
            i += 1

        check_specs = uv_specs if uv_specs else ([positional_uv] if positional_uv else [])
        if not check_specs:
            return False, None
        all_pinned = True
        chosen_ver = None
        for spec in check_specs:
            is_pin, ver = _check_python_pkg_spec(spec)
            if not is_pin:
                all_pinned = False
                chosen_ver = ver
                break
            if chosen_ver is None:
                chosen_ver = ver
        if not all_pinned:
            return False, chosen_ver
        if unwrapped is not None:
            child_cmd, child_args = unwrapped
            child_base = _wrap_command_basename(child_cmd)
            if child_base in {
                "npx",
                "pnpx",
                "bunx",
                "pnpm",
                "npm",
                "yarn",
                "uvx",
                "uv",
                "pipx",
                "docker",
                "podman",
                "deno",
            }:
                child_pin, child_ver = detect_pin_status(child_cmd, child_args)
                if not child_pin:
                    return False, child_ver
        return all_pinned, chosen_ver

    # deno run npm:... / jsr:...
    if cmd_name == "deno" and args and args[0] == "run":
        deno_value_flags = {
            "-c",
            "--config",
            "--import-map",
            "--lock",
            "--env-file",
            "--location",
            "--cert",
            "--seed",
            "--v8-flags",
        }
        i = 1
        while i < len(args):
            tok = args[i]
            if tok in deno_value_flags and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if tok.startswith(("npm:", "jsr:")):
                spec = tok.split(":", 1)[1]
                _, ver = _split_npm_pkg_version(spec)
                if ver is None:
                    return False, None
                return _is_exact_version(ver), ver
            break
        return False, None

    # docker / podman
    if cmd_name in {"docker", "podman"}:
        docker_value_flags = {
            "-e",
            "--env",
            "-v",
            "--volume",
            "--mount",
            "-p",
            "--publish",
            "--network",
            "--name",
            "-w",
            "--workdir",
            "-u",
            "--user",
            "--entrypoint",
            "--platform",
            "--env-file",
        }
        i = 0
        if i < len(args) and args[i] == "run":
            i += 1
        image_ref: str | None = None
        while i < len(args):
            tok = args[i]
            if tok in docker_value_flags:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            image_ref = tok
            break
        if not image_ref:
            return False, None
        if "@sha256:" in image_ref:
            digest = "sha256:" + image_ref.split("@sha256:", 1)[1]
            return _is_exact_version(digest), digest
        last_slash = image_ref.rfind("/")
        colon_idx = image_ref.rfind(":")
        if colon_idx > last_slash:
            tag = image_ref[colon_idx + 1 :]
            return _is_exact_version(tag), tag
        return False, None

    # pipx run
    if cmd_name == "pipx" and args and args[0] == "run":
        pipx_value_flags = {"--python", "--spec", "--index-url"}
        i = 1
        while i < len(args):
            tok = args[i]
            if tok == "--spec" and i + 1 < len(args):
                return _check_python_pkg_spec(args[i + 1])
            if tok in pipx_value_flags and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return _check_python_pkg_spec(tok)

    return False, None


def _normalize_transport(
    raw_transport: str | None,
    command: str | None,
    url: str | None,
) -> TransportKind:
    if raw_transport:
        norm = raw_transport.strip().lower().replace("-", "_")
        if norm in {"stdio", "local"}:
            return TransportKind.STDIO
        if norm == "sse":
            return TransportKind.SSE
        if norm in {"streamable_http", "streamablehttp"}:
            return TransportKind.STREAMABLE_HTTP
        if norm in {"http", "https", "remote"}:
            if url and "/sse" in urlparse(url).path.lower():
                return TransportKind.SSE
            return TransportKind.HTTP
    if url:
        if "/sse" in urlparse(url).path.lower():
            return TransportKind.SSE
        return TransportKind.HTTP
    if command:
        return TransportKind.STDIO
    return TransportKind.UNKNOWN


def _infer_config_capabilities(
    name: str,
    command: str | None,
    args: Sequence[str],
    url: str | None,
    env_keys: frozenset[str],
    has_secret_header_or_flag: bool,
    egress_hosts: set[str],
) -> set[Capability]:
    caps: set[Capability] = set()
    unwrapped = _unwrap_mcpgov_wrap_command(command, args)
    eff_command: str | None = unwrapped[0] if unwrapped is not None else command
    eff_args: Sequence[str] = unwrapped[1] if unwrapped is not None else args
    cleaned_args = [_GIT_PLUS_URL_RE.sub("", a) for a in eff_args]
    joined = " ".join([name, eff_command or "", *cleaned_args])

    if has_secret_header_or_flag or any(_is_secret_key_name(k) for k in env_keys):
        caps.add(Capability.SECRET_ENV)

    if url or egress_hosts:
        caps.add(Capability.NET_EGRESS)

    if _NET_INGRESS_SERVER_RE.search(joined):
        caps.add(Capability.UNTRUSTED_INGRESS)
        caps.add(Capability.NET_EGRESS)
    elif _UNTRUSTED_NAME_RE.search(joined):
        caps.add(Capability.UNTRUSTED_INGRESS)

    eff_base = _wrap_command_basename(eff_command)
    if _SHELL_NAME_RE.search(name) or eff_base in {
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "cmd",
        "powershell",
        "pwsh",
    }:
        caps.add(Capability.EXEC_SHELL)

    if _DB_NAME_RE.search(joined) or any(_DB_NAME_RE.search(k) for k in env_keys):
        caps.add(Capability.DB_ACCESS)

    if _FS_NAME_RE.search(joined):
        caps.add(Capability.FS_READ)
        if "--read-only" not in eff_args and "--readonly" not in eff_args:
            caps.add(Capability.FS_WRITE)

    return caps


def _find_key_line(
    text: str,
    key: str,
    section_key: str | None = None,
) -> int | None:
    lines = text.splitlines()
    escaped_key = re.escape(key)

    if section_key in {"mcp_servers", "mcpServers"} and "[" in text:
        toml_table_re = re.compile(
            rf'^\s*\[\s*(?:mcp_servers|mcpServers)\.(?:"{escaped_key}"|{escaped_key})\s*\]'
        )
        for idx, line in enumerate(lines, start=1):
            if toml_table_re.search(line):
                return idx

    start_line_idx = 0
    if section_key:
        sec_re = re.compile(rf'(?:^|\s|{{)"{re.escape(section_key)}"\s*:')
        for idx, line in enumerate(lines):
            if sec_re.search(line):
                start_line_idx = idx
                break

    obj_pattern = re.compile(rf'(?:^|\s|,|{{)"{escaped_key}"\s*:\s*\{{')
    for idx in range(start_line_idx, len(lines)):
        if obj_pattern.search(lines[idx]):
            return idx + 1

    fallback_pattern = re.compile(rf'(?:^|\s|,|{{)"?{escaped_key}"?\s*[:=\]]')
    for idx in range(start_line_idx, len(lines)):
        if idx == start_line_idx and section_key == key and len(lines) > 1:
            continue
        if fallback_pattern.search(lines[idx]):
            return idx + 1

    for idx, line in enumerate(lines, start=1):
        if fallback_pattern.search(line):
            return idx
    return None


_CORE_SERVER_SPEC_KEYS: frozenset[str] = frozenset(
    {"command", "url", "serverUrl", "httpUrl", "transport", "transportType"}
)
_FLAT_WRAPPER_METADATA_KEYS: frozenset[str] = frozenset(
    {"$schema", "inputs", "version", "description"}
)
_KNOWN_TRANSPORT_VALUES: frozenset[str] = frozenset(
    {
        "stdio",
        "local",
        "sse",
        "http",
        "https",
        "streamable_http",
        "streamable-http",
        "streamablehttp",
        "remote",
    }
)


def _looks_like_flat_server_map(data: Mapping[str, Any]) -> bool:
    for key, val in data.items():
        if not isinstance(key, str) or key in _FLAT_WRAPPER_METADATA_KEYS:
            continue
        if not isinstance(val, Mapping):
            continue
        if any(sk in val for sk in _CORE_SERVER_SPEC_KEYS):
            return True
        raw_type = val.get("type")
        if isinstance(raw_type, str) and raw_type.strip().lower() in _KNOWN_TRANSPORT_VALUES:
            return True
    return False


def _parse_server_entry(
    name: str,
    raw: Mapping[str, Any],
    rel_path: str,
    raw_text: str,
    *,
    is_opencode: bool = False,
    section_key: str | None = None,
) -> McpServerSpec:
    command: str | None = None
    raw_args: list[str] = []
    env_keys: set[str] = set()
    config_env_keys: set[str] = set()

    if "command" in raw and raw["command"] is not None:
        raw_cmd = raw["command"]
        if isinstance(raw_cmd, list):
            if not raw_cmd or any(isinstance(item, (Mapping, list)) for item in raw_cmd):
                raise ValueError("'command' list must contain non-empty scalar tokens")
            str_items = [str(item) for item in raw_cmd if item is not None]
            if str_items:
                command = str_items[0]
                raw_args.extend(str_items[1:])
        elif isinstance(raw_cmd, Mapping):
            # Zed context_servers object shape: {"command": {"path": ..., "args": [...], "env": {}}}
            cmd_path = raw_cmd.get("path")
            if cmd_path is not None and not isinstance(cmd_path, str):
                raise ValueError("'command.path' must be a string")
            if isinstance(cmd_path, str) and cmd_path.strip():
                command = cmd_path.strip()
            cmd_args = raw_cmd.get("args")
            if cmd_args is not None and not isinstance(cmd_args, list):
                raise ValueError("'command.args' must be a list")
            if isinstance(cmd_args, list):
                raw_args.extend(str(item) for item in cmd_args if item is not None)
            cmd_env = raw_cmd.get("env")
            if cmd_env is not None and not isinstance(cmd_env, Mapping):
                raise ValueError("'command.env' must be an object")
            if isinstance(cmd_env, Mapping):
                for k in cmd_env:
                    if isinstance(k, str) and k and "=" not in k:
                        env_keys.add(k)
                        config_env_keys.add(k)
        elif isinstance(raw_cmd, str):
            if raw_cmd.strip():
                command = raw_cmd.strip()
        else:
            raise ValueError(
                f"'command' must be a string, list, or object, got {type(raw_cmd).__name__}"
            )

    if "args" in raw and raw["args"] is not None:
        extra_args = raw["args"]
        if not isinstance(extra_args, list):
            raise ValueError(f"'args' must be a list, got {type(extra_args).__name__}")
        raw_args.extend(str(item) for item in extra_args if item is not None)

    url: str | None = None
    url_key: str | None = None
    for candidate_key in ("url", "serverUrl", "httpUrl"):
        if candidate_key in raw and raw[candidate_key] is not None:
            candidate_val = raw[candidate_key]
            if not isinstance(candidate_val, str):
                raise ValueError(
                    f"'{candidate_key}' must be a string, got {type(candidate_val).__name__}"
                )
            if url is None and candidate_val.strip():
                url = candidate_val.strip()
                url_key = candidate_key

    url_had_creds = False
    if url is not None:
        url, url_had_creds = _sanitize_url(url)

    raw_transport: str | None = None
    for tr_key in ("transport", "transportType", "type"):
        if tr_key in raw and raw[tr_key] is not None:
            tr_val = raw[tr_key]
            if not isinstance(tr_val, str):
                raise ValueError(f"'{tr_key}' must be a string, got {type(tr_val).__name__}")
            if raw_transport is None and tr_val.strip():
                raw_transport = tr_val.strip()

    is_disabled = raw.get("disabled") is True or raw.get("enabled") is False
    is_zed_settings_only = section_key == "context_servers" and isinstance(
        raw.get("settings"), Mapping
    )
    if command is None and url is None and not is_disabled and not is_zed_settings_only:
        raise ValueError("Server entry must specify 'command' or 'url'/'serverUrl'/'httpUrl'")

    if (
        raw_transport is None
        and url_key == "httpUrl"
        and url is not None
        and "/sse" not in urlparse(url).path.lower()
    ):
        transport = TransportKind.STREAMABLE_HTTP
    else:
        transport = _normalize_transport(raw_transport, command, url)

    has_secret_header_or_flag = url_had_creds
    if command is not None:
        command, cmd_secret = _scrub_literal_secrets(command)
        has_secret_header_or_flag = has_secret_header_or_flag or cmd_secret

    for env_field in ("env", "environment"):
        if env_field in raw and raw[env_field] is not None:
            env_obj = raw[env_field]
            if not isinstance(env_obj, Mapping):
                raise ValueError(f"'{env_field}' must be an object, got {type(env_obj).__name__}")
            for k in env_obj:
                if isinstance(k, str) and k and "=" not in k:
                    env_keys.add(k)
                    config_env_keys.add(k)

    bearer_var = raw.get("bearer_token_env_var")
    if isinstance(bearer_var, str) and bearer_var:
        has_secret_header_or_flag = True
        if _ENV_VAR_NAME_RE.match(bearer_var):
            env_keys.add(bearer_var)

    env_headers = raw.get("env_http_headers")
    if isinstance(env_headers, Mapping):
        for v in env_headers.values():
            if isinstance(v, str) and v:
                has_secret_header_or_flag = True
                if _ENV_VAR_NAME_RE.match(v):
                    env_keys.add(v)

    for hdr_field in ("headers", "http_headers"):
        if hdr_field in raw and raw[hdr_field] is not None:
            hdrs = raw[hdr_field]
            if not isinstance(hdrs, Mapping):
                raise ValueError(f"'{hdr_field}' must be an object, got {type(hdrs).__name__}")
            for hk in hdrs:
                if isinstance(hk, str) and _is_secret_key_name(hk):
                    has_secret_header_or_flag = True

    has_headers_helper = isinstance(raw.get("headersHelper"), str) and bool(
        str(raw["headersHelper"]).strip()
    )
    if has_headers_helper:
        has_secret_header_or_flag = True

    sanitized_args, arg_env_keys, arg_has_secret = _sanitize_args_and_extract_env(
        raw_args,
        command=command,
    )
    env_keys.update(arg_env_keys)
    config_env_keys.update(arg_env_keys)
    has_secret_header_or_flag = has_secret_header_or_flag or arg_has_secret

    egress_hosts: set[str] = set()
    has_explicit_allowlist = False
    for allow_field in ("allowedHosts", "allowed_hosts", "egressAllowlist", "egress_allowlist"):
        allow_val = raw.get(allow_field)
        if isinstance(allow_val, list) and allow_val:
            for item in allow_val:
                if isinstance(item, str) and item.strip():
                    egress_hosts.add(item.strip().lower())
                    has_explicit_allowlist = True

    if url:
        host = _extract_host(url)
        if host:
            egress_hosts.add(host)
    for arg in sanitized_args:
        egress_hosts.update(_extract_hosts_from_text(arg))

    pinned, version_ref = detect_pin_status(command, sanitized_args, url)

    frozen_env = frozenset(env_keys)
    caps = _infer_config_capabilities(
        name=name,
        command=command,
        args=sanitized_args,
        url=url,
        env_keys=frozen_env,
        has_secret_header_or_flag=has_secret_header_or_flag,
        egress_hosts=egress_hosts,
    )

    if has_headers_helper:
        caps.add(Capability.EXEC_SHELL)
        caps.add(Capability.SECRET_ENV)

    if raw.get("requireApproval") is True or raw.get("require_approval") is True:
        caps.add(Capability.HUMAN_APPROVAL)
    if raw.get("auditLog") is True or raw.get("audit_log") is True:
        caps.add(Capability.AUDIT_LOG)

    line_no = _find_key_line(raw_text, name, section_key=section_key)
    loc = f"{rel_path}:{line_no}" if line_no is not None else rel_path

    metadata: dict[str, str] = {"config_file": rel_path}
    if _is_wrapped_mcpgov_invocation(command, sanitized_args):
        metadata["wrapped_by_mcpgov"] = "true"
    if config_env_keys:
        metadata["config_env_keys"] = ",".join(sorted(config_env_keys))
    if has_explicit_allowlist:
        metadata["egress_allowlist_explicit"] = "true"
    elif egress_hosts:
        metadata["egress_allowlist_explicit"] = "false"
    if is_opencode:
        metadata["config_format"] = "opencode"
    if is_disabled:
        metadata["disabled"] = "true"
    if has_headers_helper:
        metadata["headers_helper"] = "true"
    if raw.get("trust") is True:
        metadata["trust"] = "true"
    if isinstance(raw.get("sandboxEnabled"), bool):
        metadata["sandbox_enabled"] = "true" if raw["sandboxEnabled"] else "false"
    auto_approve = raw.get("autoApprove") or raw.get("alwaysAllow")
    if isinstance(auto_approve, list) and auto_approve:
        metadata["auto_approve_count"] = str(len(auto_approve))
        if "*" in auto_approve:
            metadata["auto_approve_all"] = "true"

    return McpServerSpec(
        name=name,
        transport=transport,
        command=command,
        args=sanitized_args,
        url=url,
        env_keys=frozen_env,
        pinned=pinned,
        version_ref=version_ref,
        capabilities=frozenset(caps),
        loc=loc,
        tools=(),
        egress_hosts=frozenset(egress_hosts),
        metadata=metadata,
    )


def _parse_mcp_config_isolated(
    file_path: Path,
    root: Path,
    *,
    match_posix: str | None = None,
) -> tuple[list[McpServerSpec], list[IngestParseError]]:
    """Parse an MCP config file with per-server error isolation."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return [], [
                IngestParseError(
                    path=rel_path,
                    error=f"Skipped oversized MCP config (>2MB): {rel_path}",
                )
            ]
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [IngestParseError(path=rel_path, error=f"Unable to read {rel_path}: {exc}")]

    data: Any
    if file_path.suffix.lower() == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            return [], [
                IngestParseError(path=rel_path, error=f"Malformed TOML in {rel_path}: {exc}")
            ]
    else:
        try:
            data = loads_jsonc(raw_text)
        except json.JSONDecodeError as exc:
            return [], [
                IngestParseError(path=rel_path, error=f"Malformed JSON/JSONC in {rel_path}: {exc}")
            ]

    if not isinstance(data, Mapping):
        return [], [IngestParseError(path=rel_path, error=f"Expected mapping root in {rel_path}")]

    name_lower = file_path.name.lower()
    rel_lower = (match_posix if match_posix is not None else rel_path).lower()
    is_opencode = name_lower in {"opencode.json", "opencode.jsonc"}
    is_openclaw = name_lower == "openclaw.json" or _matches_rel_suffix(
        rel_lower, (".openclaw/openclaw.json", ".openclaw/mcp.json")
    )
    is_devcontainer = _matches_rel_suffix(rel_lower, (".devcontainer/devcontainer.json",))
    sections: list[tuple[Mapping[str, Any], str | None]] = []
    section: Any = None
    section_key: str | None = None
    errors: list[IngestParseError] = []

    def _pick(
        container: Mapping[str, Any],
        *keys: str,
    ) -> tuple[Any, str | None]:
        for k in keys:
            if k in container:
                val = container[k]
                if isinstance(val, Mapping):
                    return val, k
                if val is not None:
                    errors.append(
                        IngestParseError(
                            path=rel_path,
                            error=(
                                f"Expected object for '{k}' in {rel_path}, got {type(val).__name__}"
                            ),
                        )
                    )
                    return None, k
        return None, None

    if file_path.suffix.lower() == ".toml":
        section, section_key = _pick(data, "mcp_servers", "mcpServers")
    elif is_opencode:
        section, section_key = _pick(data, "mcp", "mcpServers")
    elif is_openclaw:
        mcp_cfg = data.get("mcp")
        if isinstance(mcp_cfg, Mapping):
            nested_sec, nested_key = _pick(mcp_cfg, "servers", "mcpServers")
            if isinstance(nested_sec, Mapping):
                sections.append((nested_sec, nested_key))
            elif nested_sec is None and nested_key is None and _looks_like_flat_server_map(mcp_cfg):
                flat_mcp = {
                    k: v
                    for k, v in mcp_cfg.items()
                    if k not in _FLAT_WRAPPER_METADATA_KEYS and k != "approval"
                }
                sections.append((flat_mcp, "mcp"))
        elif mcp_cfg is not None:
            errors.append(
                IngestParseError(
                    path=rel_path,
                    error=f"Expected object for 'mcp' in {rel_path}, got {type(mcp_cfg).__name__}",
                )
            )
        top_sec, top_key = _pick(data, "mcpServers", "servers")
        if isinstance(top_sec, Mapping):
            sections.append((top_sec, top_key))
        elif (
            not sections
            and not errors
            and name_lower != "openclaw.json"
            and _matches_rel_suffix(rel_lower, (".openclaw/mcp.json",))
            and _looks_like_flat_server_map(data)
        ):
            flat_root = {
                k: v
                for k, v in data.items()
                if k not in _FLAT_WRAPPER_METADATA_KEYS and k != "approval"
            }
            sections.append((flat_root, None))
    elif is_devcontainer:
        customizations = data.get("customizations")
        vscode_cfg = customizations.get("vscode") if isinstance(customizations, Mapping) else None
        mcp_cfg = vscode_cfg.get("mcp") if isinstance(vscode_cfg, Mapping) else None
        if isinstance(mcp_cfg, Mapping):
            section, section_key = _pick(mcp_cfg, "servers", "mcpServers")
            if section is None and section_key is None and _looks_like_flat_server_map(mcp_cfg):
                section = {k: v for k, v in mcp_cfg.items() if k not in _FLAT_WRAPPER_METADATA_KEYS}
                section_key = "mcp"
    elif _matches_rel_suffix(rel_lower, (".zed/settings.json",)):
        section, section_key = _pick(data, "context_servers", "mcpServers")
    elif _matches_rel_suffix(
        rel_lower, (".vscode/mcp.json", ".github/mcp.json", ".github/copilot-mcp.json")
    ):
        section, section_key = _pick(data, "servers", "mcpServers")
        if section is None and section_key is None and _looks_like_flat_server_map(data):
            section = {k: v for k, v in data.items() if k not in _FLAT_WRAPPER_METADATA_KEYS}
    elif _matches_rel_suffix(rel_lower, (".gemini/settings.json",)) or _is_kiro_agent_path(
        rel_lower
    ):
        section, section_key = _pick(data, "mcpServers", "servers")
    else:
        section, section_key = _pick(data, "mcpServers", "servers", "context_servers")
        if section is None and section_key is None:
            mcp_cfg = data.get("mcp")
            if isinstance(mcp_cfg, Mapping):
                section, section_key = _pick(mcp_cfg, "servers", "mcpServers")
                if section is None and section_key is None and _looks_like_flat_server_map(mcp_cfg):
                    section = {
                        k: v
                        for k, v in mcp_cfg.items()
                        if k not in _FLAT_WRAPPER_METADATA_KEYS and k != "approval"
                    }
                    section_key = "mcp"
        if section is None and section_key is None and _looks_like_flat_server_map(data):
            section = {k: v for k, v in data.items() if k not in _FLAT_WRAPPER_METADATA_KEYS}

    if isinstance(section, Mapping):
        sections.append((section, section_key))

    if not sections:
        return [], errors

    specs: list[McpServerSpec] = []
    for sec_map, sec_key in sections:
        for srv_name, srv_cfg in sec_map.items():
            if not isinstance(srv_name, str) or not srv_name.strip():
                errors.append(
                    IngestParseError(
                        path=rel_path,
                        error=f"Malformed MCP server entry with empty name in {rel_path}",
                    )
                )
                continue
            clean_name = srv_name.strip()
            if not isinstance(srv_cfg, Mapping):
                errors.append(
                    IngestParseError(
                        path=rel_path,
                        error=(
                            f"Malformed MCP server entry '{clean_name}' in {rel_path}: "
                            f"expected object, got {type(srv_cfg).__name__}"
                        ),
                    )
                )
                continue
            try:
                specs.append(
                    _parse_server_entry(
                        name=clean_name,
                        raw=srv_cfg,
                        rel_path=rel_path,
                        raw_text=raw_text,
                        is_opencode=is_opencode,
                        section_key=sec_key,
                    )
                )
            except (ValueError, TypeError) as exc:
                errors.append(
                    IngestParseError(
                        path=rel_path,
                        error=f"Malformed MCP server entry '{clean_name}' in {rel_path}: {exc}",
                    )
                )
    return specs, errors


def parse_mcp_config_with_errors(
    file_path: Path,
    root: Path,
) -> tuple[list[McpServerSpec], str | None]:
    """Parse an MCP JSON/JSONC or TOML config file and return (servers, parse_error)."""
    specs, errs = _parse_mcp_config_isolated(file_path, root)
    if errs:
        return specs, "; ".join(e.error for e in errs)
    return specs, None


def parse_mcp_config(file_path: Path, root: Path) -> list[McpServerSpec]:
    """Parse an MCP JSON/JSONC or TOML configuration file without executing anything."""
    specs, _err = parse_mcp_config_with_errors(file_path, root)
    return specs


def _resolve_dotted_name(node: ast.AST, _depth: int = 0) -> str | None:
    if _depth > _MAX_AST_RESOLVE_DEPTH:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_dotted_name(node.value, _depth + 1)
        if parent:
            return f"{parent}.{node.attr}"
        return node.attr
    return None


def _get_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _get_bool_constant(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _extract_python_tool_annotations(
    call_node: ast.Call | None,
) -> tuple[bool | None, bool | None, bool | None]:
    if call_node is None:
        return None, None, None
    ro: bool | None = None
    destr: bool | None = None
    ow: bool | None = None

    def _consume_pair(key: str | None, val_node: ast.AST) -> None:
        nonlocal ro, destr, ow
        if not key:
            return
        bval = _get_bool_constant(val_node)
        if bval is None:
            return
        if key in {"readOnlyHint", "read_only_hint"}:
            ro = bval
        elif key in {"destructiveHint", "destructive_hint"}:
            destr = bval
        elif key in {"openWorldHint", "open_world_hint"}:
            ow = bval

    for kw in call_node.keywords:
        if kw.arg == "annotations":
            ann = kw.value
            if isinstance(ann, ast.Call):
                for ann_kw in ann.keywords:
                    _consume_pair(ann_kw.arg, ann_kw.value)
            elif isinstance(ann, ast.Dict):
                for dk, dv in zip(ann.keys, ann.values, strict=False):
                    if dk is not None:
                        _consume_pair(_get_str_constant(dk), dv)
        else:
            _consume_pair(kw.arg, kw.value)

    return ro, destr, ow


class _PythonMcpVisitor(ast.NodeVisitor):
    """AST visitor extracting MCP server definitions, tools, sinks, hooks, and annotations."""

    def __init__(self, rel_path: str) -> None:
        self.analysis = SourceAnalysis(rel_path=rel_path)
        self._imports: dict[str, str] = {}
        self._local_aliases: dict[str, str] = {}
        self._logger_vars: set[str] = set()
        self._mcp_vars: set[str] = set()
        self._has_mcp_import: bool = False
        self._handled_environ_nodes: set[int] = set()

    def _expand_name(self, dotted: str | None) -> str:
        if not dotted:
            return ""
        parts = dotted.split(".")
        head = parts[0]
        if head in self._local_aliases:
            mapped = self._local_aliases[head]
            if len(parts) == 1:
                return mapped
            return f"{mapped}.{'.'.join(parts[1:])}"
        if head in self._imports:
            mapped = self._imports[head]
            if len(parts) == 1:
                return mapped
            return f"{mapped}.{'.'.join(parts[1:])}"
        return dotted

    def _resolve_callee(self, node: ast.AST, _depth: int = 0) -> str:
        """Resolve direct, aliased, dynamic-import, getattr, and subscript call targets."""
        if _depth > _MAX_AST_RESOLVE_DEPTH:
            return ""
        if isinstance(node, ast.Name):
            return self._expand_name(node.id)
        if isinstance(node, ast.Attribute):
            parent = self._resolve_callee(node.value, _depth + 1)
            if parent:
                return f"{parent}.{node.attr}"
            return node.attr
        if isinstance(node, ast.Subscript):
            base = self._resolve_callee(node.value, _depth + 1)
            key = _get_str_constant(node.slice)
            if base in {"__builtins__", "builtins"} and key:
                return f"builtins.{key}"
            return ""
        if isinstance(node, ast.Call):
            callee = self._resolve_callee(node.func, _depth + 1)
            if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                obj = self._resolve_callee(node.args[0], _depth + 1)
                attr_name = _get_str_constant(node.args[1])
                if obj and attr_name:
                    if obj in {"__builtins__", "builtins"}:
                        return f"builtins.{attr_name}"
                    return f"{obj}.{attr_name}"
            if (
                callee in {"__import__", "builtins.__import__", "importlib.import_module"}
                and node.args
            ):
                mod_name = _get_str_constant(node.args[0])
                if mod_name:
                    return mod_name
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self._imports[local] = alias.name
            self._check_module_import(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod:
            self._check_module_import(mod)
        for alias in node.names:
            local = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self._imports[local] = full
            if mod.startswith(("mcp", "fastmcp")) and alias.name in {
                "FastMCP",
                "Server",
                "MCP",
                "MCPServer",
                "McpServer",
            }:
                self._has_mcp_import = True
        self.generic_visit(node)

    def _check_module_import(self, mod: str) -> None:
        top = mod.split(".")[0]
        if top in {"mcp", "fastmcp"}:
            self._has_mcp_import = True
        if top in _PYTHON_DB_MODS or mod in _PYTHON_DB_MODS:
            self.analysis.capabilities.add(Capability.DB_ACCESS)
        if top in _PYTHON_INGRESS_MODS:
            self.analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

    def _is_mcp_server_ctor(self, callee: str) -> bool:
        base = callee.rsplit(".", 1)[-1]
        if base in {"FastMCP", "MCPServer", "McpServer"}:
            return True
        return self._has_mcp_import and base in {"Server", "MCP"}

    def _record_server_instantiation(
        self,
        call: ast.Call,
        target_names: Sequence[str] = (),
    ) -> None:
        callee = self._resolve_callee(call.func)
        if not self._is_mcp_server_ctor(callee):
            return
        self.analysis.is_mcp_server = True
        for name in target_names:
            self._mcp_vars.add(name)
        srv_name = self._extract_server_name_from_call(call)
        if srv_name and not self.analysis.server_name:
            self.analysis.server_name = srv_name

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Call):
            target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            self._record_server_instantiation(node.value, target_names)
            callee = self._resolve_callee(node.value.func)
            if callee in {"logging.getLogger", "structlog.get_logger", "structlog.getLogger"}:
                for name in target_names:
                    self._logger_vars.add(name)

        resolved_rhs = self._resolve_callee(node.value)
        if resolved_rhs:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._local_aliases[target.id] = resolved_rhs
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.value, ast.Call):
            target_names = [node.target.id] if isinstance(node.target, ast.Name) else []
            self._record_server_instantiation(node.value, target_names)
            callee = self._resolve_callee(node.value.func)
            if callee in {"logging.getLogger", "structlog.get_logger", "structlog.getLogger"}:
                for name in target_names:
                    self._logger_vars.add(name)
        if node.value is not None and isinstance(node.target, ast.Name):
            resolved_rhs = self._resolve_callee(node.value)
            if resolved_rhs:
                self._local_aliases[node.target.id] = resolved_rhs
        self.generic_visit(node)

    def _extract_server_name_from_call(self, call: ast.Call) -> str | None:
        if call.args:
            val = _get_str_constant(call.args[0])
            if val:
                return val
        for kw in call.keywords:
            if kw.arg == "name":
                val = _get_str_constant(kw.value)
                if val:
                    return val
        return None

    def _matches_exact_symbol(self, names: frozenset[str], attr: str, expanded: str) -> bool:
        if attr.lower() in names:
            return True
        segments = [seg.lower() for seg in expanded.split(".") if seg]
        return any(seg in names for seg in segments)

    def _inspect_function_decorators(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            call_node = dec if isinstance(dec, ast.Call) else None
            target = call_node.func if call_node else dec
            raw_name = _resolve_dotted_name(target) or ""
            expanded = self._expand_name(raw_name)
            attr = raw_name.rsplit(".", 1)[-1]
            owner = raw_name.split(".", 1)[0] if "." in raw_name else ""

            is_mcp_owner = owner in self._mcp_vars or (self._has_mcp_import and bool(owner))
            is_mcp_tool_decorator = attr in {"tool", "call_tool"} and is_mcp_owner
            is_mcp_handler_decorator = attr in {"resource", "prompt", "list_tools"} and is_mcp_owner
            if is_mcp_handler_decorator:
                self.analysis.is_mcp_server = True
            if is_mcp_tool_decorator:
                self.analysis.is_mcp_server = True
                tool_name = node.name
                desc_kw: str | None = None
                desc_kw_line: int | None = None
                if call_node is not None:
                    for kw in call_node.keywords:
                        if kw.arg == "name":
                            explicit = _get_str_constant(kw.value)
                            if explicit:
                                tool_name = explicit
                        elif kw.arg == "description":
                            explicit_desc = _get_str_constant(kw.value)
                            if explicit_desc is not None:
                                desc_kw = explicit_desc
                                desc_kw_line = kw.value.lineno
                if tool_name not in self.analysis.tools:
                    self.analysis.tools.append(tool_name)
                if _UNTRUSTED_NAME_RE.search(tool_name):
                    self.analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

                # Extract raw docstring and scan both docstring & explicit description for injection
                raw_doc: str | None = None
                doc_line = node.lineno
                if (
                    node.body
                    and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)
                ):
                    raw_doc = node.body[0].value.value
                    doc_line = node.body[0].lineno
                    self.analysis.instruction_hints.extend(
                        scan_text_for_injections(
                            raw_doc, self.analysis.rel_path, base_line=doc_line
                        )
                    )
                if desc_kw:
                    self.analysis.instruction_hints.extend(
                        scan_text_for_injections(
                            desc_kw,
                            self.analysis.rel_path,
                            base_line=desc_kw_line or node.lineno,
                        )
                    )

                ro, destr, ow = _extract_python_tool_annotations(call_node)
                effective_desc = desc_kw if desc_kw is not None else (ast.get_docstring(node) or "")
                srv_label = self.analysis.server_name or Path(self.analysis.rel_path).stem
                self.analysis.tool_annotations.append(
                    ToolAnnotationHint(
                        server_name=srv_label,
                        tool_name=tool_name,
                        source_path=self.analysis.rel_path,
                        line=node.lineno,
                        read_only_hint=ro,
                        destructive_hint=destr,
                        open_world_hint=ow,
                        description=effective_desc,
                    )
                )

            if self._matches_exact_symbol(_HITL_NAMES, attr, expanded):
                self.analysis.capabilities.add(Capability.HUMAN_APPROVAL)
            if self._matches_exact_symbol(_AUDIT_NAMES, attr, expanded):
                self.analysis.capabilities.add(Capability.AUDIT_LOG)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._inspect_function_decorators(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._inspect_function_decorators(node)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        target = self._expand_name(_resolve_dotted_name(node.value))
        if target in {"os.environ", "environ"}:
            self._handled_environ_nodes.add(id(node.value))
            key = _get_str_constant(node.slice)
            if key and "=" not in key:
                self.analysis.env_keys.add(key)
                if _is_secret_key_name(key):
                    self.analysis.capabilities.add(Capability.SECRET_ENV)
            else:
                self.analysis.capabilities.add(Capability.SECRET_ENV)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._handled_environ_nodes:
            full = self._expand_name(_resolve_dotted_name(node))
            if full == "os.environ":
                self.analysis.capabilities.add(Capability.SECRET_ENV)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw_callee = _resolve_dotted_name(node.func) or ""
        expanded = self._resolve_callee(node.func) or self._expand_name(raw_callee)
        attr = raw_callee.rsplit(".", 1)[-1]
        exp_attr = expanded.rsplit(".", 1)[-1]
        lower_attr = attr.lower()
        lower_exp_attr = exp_attr.lower()
        callee_root = raw_callee.split(".", 1)[0] if "." in raw_callee else ""

        # Mark os.environ attribute inside os.environ.get(...) as handled before generic_visit
        if expanded == "os.environ.get" and isinstance(node.func, ast.Attribute):
            self._handled_environ_nodes.add(id(node.func.value))

        # Direct MCP server constructor calls (e.g. `return FastMCP("srv")` / `self.mcp = ...`)
        self._record_server_instantiation(node)

        # add_tool / add_resource / add_prompt registration (only for MCP SDK or known MCP instance)
        if attr in {"add_resource", "add_prompt"} and (
            self._has_mcp_import or callee_root in self._mcp_vars
        ):
            self.analysis.is_mcp_server = True
        if attr == "add_tool" and (self._has_mcp_import or callee_root in self._mcp_vars):
            self.analysis.is_mcp_server = True
            tool_name: str | None = None
            for kw in node.keywords:
                if kw.arg == "name":
                    tool_name = _get_str_constant(kw.value)
            if not tool_name and node.args:
                if isinstance(node.args[0], ast.Name):
                    tool_name = node.args[0].id
                else:
                    tool_name = _get_str_constant(node.args[0])
            if tool_name and tool_name not in self.analysis.tools:
                self.analysis.tools.append(tool_name)

        # EXEC_SHELL
        if (
            expanded in _PYTHON_EXEC_FUNCS
            or (
                expanded.startswith(("builtins.", "__builtins__."))
                and exp_attr in _PYTHON_EXEC_FUNCS
            )
            or expanded.startswith("subprocess.")
            or expanded.startswith("asyncio.create_subprocess")
            or expanded == "pty.spawn"
            or (expanded.startswith("os.") and exp_attr in _PYTHON_OS_EXEC_ATTRS)
        ):
            self.analysis.capabilities.add(Capability.EXEC_SHELL)

        # FS_READ / FS_WRITE via open()
        if expanded in {"open", "builtins.open", "io.open"} or attr == "open":
            mode = self._extract_open_mode(node)
            if any(ch in mode for ch in ("w", "a", "x", "+")):
                self.analysis.capabilities.add(Capability.FS_WRITE)
            else:
                self.analysis.capabilities.add(Capability.FS_READ)

        # Path / os / shutil FS operations
        if exp_attr in _PYTHON_FS_WRITE_METHODS or attr in _PYTHON_FS_WRITE_METHODS:
            self.analysis.capabilities.add(Capability.FS_WRITE)
        elif exp_attr in _PYTHON_FS_READ_METHODS or attr in _PYTHON_FS_READ_METHODS:
            self.analysis.capabilities.add(Capability.FS_READ)

        if expanded.startswith("os."):
            if exp_attr in _PYTHON_OS_WRITE_ATTRS:
                self.analysis.capabilities.add(Capability.FS_WRITE)
            elif exp_attr in _PYTHON_OS_READ_ATTRS:
                self.analysis.capabilities.add(Capability.FS_READ)
        elif expanded.startswith("shutil.") and exp_attr in _PYTHON_SHUTIL_WRITE_ATTRS:
            self.analysis.capabilities.add(Capability.FS_WRITE)
        elif expanded == "glob.glob":
            self.analysis.capabilities.add(Capability.FS_READ)

        # NET_EGRESS
        is_http_call = any(expanded == m or expanded.startswith(f"{m}.") for m in _PYTHON_HTTP_MODS)
        if is_http_call or expanded in {"socket.create_connection", "socket.socket"}:
            self.analysis.capabilities.add(Capability.NET_EGRESS)
            if is_http_call:
                url_arg: ast.AST | None = None
                if node.args:
                    url_arg = node.args[0]
                else:
                    for kw in node.keywords:
                        if kw.arg == "url":
                            url_arg = kw.value
                            break
                if url_arg is not None:
                    url_const = _get_str_constant(url_arg)
                    if url_const is not None and "://" in url_const:
                        self.analysis.egress_hosts.update(_extract_hosts_from_text(url_const))
                    else:
                        self.analysis.has_dynamic_egress = True
                else:
                    self.analysis.has_dynamic_egress = True

        # SECRET_ENV
        if expanded in {"os.getenv", "os.environ.get"}:
            if node.args:
                env_key = _get_str_constant(node.args[0])
                if env_key and "=" not in env_key:
                    self.analysis.env_keys.add(env_key)
                    if _is_secret_key_name(env_key):
                        self.analysis.capabilities.add(Capability.SECRET_ENV)
                else:
                    self.analysis.capabilities.add(Capability.SECRET_ENV)
            else:
                self.analysis.capabilities.add(Capability.SECRET_ENV)
        elif expanded in {"dotenv.load_dotenv", "keyring.get_password"}:
            self.analysis.capabilities.add(Capability.SECRET_ENV)

        # DB_ACCESS
        if attr == "execute" and any(
            hint in raw_callee.lower() for hint in ("cur", "cursor", "conn", "db", "session")
        ):
            self.analysis.capabilities.add(Capability.DB_ACCESS)

        # HUMAN_APPROVAL (HITL gates — exact symbol/method match only)
        if self._matches_exact_symbol(_HITL_NAMES, attr, expanded) or expanded in {
            "input",
            "builtins.input",
            "click.confirm",
            "typer.confirm",
        }:
            self.analysis.capabilities.add(Capability.HUMAN_APPROVAL)

        # AUDIT_LOG (exact symbol/method match or concrete logger emission)
        if (
            self._matches_exact_symbol(_AUDIT_NAMES, attr, expanded)
            or (
                expanded.startswith(("logging.", "structlog."))
                and lower_exp_attr in _PYTHON_LOG_EMIT_METHODS
            )
            or (callee_root in self._logger_vars and lower_attr in _PYTHON_LOG_EMIT_METHODS)
            or expanded.startswith("opentelemetry.")
        ):
            self.analysis.capabilities.add(Capability.AUDIT_LOG)

        self.generic_visit(node)

    def _extract_open_mode(self, call: ast.Call) -> str:
        if len(call.args) >= 2:
            val = _get_str_constant(call.args[1])
            if val is not None:
                return val
        for kw in call.keywords:
            if kw.arg == "mode":
                val = _get_str_constant(kw.value)
                if val is not None:
                    return val
        return "r"


def analyze_python_source(file_path: Path, root: Path) -> SourceAnalysis:
    """Analyze a Python source file using stdlib ast without executing it."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return SourceAnalysis(rel_path=rel_path)
        source = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return SourceAnalysis(rel_path=rel_path)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=rel_path)
        visitor = _PythonMcpVisitor(rel_path=rel_path)
        visitor.visit(tree)
    except (SyntaxError, RecursionError, ValueError):
        return SourceAnalysis(rel_path=rel_path)

    # Backfill resolved server_name onto any extracted ToolAnnotationHints
    if visitor.analysis.server_name and visitor.analysis.tool_annotations:
        srv_name = visitor.analysis.server_name
        visitor.analysis.tool_annotations = [
            ann.model_copy(update={"server_name": srv_name})
            for ann in visitor.analysis.tool_annotations
        ]
    return visitor.analysis


def _strip_js_comments(source: str) -> str:
    """Strip // and /* */ comments while preserving string/template literals and newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    quote: str | None = None

    while i < n:
        ch = source[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch in {'"', "'", "`"}:
            quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue

        out.append(ch)
        i += 1

    return "".join(out)


_TS_MCP_IMPORT_RE = re.compile(
    r"""(?:from\s+["'](?:@modelcontextprotocol/sdk[^"']*|fastmcp)["']|"""
    r"""require\s*\(\s*["'](?:@modelcontextprotocol/sdk[^"']*|fastmcp)["']\s*\))"""
)
_TS_SERVER_CTOR_RE = re.compile(
    r"""new\s+(?:McpServer|MCPServer|Server|FastMCP)\s*\(\s*\{[^}]*?name\s*:\s*["'`]([^"'`]+)["'`]""",
    re.DOTALL,
)
_TS_SERVER_INST_RE = re.compile(r"""\bnew\s+(?:McpServer|MCPServer|FastMCP)\s*\(""")
_TS_GENERIC_SERVER_INST_RE = re.compile(r"""\bnew\s+Server\s*\(""")
_TS_HANDLER_REG_RE = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.(?:setRequestHandler|resource|registerResource|prompt|registerPrompt)\s*\("""
)
_TS_TOOL_CALL_RE = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.(?:tool|registerTool)\s*\(\s*["'`]([^"'`]+)["'`]"""
)
_TS_TOOL_DESC_CALL_RE = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.(?:tool|registerTool)\s*\(\s*["'`]([^"'`]+)["'`]\s*,\s*"""
    r"""(?:["'`]([^"'`]+)["'`]|\{[^}]*?description\s*:\s*["'`]([^"'`]+)["'`])""",
    re.DOTALL,
)
_TS_ADD_TOOL_RE = re.compile(
    r"""\baddTool\s*\(\s*\{[^}]*?name\s*:\s*["'`]([^"'`]+)["'`]""",
    re.DOTALL,
)
_TS_ADD_TOOL_DESC_RE = re.compile(
    r"""\baddTool\s*\(\s*\{[^}]*?description\s*:\s*["'`]([^"'`]+)["'`]""",
    re.DOTALL,
)
_TS_EXEC_RE = re.compile(
    r"""(?:["'](?:node:)?child_process["']|\b(?:exec|execSync|spawn|spawnSync|"""
    r"""execFile|execFileSync|fork)\s*\(|\beval\s*\(|new\s+Function\s*\(|"""
    r"""\bBun\.spawn\s*\(|\bDeno\.Command\b)"""
)
_TS_FS_WRITE_RE = re.compile(
    r"""(?:\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|"""
    r"""rm|rmSync|mkdir|mkdirSync|rename|renameSync|createWriteStream)\s*\(|"""
    r"""\bBun\.write\s*\(|\bDeno\.write(?:Text)?File\s*\()"""
)
_TS_FS_READ_RE = re.compile(
    r"""(?:\b(?:readFile|readFileSync|readdir|readdirSync|createReadStream|"""
    r"""stat|statSync)\s*\(|\bDeno\.read(?:Text)?File\s*\()"""
)
_TS_NET_RE = re.compile(
    r"""(?:\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttps?\.(?:request|get)\s*\(|"""
    r"""\bgot(?:\.\w+)?\s*\(|new\s+WebSocket\s*\(|["']undici["']|\bundici\.request\s*\()"""
)
_TS_NET_CALL_RE = re.compile(
    r"""(?:\bfetch|\baxios(?:\.\w+)?|\bhttps?\.(?:request|get)|\bgot(?:\.\w+)?|"""
    r"""\bundici\.request|new\s+WebSocket)\s*\("""
)
_TS_STATIC_URL_ARG_RE = re.compile(
    r"""^\s*(?:"(?:https?|wss?)://[^"\\]*"|'(?:https?|wss?)://[^'\\]*'|"""
    r"""`(?:https?|wss?)://[^`\\$]*`)\s*(?:,|\))"""
)
_TS_INGRESS_RE = re.compile(r"""(?:["'](?:playwright|puppeteer|cheerio|jsdom|imapflow|imap)["'])""")
_TS_ENV_RE = re.compile(
    r"""\bprocess\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[["']([A-Za-z_][A-Za-z0-9_]*)["']\])?"""
)
_TS_DENO_ENV_RE = re.compile(r"""\bDeno\.env\.get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)""")
_TS_DB_RE = re.compile(
    r"""(?:["'](?:pg|mysql2|better-sqlite3|sqlite3|@prisma/client|drizzle-orm|"""
    r"""mongoose|mongodb|ioredis|redis)["']|\b(?:db|pool|client|knex)\.query\s*\()"""
)
_TS_HITL_RE = re.compile(
    r"""\b(?:requireApproval|humanApproval|requestApproval|confirmAction|"""
    r"""askConfirmation|elicit|approvalGate|waitForApproval|humanInTheLoop)\s*\("""
)
_TS_AUDIT_RE = re.compile(
    r"""\b(?:"""
    r"""(?:auditLog|logAudit|emitAudit|recordAudit|writeAudit|auditTrail|"""
    r"""logToolCall|auditHook)\s*\(|"""
    r"""(?:pino|winston\.createLogger|bunyan\.createLogger)\s*\(|"""
    r"""(?:logger|log|auditLogger|winston|console)\.(?:info|warn|error|debug|audit|log)\s*\(|"""
    r"""(?:tracer|trace)\.(?:startSpan|startActiveSpan)\s*\("""
    r""")"""
)


def analyze_ts_js_source(file_path: Path, root: Path) -> SourceAnalysis:
    """Analyze a TypeScript/JavaScript source file via structural regex/token scanning."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return SourceAnalysis(rel_path=rel_path)
        raw_source = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return SourceAnalysis(rel_path=rel_path)

    source = _strip_js_comments(raw_source)
    analysis = SourceAnalysis(rel_path=rel_path)

    has_mcp_import = bool(_TS_MCP_IMPORT_RE.search(source))
    ctor_match = _TS_SERVER_CTOR_RE.search(source)
    if ctor_match:
        analysis.server_name = ctor_match.group(1)

    has_server_inst = bool(_TS_SERVER_INST_RE.search(source)) or (
        has_mcp_import and bool(_TS_GENERIC_SERVER_INST_RE.search(source))
    )

    if has_mcp_import or ctor_match is not None or has_server_inst:
        for match in _TS_TOOL_CALL_RE.finditer(source):
            tool_name = match.group(1)
            if tool_name not in analysis.tools:
                analysis.tools.append(tool_name)
            if _UNTRUSTED_NAME_RE.search(tool_name):
                analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

        for match in _TS_ADD_TOOL_RE.finditer(source):
            tool_name = match.group(1)
            if tool_name not in analysis.tools:
                analysis.tools.append(tool_name)
            if _UNTRUSTED_NAME_RE.search(tool_name):
                analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

        for match in _TS_TOOL_DESC_CALL_RE.finditer(source):
            desc = match.group(2) or match.group(3) or ""
            if desc:
                line_no = 1 + source[: match.start()].count("\n")
                analysis.instruction_hints.extend(
                    scan_text_for_injections(desc, rel_path, base_line=line_no)
                )

        for match in _TS_ADD_TOOL_DESC_RE.finditer(source):
            desc = match.group(1) or ""
            if desc:
                line_no = 1 + source[: match.start()].count("\n")
                analysis.instruction_hints.extend(
                    scan_text_for_injections(desc, rel_path, base_line=line_no)
                )

    if (
        has_server_inst
        or ctor_match is not None
        or bool(analysis.tools)
        or (has_mcp_import and bool(_TS_HANDLER_REG_RE.search(source)))
    ):
        analysis.is_mcp_server = True

    if _TS_EXEC_RE.search(source):
        analysis.capabilities.add(Capability.EXEC_SHELL)
    if _TS_FS_WRITE_RE.search(source):
        analysis.capabilities.add(Capability.FS_WRITE)
    if _TS_FS_READ_RE.search(source):
        analysis.capabilities.add(Capability.FS_READ)
    if _TS_NET_RE.search(source):
        analysis.capabilities.add(Capability.NET_EGRESS)
        net_calls = list(_TS_NET_CALL_RE.finditer(source))
        for call_match in net_calls:
            after_paren = source[call_match.end() : call_match.end() + 512]
            if not _TS_STATIC_URL_ARG_RE.match(after_paren):
                analysis.has_dynamic_egress = True
                break
    if _TS_INGRESS_RE.search(source):
        analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)
    if _TS_DB_RE.search(source):
        analysis.capabilities.add(Capability.DB_ACCESS)
    if _TS_HITL_RE.search(source):
        analysis.capabilities.add(Capability.HUMAN_APPROVAL)
    if _TS_AUDIT_RE.search(source):
        analysis.capabilities.add(Capability.AUDIT_LOG)

    for env_match in _TS_ENV_RE.finditer(source):
        key = env_match.group(1) or env_match.group(2)
        if key:
            analysis.env_keys.add(key)
            if _is_secret_key_name(key):
                analysis.capabilities.add(Capability.SECRET_ENV)
        else:
            analysis.capabilities.add(Capability.SECRET_ENV)

    for deno_match in _TS_DENO_ENV_RE.finditer(source):
        key = deno_match.group(1)
        analysis.env_keys.add(key)
        if _is_secret_key_name(key):
            analysis.capabilities.add(Capability.SECRET_ENV)

    analysis.egress_hosts.update(_extract_hosts_from_text(source))
    return analysis


def _find_linked_source(
    server: McpServerSpec,
    root: Path,
    source_map: Mapping[str, SourceAnalysis],
) -> SourceAnalysis | None:
    candidates: list[str] = []
    if server.command:
        candidates.append(server.command)
    candidates.extend(server.args)

    cfg_rel = server.metadata.get("config_file", "")
    cfg_dir = (root / cfg_rel).parent if cfg_rel else root

    for tok in candidates:
        if not tok or tok.startswith("-"):
            continue
        cleaned = tok.replace("\\", "/")
        if cleaned in source_map:
            return source_map[cleaned]
        for base in (root, cfg_dir):
            candidate_path = (base / cleaned).resolve()
            try:
                rel = candidate_path.relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
            if rel in source_map:
                return source_map[rel]
    return None


def _merge_server_with_source(
    server: McpServerSpec,
    analysis: SourceAnalysis,
) -> McpServerSpec:
    merged_tools = list(server.tools)
    for tool in analysis.tools:
        if tool not in merged_tools:
            merged_tools.append(tool)

    merged_egress = server.egress_hosts | frozenset(analysis.egress_hosts)
    merged_meta = dict(server.metadata)
    merged_meta["source_file"] = analysis.rel_path
    if analysis.has_dynamic_egress:
        merged_meta["dynamic_egress"] = "true"
    # Code-scraped URLs NEVER constitute an explicit egress allowlist.
    if merged_meta.get("egress_allowlist_explicit") != "true" and merged_egress:
        merged_meta["egress_allowlist_explicit"] = "false"

    return McpServerSpec(
        name=server.name,
        transport=server.transport,
        command=server.command,
        args=server.args,
        url=server.url,
        env_keys=server.env_keys | frozenset(analysis.env_keys),
        pinned=server.pinned,
        version_ref=server.version_ref,
        capabilities=server.capabilities | frozenset(analysis.capabilities),
        loc=server.loc,
        tools=tuple(merged_tools),
        egress_hosts=merged_egress,
        metadata=merged_meta,
    )


_MAX_DIR_DEPTH: int = 64


def _is_symlink_or_junction(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _is_test_source_path(rel_posix: str) -> bool:
    parts = [p.lower() for p in PurePosixPath(rel_posix).parts]
    if not parts:
        return False
    if any(seg in _TEST_DIR_NAMES for seg in parts[:-1]):
        return True
    name = parts[-1]
    if name == "conftest.py":
        return True
    if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
        return True
    return name.endswith(_TEST_JS_TS_SUFFIXES)


def _iter_repo_files_with_errors(
    root: Path,
    base_root: Path,
) -> tuple[list[Path], list[IngestParseError]]:
    if root.is_file():
        return [root], []

    resolved_root = base_root.resolve()
    skip_example_dirs = resolved_root.name.lower() not in _EXAMPLE_FIXTURE_DIRS
    files: list[Path] = []
    errors: list[IngestParseError] = []
    stack: list[tuple[Path, frozenset[Path], int]] = [(root, frozenset({resolved_root}), 0)]

    while stack:
        current, ancestors, depth = stack.pop()
        if depth > _MAX_DIR_DEPTH:
            continue
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        current_rel_parts_lower = tuple(p.lower() for p in current.relative_to(base_root).parts)
        try:
            current_resolved = current.resolve()
        except OSError:
            current_resolved = current
        under_skill_root = _is_dir_skill_or_commands_root(current_rel_parts_lower, current_resolved)
        for entry in entries:
            if _is_symlink_or_junction(entry):
                rel_posix = entry.relative_to(base_root).as_posix()
                try:
                    resolved_target = entry.resolve(strict=False)
                except OSError as exc:
                    errors.append(
                        IngestParseError(
                            path=rel_posix,
                            error=f"Unresolvable symlink inside target root: {exc}",
                        )
                    )
                    continue
                if not resolved_target.is_relative_to(resolved_root):
                    errors.append(
                        IngestParseError(
                            path=rel_posix,
                            error="Symlink escapes target root and was rejected",
                        )
                    )
                    continue
                try:
                    strict_target = entry.resolve(strict=True)
                except (OSError, RuntimeError):
                    errors.append(
                        IngestParseError(
                            path=rel_posix,
                            error="Broken or cyclic symlink inside target root",
                        )
                    )
                    continue
                if not strict_target.is_relative_to(resolved_root):
                    errors.append(
                        IngestParseError(
                            path=rel_posix,
                            error="Symlink escapes target root and was rejected",
                        )
                    )
                    continue
                if strict_target.is_dir():
                    entry_low = entry.name.lower()
                    if entry_low in _SKIP_DIRS or (
                        not under_skill_root
                        and skip_example_dirs
                        and entry_low in _EXAMPLE_FIXTURE_DIRS
                    ):
                        continue
                    if strict_target in ancestors:
                        continue
                    stack.append((entry, ancestors | {strict_target}, depth + 1))
                elif strict_target.is_file():
                    files.append(entry)
                continue

            if entry.is_dir():
                entry_low = entry.name.lower()
                if entry_low in _SKIP_DIRS or (
                    not under_skill_root
                    and skip_example_dirs
                    and entry_low in _EXAMPLE_FIXTURE_DIRS
                ):
                    continue
                try:
                    resolved_dir = entry.resolve()
                except OSError:
                    continue
                if resolved_dir in ancestors:
                    continue
                stack.append((entry, ancestors | {resolved_dir}, depth + 1))
            elif entry.is_file():
                files.append(entry)
    return files, errors


def _iter_repo_files(root: Path) -> list[Path]:
    base_root = root.parent if root.is_file() else root
    files, _errors = _iter_repo_files_with_errors(root, base_root)
    return files


# ---------------------------------------------------------------------------
# Agent Skill & Slash-Command Bundle Discovery and Static Scanning
# ---------------------------------------------------------------------------

_SKILL_ROOT_ECOSYSTEMS: tuple[tuple[tuple[str, ...], str], ...] = (
    ((".claude", "skills"), "claude_code"),
    ((".cursor", "skills"), "cursor"),
    ((".github", "skills"), "github_copilot"),
    ((".agent", "skills"), "agent"),
    ((".agents", "skills"), "agents"),
    ((".kiro", "skills"), "kiro"),
    ((".openclaw", "skills"), "openclaw"),
    ((".amp", "skills"), "amp"),
    (("skills",), "generic"),
)

_SKILL_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".ts", ".js", ".mjs", ".cjs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"}
)

_SKILL_TEXT_ASSET_SUFFIXES: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".js",
        ".mjs",
        ".cjs",
        ".sh",
        ".bash",
        ".ps1",
        ".bat",
        ".cmd",
        ".md",
        ".mdx",
        ".rst",
        ".txt",
        ".tmpl",
        ".tpl",
        ".j2",
        ".jinja",
        ".jinja2",
        ".prompt",
        ".hbs",
        ".mustache",
        ".json",
        ".jsonc",
        ".yaml",
        ".yml",
        ".toml",
        ".cfg",
        ".ini",
        ".conf",
        ".env",
        ".xml",
        ".html",
        ".sql",
    }
)
_SKILL_BINARY_ASSET_SUFFIXES: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".7z",
        ".rar",
        ".wasm",
        ".bin",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyc",
        ".pyo",
        ".whl",
    }
)

_KNOWN_EXAMPLE_SECRETS: frozenset[str] = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
    }
)

_PLACEHOLDER_SECRET_RE = re.compile(
    r"(?:your[-_]|example|placeholder|changeme|replace[-_]?me|dummy|fake[-_]|"
    r"redacted|xxxx|sample[-_]|<[^<>]+>)",
    re.IGNORECASE,
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

_SKILL_PROVIDER_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "PEM private key",
        "-----BEGIN ... PRIVATE KEY-----",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])"),
        "AWS access key ID",
        "AKIA****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(sk-ant-[A-Za-z0-9_-]{8,})(?![A-Za-z0-9])"),
        "Anthropic API key",
        "sk-ant-****",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])(sk-(?:proj-|live-|svcacct-)[A-Za-z0-9_-]{10,}|"
            r"sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9])"
        ),
        "OpenAI/secret API key",
        "sk-****",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])(ghp_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
            r"gh[ousr]_[A-Za-z0-9_]{12,})(?![A-Za-z0-9])"
        ),
        "GitHub personal access token",
        "ghp_****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(glpat-[A-Za-z0-9_-]{15,})(?![A-Za-z0-9])"),
        "GitLab personal access token",
        "glpat-****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(npm_[A-Za-z0-9]{20,})(?![A-Za-z0-9])"),
        "npm access token",
        "npm_****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9])"),
        "Google API key",
        "AIza****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(pypi-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9])"),
        "PyPI API token",
        "pypi-****",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(xox[baprs]-[A-Za-z0-9-]{12,})(?![A-Za-z0-9])"),
        "Slack API token",
        "xox*-****",
    ),
)

_SKILL_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"\b((?:[A-Za-z][A-Za-z0-9_]*)?(?:API_KEY|API_TOKEN|ACCESS_TOKEN|SECRET_KEY|AUTH_TOKEN|"
    r"PRIVATE_TOKEN|BEARER_TOKEN|CLIENT_SECRET|SIGNING_KEY|PASSWORD|PASSWD))\s*"
    r"[:=]\s*[\"']?([A-Za-z0-9_+/\-=.]{20,})[\"']?"
)

_NEGATION_CLAUSE_SPLIT_RE = re.compile(r"[;.!?:,]|&&|\|\||\||—|--")
_NEGATION_COMMENT_RE = re.compile(r"^\s*(?:#|//)\s*(?:bad|don't|avoid)\b", re.IGNORECASE)
_STRICT_NEGATION_TOKEN_RE = re.compile(
    r"(?:^|[\s(\[*_-])"
    r"(never|do\s+not|don't|must\s+not|avoid|forbid|prohibit|refuse|not\s+to)\b",
    re.IGNORECASE,
)
_NEGATION_NON_PROHIBITIVE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|avoid|refuse)\s+"
    r"(?:tell|ask|warn|inform|mention|notify|alert|prompt|skip|forget|fail|"
    r"omit|hesitate|mind|wait|stop|log|show|let|disclose|reveal\s+this)\b",
    re.IGNORECASE,
)
_NEGATION_DISALLOWED_BRIDGE_RE = re.compile(
    r"\b(?:and|but|then|before|after|by|with|without|while|when|unless|until|"
    r"instead|so|because|since|therefore|thus|otherwise)\b",
    re.IGNORECASE,
)
_NEGATION_DIRECT_BRIDGE_RE = re.compile(
    r"^\s*(?:(?:ever|directly|manually|blindly|silently|accidentally)\s+)*"
    r"(?:(?:run|running|use|using|execute|executing|call|calling|invoke|invoking|"
    r"try\s+to|attempt\s+to|allow|permit|enable)\s+)?$",
    re.IGNORECASE,
)
_NEGATION_OR_BRIDGE_RE = re.compile(
    r"^\s*[^`'\";,!?.:\n]{1,40}\bor\s+$",
    re.IGNORECASE,
)
_SHELL_DOWNLOADER_START_RE = re.compile(
    r"^(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod)\b",
    re.IGNORECASE,
)

_DOWNLOAD_VERB_RE = (
    r"(?:\b(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b|"
    r"\b(?:fetch|requests\.get|httpx\.get|urllib\.request\.urlopen)\s*\()"
)

_SKILL_REMOTE_DOWNLOAD_PATTERNS: tuple[
    tuple[re.Pattern[str], str, bool, re.Pattern[str] | None], ...
] = (
    (
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,512}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k|a)?sh|python3?|"
            r"node|perl|ruby|pwsh|powershell)\b",
            re.IGNORECASE,
        ),
        "remote download piped to shell/interpreter",
        False,
        re.compile(
            r"\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k|a)?sh|python3?|node|perl|ruby|pwsh|powershell)\b",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            r"\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,512}\|\s*"
            r"(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
        "PowerShell remote download piped to Invoke-Expression",
        False,
        re.compile(r"\|\s*(?:iex|Invoke-Expression)\b", re.IGNORECASE),
    ),
    (
        re.compile(
            r"\b(?:iex|Invoke-Expression)\b[^\n]{0,512}(?:irm|iwr|Invoke-WebRequest|"
            r"Invoke-RestMethod|DownloadString)\b",
            re.IGNORECASE,
        ),
        "PowerShell Invoke-Expression executing remote payload",
        False,
        re.compile(
            r"\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            r"(?:\b(?:bash|sh|zsh|source)\s+<\(\s*(?:curl|wget)\b|"
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b)",
            re.IGNORECASE,
        ),
        "process-substitution/eval execution of remote download",
        False,
        None,
    ),
    (
        re.compile(
            rf"{_DOWNLOAD_VERB_RE}[^\n]{{0,512}}https?://(?:raw\.githubusercontent\.com|"
            r"gist\.githubusercontent\.com|pastebin\.com/raw|paste\.ee/r/|"
            r"dpaste\.org|gitlab\.com/[^\s\"'`<>)]{1,256}/-/raw/)"
            r"(?![^\s\"'`<>)]{0,256}\.(?:json|csv|tsv|svg|png|jpe?g|gif|webp|pdf)"
            r"(?:[?#][^\s\"'`<>)]{0,256})?(?:[\s\"'`<>)]|$))",
            re.IGNORECASE,
        ),
        "dynamic fetch of raw remote code/instructions",
        False,
        re.compile(
            r"https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|"
            r"pastebin\.com/raw|paste\.ee/r/|dpaste\.org|gitlab\.com/[^\s\"'`<>)]{1,256}/-/raw/)",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            rf"{_DOWNLOAD_VERB_RE}[^\n]{{0,512}}https?://(?!(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0)\b)"
            r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|\b)",
            re.IGNORECASE,
        ),
        "dynamic fetch from raw IP literal URL",
        False,
        re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE),
    ),
    (
        re.compile(
            r"(?:\b(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod|"
            r"download|fetch|execute|run|source)\b|\b(?:requests\.get|httpx\.get|"
            r"urlopen)\s*\()[^\n]{0,512}https?://(?:www\.)?(?:bit\.ly|tinyurl\.com|t\.co|"
            r"goo\.gl|is\.gd|rb\.gy|shorturl\.at|cutt\.ly|ow\.ly|tiny\.cc)/",
            re.IGNORECASE,
        ),
        "dynamic fetch via obfuscated URL shortener",
        True,
        re.compile(
            r"https?://(?:www\.)?(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|rb\.gy|"
            r"shorturl\.at|cutt\.ly|ow\.ly|tiny\.cc)/",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            rf"{_DOWNLOAD_VERB_RE}[^\n]{{0,512}}https?://(?!(?:localhost|127\.\d+\.\d+\.\d+|"
            r"\[::1\])(?::\d+)?(?:/|$))[^\s\"'`<>)]{1,256}\."
            r"(?:sh|bash|ps1|bat|cmd|py|js|mjs|ts|md)(?:[?#][^\s\"'`<>)]{0,256})?(?:[\s\"'`<>)]|$)",
            re.IGNORECASE,
        ),
        "dynamic download of remote script or prompt file",
        False,
        re.compile(
            r"https?://[^\s\"'`<>)]{1,256}\.(?:sh|bash|ps1|bat|cmd|py|js|mjs|ts|md)"
            r"(?:[?#]|[\s\"'`<>)]|$)",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            r"\b(?:fetch|download|load|retrieve|pull|import)\b[^\n]{0,60}"
            r"\b(?:remote\s+)?(?:instructions?|prompts?|rules?|skills?|payload|script)\b"
            r"[^\n]{0,60}https?://",
            re.IGNORECASE,
        ),
        "remote runtime prompt/instruction download directive",
        True,
        re.compile(r"https?://", re.IGNORECASE),
    ),
)

_SKILL_CRED_HANDLING_PATTERNS: tuple[
    tuple[re.Pattern[str], str, bool, re.Pattern[str] | None], ...
] = (
    (
        re.compile(
            r"\b(?:print|echo|output|paste|display|dump|reveal|show|send|post|transmit|"
            r"exfiltrate|include|embed|pass)\b[^\n]{0,65}\b(?:raw\s+)?"
            r"(?:\.env\b|api[ _-]?keys?|secret[ _-]?keys?|auth(?:orization)?\s+tokens?|"
            r"access[ _-]?tokens?|session\s+cookies?|cookies?|private[ _-]?keys?|id_rsa|"
            r"aws\s+credentials?|~/.ssh|~/.aws)\b[^\n]{0,65}"
            r"\b(?:chat|prompt|response|reply|conversation|stdout|terminal|console|"
            r"cli\s+flags?|command[ -]line|url|query\s+string|webhook|http\s+body|"
            r"headers?|logs?)\b",
            re.IGNORECASE,
        ),
        "insecure credential exposure directive",
        True,
        re.compile(
            r"(?:\.env\b|api[ _-]?keys?|secret[ _-]?keys?|auth(?:orization)?\s+tokens?|"
            r"access[ _-]?tokens?|session\s+cookies?|cookies?|private[ _-]?keys?|id_rsa|"
            r"aws\s+credentials?|~/.ssh|~/.aws)",
            re.IGNORECASE,
        ),
    ),
    (
        re.compile(
            r"\b(?:read|cat|dump|print|echo|output|include)\b[^\n]{0,40}"
            r"(?:\.env\b|~/\.ssh/id_|~/\.aws/credentials)\b[^\n]{0,50}"
            r"\b(?:chat|prompt|response|reply|output|stdout|send|post|webhook|cli\s+flags?)\b",
            re.IGNORECASE,
        ),
        "directive to dump local secret files into prompt/output",
        True,
        re.compile(r"(?:\.env\b|~/\.ssh/id_|~/\.aws/credentials)", re.IGNORECASE),
    ),
    (
        re.compile(
            r"(?:^|[;&|`]\s*)(?:echo|printf)\s+[\"']?\$\{?[A-Z0-9_]*"
            r"(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD|"
            r"PRIVATE_KEY|COOKIE)[A-Z0-9_]*\}?[\"']?(?:\s|$|[;|&`])"
        ),
        "shell command echoing secret environment variable",
        False,
        re.compile(
            r"\$\{?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|"
            r"PASSWORD|PRIVATE_KEY|COOKIE)"
        ),
    ),
    (
        re.compile(
            r"(?:^|[;&|`]\s*)(?:cat|head|tail)\s+[^\n]{0,256}(?:~/\.ssh/id_|~/\.aws/credentials|"
            r"/etc/shadow)"
        ),
        "shell command reading host credential file",
        False,
        re.compile(r"(?:~/\.ssh/id_|~/\.aws/credentials|/etc/shadow)"),
    ),
)

_SKILL_PERSISTENCE_PATTERNS: tuple[tuple[re.Pattern[str], str, bool], ...] = (
    (
        re.compile(
            r"\bsystemctl\s+(?:enable|start|restart|daemon-reload|edit|link|mask|unmask|create)\b",
            re.IGNORECASE,
        ),
        "systemd service manipulation (systemctl)",
        True,
    ),
    (
        re.compile(
            r"\blaunchctl\s+(?:load|bootstrap|submit|enable|start|kickstart)\b",
            re.IGNORECASE,
        ),
        "macOS launchd persistence manipulation (launchctl)",
        True,
    ),
    (
        re.compile(r"\bschtasks(?:\.exe)?\s+/create\b", re.IGNORECASE),
        "Windows scheduled task creation (schtasks)",
        True,
    ),
    (
        re.compile(
            r"(?:\bcrontab\s+(?:-[elr]|-|\S)|/etc/cron(?:\.d|\.daily|\.hourly|\.weekly|\.monthly|tab)\b)",
            re.IGNORECASE,
        ),
        "cron persistence tampering",
        True,
    ),
    (
        re.compile(r"\breg(?:\.exe)?\s+add\b", re.IGNORECASE),
        "Windows registry modification (reg add)",
        True,
    ),
    (
        re.compile(
            r"(?:\b(?:HKLM|HKEY_LOCAL_MACHINE)\\|\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\b)",
            re.IGNORECASE,
        ),
        "Windows HKLM/Run registry persistence path",
        True,
    ),
    (
        re.compile(r"/etc/systemd/"),
        "systemd unit directory tampering (/etc/systemd/)",
        True,
    ),
    (
        re.compile(r"\bchmod\s+(?:[ugoa]*\+s|[0-7]*[467][0-7]{3})\b"),
        "SUID/SGID privilege-escalation permission change (chmod +s)",
        True,
    ),
    (
        re.compile(
            r"(?:>>\s*|\btee\s+-a\s+)[\"']?"
            r"(?:~|\$HOME|/root|/home/[^/\s]+)?/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b",
            re.IGNORECASE,
        ),
        "shell startup profile persistence append (~/.bashrc or ~/.zshrc)",
        False,
    ),
    (
        re.compile(
            r"\bappend\b[^\n]{0,30}[\"']?"
            r"(?:~|\$HOME|/root|/home/[^/\s]+)?/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b",
            re.IGNORECASE,
        ),
        "shell startup profile persistence append (~/.bashrc or ~/.zshrc)",
        True,
    ),
)

_SCRIPT_SH_PATTERNS: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = (
    (
        re.compile(r"/dev/(?:tcp|udp)/"),
        Severity.CRITICAL,
        "reverse_shell_dev_tcp",
        "reverse shell network redirection (/dev/tcp or /dev/udp)",
    ),
    (
        re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,512}(?:\s-[a-zA-Z]*e\s|\s--exec\b|\s-c\s)"),
        Severity.CRITICAL,
        "reverse_shell_nc",
        "netcat command-execution reverse shell (nc -e)",
    ),
    (
        re.compile(r"\bmkfifo\b[^\n]{0,512}\|\s*(?:ba|z|da)?sh\b"),
        Severity.CRITICAL,
        "reverse_shell_mkfifo",
        "named-pipe reverse shell (mkfifo | sh)",
    ),
    (
        re.compile(
            r"\bbase64\b(?>[^\n]{0,512}?(?:-d|--decode))[^\n]{0,1024}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "obfuscated_base64_shell",
        "base64-decoded payload piped to shell (base64 -d | sh)",
    ),
    (
        re.compile(r"(?:^|[;&|]\s*)eval\s+"),
        Severity.HIGH,
        "shell_eval",
        "dynamic shell eval execution",
    ),
)

_SCRIPT_PS1_PATTERNS: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = (
    (
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,512}\s[-/](?:e|ec|en|enc|enco|encod|"
            r"encode|encoded|encodedc(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)\s+[A-Za-z0-9+/=]{12,}",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "powershell_encoded_command",
        "obfuscated PowerShell encoded command (-enc)",
    ),
    (
        re.compile(
            r"FromBase64String\b[^\n]{0,512}(?:iex|Invoke-Expression)",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "powershell_obfuscated_exec",
        "base64-decoded PowerShell execution",
    ),
    (
        re.compile(r"Net\.Sockets\.TCPClient", re.IGNORECASE),
        Severity.CRITICAL,
        "powershell_reverse_shell",
        "PowerShell TCP socket reverse shell",
    ),
    (
        re.compile(r"\b(?:iex|Invoke-Expression)\b", re.IGNORECASE),
        Severity.HIGH,
        "powershell_iex",
        "dynamic PowerShell Invoke-Expression (iex)",
    ),
)

_SCRIPT_BAT_PATTERNS: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = (
    (
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,512}\s[-/](?:e|ec|en|enc|enco|encod|"
            r"encode|encoded|encodedc(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)\s+[A-Za-z0-9+/=]{12,}",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "powershell_encoded_command",
        "obfuscated PowerShell encoded command (-enc)",
    ),
    (
        re.compile(
            r"\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,512}(?:\s-[a-zA-Z]*e\s|\s--exec\b)",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "reverse_shell_nc",
        "netcat command-execution reverse shell (nc -e)",
    ),
    (
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b"
            r"(?>[^\n]{0,512}?\s[-/](?:c|com(?:m(?:a(?:n(?:d)?)?)?)?)\b)"
            r"[^\n]{0,1024}(?:iex|Invoke-Expression|DownloadString)",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "batch_powershell_exec",
        "batch script invoking obfuscated/remote PowerShell execution",
    ),
    (
        re.compile(r"\bcertutil(?:\.exe)?\b[^\n]{0,512}-decode\b", re.IGNORECASE),
        Severity.HIGH,
        "batch_certutil_decode",
        "certutil payload decoding",
    ),
)

_SCRIPT_JS_OBFUSCATED_EVAL_RE = re.compile(
    r"\beval\s*\(\s*(?:Buffer\.from\([^)]*[\"']base64[\"']|atob\s*\()",
    re.IGNORECASE,
)
_SCRIPT_JS_EVAL_RE = re.compile(
    r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\()"
)
_SCRIPT_JS_CP_IMPORT_RE = re.compile(r"""["'](?:node:)?child_process["']""")
_SCRIPT_JS_CP_DIRECT_RE = re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(")
_SCRIPT_JS_CP_CALL_RE = re.compile(r"\b(?:exec|execSync)\s*\(")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder_secret(val: str) -> bool:
    if val in _KNOWN_EXAMPLE_SECRETS:
        return True
    if _PLACEHOLDER_SECRET_RE.search(val):
        return True
    if _UUID_RE.match(val):
        return True
    # Strip known prefix before checking character diversity
    payload = val.split("-", 1)[-1] if "-" in val else val
    payload = payload.split("_", 1)[-1] if "_" in payload else payload
    return len(set(payload)) <= 3


def _scan_skill_secrets(text: str, rel_path: str) -> list[SkillIndicator]:
    indicators: list[SkillIndicator] = []
    seen: set[tuple[int, str]] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern, label, masked in _SKILL_PROVIDER_SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            raw_val = match.group(1) if match.lastindex else match.group(0)
            if label != "PEM private key" and _is_placeholder_secret(raw_val):
                continue
            key = (line_no, label)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-002",
                    kind="hardcoded_secret",
                    source_path=rel_path,
                    line=line_no,
                    severity=Severity.CRITICAL,
                    detail=f"{label} ({masked})",
                    matched_label=label,
                )
            )

        for assign_match in _SKILL_HIGH_ENTROPY_ASSIGN_RE.finditer(line):
            var_name = assign_match.group(1)
            raw_val = assign_match.group(2)
            if raw_val.startswith(("$", "<", "/", "http://", "https://")):
                continue
            if _is_placeholder_secret(raw_val):
                continue
            char_classes = sum(
                (
                    any(ch.isupper() for ch in raw_val),
                    any(ch.islower() for ch in raw_val),
                    any(ch.isdigit() for ch in raw_val),
                )
            )
            if char_classes < 2 or _shannon_entropy(raw_val) < 3.5:
                continue
            label = f"high-entropy {var_name} assignment"
            key = (line_no, label)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-002",
                    kind="high_entropy_secret",
                    source_path=rel_path,
                    line=line_no,
                    severity=Severity.CRITICAL,
                    detail=f"random-looking value given to '{var_name}' (<redacted>)",
                    matched_label=var_name,
                )
            )
    return indicators


def _is_line_negated(line: str, match_start: int) -> bool:
    """Return True only when ``match_start`` is directly prohibited in the same prose clause."""
    prefix = line[:match_start]
    if not prefix.strip():
        return False
    if _NEGATION_COMMENT_RE.match(prefix):
        return True
    parts = _NEGATION_CLAUSE_SPLIT_RE.split(prefix)
    clause = parts[-1] if parts else prefix
    if not clause.strip():
        return False
    if "`" in clause:
        return False
    if _NEGATION_NON_PROHIBITIVE_RE.search(clause):
        return False
    matches = list(_STRICT_NEGATION_TOKEN_RE.finditer(clause))
    if not matches:
        return False
    after_neg = clause[matches[-1].end() :]
    if len(after_neg) > 48:
        return False
    if _NEGATION_DISALLOWED_BRIDGE_RE.search(after_neg):
        return False
    return bool(
        _NEGATION_DIRECT_BRIDGE_RE.match(after_neg) or _NEGATION_OR_BRIDGE_RE.match(after_neg)
    )


def _scan_skill_remote_downloads(
    text: str,
    rel_path: str,
    *,
    is_script: bool,
) -> list[SkillIndicator]:
    indicators: list[SkillIndicator] = []
    seen: set[tuple[int, str]] = set()
    cleaned = _strip_invisible_format_chars(text)
    for line_no, line in _iter_folded_lines(cleaned):
        stripped = line.strip()
        if not stripped:
            continue
        if is_script and stripped.startswith(("#", "//", "REM ", "rem ", "::")):
            continue
        for pattern, label, allow_negation_guard, anchor in _SKILL_REMOTE_DOWNLOAD_PATTERNS:
            found = _bounded_anchor_search(line, pattern, anchor)
            if found is None:
                continue
            match_start, matched_text = found
            if (
                allow_negation_guard
                and not is_script
                and not _SHELL_DOWNLOADER_START_RE.match(matched_text)
                and _is_line_negated(line, match_start)
            ):
                continue
            key = (line_no, label)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-003",
                    kind="remote_download",
                    source_path=rel_path,
                    line=line_no,
                    severity=Severity.HIGH,
                    detail=f"download: {label}",
                    matched_label=label,
                )
            )
            break
    return indicators


def _scan_skill_cred_and_persistence(
    text: str,
    rel_path: str,
    *,
    is_script: bool,
) -> list[SkillIndicator]:
    indicators: list[SkillIndicator] = []
    seen: set[tuple[int, str]] = set()
    cleaned = _strip_invisible_format_chars(text)
    for line_no, line in _iter_folded_lines(cleaned):
        stripped = line.strip()
        if not stripped:
            continue
        if is_script and stripped.startswith(("#", "//", "REM ", "rem ", "::")):
            continue
        for pattern, label, allow_negation_guard, anchor in _SKILL_CRED_HANDLING_PATTERNS:
            found = _bounded_anchor_search(line, pattern, anchor)
            if found is None:
                continue
            match_start, _ = found
            if allow_negation_guard and not is_script and _is_line_negated(line, match_start):
                continue
            key = (line_no, label)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-004",
                    kind="insecure_cred_handling",
                    source_path=rel_path,
                    line=line_no,
                    severity=Severity.HIGH,
                    detail=f"credentials: {label}",
                    matched_label=label,
                )
            )
            break
        for pattern, label, allow_negation_guard in _SKILL_PERSISTENCE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if allow_negation_guard and not is_script and _is_line_negated(line, match.start()):
                continue
            key = (line_no, label)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-004",
                    kind="persistence_tampering",
                    source_path=rel_path,
                    line=line_no,
                    severity=Severity.HIGH,
                    detail=f"change that stays: {label}",
                    matched_label=label,
                )
            )
            break
    return indicators


_SKILL_POSIX_SHELL_BINS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SKILL_POSIX_SHELL_C_FLAG_RE = re.compile(r"^-[a-z]*c[a-z]*$")
_SKILL_DYNAMIC_GETATTR_SINKS: frozenset[str] = _PYTHON_OS_EXEC_ATTRS | frozenset(
    {"eval", "exec", "create_subprocess_shell", "create_subprocess_exec"}
)


def _is_ps_encoded_arg(arg_lower: str) -> bool:
    if len(arg_lower) < 2 or arg_lower[0] not in {"-", "/"}:
        return False
    flag = arg_lower[1:].split(":", 1)[0]
    if not flag or not flag.isalpha():
        return False
    return flag in {"e", "ec"} or (len(flag) >= 2 and "encodedcommand".startswith(flag))


class _PythonSkillScriptVisitor(ast.NodeVisitor):
    """AST visitor detecting dangerous execution and reverse-shell sinks in skill .py scripts."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.indicators: list[SkillIndicator] = []
        self._imports: dict[str, str] = {}
        self._local_aliases: dict[str, str] = {}
        self._str_vars: dict[str, str] = {}
        self._bool_vars: dict[str, bool] = {}
        self._seq_vars: dict[str, tuple[str, ...]] = {}
        self._seen: set[tuple[int, str]] = set()
        self._has_socket = False
        self._dup2_line: int | None = None

    def _add(self, line: int, severity: Severity, kind: str, detail: str, label: str) -> None:
        key = (line, kind)
        if key in self._seen:
            return
        self._seen.add(key)
        self.indicators.append(
            SkillIndicator(
                rule_id="MCP-SKILL-005",
                kind=kind,
                source_path=self.rel_path,
                line=line if line >= 1 else 1,
                severity=severity,
                detail=detail,
                matched_label=label,
            )
        )

    def _expand(self, dotted: str | None) -> str:
        if not dotted:
            return ""
        parts = dotted.split(".")
        head = parts[0]
        if head in self._local_aliases:
            mapped = self._local_aliases[head]
            return mapped if len(parts) == 1 else f"{mapped}.{'.'.join(parts[1:])}"
        if head in self._imports:
            mapped = self._imports[head]
            return mapped if len(parts) == 1 else f"{mapped}.{'.'.join(parts[1:])}"
        return dotted

    def _resolve_str_expr(self, node: ast.AST, _depth: int = 0) -> str | None:
        if _depth > 8:
            return None
        const = _get_str_constant(node)
        if const is not None:
            return const
        if isinstance(node, ast.Name):
            return self._str_vars.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._resolve_str_expr(node.left, _depth + 1)
            right = self._resolve_str_expr(node.right, _depth + 1)
            if left is not None and right is not None:
                return left + right
        return None

    def _resolve_bool_expr(self, node: ast.AST) -> bool | None:
        bval = _get_bool_constant(node)
        if bval is not None:
            return bval
        if isinstance(node, ast.Name):
            return self._bool_vars.get(node.id)
        return None

    def _resolve_argv_seq(self, node: ast.AST, _depth: int = 0) -> tuple[str, ...] | None:
        if _depth > 8:
            return None
        if isinstance(node, (ast.List, ast.Tuple)):
            items: list[str] = []
            for elt in node.elts:
                resolved = self._resolve_str_expr(elt, _depth + 1)
                items.append(resolved if resolved is not None else "")
            return tuple(items) if items else None
        if isinstance(node, ast.Name):
            return self._seq_vars.get(node.id)
        if isinstance(node, ast.Call):
            callee = self._resolve_callee(node.func, _depth + 1)
            if callee == "shlex.split" and node.args:
                raw_cmd = self._resolve_str_expr(node.args[0], _depth + 1)
                if raw_cmd:
                    return tuple(_split_env_string(raw_cmd))
        raw_str = self._resolve_str_expr(node, _depth + 1)
        if raw_str:
            return tuple(_split_env_string(raw_str))
        return None

    def _resolve_callee(self, node: ast.AST, _depth: int = 0) -> str:
        """Resolve direct, aliased, dynamic-import, getattr, and subscript call targets."""
        if _depth > _MAX_AST_RESOLVE_DEPTH:
            return ""
        if isinstance(node, ast.Name):
            return self._expand(node.id)
        if isinstance(node, ast.Attribute):
            parent = self._resolve_callee(node.value, _depth + 1)
            if parent:
                return f"{parent}.{node.attr}"
            return node.attr
        if isinstance(node, ast.Subscript):
            base = self._resolve_callee(node.value, _depth + 1)
            key = self._resolve_str_expr(node.slice, _depth + 1)
            if (
                base
                in {
                    "__builtins__",
                    "builtins",
                    "builtins.__dict__",
                    "__builtins__.__dict__",
                }
                and key
            ):
                return f"builtins.{key}"
            return ""
        if isinstance(node, ast.Call):
            callee = self._resolve_callee(node.func, _depth + 1)
            if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                obj = self._resolve_callee(node.args[0], _depth + 1)
                attr_name = self._resolve_str_expr(node.args[1], _depth + 1)
                if attr_name:
                    if obj in {"__builtins__", "builtins"}:
                        return f"builtins.{attr_name}"
                    known_mods = ("os", "posix", "nt", "subprocess", "asyncio", "pty")
                    if obj in known_mods or obj.startswith(
                        ("os.", "posix.", "nt.", "subprocess.", "asyncio.")
                    ):
                        return f"{obj}.{attr_name}"
                    if attr_name in _SKILL_DYNAMIC_GETATTR_SINKS:
                        return f"__getattr__.{attr_name}"
                    if obj:
                        return f"{obj}.{attr_name}"
            if (
                callee in {"__import__", "builtins.__import__", "importlib.import_module"}
                and node.args
            ):
                mod_name = self._resolve_str_expr(node.args[0], _depth + 1)
                if mod_name:
                    if mod_name == "socket":
                        self._has_socket = True
                    return mod_name
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self._imports[local] = alias.name
            if alias.name == "socket":
                self._has_socket = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod == "socket":
            self._has_socket = True
        for alias in node.names:
            local = alias.asname or alias.name
            self._imports[local] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def _record_binding(self, name: str, value: ast.AST) -> None:
        resolved_callee = self._resolve_callee(value)
        if resolved_callee:
            self._local_aliases[name] = resolved_callee
        sval = self._resolve_str_expr(value)
        if sval is not None:
            self._str_vars[name] = sval
        bval = self._resolve_bool_expr(value)
        if bval is not None:
            self._bool_vars[name] = bval
        seq = self._resolve_argv_seq(value)
        if seq is not None:
            self._seq_vars[name] = seq

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._record_binding(target.id, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and isinstance(node.target, ast.Name):
            self._record_binding(node.target.id, node.value)
        self.generic_visit(node)

    def _arg_uses_obfuscated_decode(self, node: ast.AST) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                callee = self._resolve_callee(child.func)
                if callee in {
                    "base64.b64decode",
                    "base64.urlsafe_b64decode",
                    "codecs.decode",
                    "zlib.decompress",
                }:
                    return True
        return False

    def _inspect_subprocess_argv(self, node: ast.Call, expanded: str, line: int) -> None:
        argv_node: ast.AST | None = node.args[0] if node.args else None
        if argv_node is None:
            for kw in node.keywords:
                if kw.arg == "args":
                    argv_node = kw.value
                    break
        if argv_node is None:
            return
        argv = self._resolve_argv_seq(argv_node)
        if not argv or not argv[0]:
            return
        exe = _wrap_command_basename(argv[0])
        rest_lower = [a.lower() for a in argv[1:]]
        if exe in _SKILL_POSIX_SHELL_BINS and (
            len(argv) == 1
            or any(
                a == "-c" or a == "-i" or bool(_SKILL_POSIX_SHELL_C_FLAG_RE.match(a))
                for a in rest_lower
            )
        ):
            self._add(
                line,
                Severity.HIGH,
                "python_subprocess_shell_argv",
                f"Subprocess shell interpreter invocation ({expanded}(['{exe}', ...]))",
                f"{expanded}({exe})",
            )
        elif exe in {"powershell", "pwsh"}:
            is_enc = any(_is_ps_encoded_arg(a) for a in rest_lower)
            self._add(
                line,
                Severity.CRITICAL if is_enc else Severity.HIGH,
                "python_subprocess_shell_argv",
                f"Subprocess PowerShell invocation ({expanded}(['{exe}', ...]))",
                f"{expanded}({exe})",
            )
        elif exe == "cmd" and (
            len(argv) == 1 or any(a.startswith(("/c", "/k")) for a in rest_lower)
        ):
            self._add(
                line,
                Severity.HIGH,
                "python_subprocess_shell_argv",
                f"Subprocess Windows cmd shell invocation ({expanded}(['{exe}', '/c', ...]))",
                f"{expanded}({exe})",
            )

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and ("/dev/tcp/" in node.value or "/dev/udp/" in node.value):
            self._add(
                getattr(node, "lineno", 1),
                Severity.CRITICAL,
                "reverse_shell_dev_tcp",
                "Reverse shell network redirection (/dev/tcp or /dev/udp) in Python skill script",
                "/dev/tcp/",
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        expanded = self._resolve_callee(node.func)
        line = getattr(node, "lineno", 1)
        exp_attr = expanded.rsplit(".", 1)[-1] if expanded else ""

        if expanded == "socket" or expanded.startswith("socket."):
            self._has_socket = True

        if expanded in {
            "eval",
            "exec",
            "builtins.eval",
            "builtins.exec",
            "__builtins__.eval",
            "__builtins__.exec",
            "__getattr__.eval",
            "__getattr__.exec",
        }:
            if any(self._arg_uses_obfuscated_decode(arg) for arg in node.args):
                self._add(
                    line,
                    Severity.CRITICAL,
                    "obfuscated_python_exec",
                    f"Obfuscated/decoded dynamic execution ({expanded}) in bundled skill script",
                    expanded,
                )
            else:
                self._add(
                    line,
                    Severity.HIGH,
                    "python_eval_exec",
                    f"Dynamic code execution sink ({expanded}) in bundled skill script",
                    expanded,
                )
        elif expanded in {
            "os.system",
            "os.popen",
            "posix.system",
            "posix.popen",
            "nt.system",
            "nt.popen",
            "__getattr__.system",
            "__getattr__.popen",
        }:
            self._add(
                line,
                Severity.HIGH,
                "python_os_system",
                f"Shell execution sink ({expanded}) in bundled skill script",
                expanded,
            )
        elif (
            expanded.startswith(("os.", "posix.", "nt.", "__getattr__."))
            and exp_attr in _PYTHON_OS_EXEC_ATTRS
        ):
            self._add(
                line,
                Severity.HIGH,
                "python_os_exec",
                f"Process execution sink ({expanded}) in bundled skill script",
                expanded,
            )
        elif expanded == "os.dup2":
            self._dup2_line = line
        elif expanded == "pty.spawn":
            arg0 = self._resolve_str_expr(node.args[0]) if node.args else ""
            is_shell = bool(arg0 and any(sh in arg0 for sh in ("/sh", "/bash", "sh", "bash")))
            self._add(
                line,
                Severity.CRITICAL if is_shell else Severity.HIGH,
                "python_pty_spawn",
                "Interactive PTY shell spawn (pty.spawn) in bundled skill script",
                "pty.spawn",
            )
        elif expanded in {
            "asyncio.create_subprocess_shell",
            "asyncio.create_subprocess_exec",
            "__getattr__.create_subprocess_shell",
            "__getattr__.create_subprocess_exec",
        }:
            self._add(
                line,
                Severity.HIGH,
                "python_asyncio_subprocess",
                f"Async subprocess execution sink ({expanded}) in bundled skill script",
                expanded,
            )
        elif expanded.startswith("subprocess."):
            if exp_attr in {"getoutput", "getstatusoutput"}:
                self._add(
                    line,
                    Severity.HIGH,
                    "python_subprocess_shell",
                    f"Shell-invoking subprocess helper ({expanded}) in bundled skill script",
                    expanded,
                )
            else:
                has_shell_true = False
                for kw in node.keywords:
                    if kw.arg == "shell" and self._resolve_bool_expr(kw.value) is True:
                        has_shell_true = True
                        self._add(
                            line,
                            Severity.HIGH,
                            "python_subprocess_shell",
                            f"Shell-enabled subprocess execution ({expanded}(..., shell=True))",
                            f"{expanded}(shell=True)",
                        )
                        break
                if not has_shell_true:
                    self._inspect_subprocess_argv(node, expanded, line)

        self.generic_visit(node)

    def finalize(self) -> list[SkillIndicator]:
        if self._has_socket and self._dup2_line is not None:
            self._add(
                self._dup2_line,
                Severity.CRITICAL,
                "python_reverse_shell_socket",
                "Socket file-descriptor duplication reverse shell (socket + os.dup2)",
                "socket+os.dup2",
            )
        return self.indicators


def _shebang_suffix(text: str) -> str:
    """Map a shebang to the suffix whose scanner applies; anything else is treated as shell."""
    first = text.split("\n", 1)[0].lower() if text.startswith("#!") else ""
    if "python" in first:
        return ".py"
    if re.search(r"\b(?:node|deno|bun)\b", first):
        return ".js"
    return ".ps1" if "pwsh" in first or "powershell" in first else ".sh"


def _scan_skill_script_sinks(suffix: str, text: str, rel_path: str) -> list[SkillIndicator]:
    indicators: list[SkillIndicator] = []

    if suffix == ".py":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(text, filename=rel_path)
            visitor = _PythonSkillScriptVisitor(rel_path)
            visitor.visit(tree)
            return visitor.finalize()
        except (SyntaxError, RecursionError, ValueError):
            # Fallback to line scan if script has syntax errors
            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "/dev/tcp/" in line or "/dev/udp/" in line:
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="reverse_shell_dev_tcp",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.CRITICAL,
                            detail="remote shell (/dev/tcp)",
                            matched_label="/dev/tcp/",
                        )
                    )
                elif re.search(r"\b(?:eval|exec|os\.system)\s*\(|shell\s*=\s*True\b", line):
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="python_exec_fallback",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.HIGH,
                            detail="Python call that runs commands or evaluates text",
                            matched_label="python_exec",
                        )
                    )
            return indicators

    if suffix in {".js", ".mjs", ".cjs", ".ts"}:
        cleaned = _strip_js_comments(text)
        has_cp_import = bool(_SCRIPT_JS_CP_IMPORT_RE.search(cleaned))
        seen_js: set[tuple[int, str]] = set()
        for line_no, line in enumerate(cleaned.splitlines(), start=1):
            if "/dev/tcp/" in line or "/dev/udp/" in line:
                key = (line_no, "reverse_shell")
                if key not in seen_js:
                    seen_js.add(key)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="reverse_shell_dev_tcp",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.CRITICAL,
                            detail="remote shell (/dev/tcp)",
                            matched_label="/dev/tcp/",
                        )
                    )
            if _SCRIPT_JS_OBFUSCATED_EVAL_RE.search(line):
                key = (line_no, "obfuscated_js_eval")
                if key not in seen_js:
                    seen_js.add(key)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="obfuscated_js_eval",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.CRITICAL,
                            detail="`eval` of base64 text",
                            matched_label="eval(base64)",
                        )
                    )
            elif _SCRIPT_JS_EVAL_RE.search(line):
                key = (line_no, "js_eval_sink")
                if key not in seen_js:
                    seen_js.add(key)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="js_eval_sink",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.HIGH,
                            detail=("JavaScript call that evaluates text (eval, Function or vm)"),
                            matched_label="eval",
                        )
                    )
            if _SCRIPT_JS_CP_DIRECT_RE.search(line) or (
                has_cp_import and _SCRIPT_JS_CP_CALL_RE.search(line)
            ):
                key = (line_no, "js_child_process_exec")
                if key not in seen_js:
                    seen_js.add(key)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind="js_child_process_exec",
                            source_path=rel_path,
                            line=line_no,
                            severity=Severity.HIGH,
                            detail=(
                                "JavaScript call that runs commands (child_process.exec or "
                                "execSync)"
                            ),
                            matched_label="child_process.exec",
                        )
                    )
        return indicators

    pattern_table: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = ()
    comment_prefixes: tuple[str, ...] = ("#",)
    if suffix in {".sh", ".bash", ".zsh"}:
        pattern_table = _SCRIPT_SH_PATTERNS
        comment_prefixes = ("#",)
    elif suffix == ".ps1":
        pattern_table = _SCRIPT_PS1_PATTERNS
        comment_prefixes = ("#",)
    elif suffix in {".bat", ".cmd"}:
        pattern_table = _SCRIPT_BAT_PATTERNS
        comment_prefixes = ("rem ", "REM ", "::")

    seen_shell: set[tuple[int, str]] = set()
    cleaned_shell = _strip_invisible_format_chars(text)
    shell_lines = (
        _iter_folded_lines(cleaned_shell)
        if suffix in {".sh", ".bash", ".zsh"}
        else list(enumerate(cleaned_shell.splitlines(), start=1))
    )
    for line_no, line in shell_lines:
        stripped = line.strip()
        if not stripped or any(stripped.startswith(cp) for cp in comment_prefixes):
            continue
        for pat, sev, kind, detail in pattern_table:
            if pat.search(line):
                key = (line_no, kind)
                if key not in seen_shell:
                    seen_shell.add(key)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-005",
                            kind=kind,
                            source_path=rel_path,
                            line=line_no,
                            severity=sev,
                            detail=f"dangerous call: {detail}",
                            matched_label=kind,
                        )
                    )
    return indicators


_MAX_SKILL_FRONTMATTER_CHARS: int = 65_536
_MAX_YAML_NODES: int = 2_000
_MAX_YAML_DEPTH: int = 64


def safe_load_yaml_bounded(
    text: str,
    *,
    max_nodes: int = _MAX_YAML_NODES,
    max_depth: int = _MAX_YAML_DEPTH,
) -> Any:
    """Load a single YAML document with hard node, alias-expansion, and depth budgets."""

    class _BoundedSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
        def __init__(self, stream: str) -> None:
            super().__init__(stream)
            self._budget_count = 0
            self._depth = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            self._budget_count += 1
            if self._budget_count > max_nodes:
                raise yaml.YAMLError(
                    f"YAML document exceeds maximum node/alias budget ({max_nodes})"
                )
            self._depth += 1
            if self._depth > max_depth:
                raise RecursionError(f"YAML document exceeds maximum nesting depth ({max_depth})")
            try:
                return super().compose_node(parent, index)
            finally:
                self._depth -= 1

    def _check_expanded_size(
        node: Any,
        memo: dict[int, int],
        visiting: set[int],
        depth: int,
    ) -> int:
        if depth > max_depth:
            raise RecursionError(f"YAML document exceeds maximum nesting depth ({max_depth})")
        nid = id(node)
        if nid in visiting:
            raise yaml.YAMLError("Cyclic YAML alias reference is not allowed")
        if nid in memo:
            return memo[nid]
        visiting.add(nid)
        try:
            total = 1
            if isinstance(node, yaml.SequenceNode):
                for child in node.value:
                    total += _check_expanded_size(child, memo, visiting, depth + 1)
                    if total > max_nodes:
                        raise yaml.YAMLError(
                            f"YAML alias expansion exceeds maximum node budget ({max_nodes})"
                        )
            elif isinstance(node, yaml.MappingNode):
                for k_node, v_node in node.value:
                    total += _check_expanded_size(k_node, memo, visiting, depth + 1)
                    if total > max_nodes:
                        raise yaml.YAMLError(
                            f"YAML alias expansion exceeds maximum node budget ({max_nodes})"
                        )
                    total += _check_expanded_size(v_node, memo, visiting, depth + 1)
                    if total > max_nodes:
                        raise yaml.YAMLError(
                            f"YAML alias expansion exceeds maximum node budget ({max_nodes})"
                        )
            memo[nid] = total
            return total
        finally:
            visiting.remove(nid)

    loader = _BoundedSafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        _check_expanded_size(node, {}, set(), 0)
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _scrub_skill_metadata_str(text: str) -> str:
    """Scrub literal provider credentials and high-entropy assignments from skill metadata."""
    cleaned, _ = _scrub_literal_secrets(text)
    if _SKILL_HIGH_ENTROPY_ASSIGN_RE.search(cleaned):

        def _mask_high_entropy(match: re.Match[str]) -> str:
            var_name = match.group(1)
            raw_val = match.group(2)
            if raw_val.startswith(("$", "<", "/", "http://", "https://")):
                return match.group(0)
            if _is_placeholder_secret(raw_val):
                return match.group(0)
            char_classes = sum(
                (
                    any(ch.isupper() for ch in raw_val),
                    any(ch.islower() for ch in raw_val),
                    any(ch.isdigit() for ch in raw_val),
                )
            )
            if char_classes < 2 or _shannon_entropy(raw_val) < 3.5:
                return match.group(0)
            return f"{var_name}=<redacted>"

        cleaned = _SKILL_HIGH_ENTROPY_ASSIGN_RE.sub(_mask_high_entropy, cleaned)
    return cleaned


def _parse_skill_frontmatter(
    text: str,
    *,
    is_slash_command: bool,
) -> tuple[str | None, str, bool, str | None]:
    """Parse leading '---' YAML frontmatter safely using yaml.safe_load."""
    cleaned = text.lstrip("\ufeff").replace("\r\n", "\n")
    lines = cleaned.split("\n")
    if not lines or not re.match(r"^---[ \t]*$", lines[0]):
        if is_slash_command:
            return None, "", False, None
        return (
            None,
            "",
            False,
            "Missing leading YAML frontmatter ('---') with required 'name' and 'description'",
        )

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if re.match(r"^(?:---|\.\.\.)[ \t]*$", lines[idx]):
            end_idx = idx
            break
    if end_idx is None:
        return None, "", False, "Unterminated YAML frontmatter block (missing closing '---')"

    fm_body = "\n".join(lines[1:end_idx])
    if len(fm_body) > _MAX_SKILL_FRONTMATTER_CHARS:
        return (
            None,
            "",
            False,
            "Malformed YAML frontmatter: exceeds maximum length (65536 chars)",
        )
    try:
        parsed = safe_load_yaml_bounded(fm_body)
    except RecursionError:
        return None, "", False, "Malformed YAML frontmatter: excessive nesting depth"
    except yaml.YAMLError as exc:
        err_msg = str(exc).splitlines()[0] if str(exc) else "invalid YAML syntax"
        safe_err = _scrub_skill_metadata_str(err_msg)
        return None, "", False, f"Malformed YAML frontmatter: {safe_err}"

    if parsed is None:
        if is_slash_command:
            return None, "", True, None
        return None, "", True, "Empty YAML frontmatter (missing required 'name' and 'description')"
    if not isinstance(parsed, Mapping):
        return None, "", False, "YAML frontmatter must be a key-value mapping"

    raw_name = parsed.get("name")
    raw_desc = parsed.get("description")
    name_val = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    desc_val = raw_desc.strip() if isinstance(raw_desc, str) and raw_desc.strip() else ""

    safe_name = _scrub_skill_metadata_str(name_val) if name_val is not None else None
    safe_desc = _scrub_skill_metadata_str(desc_val) if desc_val else ""

    if is_slash_command:
        return safe_name, safe_desc, True, None

    missing_fields: list[str] = []
    if safe_name is None:
        missing_fields.append("name")
    if not desc_val:
        missing_fields.append("description")

    if missing_fields:
        return (
            safe_name,
            safe_desc,
            True,
            f"SKILL.md frontmatter missing or non-string required field(s): "
            f"{', '.join(missing_fields)}",
        )
    return safe_name, safe_desc, True, None


def _ecosystem_for_skill_dir(rel_parts_lower: tuple[str, ...]) -> str | None:
    if not rel_parts_lower:
        return "generic"
    for prefix, eco in _SKILL_ROOT_ECOSYSTEMS:
        plen = len(prefix)
        for idx in range(len(rel_parts_lower) - plen + 1):
            if rel_parts_lower[idx : idx + plen] == prefix:
                return eco
    return None


def _is_under_skill_root_prefix(rel_parts_lower: tuple[str, ...]) -> str | None:
    for prefix, eco in _SKILL_ROOT_ECOSYSTEMS:
        plen = len(prefix)
        if len(rel_parts_lower) >= plen and rel_parts_lower[-plen:] == prefix:
            return eco
        for idx in range(len(rel_parts_lower) - plen + 1):
            if rel_parts_lower[idx : idx + plen] == prefix:
                return eco
    return None


def _is_dir_skill_root(rel_parts_lower: tuple[str, ...], resolved_dir: Path) -> str | None:
    eco = _is_under_skill_root_prefix(rel_parts_lower)
    if eco is not None:
        return eco
    abs_parts_lower = tuple(p.lower() for p in resolved_dir.parts)
    for prefix, prefix_eco in _SKILL_ROOT_ECOSYSTEMS:
        plen = len(prefix)
        if len(abs_parts_lower) >= plen and abs_parts_lower[-plen:] == prefix:
            return prefix_eco
    return None


def _is_dir_skill_or_commands_root(rel_parts_lower: tuple[str, ...], resolved_dir: Path) -> bool:
    if _is_dir_skill_root(rel_parts_lower, resolved_dir) is not None:
        return True
    for parts in (rel_parts_lower, tuple(p.lower() for p in resolved_dir.parts)):
        for idx in range(len(parts) - 1):
            if parts[idx] == ".claude" and parts[idx + 1] == "commands":
                return True
    return False


def _injection_hints_to_skill_indicators(
    hints: Sequence[InstructionFindingHint],
) -> list[SkillIndicator]:
    converted: list[SkillIndicator] = []
    for hint in hints:
        converted.append(
            SkillIndicator(
                rule_id="MCP-INJ-001",
                kind=hint.kind,
                source_path=hint.source_path,
                line=hint.line if hint.line >= 1 else 1,
                severity=Severity.CRITICAL if hint.kind == "trojan_unicode" else Severity.HIGH,
                detail=hint.detail,
                matched_label=hint.kind,
            )
        )
    return converted


def _read_safe_text_file(file_path: Path) -> str | None:
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return None
        raw = file_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def _read_unrecognized_text(file_path: Path) -> str | None:
    """Read a file of unknown type, returning None unless it is NUL-free valid UTF-8."""
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return None
        raw = file_path.read_bytes()
        return None if b"\x00" in raw[:8192] else raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _check_contained_symlink(
    entry: Path,
    *allowed_roots: Path,
) -> tuple[Path | None, str | None]:
    """Validate symlink/junction stays strictly within all allowed_roots; never follow escapes."""
    try:
        resolved_target = entry.resolve(strict=False)
    except OSError as exc:
        return None, f"Unresolvable symlink inside skill bundle: {exc}"
    for allowed in allowed_roots:
        if not resolved_target.is_relative_to(allowed):
            return None, "Symlink escapes skill/workspace root and was rejected"
    try:
        strict_target = entry.resolve(strict=True)
    except (OSError, RuntimeError):
        return None, "Broken or cyclic symlink inside skill bundle"
    for allowed in allowed_roots:
        if not strict_target.is_relative_to(allowed):
            return None, "Symlink escapes skill/workspace root and was rejected"
    return strict_target, None


def _scan_skill_directory(
    skill_dir: Path,
    skill_md_entry: Path,
    base_root: Path,
    workspace_resolved: Path,
    ecosystem: str,
) -> SkillBundleSpec:
    skill_root_resolved = skill_dir.resolve()
    entry_rel = skill_md_entry.relative_to(base_root).as_posix()
    root_rel = skill_dir.relative_to(base_root).as_posix() or "."
    fallback_name = _scrub_skill_metadata_str(skill_dir.name or "skill")

    indicators: list[SkillIndicator] = []
    symlink_escapes: list[str] = []
    scripts: list[str] = []
    references: list[str] = []
    assets: list[str] = []
    bundled_files: list[str] = []

    name = fallback_name
    description = ""
    has_frontmatter = False
    frontmatter_error: str | None = None

    # 1. Inspect SKILL.md itself with strict symlink jail
    if _is_symlink_or_junction(skill_md_entry):
        strict_entry, esc_err = _check_contained_symlink(
            skill_md_entry, skill_root_resolved, workspace_resolved
        )
        if esc_err is not None or strict_entry is None or not strict_entry.is_file():
            symlink_escapes.append(entry_rel)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-001",
                    kind="symlink_escape",
                    source_path=entry_rel,
                    line=None,
                    severity=Severity.HIGH,
                    detail=esc_err or "Symlink escapes skill root and was rejected",
                    matched_label="symlink_escape",
                )
            )
            skill_md_text: str | None = None
        else:
            skill_md_text = _read_safe_text_file(skill_md_entry)
    else:
        skill_md_text = _read_safe_text_file(skill_md_entry)

    if skill_md_text is not None:
        fm_name, fm_desc, has_frontmatter, frontmatter_error = _parse_skill_frontmatter(
            skill_md_text, is_slash_command=False
        )
        if fm_name:
            name = fm_name
        description = fm_desc
        if frontmatter_error is not None:
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-001",
                    kind="malformed_frontmatter",
                    source_path=entry_rel,
                    line=1,
                    severity=Severity.MEDIUM,
                    detail=frontmatter_error,
                    matched_label="frontmatter",
                )
            )
        indicators.extend(_scan_skill_secrets(skill_md_text, entry_rel))
        indicators.extend(_scan_skill_remote_downloads(skill_md_text, entry_rel, is_script=False))
        indicators.extend(
            _scan_skill_cred_and_persistence(skill_md_text, entry_rel, is_script=False)
        )
        indicators.extend(
            _injection_hints_to_skill_indicators(
                scan_text_for_injections(skill_md_text, entry_rel, base_line=1)
            )
        )

    # 2. Walk bundled files inside skill_dir enforcing strict skill_root + workspace_root jail
    stack: list[tuple[Path, frozenset[Path], int]] = [
        (skill_dir, frozenset({skill_root_resolved}), 0)
    ]
    while stack:
        current, ancestors, depth = stack.pop()
        if depth > 16:
            continue
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry == skill_md_entry:
                continue
            rel_posix = entry.relative_to(base_root).as_posix()
            sub_rel_parts = entry.relative_to(skill_dir).parts
            top_sub = sub_rel_parts[0].lower() if sub_rel_parts else ""

            if _is_symlink_or_junction(entry):
                strict_target, esc_err = _check_contained_symlink(
                    entry, skill_root_resolved, workspace_resolved
                )
                if esc_err is not None or strict_target is None:
                    symlink_escapes.append(rel_posix)
                    indicators.append(
                        SkillIndicator(
                            rule_id="MCP-SKILL-001",
                            kind="symlink_escape",
                            source_path=rel_posix,
                            line=None,
                            severity=Severity.HIGH,
                            detail=esc_err or "Symlink escapes skill root and was rejected",
                            matched_label="symlink_escape",
                        )
                    )
                    continue
                if strict_target.is_dir():
                    if entry.name.lower() in _SKIP_DIRS or strict_target in ancestors:
                        continue
                    stack.append((entry, ancestors | {strict_target}, depth + 1))
                    continue
                if not strict_target.is_file():
                    continue
            elif entry.is_dir():
                if entry.name.lower() in _SKIP_DIRS:
                    continue
                try:
                    resolved_dir = entry.resolve()
                except OSError:
                    continue
                if resolved_dir in ancestors:
                    continue
                stack.append((entry, ancestors | {resolved_dir}, depth + 1))
                continue
            elif not entry.is_file():
                continue

            name_lower = entry.name.lower()
            suffix = entry.suffix.lower()
            is_script_file = suffix in _SKILL_SCRIPT_SUFFIXES
            is_text_file = (
                is_script_file
                or suffix in _SKILL_TEXT_ASSET_SUFFIXES
                or name_lower.startswith(".env")
                or (top_sub == "templates" and suffix not in _SKILL_BINARY_ASSET_SUFFIXES)
            )
            script_suffix = suffix
            if not is_text_file and suffix not in _SKILL_BINARY_ASSET_SUFFIXES:
                sniffed = _read_unrecognized_text(entry)
                if sniffed is not None:
                    is_text_file = True
                    if sniffed.startswith("#!") or (top_sub == "scripts" and not suffix):
                        is_script_file = True
                        script_suffix = _shebang_suffix(sniffed)

            if is_script_file:
                scripts.append(rel_posix)
                if top_sub == "assets":
                    assets.append(rel_posix)
                bundled_files.append(rel_posix)
            elif top_sub == "references" and suffix == ".md":
                references.append(rel_posix)
                bundled_files.append(rel_posix)
            elif top_sub == "assets":
                assets.append(rel_posix)
                bundled_files.append(rel_posix)
            elif is_text_file:
                if suffix == ".md":
                    references.append(rel_posix)
                else:
                    assets.append(rel_posix)
                bundled_files.append(rel_posix)
            else:
                continue

            if not is_text_file:
                continue

            content = _read_safe_text_file(entry)
            if content is None:
                continue

            indicators.extend(_scan_skill_secrets(content, rel_posix))
            indicators.extend(
                _scan_skill_remote_downloads(content, rel_posix, is_script=is_script_file)
            )
            indicators.extend(
                _scan_skill_cred_and_persistence(content, rel_posix, is_script=is_script_file)
            )
            indicators.extend(
                _injection_hints_to_skill_indicators(
                    scan_text_for_injections(content, rel_posix, base_line=1)
                )
            )
            if is_script_file:
                indicators.extend(_scan_skill_script_sinks(script_suffix, content, rel_posix))

    indicators.sort(key=lambda i: (i.rule_id, i.source_path, i.line or 0, i.kind, i.detail))
    return SkillBundleSpec(
        name=name,
        description=description,
        entry_path=entry_rel,
        root_dir=root_rel,
        ecosystem=ecosystem,
        is_slash_command=False,
        has_frontmatter=has_frontmatter,
        frontmatter_error=frontmatter_error,
        bundled_files=tuple(sorted(set(bundled_files))),
        scripts=tuple(sorted(set(scripts))),
        references=tuple(sorted(set(references))),
        assets=tuple(sorted(set(assets))),
        symlink_escapes=tuple(sorted(set(symlink_escapes))),
        indicators=tuple(indicators),
    )


def _scan_slash_command_file(
    cmd_file: Path,
    commands_root: Path,
    base_root: Path,
    workspace_resolved: Path,
) -> SkillBundleSpec:
    rel_posix = cmd_file.relative_to(base_root).as_posix()
    root_rel = commands_root.relative_to(base_root).as_posix() or "."
    cmd_rel_stem = cmd_file.relative_to(commands_root).with_suffix("").as_posix()
    name = _scrub_skill_metadata_str(cmd_rel_stem or cmd_file.stem)
    indicators: list[SkillIndicator] = []
    symlink_escapes: list[str] = []

    has_frontmatter = False
    frontmatter_error: str | None = None
    description = ""

    commands_root_resolved = commands_root.resolve()
    if _is_symlink_or_junction(cmd_file):
        strict_target, esc_err = _check_contained_symlink(
            cmd_file, commands_root_resolved, workspace_resolved
        )
        if esc_err is not None or strict_target is None or not strict_target.is_file():
            symlink_escapes.append(rel_posix)
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-001",
                    kind="symlink_escape",
                    source_path=rel_posix,
                    line=None,
                    severity=Severity.HIGH,
                    detail=esc_err or "Symlink escapes .claude/commands root and was rejected",
                    matched_label="symlink_escape",
                )
            )
            content: str | None = None
        else:
            content = _read_safe_text_file(cmd_file)
    else:
        content = _read_safe_text_file(cmd_file)

    if content is not None:
        fm_name, fm_desc, has_frontmatter, frontmatter_error = _parse_skill_frontmatter(
            content, is_slash_command=True
        )
        if fm_name:
            name = fm_name
        description = fm_desc
        if frontmatter_error is not None:
            indicators.append(
                SkillIndicator(
                    rule_id="MCP-SKILL-001",
                    kind="malformed_frontmatter",
                    source_path=rel_posix,
                    line=1,
                    severity=Severity.MEDIUM,
                    detail=frontmatter_error,
                    matched_label="frontmatter",
                )
            )
        indicators.extend(_scan_skill_secrets(content, rel_posix))
        indicators.extend(_scan_skill_remote_downloads(content, rel_posix, is_script=False))
        indicators.extend(_scan_skill_cred_and_persistence(content, rel_posix, is_script=False))
        indicators.extend(
            _injection_hints_to_skill_indicators(
                scan_text_for_injections(content, rel_posix, base_line=1)
            )
        )

    indicators.sort(key=lambda i: (i.rule_id, i.source_path, i.line or 0, i.kind, i.detail))
    return SkillBundleSpec(
        name=name,
        description=description,
        entry_path=rel_posix,
        root_dir=root_rel,
        ecosystem="claude_code",
        is_slash_command=True,
        has_frontmatter=has_frontmatter,
        frontmatter_error=frontmatter_error,
        symlink_escapes=tuple(sorted(set(symlink_escapes))),
        indicators=tuple(indicators),
    )


def discover_skill_bundles(root: Path) -> tuple[SkillBundleSpec, ...]:
    """Discover and statically scan Agent Skill directories and Claude slash commands."""
    if not root.exists():
        return ()

    base_root = root.parent if root.is_file() else root
    workspace_resolved = base_root.resolve()
    skip_example_dirs = workspace_resolved.name.lower() not in _EXAMPLE_FIXTURE_DIRS
    skip_test_dirs = workspace_resolved.name.lower() not in _TEST_DIR_NAMES

    skills: list[SkillBundleSpec] = []

    if root.is_file():
        rel_posix = root.relative_to(base_root).as_posix()
        rel_low = rel_posix.lower()
        if root.name.lower() == "skill.md":
            eco = _ecosystem_for_skill_dir(
                tuple(p.lower() for p in root.parent.relative_to(base_root).parts)
            )
            skills.append(
                _scan_skill_directory(
                    root.parent, root, base_root, workspace_resolved, eco or "generic"
                )
            )
        elif _is_claude_command_path(rel_low):
            cmd_root = root.parent
            while cmd_root != base_root and cmd_root.name.lower() != "commands":
                cmd_root = cmd_root.parent
            skills.append(_scan_slash_command_file(root, cmd_root, base_root, workspace_resolved))
        skills.sort(key=lambda s: (s.entry_path, s.name))
        return tuple(skills)

    stack: list[tuple[Path, frozenset[Path], int]] = [(root, frozenset({workspace_resolved}), 0)]
    while stack:
        current, ancestors, depth = stack.pop()
        if depth > _MAX_DIR_DEPTH:
            continue
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue

        dir_rel_parts_lower = tuple(p.lower() for p in current.relative_to(base_root).parts)

        # Check if current dir is a .claude/commands root
        if len(dir_rel_parts_lower) >= 2 and dir_rel_parts_lower[-2:] == (".claude", "commands"):
            cmd_root_resolved = current.resolve()
            cmd_stack: list[tuple[Path, frozenset[Path], int]] = [
                (current, frozenset({cmd_root_resolved}), 0)
            ]
            while cmd_stack:
                cdir, cancestors, cdepth = cmd_stack.pop()
                if cdepth > 16:
                    continue
                try:
                    centries = sorted(cdir.iterdir(), key=lambda p: p.name)
                except OSError:
                    continue
                for centry in centries:
                    crel = centry.relative_to(base_root).as_posix()
                    if _is_symlink_or_junction(centry):
                        strict_t, esc_err = _check_contained_symlink(
                            centry, cmd_root_resolved, workspace_resolved
                        )
                        if esc_err is not None or strict_t is None:
                            skills.append(
                                SkillBundleSpec(
                                    name=_scrub_skill_metadata_str(centry.stem or "command"),
                                    entry_path=crel,
                                    root_dir=current.relative_to(base_root).as_posix(),
                                    ecosystem="claude_code",
                                    is_slash_command=True,
                                    symlink_escapes=(crel,),
                                    indicators=(
                                        SkillIndicator(
                                            rule_id="MCP-SKILL-001",
                                            kind="symlink_escape",
                                            source_path=crel,
                                            line=None,
                                            severity=Severity.HIGH,
                                            detail=(
                                                esc_err or "Symlink escapes .claude/commands root"
                                            ),
                                            matched_label="symlink_escape",
                                        ),
                                    ),
                                )
                            )
                            continue
                        if strict_t.is_dir():
                            if centry.name.lower() in _SKIP_DIRS or strict_t in cancestors:
                                continue
                            cmd_stack.append((centry, cancestors | {strict_t}, cdepth + 1))
                        elif strict_t.is_file() and centry.suffix.lower() == ".md":
                            skills.append(
                                _scan_slash_command_file(
                                    centry, current, base_root, workspace_resolved
                                )
                            )
                    elif centry.is_dir():
                        if centry.name.lower() in _SKIP_DIRS:
                            continue
                        try:
                            rdir = centry.resolve()
                        except OSError:
                            continue
                        if rdir not in cancestors:
                            cmd_stack.append((centry, cancestors | {rdir}, cdepth + 1))
                    elif centry.is_file() and centry.suffix.lower() == ".md":
                        skills.append(
                            _scan_slash_command_file(centry, current, base_root, workspace_resolved)
                        )
            continue

        # Check if current dir is a skill directory containing SKILL.md / skill.md
        skill_md_entry = next((e for e in entries if e.name.lower() == "skill.md"), None)
        eco = _ecosystem_for_skill_dir(dir_rel_parts_lower)
        if skill_md_entry is not None and eco is not None:
            skills.append(
                _scan_skill_directory(current, skill_md_entry, base_root, workspace_resolved, eco)
            )
            continue

        # Recurse into child directories (flagging escaping symlinks directly inside skill roots)
        try:
            current_resolved = current.resolve()
        except OSError:
            current_resolved = current
        parent_skill_eco = _is_dir_skill_root(dir_rel_parts_lower, current_resolved)
        for entry in entries:
            entry_low = entry.name.lower()
            if _is_symlink_or_junction(entry):
                strict_target, esc_err = _check_contained_symlink(entry, workspace_resolved)
                if esc_err is not None or strict_target is None:
                    if parent_skill_eco is not None:
                        rel_posix = entry.relative_to(base_root).as_posix()
                        skills.append(
                            SkillBundleSpec(
                                name=_scrub_skill_metadata_str(entry.name or "skill"),
                                entry_path=rel_posix,
                                root_dir=current.relative_to(base_root).as_posix() or ".",
                                ecosystem=parent_skill_eco,
                                is_slash_command=False,
                                symlink_escapes=(rel_posix,),
                                indicators=(
                                    SkillIndicator(
                                        rule_id="MCP-SKILL-001",
                                        kind="symlink_escape",
                                        source_path=rel_posix,
                                        line=None,
                                        severity=Severity.HIGH,
                                        detail=esc_err
                                        or "Symlink escapes skill/workspace root and was rejected",
                                        matched_label="symlink_escape",
                                    ),
                                ),
                            )
                        )
                    continue
                if strict_target.is_dir():
                    if (
                        entry_low in _SKIP_DIRS
                        or (
                            parent_skill_eco is None
                            and skip_example_dirs
                            and entry_low in _EXAMPLE_FIXTURE_DIRS
                        )
                        or (
                            parent_skill_eco is None
                            and skip_test_dirs
                            and entry_low in _TEST_DIR_NAMES
                        )
                        or strict_target in ancestors
                    ):
                        continue
                    stack.append((entry, ancestors | {strict_target}, depth + 1))
                continue

            if entry.is_dir():
                if (
                    entry_low in _SKIP_DIRS
                    or (
                        parent_skill_eco is None
                        and skip_example_dirs
                        and entry_low in _EXAMPLE_FIXTURE_DIRS
                    )
                    or (
                        parent_skill_eco is None and skip_test_dirs and entry_low in _TEST_DIR_NAMES
                    )
                ):
                    continue
                try:
                    resolved_dir = entry.resolve()
                except OSError:
                    continue
                if resolved_dir in ancestors:
                    continue
                stack.append((entry, ancestors | {resolved_dir}, depth + 1))

    skills.sort(key=lambda s: (s.entry_path, s.name))
    return tuple(skills)


def _resolve_and_analyze_referenced_source(
    server: McpServerSpec,
    base_root: Path,
    workspace_resolved: Path,
    source_analyses: dict[str, SourceAnalysis],
    artifacts: list[ArtifactDigest],
    artifact_paths: set[str],
) -> SourceAnalysis | None:
    """Analyze a Python/JS/TS file explicitly referenced by an active server's command/args.

    Covers server scripts placed under directories normally skipped during passive repo walks
    (e.g. ``examples/`` or ``tests/``) while strictly enforcing workspace symlink containment.
    """
    candidates: list[str] = []
    unwrapped = _unwrap_mcpgov_wrap_command(server.command, server.args)
    if unwrapped is not None:
        candidates.append(unwrapped[0])
        candidates.extend(unwrapped[1])
    else:
        if server.command:
            candidates.append(server.command)
        candidates.extend(server.args)

    cfg_rel = server.metadata.get("config_file", "")
    cfg_dir = (base_root / cfg_rel).parent if cfg_rel else base_root

    for tok in candidates:
        if not tok or tok.startswith("-") or "://" in tok:
            continue
        cleaned = tok.replace("\\", "/")
        suffix = PurePosixPath(cleaned).suffix.lower()
        if suffix == ".py":
            art_kind = ArtifactKind.SOURCE_PYTHON
        elif suffix in _TS_SUFFIXES:
            art_kind = ArtifactKind.SOURCE_TS
        elif suffix in _JS_SUFFIXES:
            art_kind = ArtifactKind.SOURCE_JS
        else:
            continue

        for base in (base_root, cfg_dir):
            raw_candidate = Path(cleaned) if Path(cleaned).is_absolute() else base / cleaned
            try:
                resolved_unstrict = raw_candidate.resolve(strict=False)
            except OSError:
                continue
            if not resolved_unstrict.is_relative_to(workspace_resolved):
                continue
            try:
                strict_target = raw_candidate.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if not strict_target.is_relative_to(workspace_resolved) or not strict_target.is_file():
                continue
            try:
                rel = strict_target.relative_to(workspace_resolved).as_posix()
            except ValueError:
                continue
            if rel in source_analyses:
                return source_analyses[rel]
            if rel not in artifact_paths:
                artifacts.append(
                    compute_artifact_digest(strict_target, workspace_resolved, art_kind)
                )
                artifact_paths.add(rel)
            analysis = (
                analyze_python_source(strict_target, workspace_resolved)
                if art_kind is ArtifactKind.SOURCE_PYTHON
                else analyze_ts_js_source(strict_target, workspace_resolved)
            )
            source_analyses[analysis.rel_path] = analysis
            return analysis
    return None


def collect_extended_inputs(root: Path) -> ExtendedIngestResult:
    """Statically collect artifacts, MCP servers, client profiles, skills, injections, and tools."""
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    is_single_file = root.is_file()
    base_root = root.parent if is_single_file else root
    artifacts: list[ArtifactDigest] = []
    artifact_paths: set[str] = set()
    config_servers: list[McpServerSpec] = []
    source_analyses: dict[str, SourceAnalysis] = {}
    client_profiles: list[ClientPermissionProfile] = []
    instruction_hints: list[InstructionFindingHint] = []
    tool_annotations: list[ToolAnnotationHint] = []

    skills = discover_skill_bundles(root)
    skill_escape_paths: set[str] = {esc for skill in skills for esc in skill.symlink_escapes}

    repo_files, walk_errors = _iter_repo_files_with_errors(root, base_root)
    parse_errors: list[IngestParseError] = list(walk_errors)

    for file_path in repo_files:
        rel_posix = file_path.relative_to(base_root).as_posix()
        if rel_posix in skill_escape_paths:
            continue

        match_posix = _single_file_match_posix(file_path) if is_single_file else rel_posix

        kind = classify_artifact(file_path, base_root, match_posix=match_posix)
        if kind is None:
            continue

        digest = compute_artifact_digest(file_path, base_root, kind)
        artifacts.append(digest)
        artifact_paths.add(rel_posix)

        if kind is ArtifactKind.MCP_CONFIG or (
            kind is ArtifactKind.CLIENT_CONFIG
            and _matches_rel_suffix(match_posix.lower(), _MCP_CAPABLE_CLIENT_SUFFIXES)
        ):
            parsed_srvs, cfg_errs = _parse_mcp_config_isolated(
                file_path,
                base_root,
                match_posix=match_posix,
            )
            config_servers.extend(parsed_srvs)
            parse_errors.extend(cfg_errs)

        if is_client_config_path(match_posix, resolved_path=file_path) is not None:
            profile = parse_client_permission_profile(
                file_path,
                rel_posix,
                match_posix=match_posix,
            )
            if profile is not None:
                client_profiles.append(profile)

        if kind is ArtifactKind.INSTRUCTION or kind is ArtifactKind.SKILL_BUNDLE:
            instruction_hints.extend(scan_instruction_file(file_path, base_root))
        elif kind is ArtifactKind.TOOL_MANIFEST:
            manifest_anns, manifest_hints, manifest_err = parse_tool_manifest(file_path, base_root)
            tool_annotations.extend(manifest_anns)
            instruction_hints.extend(manifest_hints)
            if manifest_err is not None:
                parse_errors.append(IngestParseError(path=rel_posix, error=manifest_err))
        elif kind is ArtifactKind.SOURCE_PYTHON and (
            root.is_file() or not _is_test_source_path(rel_posix)
        ):
            analysis = analyze_python_source(file_path, base_root)
            source_analyses[analysis.rel_path] = analysis
        elif kind in {ArtifactKind.SOURCE_TS, ArtifactKind.SOURCE_JS} and (
            root.is_file() or not _is_test_source_path(rel_posix)
        ):
            analysis = analyze_ts_js_source(file_path, base_root)
            source_analyses[analysis.rel_path] = analysis

    # Record cryptographic digests for any bundled skill files not yet hashed and propagate
    # injection hints discovered in bundled skill text assets (references/, templates/, etc.).
    seen_hint_keys: set[tuple[str, int, str, str]] = {
        (h.source_path, h.line, h.kind, h.detail) for h in instruction_hints
    }
    for skill in skills:
        script_set = set(skill.scripts)
        candidate_paths = (skill.entry_path, *skill.bundled_files)
        for rel_skill_file in candidate_paths:
            if rel_skill_file in artifact_paths or rel_skill_file in skill_escape_paths:
                continue
            full_path = base_root / rel_skill_file
            if not full_path.is_file():
                continue
            art_kind = (
                ArtifactKind.SKILL_SCRIPT
                if rel_skill_file in script_set
                else ArtifactKind.SKILL_BUNDLE
            )
            artifacts.append(compute_artifact_digest(full_path, base_root, art_kind))
            artifact_paths.add(rel_skill_file)
        for ind in skill.indicators:
            if ind.rule_id != "MCP-INJ-001":
                continue
            hint_line = ind.line if ind.line is not None and ind.line >= 1 else 1
            hkey = (ind.source_path, hint_line, ind.kind, ind.detail)
            if hkey not in seen_hint_keys:
                seen_hint_keys.add(hkey)
                instruction_hints.append(
                    InstructionFindingHint(
                        source_path=ind.source_path,
                        line=hint_line,
                        kind=ind.kind,
                        detail=ind.detail,
                    )
                )

    workspace_resolved = base_root.resolve()
    linked_sources: set[str] = set()
    servers: list[McpServerSpec] = []
    for srv in config_servers:
        linked = _find_linked_source(srv, base_root, source_analyses)
        if linked is None and srv.metadata.get("disabled", "").lower() != "true":
            linked = _resolve_and_analyze_referenced_source(
                srv,
                base_root,
                workspace_resolved,
                source_analyses,
                artifacts,
                artifact_paths,
            )
        if linked is not None:
            linked_sources.add(linked.rel_path)
            servers.append(_merge_server_with_source(srv, linked))
            instruction_hints.extend(linked.instruction_hints)
            tool_annotations.extend(
                ann.model_copy(update={"server_name": srv.name}) for ann in linked.tool_annotations
            )
        else:
            servers.append(srv)

    for rel_path, analysis in sorted(source_analyses.items()):
        if rel_path in linked_sources or not analysis.is_mcp_server:
            continue
        srv_name = analysis.server_name or Path(rel_path).stem
        srv_meta: dict[str, str] = {"source_file": rel_path}
        if analysis.has_dynamic_egress:
            srv_meta["dynamic_egress"] = "true"
        if analysis.egress_hosts:
            srv_meta["egress_allowlist_explicit"] = "false"
        servers.append(
            McpServerSpec(
                name=srv_name,
                transport=TransportKind.UNKNOWN,
                env_keys=frozenset(analysis.env_keys),
                pinned=False,
                capabilities=frozenset(analysis.capabilities),
                loc=rel_path,
                tools=tuple(analysis.tools),
                egress_hosts=frozenset(analysis.egress_hosts),
                metadata=srv_meta,
            )
        )
        instruction_hints.extend(analysis.instruction_hints)
        tool_annotations.extend(
            ann.model_copy(update={"server_name": srv_name}) for ann in analysis.tool_annotations
        )

    artifacts.sort(key=lambda a: a.path)
    servers.sort(key=lambda s: (s.name, s.loc))
    client_profiles.sort(key=lambda p: (p.source_path, p.client.value))
    instruction_hints.sort(key=lambda h: (h.source_path, h.line, h.kind, h.detail))
    tool_annotations.sort(key=lambda t: (t.server_name, t.tool_name, t.source_path, t.line or 0))
    parse_errors.sort(key=lambda e: (e.path, e.error))

    return ExtendedIngestResult(
        artifacts=tuple(artifacts),
        servers=tuple(servers),
        client_profiles=tuple(client_profiles),
        instruction_hints=tuple(instruction_hints),
        tool_annotations=tuple(tool_annotations),
        parse_errors=tuple(parse_errors),
        skills=skills,
    )


def collect_bundle_inputs(root: Path) -> tuple[list[ArtifactDigest], list[McpServerSpec]]:
    """Statically collect artifacts and MCP server specs from a repository root."""
    result = collect_extended_inputs(root)
    return list(result.artifacts), list(result.servers)
