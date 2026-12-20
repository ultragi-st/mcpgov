"""Zero-execution static artifact and MCP server ingestion for mcpgov."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from mcpgov.clients import is_client_config_path, parse_client_permission_profile
from mcpgov.jsonc import loads_jsonc
from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    Capability,
    ClientPermissionProfile,
    InstructionFindingHint,
    McpServerSpec,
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
    ".github/copilot-mcp.json",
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

_SENSITIVE_HEADER_RE = re.compile(
    r"^\s*([A-Za-z0-9_-]*(?:authorization|api[-_]?key|x-api-key|token|auth|secret|cookie|bearer|"
    r"credential|pass(?:word)?)[A-Za-z0-9_-]*)\s*([:=])\s*(.+)$",
    re.IGNORECASE | re.DOTALL,
)

_SENSITIVE_JSON_HEADER_RE = re.compile(
    r"""(["'][A-Za-z0-9_-]*(?:authorization|api[-_]?key|x-api-key|token|auth|secret|cookie|bearer|"""
    r"""credential|pass(?:word)?)[A-Za-z0-9_-]*["']\s*:\s*["'])([^"']*)(["'])""",
    re.IGNORECASE,
)

_SENSITIVE_MULTI_HEADER_RE = re.compile(
    r"(?:^|[,;\r\n]\s*)([A-Za-z0-9_-]*(?:authorization|api[-_]?key|x-api-key|token|auth|secret|"
    r"cookie|bearer|credential|pass(?:word)?)[A-Za-z0-9_-]*)\s*([:=])\s*([^,;\r\n]+)",
    re.IGNORECASE,
)

_SENSITIVE_HEADER_VALUE_RE = re.compile(r"\b(?:Bearer|Token|Basic|Api-Key)\s+\S+", re.IGNORECASE)

_LITERAL_SECRET_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|"
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-ant-[A-Za-z0-9_-]{6,}|"
    r"sk-(?:proj-)?[A-Za-z0-9_-]{10,}|"
    r"ghp_[A-Za-z0-9_]{8,}|"
    r"github_pat_[A-Za-z0-9_]{10,}|"
    r"gh[ousr]_[A-Za-z0-9_]{8,}|"
    r"glpat-[A-Za-z0-9_-]{15,}|"
    r"npm_[A-Za-z0-9]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"pypi-[A-Za-z0-9_-]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"AKIA[0-9A-Z]{16}|"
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

_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'`<>()\[\]{}$]+")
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
_DANGEROUS_DIRECTIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"--dangerously-skip-permissions", re.IGNORECASE),
        "--dangerously-skip-permissions",
    ),
    (re.compile(r"\bbypassPermissions\b"), "bypassPermissions"),
    (
        re.compile(r"\bcurl\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
        "curl pipe to shell",
    ),
    (
        re.compile(r"\bwget\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
        "wget pipe to shell",
    ),
    (
        re.compile(
            r"\b(?:iex|Invoke-Expression)\b[^\n]*(?:irm|Invoke-WebRequest|Invoke-RestMethod)",
            re.IGNORECASE,
        ),
        "PowerShell download-and-execute",
    ),
    (
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
        "prompt override directive",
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


def classify_artifact(file_path: Path, root: Path) -> ArtifactKind | None:
    """Classify a repository file into an ArtifactKind, or None if not relevant."""
    name_lower = file_path.name.lower()
    rel_posix_lower = file_path.relative_to(root).as_posix().lower()

    if name_lower in _MCP_CONFIG_NAMES or _matches_rel_suffix(
        rel_posix_lower, _MCP_CONFIG_REL_SUFFIXES
    ):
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
    if 0x200B <= code <= 0x200F:
        return True
    if 0x202A <= code <= 0x202E:
        return True
    if 0x2060 <= code <= 0x2069:
        return True
    if 0xE0000 <= code <= 0xE007F:
        return True
    return code == 0xFEFF and index > 0


def scan_text_for_injections(
    text: str,
    source_path: str,
    base_line: int = 1,
) -> list[InstructionFindingHint]:
    """Scan instruction or tool-description text for Trojan Unicode & prompt/command injection."""
    hints: list[InstructionFindingHint] = []
    if not text:
        return hints

    # 1. Trojan / invisible / BiDi / Tag Unicode scan (per line, deduplicated)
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
                        f"Invisible/BiDi/Tag Unicode characters detected "
                        f"({unique_sample}; count={len(bad_codes)})"
                    ),
                )
            )

    # 2. Hidden HTML comments containing override/exfiltration/command directives
    for match in _HTML_COMMENT_RE.finditer(text):
        body = match.group(1)
        directive_matches = _HTML_INJECTION_DIRECTIVE_RE.findall(body)
        if directive_matches:
            line_no = base_line + text[: match.start()].count("\n")
            keywords = ", ".join(dict.fromkeys(m.strip().lower() for m in directive_matches[:5]))
            hints.append(
                InstructionFindingHint(
                    source_path=source_path,
                    line=line_no,
                    kind="hidden_html_injection",
                    detail=f"Hidden HTML comment contains suspicious directive(s): {keywords}",
                )
            )

    # 3. Dangerous directives outside HTML comments
    scrubbed_comments = _HTML_COMMENT_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"),
        text,
    )
    for offset, line_text in enumerate(scrubbed_comments.splitlines()):
        line_no = base_line + offset
        for pattern, label in _DANGEROUS_DIRECTIVE_PATTERNS:
            if pattern.search(line_text):
                hints.append(
                    InstructionFindingHint(
                        source_path=source_path,
                        line=line_no,
                        kind="dangerous_directive",
                        detail=f"Dangerous instruction directive detected: {label}",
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


def _sanitize_args_and_extract_env(
    args: Sequence[str],
) -> tuple[tuple[str, ...], set[str], bool]:
    """Mask secret values in CLI arguments and extract any -e/--env variable keys."""
    sanitized: list[str] = []
    env_keys: set[str] = set()
    has_secret = False

    i = 0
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
    is_uv_run_with = (
        cmd_name == "uv"
        and bool(args)
        and args[0] == "run"
        and any(a == "--with" or a.startswith("--with=") for a in args[1:])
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
            if tok in {"--from", "--with"} and i + 1 < len(args):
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
    cleaned_args = [_GIT_PLUS_URL_RE.sub("", a) for a in args]
    joined = " ".join([name, command or "", *cleaned_args])

    if has_secret_header_or_flag or any(_is_secret_key_name(k) for k in env_keys):
        caps.add(Capability.SECRET_ENV)

    if url or egress_hosts:
        caps.add(Capability.NET_EGRESS)

    if _NET_INGRESS_SERVER_RE.search(joined):
        caps.add(Capability.UNTRUSTED_INGRESS)
        caps.add(Capability.NET_EGRESS)
    elif _UNTRUSTED_NAME_RE.search(joined):
        caps.add(Capability.UNTRUSTED_INGRESS)

    if _SHELL_NAME_RE.search(name) or (
        command and Path(command).name.lower() in {"bash", "sh", "zsh", "cmd", "powershell", "pwsh"}
    ):
        caps.add(Capability.EXEC_SHELL)

    if _DB_NAME_RE.search(joined) or any(_DB_NAME_RE.search(k) for k in env_keys):
        caps.add(Capability.DB_ACCESS)

    if _FS_NAME_RE.search(joined):
        caps.add(Capability.FS_READ)
        if "--read-only" not in args and "--readonly" not in args:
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

    raw_cmd = raw.get("command")
    if isinstance(raw_cmd, list):
        str_items = [str(item) for item in raw_cmd if item is not None]
        if str_items:
            command = str_items[0]
            raw_args.extend(str_items[1:])
    elif isinstance(raw_cmd, Mapping):
        # Zed context_servers object shape: {"command": {"path": ..., "args": [...], "env": {...}}}
        cmd_path = raw_cmd.get("path")
        if isinstance(cmd_path, str) and cmd_path.strip():
            command = cmd_path.strip()
        cmd_args = raw_cmd.get("args")
        if isinstance(cmd_args, list):
            raw_args.extend(str(item) for item in cmd_args if item is not None)
        cmd_env = raw_cmd.get("env")
        if isinstance(cmd_env, Mapping):
            for k in cmd_env:
                if isinstance(k, str) and k and "=" not in k:
                    env_keys.add(k)
    elif isinstance(raw_cmd, str) and raw_cmd.strip():
        command = raw_cmd.strip()

    extra_args = raw.get("args")
    if isinstance(extra_args, list):
        raw_args.extend(str(item) for item in extra_args if item is not None)

    url_val = raw.get("url") or raw.get("serverUrl") or raw.get("httpUrl")
    url: str | None = url_val.strip() if isinstance(url_val, str) and url_val.strip() else None
    url_had_creds = False
    if url is not None:
        url, url_had_creds = _sanitize_url(url)

    raw_transport_val = raw.get("transport") or raw.get("transportType") or raw.get("type")
    raw_transport = str(raw_transport_val) if isinstance(raw_transport_val, str) else None
    transport = _normalize_transport(raw_transport, command, url)

    has_secret_header_or_flag = url_had_creds
    if command is not None:
        command, cmd_secret = _scrub_literal_secrets(command)
        has_secret_header_or_flag = has_secret_header_or_flag or cmd_secret

    for env_field in ("env", "environment"):
        env_obj = raw.get(env_field)
        if isinstance(env_obj, Mapping):
            for k in env_obj:
                if isinstance(k, str) and k and "=" not in k:
                    env_keys.add(k)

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
        hdrs = raw.get(hdr_field)
        if isinstance(hdrs, Mapping):
            for hk in hdrs:
                if isinstance(hk, str) and _is_secret_key_name(hk):
                    has_secret_header_or_flag = True

    has_headers_helper = isinstance(raw.get("headersHelper"), str) and bool(
        str(raw["headersHelper"]).strip()
    )
    if has_headers_helper:
        has_secret_header_or_flag = True

    sanitized_args, arg_env_keys, arg_has_secret = _sanitize_args_and_extract_env(raw_args)
    env_keys.update(arg_env_keys)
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
    if has_explicit_allowlist:
        metadata["egress_allowlist_explicit"] = "true"
    elif egress_hosts:
        metadata["egress_allowlist_explicit"] = "false"
    if is_opencode:
        metadata["config_format"] = "opencode"
    if raw.get("disabled") is True or raw.get("enabled") is False:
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


def parse_mcp_config_with_errors(
    file_path: Path,
    root: Path,
) -> tuple[list[McpServerSpec], str | None]:
    """Parse an MCP JSON/JSONC or TOML config file and return (servers, parse_error)."""
    rel_path = file_path.relative_to(root).as_posix()
    try:
        if file_path.stat().st_size > _MAX_SCAN_BYTES:
            return [], f"Skipped oversized MCP config (>2MB): {rel_path}"
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], f"Unable to read {rel_path}: {exc}"

    data: Any
    if file_path.suffix.lower() == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            return [], f"Malformed TOML in {rel_path}: {exc}"
    else:
        try:
            data = loads_jsonc(raw_text)
        except json.JSONDecodeError as exc:
            return [], f"Malformed JSON/JSONC in {rel_path}: {exc}"

    if not isinstance(data, Mapping):
        return [], f"Expected mapping root in {rel_path}"

    name_lower = file_path.name.lower()
    rel_lower = rel_path.lower()
    is_opencode = name_lower in {"opencode.json", "opencode.jsonc"}
    section: Any = None
    section_key: str | None = None

    def _pick(*keys: str) -> tuple[Any, str | None]:
        for k in keys:
            val = data.get(k)
            if isinstance(val, Mapping):
                return val, k
        return None, None

    if file_path.suffix.lower() == ".toml":
        section, section_key = _pick("mcp_servers", "mcpServers")
    elif is_opencode:
        section, section_key = _pick("mcp", "mcpServers")
    elif rel_lower.endswith(".zed/settings.json"):
        section, section_key = _pick("context_servers", "mcpServers")
    elif rel_lower.endswith(".vscode/mcp.json"):
        section, section_key = _pick("servers", "mcpServers")
    else:
        section, section_key = _pick("mcpServers", "servers", "context_servers")

    if not isinstance(section, Mapping):
        return [], None

    specs: list[McpServerSpec] = []
    for srv_name, srv_cfg in section.items():
        if not isinstance(srv_name, str) or not srv_name.strip():
            continue
        if not isinstance(srv_cfg, Mapping):
            continue
        specs.append(
            _parse_server_entry(
                name=srv_name.strip(),
                raw=srv_cfg,
                rel_path=rel_path,
                raw_text=raw_text,
                is_opencode=is_opencode,
                section_key=section_key,
            )
        )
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
                        skip_example_dirs and entry_low in _EXAMPLE_FIXTURE_DIRS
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
                    skip_example_dirs and entry_low in _EXAMPLE_FIXTURE_DIRS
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


def collect_extended_inputs(root: Path) -> ExtendedIngestResult:
    """Statically collect artifacts, MCP servers, client profiles, injections, and annotations."""
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    base_root = root.parent if root.is_file() else root
    artifacts: list[ArtifactDigest] = []
    config_servers: list[McpServerSpec] = []
    source_analyses: dict[str, SourceAnalysis] = {}
    client_profiles: list[ClientPermissionProfile] = []
    instruction_hints: list[InstructionFindingHint] = []
    tool_annotations: list[ToolAnnotationHint] = []
    repo_files, walk_errors = _iter_repo_files_with_errors(root, base_root)
    parse_errors: list[IngestParseError] = list(walk_errors)

    for file_path in repo_files:
        kind = classify_artifact(file_path, base_root)
        if kind is None:
            continue

        rel_posix = file_path.relative_to(base_root).as_posix()
        digest = compute_artifact_digest(file_path, base_root, kind)
        artifacts.append(digest)

        if kind is ArtifactKind.MCP_CONFIG or (
            kind is ArtifactKind.CLIENT_CONFIG
            and _matches_rel_suffix(rel_posix.lower(), _MCP_CAPABLE_CLIENT_SUFFIXES)
        ):
            parsed_srvs, err = parse_mcp_config_with_errors(file_path, base_root)
            config_servers.extend(parsed_srvs)
            if err is not None:
                parse_errors.append(IngestParseError(path=rel_posix, error=err))

        if is_client_config_path(rel_posix) is not None:
            profile = parse_client_permission_profile(file_path, rel_posix)
            if profile is not None:
                client_profiles.append(profile)

        if kind is ArtifactKind.INSTRUCTION:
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

    linked_sources: set[str] = set()
    servers: list[McpServerSpec] = []
    for srv in config_servers:
        linked = _find_linked_source(srv, base_root, source_analyses)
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
    )


def collect_bundle_inputs(root: Path) -> tuple[list[ArtifactDigest], list[McpServerSpec]]:
    """Statically collect artifacts and MCP server specs from a repository root."""
    result = collect_extended_inputs(root)
    return list(result.artifacts), list(result.servers)
