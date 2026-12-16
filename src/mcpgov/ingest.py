"""Zero-execution static artifact and MCP server ingestion for mcpgov."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit, urlunsplit

from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    Capability,
    McpServerSpec,
    TransportKind,
)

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

_MCP_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "codex.toml",
        "opencode.json",
    }
)

_MCP_CONFIG_REL_SUFFIXES: tuple[str, ...] = (
    ".cursor/mcp.json",
    ".vscode/mcp.json",
)

_INSTRUCTION_NAMES: frozenset[str] = frozenset(
    {
        "CLAUDE.md",
        "AGENTS.md",
        "SKILL.md",
    }
)

_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "package-lock.json",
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

_SECRET_FLAG_RE = re.compile(
    r"^(--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|credential)[^=]*)=(.+)$",
    re.IGNORECASE,
)

_SECRET_FLAG_NAME_RE = re.compile(
    r"^--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|credential)[\w-]*$",
    re.IGNORECASE,
)

_ENV_PAIR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_EXACT_SEMVER_RE = re.compile(
    r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_EXACT_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

_FLOATING_TAGS: frozenset[str] = frozenset(
    {"latest", "next", "canary", "beta", "alpha", "dev", "edge", "nightly", "main", "master", "*"}
)

_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'`<>()\[\]{}$]+")

_UNTRUSTED_NAME_RE = re.compile(
    r"(?:fetch|browse|browser|playwright|puppeteer|scrape|crawl|email|gmail|imap|"
    r"slack|discord|github|gitlab|jira|linear|notion|webhook|search|web|rss|feed|inbox)",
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

_FS_NAME_RE = re.compile(r"(?:filesystem|files|file_system|obsidian|notes|git)", re.IGNORECASE)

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

_PYTHON_EXEC_FUNCS: frozenset[str] = frozenset({"eval", "exec", "compile"})

_PYTHON_SUBPROCESS_MODS: frozenset[str] = frozenset({"subprocess"})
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

_PYTHON_AUDIT_MODS: frozenset[str] = frozenset({"logging", "structlog", "opentelemetry"})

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


def compute_artifact_digest(file_path: Path, root: Path, kind: ArtifactKind) -> ArtifactDigest:
    """Read a file statically and compute its SHA-256 ArtifactDigest."""
    data = file_path.read_bytes()
    rel_path = file_path.relative_to(root).as_posix()
    return ArtifactDigest(
        path=rel_path,
        sha256=hashlib.sha256(data).hexdigest(),
        kind=kind,
        size_bytes=len(data),
    )


def classify_artifact(file_path: Path, root: Path) -> ArtifactKind | None:
    """Classify a repository file into an ArtifactKind, or None if not relevant."""
    name = file_path.name
    rel_posix = file_path.relative_to(root).as_posix()

    if name in _MCP_CONFIG_NAMES or any(
        rel_posix == suffix or rel_posix.endswith(f"/{suffix}")
        for suffix in _MCP_CONFIG_REL_SUFFIXES
    ):
        return ArtifactKind.MCP_CONFIG
    if name in _INSTRUCTION_NAMES:
        return ArtifactKind.INSTRUCTION
    if name in _LOCKFILE_NAMES:
        return ArtifactKind.LOCKFILE

    suffix = file_path.suffix.lower()
    if suffix == ".py":
        return ArtifactKind.SOURCE_PYTHON
    if suffix in _TS_SUFFIXES:
        return ArtifactKind.SOURCE_TS
    if suffix in _JS_SUFFIXES:
        return ArtifactKind.SOURCE_JS
    return None


def _extract_host(url: str) -> str | None:
    parsed = urlparse(url)
    host = parsed.hostname
    if host:
        return host.lower()
    return None


def _extract_hosts_from_text(text: str) -> set[str]:
    hosts: set[str] = set()
    for match in _URL_RE.findall(text):
        cleaned = match.rstrip(".,;:!?")
        host = _extract_host(cleaned)
        if host:
            hosts.add(host)
    return hosts


def _is_secret_key_name(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key))


def _sanitize_url(url: str) -> tuple[str, bool]:
    """Strip embedded userinfo credentials (user:pass@) from a URL."""
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        clean_netloc = parts.netloc.rsplit("@", 1)[-1]
        cleaned = urlunsplit(
            (parts.scheme, clean_netloc, parts.path, parts.query, parts.fragment)
        )
        return cleaned, True
    return url, False


def _sanitize_urls_in_text(text: str) -> tuple[str, bool]:
    """Strip embedded credentials from any URLs inside an argument string."""
    if "://" not in text or "@" not in text:
        return text, False
    had_creds = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal had_creds
        cleaned, stripped = _sanitize_url(match.group(0))
        if stripped:
            had_creds = True
        return cleaned

    return _URL_RE.sub(_replace, text), had_creds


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

        secret_flag = _SECRET_FLAG_RE.match(arg)
        if secret_flag:
            has_secret = True
            sanitized.append(f"{secret_flag.group(1)}=***")
            i += 1
            continue

        if (
            _SECRET_FLAG_NAME_RE.match(arg)
            and i + 1 < len(args)
            and not args[i + 1].startswith("--")
        ):
            has_secret = True
            sanitized.append(arg)
            sanitized.append("***")
            i += 2
            continue

        cleaned_arg, url_had_creds = _sanitize_urls_in_text(arg)
        if url_had_creds:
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

    # npx / pnpx / bunx
    if cmd_name in {"npx", "pnpx", "bunx"}:
        pkg_spec: str | None = None
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in {"-p", "--package"} and i + 1 < len(args):
                pkg_spec = args[i + 1]
                break
            if tok.startswith("--package="):
                pkg_spec = tok.split("=", 1)[1]
                break
            if tok.startswith("-"):
                i += 1
                continue
            pkg_spec = tok
            break
        if not pkg_spec:
            return False, None
        _, ver = _split_npm_pkg_version(pkg_spec)
        if ver is None:
            return False, None
        return _is_exact_version(ver), ver

    # uvx / uv tool run
    if cmd_name == "uvx" or (
        cmd_name == "uv" and len(args) >= 2 and args[0] == "tool" and args[1] == "run"
    ):
        start_idx = 2 if cmd_name == "uv" else 0
        pkg_spec = None
        i = start_idx
        while i < len(args):
            tok = args[i]
            if tok in {"--from", "--with"} and i + 1 < len(args):
                pkg_spec = args[i + 1]
                break
            if tok.startswith(("--from=", "--with=")):
                pkg_spec = tok.split("=", 1)[1]
                break
            if tok in {"--python", "-p"} and i + 1 < len(args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            pkg_spec = tok
            break
        if not pkg_spec:
            return False, None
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
        # Tag after last ':' that is after any '/'
        last_slash = image_ref.rfind("/")
        colon_idx = image_ref.rfind(":")
        if colon_idx > last_slash:
            tag = image_ref[colon_idx + 1 :]
            return _is_exact_version(tag), tag
        return False, None

    # pipx run
    if cmd_name == "pipx" and args and args[0] == "run":
        for tok in args[1:]:
            if not tok.startswith("-"):
                if "==" in tok:
                    ver = tok.split("==", 1)[1].strip()
                    return _is_exact_version(ver), ver
                return False, None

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
    joined = " ".join([name, command or "", *args])

    if has_secret_header_or_flag or any(_is_secret_key_name(k) for k in env_keys):
        caps.add(Capability.SECRET_ENV)

    if url or egress_hosts:
        caps.add(Capability.NET_EGRESS)

    if _UNTRUSTED_NAME_RE.search(joined):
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


def _find_key_line(text: str, key: str) -> int | None:
    pattern = re.compile(rf'(?:^|\s)"?{re.escape(key)}"?\s*[:=\]]')
    for idx, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return idx
    return None


def _parse_server_entry(
    name: str,
    raw: Mapping[str, Any],
    rel_path: str,
    raw_text: str,
    *,
    is_opencode: bool = False,
) -> McpServerSpec:
    command: str | None = None
    raw_args: list[str] = []

    raw_cmd = raw.get("command")
    if isinstance(raw_cmd, list):
        str_items = [str(item) for item in raw_cmd if item is not None]
        if str_items:
            command = str_items[0]
            raw_args.extend(str_items[1:])
    elif isinstance(raw_cmd, str) and raw_cmd.strip():
        command = raw_cmd.strip()

    extra_args = raw.get("args")
    if isinstance(extra_args, list):
        raw_args.extend(str(item) for item in extra_args if item is not None)

    url_val = raw.get("url") or raw.get("serverUrl")
    url: str | None = url_val.strip() if isinstance(url_val, str) and url_val.strip() else None
    url_had_creds = False
    if url is not None:
        url, url_had_creds = _sanitize_url(url)

    raw_transport_val = raw.get("transport") or raw.get("type")
    raw_transport = str(raw_transport_val) if isinstance(raw_transport_val, str) else None
    transport = _normalize_transport(raw_transport, command, url)

    env_keys: set[str] = set()
    has_secret_header_or_flag = url_had_creds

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

    if raw.get("requireApproval") is True or raw.get("require_approval") is True:
        caps.add(Capability.HUMAN_APPROVAL)
    if raw.get("auditLog") is True or raw.get("audit_log") is True:
        caps.add(Capability.AUDIT_LOG)

    line_no = _find_key_line(raw_text, name)
    loc = f"{rel_path}:{line_no}" if line_no is not None else rel_path

    metadata: dict[str, str] = {"config_file": rel_path}
    if egress_hosts and not has_explicit_allowlist:
        metadata["egress_allowlist_explicit"] = "false"
    if is_opencode:
        metadata["config_format"] = "opencode"
    if raw.get("disabled") is True or raw.get("enabled") is False:
        metadata["disabled"] = "true"
    auto_approve = raw.get("autoApprove") or raw.get("alwaysAllow")
    if isinstance(auto_approve, list) and auto_approve:
        metadata["auto_approve_count"] = str(len(auto_approve))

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


def parse_mcp_config(file_path: Path, root: Path) -> list[McpServerSpec]:
    """Parse an MCP JSON or TOML configuration file without executing anything."""
    rel_path = file_path.relative_to(root).as_posix()
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")

    data: Any
    if file_path.suffix.lower() == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError:
            return []
    else:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return []

    if not isinstance(data, Mapping):
        return []

    is_opencode = file_path.name == "opencode.json"
    section: Any = None
    if file_path.suffix.lower() == ".toml":
        section = data.get("mcp_servers") or data.get("mcpServers")
    elif is_opencode:
        section = data.get("mcp") or data.get("mcpServers")
    elif rel_path.endswith(".vscode/mcp.json"):
        section = data.get("servers") or data.get("mcpServers")
    else:
        section = data.get("mcpServers") or data.get("servers")

    if not isinstance(section, Mapping):
        return []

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
            )
        )
    return specs


def _resolve_dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_dotted_name(node.value)
        if parent:
            return f"{parent}.{node.attr}"
        return node.attr
    return None


def _get_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class _PythonMcpVisitor(ast.NodeVisitor):
    """AST visitor extracting MCP server definitions, tools, sinks, and hooks."""

    def __init__(self, rel_path: str) -> None:
        self.analysis = SourceAnalysis(rel_path=rel_path)
        self._imports: dict[str, str] = {}
        self._local_aliases: dict[str, str] = {}
        self._logger_vars: set[str] = set()
        self._mcp_vars: set[str] = set()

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

    def _resolve_callee(self, node: ast.AST) -> str:
        """Resolve direct, aliased, dynamic-import, getattr, and subscript call targets."""
        if isinstance(node, ast.Name):
            return self._expand_name(node.id)
        if isinstance(node, ast.Attribute):
            parent = self._resolve_callee(node.value)
            if parent:
                return f"{parent}.{node.attr}"
            return node.attr
        if isinstance(node, ast.Subscript):
            base = self._resolve_callee(node.value)
            key = _get_str_constant(node.slice)
            if base in {"__builtins__", "builtins"} and key:
                return f"builtins.{key}"
            return ""
        if isinstance(node, ast.Call):
            callee = self._resolve_callee(node.func)
            if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                obj = self._resolve_callee(node.args[0])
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
            if mod.startswith(("mcp", "fastmcp")) and alias.name in {"FastMCP", "Server", "MCP"}:
                self.analysis.is_mcp_server = True
        self.generic_visit(node)

    def _check_module_import(self, mod: str) -> None:
        top = mod.split(".")[0]
        if top in {"mcp", "fastmcp"}:
            self.analysis.is_mcp_server = True
        if top in _PYTHON_DB_MODS or mod in _PYTHON_DB_MODS:
            self.analysis.capabilities.add(Capability.DB_ACCESS)
        if top in _PYTHON_INGRESS_MODS:
            self.analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Call):
            callee = self._resolve_callee(node.value.func)
            base = callee.rsplit(".", 1)[-1]
            if base in {"FastMCP", "Server", "MCP"}:
                self.analysis.is_mcp_server = True
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self._mcp_vars.add(target.id)
                srv_name = self._extract_server_name_from_call(node.value)
                if srv_name and not self.analysis.server_name:
                    self.analysis.server_name = srv_name
            if callee in {"logging.getLogger", "structlog.get_logger", "structlog.getLogger"}:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self._logger_vars.add(target.id)

        resolved_rhs = self._resolve_callee(node.value)
        if resolved_rhs:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._local_aliases[target.id] = resolved_rhs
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

    def _inspect_function_decorators(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> None:
        for dec in node.decorator_list:
            call_node = dec if isinstance(dec, ast.Call) else None
            target = call_node.func if call_node else dec
            raw_name = _resolve_dotted_name(target) or ""
            expanded = self._expand_name(raw_name)
            attr = raw_name.rsplit(".", 1)[-1]
            owner = raw_name.split(".", 1)[0] if "." in raw_name else ""

            if attr in {"tool", "call_tool"} and (
                owner in self._mcp_vars or owner in {"mcp", "server", "app"} or "." in raw_name
            ):
                self.analysis.is_mcp_server = True
                tool_name = node.name
                if call_node is not None:
                    for kw in call_node.keywords:
                        if kw.arg == "name":
                            explicit = _get_str_constant(kw.value)
                            if explicit:
                                tool_name = explicit
                if tool_name not in self.analysis.tools:
                    self.analysis.tools.append(tool_name)
                if _UNTRUSTED_NAME_RE.search(tool_name):
                    self.analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

            lower_attr = attr.lower()
            lower_exp = expanded.lower()
            if lower_attr in _HITL_NAMES or any(h in lower_exp for h in _HITL_NAMES):
                self.analysis.capabilities.add(Capability.HUMAN_APPROVAL)
            if lower_attr in _AUDIT_NAMES or any(a in lower_exp for a in _AUDIT_NAMES):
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
            self.analysis.capabilities.add(Capability.SECRET_ENV)
            key = _get_str_constant(node.slice)
            if key and "=" not in key:
                self.analysis.env_keys.add(key)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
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
        lower_exp = expanded.lower()

        # add_tool registration
        if attr == "add_tool":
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
        if expanded in {
            "os.getenv",
            "os.environ.get",
            "dotenv.load_dotenv",
            "keyring.get_password",
        }:
            self.analysis.capabilities.add(Capability.SECRET_ENV)
            if expanded in {"os.getenv", "os.environ.get"} and node.args:
                env_key = _get_str_constant(node.args[0])
                if env_key and "=" not in env_key:
                    self.analysis.env_keys.add(env_key)

        # DB_ACCESS
        if attr == "execute" and any(
            hint in raw_callee.lower() for hint in ("cur", "cursor", "conn", "db", "session")
        ):
            self.analysis.capabilities.add(Capability.DB_ACCESS)

        # HUMAN_APPROVAL (HITL gates)
        if (
            lower_attr in _HITL_NAMES
            or lower_exp_attr in _HITL_NAMES
            or expanded in {"input", "builtins.input", "click.confirm", "typer.confirm"}
            or any(h in lower_exp for h in _HITL_NAMES)
        ):
            self.analysis.capabilities.add(Capability.HUMAN_APPROVAL)

        # AUDIT_LOG
        callee_root = raw_callee.split(".", 1)[0] if "." in raw_callee else ""
        if (
            lower_attr in _AUDIT_NAMES
            or lower_exp_attr in _AUDIT_NAMES
            or (
                expanded.startswith(("logging.", "structlog."))
                and lower_exp_attr in _PYTHON_LOG_EMIT_METHODS
            )
            or (callee_root in self._logger_vars and lower_attr in _PYTHON_LOG_EMIT_METHODS)
            or expanded.startswith("opentelemetry.")
            or any(a in lower_exp for a in _AUDIT_NAMES)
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
    source = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return SourceAnalysis(rel_path=rel_path)

    visitor = _PythonMcpVisitor(rel_path=rel_path)
    visitor.visit(tree)
    return visitor.analysis


def _strip_js_comments(source: str) -> str:
    """Strip // and /* */ comments while preserving string and template literals."""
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
    r"""new\s+(?:McpServer|Server|FastMCP)\s*\(\s*\{[^}]*?name\s*:\s*["'`]([^"'`]+)["'`]""",
    re.DOTALL,
)
_TS_TOOL_CALL_RE = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.(?:tool|registerTool)\s*\(\s*["'`]([^"'`]+)["'`]"""
)
_TS_ADD_TOOL_RE = re.compile(
    r"""\baddTool\s*\(\s*\{[^}]*?name\s*:\s*["'`]([^"'`]+)["'`]""",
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
    r"""\bgot(?:\.\w+)?\s*\(|new\s+WebSocket\s*\(|["']undici["'])"""
)
_TS_INGRESS_RE = re.compile(
    r"""(?:["'](?:playwright|puppeteer|cheerio|jsdom|imapflow|imap)["'])"""
)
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
    r"""(?:\b(?:auditLog|logAudit|emitAudit|recordAudit|writeAudit|auditTrail|"""
    r"""logToolCall|auditHook)\s*\(|["'](?:pino|winston|bunyan|@opentelemetry/[^"']+)["'])"""
)


def analyze_ts_js_source(file_path: Path, root: Path) -> SourceAnalysis:
    """Analyze a TypeScript/JavaScript source file via structural regex/token scanning."""
    rel_path = file_path.relative_to(root).as_posix()
    raw_source = file_path.read_text(encoding="utf-8", errors="replace")
    source = _strip_js_comments(raw_source)

    analysis = SourceAnalysis(rel_path=rel_path)

    if _TS_MCP_IMPORT_RE.search(source):
        analysis.is_mcp_server = True

    ctor_match = _TS_SERVER_CTOR_RE.search(source)
    if ctor_match:
        analysis.is_mcp_server = True
        analysis.server_name = ctor_match.group(1)

    for match in _TS_TOOL_CALL_RE.finditer(source):
        analysis.is_mcp_server = True
        tool_name = match.group(1)
        if tool_name not in analysis.tools:
            analysis.tools.append(tool_name)
        if _UNTRUSTED_NAME_RE.search(tool_name):
            analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

    for match in _TS_ADD_TOOL_RE.finditer(source):
        analysis.is_mcp_server = True
        tool_name = match.group(1)
        if tool_name not in analysis.tools:
            analysis.tools.append(tool_name)
        if _UNTRUSTED_NAME_RE.search(tool_name):
            analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)

    if _TS_EXEC_RE.search(source):
        analysis.capabilities.add(Capability.EXEC_SHELL)
    if _TS_FS_WRITE_RE.search(source):
        analysis.capabilities.add(Capability.FS_WRITE)
    if _TS_FS_READ_RE.search(source):
        analysis.capabilities.add(Capability.FS_READ)
    if _TS_NET_RE.search(source):
        analysis.capabilities.add(Capability.NET_EGRESS)
    if _TS_INGRESS_RE.search(source):
        analysis.capabilities.add(Capability.UNTRUSTED_INGRESS)
    if _TS_DB_RE.search(source):
        analysis.capabilities.add(Capability.DB_ACCESS)
    if _TS_HITL_RE.search(source):
        analysis.capabilities.add(Capability.HUMAN_APPROVAL)
    if _TS_AUDIT_RE.search(source):
        analysis.capabilities.add(Capability.AUDIT_LOG)

    for env_match in _TS_ENV_RE.finditer(source):
        analysis.capabilities.add(Capability.SECRET_ENV)
        key = env_match.group(1) or env_match.group(2)
        if key:
            analysis.env_keys.add(key)

    for deno_match in _TS_DENO_ENV_RE.finditer(source):
        analysis.capabilities.add(Capability.SECRET_ENV)
        analysis.env_keys.add(deno_match.group(1))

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

    merged_meta = dict(server.metadata)
    merged_meta["source_file"] = analysis.rel_path
    if analysis.has_dynamic_egress:
        merged_meta["dynamic_egress"] = "true"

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
        egress_hosts=server.egress_hosts | frozenset(analysis.egress_hosts),
        metadata=merged_meta,
    )


def _iter_repo_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]

    files: list[Path] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name in _SKIP_DIRS:
                    continue
                stack.append(entry)
            elif entry.is_file():
                files.append(entry)
    return files


def collect_bundle_inputs(root: Path) -> tuple[list[ArtifactDigest], list[McpServerSpec]]:
    """Statically collect artifacts and MCP server specs from a repository root."""
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    base_root = root.parent if root.is_file() else root
    artifacts: list[ArtifactDigest] = []
    config_servers: list[McpServerSpec] = []
    source_analyses: dict[str, SourceAnalysis] = {}

    for file_path in _iter_repo_files(root):
        kind = classify_artifact(file_path, base_root)
        if kind is None:
            continue

        digest = compute_artifact_digest(file_path, base_root, kind)
        artifacts.append(digest)

        if kind is ArtifactKind.MCP_CONFIG:
            config_servers.extend(parse_mcp_config(file_path, base_root))
        elif kind is ArtifactKind.SOURCE_PYTHON:
            analysis = analyze_python_source(file_path, base_root)
            source_analyses[analysis.rel_path] = analysis
        elif kind in {ArtifactKind.SOURCE_TS, ArtifactKind.SOURCE_JS}:
            analysis = analyze_ts_js_source(file_path, base_root)
            source_analyses[analysis.rel_path] = analysis

    linked_sources: set[str] = set()
    servers: list[McpServerSpec] = []
    for srv in config_servers:
        linked = _find_linked_source(srv, base_root, source_analyses)
        if linked is not None:
            linked_sources.add(linked.rel_path)
            servers.append(_merge_server_with_source(srv, linked))
        else:
            servers.append(srv)

    for rel_path, analysis in sorted(source_analyses.items()):
        if rel_path in linked_sources or not analysis.is_mcp_server:
            continue
        srv_name = analysis.server_name or Path(rel_path).stem
        srv_meta: dict[str, str] = {"source_file": rel_path}
        if analysis.has_dynamic_egress:
            srv_meta["dynamic_egress"] = "true"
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

    artifacts.sort(key=lambda a: a.path)
    servers.sort(key=lambda s: (s.name, s.loc))
    return artifacts, servers
