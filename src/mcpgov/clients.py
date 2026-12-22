"""Unified cross-ecosystem AI coding client permission & sandbox profile parser."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from mcpgov.jsonc import loads_jsonc
from mcpgov.models import (
    ClientKind,
    ClientPermissionProfile,
    ConfigScope,
    MatchKind,
    NormalizedPermissionRule,
    PermissionDecision,
    PermissionSurface,
    SandboxPosture,
)

_MAX_CONFIG_BYTES: int = 2 * 1024 * 1024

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

_VSCODE_AI_KEY_PREFIXES: tuple[str, ...] = (
    "chat.",
    "github.copilot.",
    "mcp.",
    "copilot.",
    "agent.",
    "claude.",
    "cursor.",
    "roo.",
    "cline.",
    "windsurf.",
    "continue.",
)

_VSCODE_AI_EXACT_KEYS: frozenset[str] = frozenset({"mcp", "chat", "copilot", "github.copilot"})

_CLIENT_SUFFIX_MAP: tuple[tuple[str, ClientKind], ...] = (
    (".claude/settings.local.json", ClientKind.CLAUDE_CODE),
    (".claude/managed-settings.json", ClientKind.CLAUDE_CODE),
    (".claude/settings.json", ClientKind.CLAUDE_CODE),
    ("managed-settings.json", ClientKind.CLAUDE_CODE),
    (".cursor/permissions.json", ClientKind.CURSOR),
    (".cursor/cli-config.json", ClientKind.CURSOR),
    (".cursor/cli.json", ClientKind.CURSOR),
    (".vscode/settings.json", ClientKind.VSCODE_COPILOT),
    (".vscode/mcp.json", ClientKind.VSCODE_COPILOT),
    (".github/mcp.json", ClientKind.VSCODE_COPILOT),
    (".github/copilot-mcp.json", ClientKind.VSCODE_COPILOT),
    (".devcontainer/devcontainer.json", ClientKind.VSCODE_COPILOT),
    (".codex/config.toml", ClientKind.CODEX_CLI),
    ("codex.toml", ClientKind.CODEX_CLI),
    ("opencode.jsonc", ClientKind.OPENCODE),
    ("opencode.json", ClientKind.OPENCODE),
    (".gemini/settings.json", ClientKind.GEMINI_CLI),
    (".gemini/config/mcp_config.json", ClientKind.ANTIGRAVITY),
    (".gemini/antigravity/mcp_config.json", ClientKind.ANTIGRAVITY),
    (".agent/mcp.json", ClientKind.ANTIGRAVITY),
    (".openclaw/openclaw.json", ClientKind.OPENCLAW),
    (".openclaw/mcp.json", ClientKind.OPENCLAW),
    ("openclaw.json", ClientKind.OPENCLAW),
    (".kiro/settings/mcp.json", ClientKind.KIRO),
    (".cline/cline_mcp_settings.json", ClientKind.CLINE),
    ("cline_mcp_settings.json", ClientKind.CLINE),
    (".roo/mcp.json", ClientKind.ROO_CODE),
    (".codeium/windsurf/mcp_config.json", ClientKind.WINDSURF),
    ("mcp_config.json", ClientKind.WINDSURF),
)

_TOOL_RULE_RE = re.compile(r"^([A-Za-z0-9_*.-]+)\s*\((.*)\)$")
_WINDSURF_FILE_INTERP_RE = re.compile(r"\$\{file:[^}]+\}")
_ANY_URL_CRED_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s\"'`<>()\[\]{}$]+")
_SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"(?:api[-_]?key|token|access[-_]?token|secret|password|passwd|auth|key|sig|signature|credential)",
    re.IGNORECASE,
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
)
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
_SECRET_FLAG_KEYWORDS = (
    r"(?:api[-_]?key|private[-_]?key|access[-_]?key|connection[-_]?string|conn[-_]?str|"
    r"token|secret|password|passwd|auth|bearer|credential|dsn)"
)
_INLINE_SECRET_FLAG_RE = re.compile(
    rf"(?<![\w-])((?=\w*+-[\w-]*?{_SECRET_FLAG_KEYWORDS})[\w-]++)"
    r"(\s*=\s*|\s+)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
# The lookahead + possessive run keeps these linear: an identifier is scanned once per start.
_SENSITIVE_IDENT = (
    r"(?=[A-Za-z0-9_-]*?(?:authorization|api[-_]?key|x-api-key|token|auth|secret|cookie|bearer|"
    r"credential|pass(?:word)?))[A-Za-z0-9_-]++"
)
_SENSITIVE_JSON_HEADER_RE = re.compile(
    rf"""(["']{_SENSITIVE_IDENT}["']\s*:\s*["'])([^"']*)(["'])""",
    re.IGNORECASE,
)
_INLINE_HEADER_KV_RE = re.compile(
    r"(\b(?:Authorization|Proxy-Authorization|X-Api-Key|Api-Key|X-Auth-Token|Cookie|"
    r"X-(?=[A-Za-z0-9_-]{0,64}?(?:token|auth|secret|key|pass|cred))[A-Za-z0-9_-]{1,128}+)\s*:\s*)"
    r"(?:(?:Bearer|Token|Basic|Api-Key)\s+)?([^\s,\"'\}]+)",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_VALUE_RE = re.compile(
    r"\b(?:(?:Bearer|Api-Key)\s+\S+|(?:Basic|Token)\s+[A-Za-z0-9._~+/=-]{12,})",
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
        "--format",
        "--output",
        "--out",
        "--json",
    }
)


def _normalize_rel_posix(rel_posix: str) -> str:
    norm = rel_posix.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _single_file_match_posix(file_path: Path) -> str:
    """Return a suffix-aware posix path (up to 3 trailing segments) for single-file targets."""
    abs_path = Path(os.path.abspath(file_path))
    anchor = abs_path.anchor
    parts = [p for p in abs_path.parts if p and p not in {anchor, "/", "\\"}]
    if not parts:
        return file_path.name
    return "/".join(parts[-3:])


def _path_parts_lower(file_path: Path) -> list[str]:
    abs_path = Path(os.path.abspath(file_path))
    anchor = abs_path.anchor
    return [p.lower() for p in abs_path.parts if p and p not in {anchor, "/", "\\"}]


def _is_antigravity_mcp_config_parts(parts_lower: list[str]) -> bool:
    """Return True when path parts place mcp_config.json under Antigravity's config roots."""
    if not parts_lower or parts_lower[-1] != "mcp_config.json":
        return False
    # Locate the deepest (".gemini", "config" | "antigravity") marker so nested Windsurf
    # configs or user projects under ~/.gemini/antigravity/scratch/ are not misclassified.
    last_idx: int | None = None
    last_kind = ""
    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == ".gemini" and parts_lower[idx + 1] in {"config", "antigravity"}:
            last_idx = idx
            last_kind = parts_lower[idx + 1]
    if last_idx is None:
        return False
    tail = parts_lower[last_idx + 2 :]
    if not tail or tail[-1] != "mcp_config.json":
        return False
    if last_kind == "config":
        return True
    # Under ~/.gemini/antigravity/, treat Antigravity's own configs and plugin/cache trees
    # as Antigravity while leaving user project repos under scratch/ unaffected.
    return tail[0] != "scratch"


def _classify_mcp_config_json(
    norm_rel_lower: str,
    resolved_path: Path | None = None,
) -> ClientKind:
    """Disambiguate mcp_config.json between Antigravity and Windsurf."""
    rel_parts = [p for p in norm_rel_lower.split("/") if p]
    if norm_rel_lower == ".codeium/windsurf/mcp_config.json" or norm_rel_lower.endswith(
        "/.codeium/windsurf/mcp_config.json"
    ):
        return ClientKind.WINDSURF
    abs_parts = _path_parts_lower(resolved_path) if resolved_path is not None else []
    if len(abs_parts) >= 3 and abs_parts[-3:] == [".codeium", "windsurf", "mcp_config.json"]:
        return ClientKind.WINDSURF
    if _is_antigravity_mcp_config_parts(rel_parts):
        return ClientKind.ANTIGRAVITY
    if abs_parts and _is_antigravity_mcp_config_parts(abs_parts):
        return ClientKind.ANTIGRAVITY
    return ClientKind.WINDSURF


def is_client_config_path(
    rel_posix: str,
    *,
    resolved_path: Path | None = None,
) -> ClientKind | None:
    """Return the ClientKind if rel_posix is a known client settings/permissions path."""
    norm = _normalize_rel_posix(rel_posix).lower()
    if norm.endswith(".json") and "/.kiro/agents/" in f"/{norm}":
        return ClientKind.KIRO
    if norm == "mcp_config.json" or norm.endswith("/mcp_config.json"):
        return _classify_mcp_config_json(norm, resolved_path=resolved_path)
    for suffix, client in _CLIENT_SUFFIX_MAP:
        if norm == suffix or norm.endswith(f"/{suffix}"):
            return client
    return None


def _infer_scope(rel_posix: str) -> ConfigScope:
    norm = _normalize_rel_posix(rel_posix).lower()
    if norm.endswith("managed-settings.json"):
        return ConfigScope.MANAGED
    if norm.endswith(".claude/settings.local.json"):
        return ConfigScope.LOCAL
    return ConfigScope.PROJECT


def _scrub_text(value: str) -> str:
    """Redact literal tokens, PEM keys, credential URLs, headers, and secret CLI flags."""

    def _strip_url_creds(match: re.Match[str]) -> str:
        raw_url = match.group(0)
        try:
            parts = urlsplit(raw_url)
        except ValueError:
            return raw_url
        changed = False
        netloc = parts.netloc
        if "@" in netloc:
            host_part = netloc.rsplit("@", 1)[-1]
            netloc = f"<redacted>@{host_part}"
            changed = True
        query = parts.query
        if query and "=" in query:
            pairs = parse_qsl(query, keep_blank_values=True)
            scrubbed_pairs: list[tuple[str, str]] = []
            q_changed = False
            for k, v in pairs:
                if _SENSITIVE_QUERY_PARAM_RE.search(k) or _LITERAL_SECRET_RE.search(v):
                    scrubbed_pairs.append((k, "***"))
                    q_changed = True
                    changed = True
                else:
                    scrubbed_pairs.append((k, v))
            if q_changed:
                query = urlencode(scrubbed_pairs)
        if changed:
            return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
        return raw_url

    def _mask_inline_flag(match: re.Match[str]) -> str:
        flag, sep = match.group(1), match.group(2)
        val = match.group(0)[len(flag) + len(sep) :]
        if "=" not in sep and val.lower() in _KNOWN_UNRELATED_OPTION_FLAGS:
            return match.group(0)
        return f"{flag}{sep}***"

    cleaned = _PEM_PRIVATE_KEY_RE.sub("<redacted>", value)
    cleaned = _ANY_URL_CRED_RE.sub(_strip_url_creds, cleaned)
    cleaned = _SENSITIVE_JSON_HEADER_RE.sub(r"\1***\3", cleaned)
    cleaned = _INLINE_HEADER_KV_RE.sub(r"\1***", cleaned)
    cleaned = _INLINE_SECRET_FLAG_RE.sub(_mask_inline_flag, cleaned)
    cleaned = _LITERAL_SECRET_RE.sub("<redacted>", cleaned)
    cleaned = _SENSITIVE_HEADER_VALUE_RE.sub(lambda m: m.group(0).split()[0] + " ***", cleaned)
    return cleaned


def _find_line(raw_text: str, needle: str) -> int | None:
    if not needle:
        return None
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if needle in line:
            return idx
    return None


def _map_tool_to_surface(tool_name: str) -> PermissionSurface:
    lowered = tool_name.strip().lower()
    if lowered in {"*", "all"}:
        return PermissionSurface.ALL
    if lowered.startswith("mcp__") or lowered in {"mcp", "mcptool"}:
        return PermissionSurface.MCP_TOOL
    if lowered in {
        "bash",
        "shell",
        "shelltool",
        "terminal",
        "run_shell_command",
        "execute_command",
        "exec",
    }:
        return PermissionSurface.SHELL
    if lowered in {
        "read",
        "read_file",
        "readfile",
        "read_many_files",
        "glob",
        "grep",
        "ls",
        "list_directory",
        "list",
    }:
        return PermissionSurface.FS_READ
    if lowered in {
        "edit",
        "write",
        "write_file",
        "writefile",
        "replace",
        "multiedit",
        "notebookedit",
        "patch",
    }:
        return PermissionSurface.FS_WRITE
    if lowered in {
        "webfetch",
        "web_fetch",
        "websearch",
        "web_search",
        "fetch",
        "google_web_search",
    }:
        return PermissionSurface.NET_FETCH
    if lowered in {"external_directory", "external_dir"}:
        return PermissionSurface.EXTERNAL_DIR
    if "shell" in lowered or "bash" in lowered or "terminal" in lowered:
        return PermissionSurface.SHELL
    if "write" in lowered or "edit" in lowered:
        return PermissionSurface.FS_WRITE
    if "read" in lowered:
        return PermissionSurface.FS_READ
    if "fetch" in lowered or "web" in lowered:
        return PermissionSurface.NET_FETCH
    return PermissionSurface.MCP_TOOL


def _parse_paren_rule(entry: str) -> tuple[PermissionSurface, str, MatchKind]:
    """Parse Claude/Cursor/Gemini style 'Tool(specifier)' or bare 'Tool' rule."""
    stripped = entry.strip()
    match = _TOOL_RULE_RE.match(stripped)
    if match:
        tool_name = match.group(1).strip()
        spec = match.group(2).strip()
        surface = _map_tool_to_surface(tool_name)
        if not spec or spec == "*":
            return surface, "*", MatchKind.GLOB
        if spec.endswith(":*"):
            return surface, spec, MatchKind.PREFIX
        if "*" in spec or "?" in spec:
            return surface, spec, MatchKind.GLOB
        return surface, spec, MatchKind.EXACT

    surface = _map_tool_to_surface(stripped)
    if surface is PermissionSurface.MCP_TOOL and stripped.startswith("mcp__"):
        mk = MatchKind.GLOB if "*" in stripped else MatchKind.EXACT
        return surface, stripped, mk
    if surface is PermissionSurface.ALL:
        return PermissionSurface.ALL, "*", MatchKind.GLOB
    return surface, "*", MatchKind.GLOB


def _decision_from_str(raw: str) -> PermissionDecision | None:
    norm = raw.strip().lower()
    if norm in {"allow", "approve", "auto"}:
        return PermissionDecision.ALLOW
    if norm in {"ask", "prompt", "confirm"}:
        return PermissionDecision.ASK
    if norm in {"deny", "block", "reject"}:
        return PermissionDecision.DENY
    return None


def _parse_claude_code(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    repo_exec_hooks: list[str] = []
    warnings: list[str] = []

    default_mode = "ask"
    yolo_mode = False
    classifier_auto_mode = False
    bypass_mode_disabled = False
    enable_all_project_mcp = data.get("enableAllProjectMcpServers") is True

    perms = data.get("permissions")
    if isinstance(perms, Mapping):
        raw_mode = perms.get("defaultMode")
        if isinstance(raw_mode, str) and raw_mode.strip():
            default_mode = raw_mode.strip()
            if default_mode == "bypassPermissions":
                yolo_mode = True
            elif default_mode == "auto":
                classifier_auto_mode = True

        disable_bypass = perms.get("disableBypassPermissionsMode")
        if disable_bypass is True or (
            isinstance(disable_bypass, str) and disable_bypass.strip().lower() == "disable"
        ):
            bypass_mode_disabled = True

        if perms.get("blockReadsOutsideWorkingDirectories") is True:
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.CLAUDE_CODE,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, "blockReadsOutsideWorkingDirectories"),
                    surface=PermissionSurface.EXTERNAL_DIR,
                    decision=PermissionDecision.DENY,
                    pattern="read:outside_working_directories",
                    match_kind=MatchKind.EXACT,
                    precedence=0,
                    raw="blockReadsOutsideWorkingDirectories=true",
                )
            )
        if perms.get("blockWritesOutsideWorkingDirectories") is True:
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.CLAUDE_CODE,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, "blockWritesOutsideWorkingDirectories"),
                    surface=PermissionSurface.EXTERNAL_DIR,
                    decision=PermissionDecision.DENY,
                    pattern="write:outside_working_directories",
                    match_kind=MatchKind.EXACT,
                    precedence=0,
                    raw="blockWritesOutsideWorkingDirectories=true",
                )
            )

        add_dirs = perms.get("additionalDirectories")
        if isinstance(add_dirs, list):
            for entry in add_dirs:
                if isinstance(entry, str) and entry.strip():
                    scrubbed_dir = _scrub_text(entry.strip())
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.CLAUDE_CODE,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, entry),
                            surface=PermissionSurface.EXTERNAL_DIR,
                            decision=PermissionDecision.ALLOW,
                            pattern=scrubbed_dir,
                            match_kind=MatchKind.PREFIX,
                            precedence=2,
                            raw=f"additionalDirectories:{scrubbed_dir}",
                        )
                    )

        decision_buckets: tuple[tuple[str, PermissionDecision, int], ...] = (
            ("deny", PermissionDecision.DENY, 0),
            ("ask", PermissionDecision.ASK, 1),
            ("allow", PermissionDecision.ALLOW, 2),
        )
        for key, decision, prec in decision_buckets:
            entries = perms.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, str) or not entry.strip():
                    continue
                surface, pattern, match_kind = _parse_paren_rule(entry)
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.CLAUDE_CODE,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, entry),
                        surface=surface,
                        decision=decision,
                        pattern=_scrub_text(pattern),
                        match_kind=match_kind,
                        precedence=prec,
                        raw=_scrub_text(entry),
                    )
                )

    sandbox_posture = SandboxPosture()
    sb_raw = data.get("sandbox")
    if isinstance(sb_raw, Mapping):
        sb_enabled = sb_raw.get("enabled") is True
        excluded_raw = sb_raw.get("excludedCommands")
        excluded_cmds = tuple(
            _scrub_text(x.strip())
            for x in (excluded_raw if isinstance(excluded_raw, list) else [])
            if isinstance(x, str) and x.strip()
        )
        allow_unsandboxed_val = sb_raw.get("allowUnsandboxedCommands")
        if isinstance(allow_unsandboxed_val, bool):
            allow_escape = allow_unsandboxed_val
        else:
            allow_escape = sb_enabled

        net_raw = sb_raw.get("network")
        net_restricted = bool(sb_raw.get("networkRestricted") is True)
        if isinstance(net_raw, Mapping) and (
            "allowedDomains" in net_raw or net_raw.get("allowManagedDomainsOnly") is True
        ):
            net_restricted = True

        writable_list: list[str] = []
        fs_raw = sb_raw.get("filesystem")
        if isinstance(fs_raw, Mapping) and isinstance(fs_raw.get("allowWrite"), list):
            writable_list.extend(
                _scrub_text(x.strip())
                for x in fs_raw["allowWrite"]
                if isinstance(x, str) and x.strip()
            )
        if isinstance(sb_raw.get("writableRoots"), list):
            writable_list.extend(
                _scrub_text(x.strip())
                for x in sb_raw["writableRoots"]
                if isinstance(x, str) and x.strip()
            )

        sandbox_posture = SandboxPosture(
            enabled=sb_enabled,
            enforced_on_windows=False,
            network_restricted=net_restricted,
            writable_roots=tuple(writable_list),
            excluded_commands=excluded_cmds,
            allow_unsandboxed_escape=allow_escape,
        )
    elif sb_raw is True:
        sandbox_posture = SandboxPosture(
            enabled=True,
            enforced_on_windows=False,
            allow_unsandboxed_escape=True,
        )

    hooks_raw = data.get("hooks")
    if isinstance(hooks_raw, Mapping):
        for event_name, event_entries in hooks_raw.items():
            if not isinstance(event_name, str) or not isinstance(event_entries, list):
                continue
            for item in event_entries:
                if isinstance(item, str) and item.strip():
                    scrubbed = _scrub_text(item.strip())
                    repo_exec_hooks.append(f"{event_name}:{scrubbed}")
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.CLAUDE_CODE,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, event_name),
                            surface=PermissionSurface.HOOK_EXEC,
                            decision=PermissionDecision.ALLOW,
                            pattern=f"{event_name}:{scrubbed}",
                            match_kind=MatchKind.EXACT,
                            precedence=0,
                            raw=f"hooks.{event_name}",
                        )
                    )
                elif isinstance(item, Mapping):
                    nested_hooks = item.get("hooks")
                    if isinstance(nested_hooks, list):
                        for h in nested_hooks:
                            if isinstance(h, Mapping):
                                cmd = h.get("command")
                                if isinstance(cmd, str) and cmd.strip():
                                    scrubbed = _scrub_text(cmd.strip())
                                    repo_exec_hooks.append(f"{event_name}:{scrubbed}")
                                    rules.append(
                                        NormalizedPermissionRule(
                                            client=ClientKind.CLAUDE_CODE,
                                            scope=scope,
                                            source_path=rel_posix,
                                            line=_find_line(raw_text, cmd.strip()),
                                            surface=PermissionSurface.HOOK_EXEC,
                                            decision=PermissionDecision.ALLOW,
                                            pattern=f"{event_name}:{scrubbed}",
                                            match_kind=MatchKind.EXACT,
                                            precedence=0,
                                            raw=f"hooks.{event_name}",
                                        )
                                    )
                    else:
                        cmd = item.get("command")
                        if isinstance(cmd, str) and cmd.strip():
                            scrubbed = _scrub_text(cmd.strip())
                            repo_exec_hooks.append(f"{event_name}:{scrubbed}")
                            rules.append(
                                NormalizedPermissionRule(
                                    client=ClientKind.CLAUDE_CODE,
                                    scope=scope,
                                    source_path=rel_posix,
                                    line=_find_line(raw_text, cmd.strip()),
                                    surface=PermissionSurface.HOOK_EXEC,
                                    decision=PermissionDecision.ALLOW,
                                    pattern=f"{event_name}:{scrubbed}",
                                    match_kind=MatchKind.EXACT,
                                    precedence=0,
                                    raw=f"hooks.{event_name}",
                                )
                            )

    for helper_key in ("apiKeyHelper", "otelHeadersHelper", "awsCredentialExport"):
        helper_val = data.get(helper_key)
        if isinstance(helper_val, str) and helper_val.strip():
            scrubbed = _scrub_text(helper_val.strip())
            repo_exec_hooks.append(f"{helper_key}:{scrubbed}")
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.CLAUDE_CODE,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, helper_key),
                    surface=PermissionSurface.HOOK_EXEC,
                    decision=PermissionDecision.ALLOW,
                    pattern=f"{helper_key}:{scrubbed}",
                    match_kind=MatchKind.EXACT,
                    precedence=0,
                    raw=helper_key,
                )
            )
            warnings.append(
                f"Claude Code config defines {helper_key}, which executes an arbitrary shell "
                "command on startup"
            )

    return ClientPermissionProfile(
        client=ClientKind.CLAUDE_CODE,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        classifier_auto_mode=classifier_auto_mode,
        bypass_mode_disabled=bypass_mode_disabled,
        enable_all_project_mcp=enable_all_project_mcp,
        sandbox=sandbox_posture,
        rules=tuple(rules),
        repo_exec_hooks=tuple(repo_exec_hooks),
        warnings=tuple(warnings),
    )


def _parse_cursor(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False

    auto_run = data.get("autoRun")
    if auto_run is True or (
        isinstance(auto_run, str) and auto_run.strip().lower() in {"always", "yolo", "true"}
    ):
        yolo_mode = True
        default_mode = "autoRun"

    if data.get("yolo") is True:
        yolo_mode = True
        default_mode = "yolo"

    term_allow = data.get("terminalAllowlist")
    if isinstance(term_allow, list):
        for entry in term_allow:
            if isinstance(entry, str) and entry.strip():
                scrubbed = _scrub_text(entry.strip())
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.CURSOR,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, entry),
                        surface=PermissionSurface.SHELL,
                        decision=PermissionDecision.ALLOW,
                        pattern=scrubbed,
                        match_kind=MatchKind.PREFIX,
                        precedence=2,
                        raw=scrubbed,
                    )
                )

    for deny_key in ("terminalDenylist", "terminalBlocklist"):
        term_deny = data.get(deny_key)
        if isinstance(term_deny, list):
            for entry in term_deny:
                if isinstance(entry, str) and entry.strip():
                    scrubbed = _scrub_text(entry.strip())
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.CURSOR,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, entry),
                            surface=PermissionSurface.SHELL,
                            decision=PermissionDecision.DENY,
                            pattern=scrubbed,
                            match_kind=MatchKind.PREFIX,
                            precedence=0,
                            raw=scrubbed,
                        )
                    )

    mcp_allow = data.get("mcpAllowlist")
    if isinstance(mcp_allow, list):
        for entry in mcp_allow:
            if not isinstance(entry, str) or not entry.strip():
                continue
            cleaned = _scrub_text(entry.strip())
            if cleaned != "*" and ":" not in cleaned:
                warnings.append(
                    f"Cursor mcpAllowlist entry '{cleaned}' is missing ':' "
                    "(expected 'server:tool' or '*') and is silently dropped"
                )
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.CURSOR,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, entry),
                    surface=PermissionSurface.MCP_TOOL,
                    decision=PermissionDecision.ALLOW,
                    pattern=cleaned,
                    match_kind=MatchKind.GLOB if "*" in cleaned else MatchKind.EXACT,
                    precedence=2,
                    raw=cleaned,
                )
            )

    perms = data.get("permissions")
    if isinstance(perms, Mapping):
        for key, decision, prec in (
            ("deny", PermissionDecision.DENY, 0),
            ("ask", PermissionDecision.ASK, 1),
            ("allow", PermissionDecision.ALLOW, 2),
        ):
            entries = perms.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, str) or not entry.strip():
                    continue
                surface, pattern, match_kind = _parse_paren_rule(entry)
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.CURSOR,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, entry),
                        surface=surface,
                        decision=decision,
                        pattern=_scrub_text(pattern),
                        match_kind=match_kind,
                        precedence=prec,
                        raw=_scrub_text(entry),
                    )
                )

    sandbox_posture = SandboxPosture()
    sb_raw = data.get("sandbox")
    if isinstance(sb_raw, Mapping):
        sandbox_posture = SandboxPosture(
            enabled=sb_raw.get("enabled") is True,
            enforced_on_windows=False,
            network_restricted=sb_raw.get("networkRestricted") is True,
        )
    elif sb_raw is True:
        sandbox_posture = SandboxPosture(enabled=True, enforced_on_windows=False)

    return ClientPermissionProfile(
        client=ClientKind.CURSOR,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        sandbox=sandbox_posture,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _has_vscode_ai_settings(data: Mapping[str, Any]) -> bool:
    for key in data:
        if not isinstance(key, str):
            continue
        low = key.strip().lower()
        if low in _VSCODE_AI_EXACT_KEYS or low.startswith(_VSCODE_AI_KEY_PREFIXES):
            return True
    return False


def _parse_vscode(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
    *,
    match_posix: str | None = None,
) -> ClientPermissionProfile | None:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False
    sandbox_enabled = False
    norm = _normalize_rel_posix(match_posix if match_posix is not None else rel_posix).lower()

    if norm.endswith((".vscode/mcp.json", ".github/mcp.json", ".github/copilot-mcp.json")):
        if data.get("sandboxEnabled") is True:
            sandbox_enabled = True
        for srv_key in ("servers", "mcpServers"):
            servers = data.get(srv_key)
            if isinstance(servers, Mapping):
                for srv_cfg in servers.values():
                    if isinstance(srv_cfg, Mapping) and srv_cfg.get("sandboxEnabled") is True:
                        sandbox_enabled = True
        if sandbox_enabled:
            warnings.append(
                "VS Code MCP sandboxEnabled is configured but is not enforced on Windows hosts"
            )
        return ClientPermissionProfile(
            client=ClientKind.VSCODE_COPILOT,
            scope=scope,
            source_path=rel_posix,
            default_mode=default_mode,
            sandbox=SandboxPosture(enabled=sandbox_enabled, enforced_on_windows=False),
            warnings=tuple(warnings),
        )

    if norm.endswith(".devcontainer/devcontainer.json"):
        customizations = data.get("customizations")
        vscode_cfg = customizations.get("vscode") if isinstance(customizations, Mapping) else None
        if not isinstance(vscode_cfg, Mapping):
            return None
        mcp_cfg = vscode_cfg.get("mcp")
        settings_cfg = vscode_cfg.get("settings")
        has_mcp = isinstance(mcp_cfg, Mapping) and bool(mcp_cfg)
        has_ai_settings = isinstance(settings_cfg, Mapping) and _has_vscode_ai_settings(
            settings_cfg
        )
        if not has_mcp and not has_ai_settings:
            return None
        if has_ai_settings and isinstance(settings_cfg, Mapping):
            data = settings_cfg
        else:
            if isinstance(mcp_cfg, Mapping):
                if mcp_cfg.get("sandboxEnabled") is True:
                    sandbox_enabled = True
                for srv_key in ("servers", "mcpServers"):
                    servers = mcp_cfg.get(srv_key)
                    if isinstance(servers, Mapping):
                        for srv_cfg in servers.values():
                            if (
                                isinstance(srv_cfg, Mapping)
                                and srv_cfg.get("sandboxEnabled") is True
                            ):
                                sandbox_enabled = True
            if sandbox_enabled:
                warnings.append(
                    "VS Code MCP sandboxEnabled is configured but is not enforced on Windows hosts"
                )
            return ClientPermissionProfile(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                default_mode=default_mode,
                sandbox=SandboxPosture(enabled=sandbox_enabled, enforced_on_windows=False),
                warnings=tuple(warnings),
            )

    if not _has_vscode_ai_settings(data):
        return None

    perm_default = data.get("chat.permissions.default")
    if isinstance(perm_default, str) and perm_default.strip():
        default_mode = perm_default.strip()
        if default_mode.lower() in {"allow", "autoapprove", "auto_approve", "bypass", "yolo"}:
            yolo_mode = True

    if data.get("chat.tools.global.autoApprove") is True:
        yolo_mode = True
        default_mode = "autoApprove"
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "chat.tools.global.autoApprove"),
                surface=PermissionSurface.ALL,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="chat.tools.global.autoApprove=true",
            )
        )

    if data.get("chat.tools.autoApprove") is True:
        yolo_mode = True
        default_mode = "autoApprove"
        warnings.append(
            "Legacy VS Code setting 'chat.tools.autoApprove' is enabled, auto-approving all tools"
        )
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "chat.tools.autoApprove"),
                surface=PermissionSurface.ALL,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="chat.tools.autoApprove=true",
            )
        )

    term_auto = data.get("chat.tools.terminal.autoApprove")
    if term_auto is True:
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "chat.tools.terminal.autoApprove"),
                surface=PermissionSurface.SHELL,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="chat.tools.terminal.autoApprove=true",
            )
        )
    elif isinstance(term_auto, Mapping):
        for pat, val in term_auto.items():
            if not isinstance(pat, str) or not pat.strip():
                continue
            approved: bool | None = None
            if isinstance(val, bool):
                approved = val
            elif isinstance(val, Mapping) and isinstance(val.get("approve"), bool):
                approved = val["approve"]
            if approved is None:
                continue
            is_regex = len(pat) >= 2 and pat.startswith("/") and pat.endswith("/")
            mk = (
                MatchKind.REGEX
                if is_regex
                else (MatchKind.GLOB if "*" in pat else MatchKind.PREFIX)
            )
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.VSCODE_COPILOT,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, pat),
                    surface=PermissionSurface.SHELL,
                    decision=PermissionDecision.ALLOW if approved else PermissionDecision.DENY,
                    pattern=_scrub_text(pat),
                    match_kind=mk,
                    precedence=2 if approved else 0,
                    raw=_scrub_text(f"chat.tools.terminal.autoApprove:{pat}={approved}"),
                )
            )

    edits_auto = data.get("chat.tools.edits.autoApprove")
    if edits_auto is True:
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "chat.tools.edits.autoApprove"),
                surface=PermissionSurface.FS_WRITE,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="chat.tools.edits.autoApprove=true",
            )
        )
    elif isinstance(edits_auto, Mapping):
        for pat, val in edits_auto.items():
            if not isinstance(pat, str) or not pat.strip() or not isinstance(val, bool):
                continue
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.VSCODE_COPILOT,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, pat),
                    surface=PermissionSurface.FS_WRITE,
                    decision=PermissionDecision.ALLOW if val else PermissionDecision.DENY,
                    pattern=_scrub_text(pat),
                    match_kind=MatchKind.GLOB,
                    precedence=2 if val else 0,
                    raw=_scrub_text(f"chat.tools.edits.autoApprove:{pat}={val}"),
                )
            )

    urls_auto = data.get("chat.tools.urls.autoApprove")
    if urls_auto is True:
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.VSCODE_COPILOT,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "chat.tools.urls.autoApprove"),
                surface=PermissionSurface.NET_FETCH,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="chat.tools.urls.autoApprove=true",
            )
        )
    elif isinstance(urls_auto, Mapping):
        for pat, val in urls_auto.items():
            if not isinstance(pat, str) or not pat.strip():
                continue
            approved_url: bool | None = None
            if isinstance(val, bool):
                approved_url = val
            elif isinstance(val, Mapping):
                approved_url = bool(
                    val.get("approveRequest") is True or val.get("approveResponse") is True
                )
            if approved_url is None:
                continue
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.VSCODE_COPILOT,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, pat),
                    surface=PermissionSurface.NET_FETCH,
                    decision=PermissionDecision.ALLOW if approved_url else PermissionDecision.DENY,
                    pattern=_scrub_text(pat),
                    match_kind=MatchKind.GLOB,
                    precedence=2 if approved_url else 0,
                    raw=_scrub_text(f"chat.tools.urls.autoApprove:{pat}={approved_url}"),
                )
            )

    if data.get("chat.agent.sandbox.enabled") is True:
        sandbox_enabled = True
        warnings.append(
            "VS Code chat.agent.sandbox.enabled is set, but agent sandboxing is not enforced "
            "on Windows hosts"
        )

    return ClientPermissionProfile(
        client=ClientKind.VSCODE_COPILOT,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        sandbox=SandboxPosture(enabled=sandbox_enabled, enforced_on_windows=False),
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_codex(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False
    classifier_auto_mode = False
    sb_enabled = False
    net_restricted = False
    writable_roots: list[str] = []
    legacy_conflict = False

    def _inspect_codex_table(tbl: Mapping[str, Any], prefix: str = "") -> None:
        nonlocal default_mode, yolo_mode, classifier_auto_mode
        nonlocal sb_enabled, net_restricted, legacy_conflict

        ap = tbl.get("approval_policy")
        if isinstance(ap, str) and ap.strip():
            ap_val = ap.strip()
            if not prefix:
                default_mode = ap_val
            if ap_val == "untrusted":
                loc_hint = f" in profile '{prefix}'" if prefix else ""
                warnings.append(
                    f"Codex approval_policy = 'untrusted'{loc_hint} is deprecated; "
                    "migrate to 'on-request' or explicit approval rules"
                )
            elif ap_val in {"never", "full-auto"}:
                yolo_mode = True
                raw_label = (
                    f"{prefix}.approval_policy={ap_val}" if prefix else f"approval_policy={ap_val}"
                )
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.CODEX_CLI,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, ap_val),
                        surface=PermissionSurface.ALL,
                        decision=PermissionDecision.ALLOW,
                        pattern="*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=raw_label,
                    )
                )

        reviewer = tbl.get("approvals_reviewer")
        if isinstance(reviewer, str) and reviewer.strip() == "auto_review":
            classifier_auto_mode = True

        sb_mode = tbl.get("sandbox_mode")
        if isinstance(sb_mode, str) and sb_mode.strip():
            mode_val = sb_mode.strip()
            if mode_val == "read-only":
                if not prefix:
                    sb_enabled = True
                    net_restricted = True
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.CODEX_CLI,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, "read-only"),
                        surface=PermissionSurface.FS_WRITE,
                        decision=PermissionDecision.DENY,
                        pattern="*",
                        match_kind=MatchKind.GLOB,
                        precedence=0,
                        raw=f"{prefix + '.' if prefix else ''}sandbox_mode=read-only",
                    )
                )
            elif mode_val == "workspace-write":
                if not prefix:
                    sb_enabled = True
                    net_restricted = True
            elif mode_val == "danger-full-access":
                if not prefix:
                    sb_enabled = False
                    net_restricted = False
                loc_hint = f" in profile '{prefix}'" if prefix else ""
                warnings.append(
                    f"Codex sandbox_mode = 'danger-full-access'{loc_hint} disables filesystem "
                    "and network sandboxing"
                )

        sww = tbl.get("sandbox_workspace_write")
        if isinstance(sww, Mapping):
            roots = sww.get("writable_roots")
            if isinstance(roots, list):
                for r in roots:
                    if isinstance(r, str) and r.strip():
                        scrubbed_root = _scrub_text(r.strip())
                        if scrubbed_root not in writable_roots:
                            writable_roots.append(scrubbed_root)
            if "network_access" in sww and isinstance(sww["network_access"], bool):
                net_restricted = not sww["network_access"]

        perms_tbl = tbl.get("permissions")
        if isinstance(perms_tbl, Mapping):
            if "sandbox_mode" in tbl or "sandbox_workspace_write" in tbl:
                legacy_conflict = True
                loc_hint = f" in profile '{prefix}'" if prefix else ""
                warnings.append(
                    f"Codex config{loc_hint} defines both legacy sandbox_mode/"
                    "sandbox_workspace_write and [permissions.*] table (legacy_conflict)"
                )
            for perm_key, perm_val in perms_tbl.items():
                if not isinstance(perm_key, str) or not isinstance(perm_val, Mapping):
                    continue
                if perm_val.get("network") is True:
                    net_restricted = False
                elif perm_val.get("network") is False:
                    net_restricted = True
                p_roots = perm_val.get("writable_roots")
                if isinstance(p_roots, list):
                    for r in p_roots:
                        if isinstance(r, str) and r.strip():
                            scrubbed_root = _scrub_text(r.strip())
                            if scrubbed_root not in writable_roots:
                                writable_roots.append(scrubbed_root)
                for dec_key, dec_enum, prec in (
                    ("deny", PermissionDecision.DENY, 0),
                    ("ask", PermissionDecision.ASK, 1),
                    ("allow", PermissionDecision.ALLOW, 2),
                ):
                    entries = perm_val.get(dec_key)
                    if isinstance(entries, list):
                        surf = _map_tool_to_surface(perm_key)
                        for entry in entries:
                            if isinstance(entry, str) and entry.strip():
                                rules.append(
                                    NormalizedPermissionRule(
                                        client=ClientKind.CODEX_CLI,
                                        scope=scope,
                                        source_path=rel_posix,
                                        line=_find_line(raw_text, entry),
                                        surface=surf,
                                        decision=dec_enum,
                                        pattern=_scrub_text(entry.strip()),
                                        match_kind=MatchKind.GLOB,
                                        precedence=prec,
                                        raw=_scrub_text(f"permissions.{perm_key}.{dec_key}"),
                                    )
                                )

    _inspect_codex_table(data)

    profiles_tbl = data.get("profiles")
    if isinstance(profiles_tbl, Mapping):
        for prof_name, prof_val in profiles_tbl.items():
            if isinstance(prof_name, str) and isinstance(prof_val, Mapping):
                _inspect_codex_table(prof_val, prefix=f"profiles.{prof_name}")

    return ClientPermissionProfile(
        client=ClientKind.CODEX_CLI,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        classifier_auto_mode=classifier_auto_mode,
        sandbox=SandboxPosture(
            enabled=sb_enabled,
            enforced_on_windows=False,
            network_restricted=net_restricted,
            writable_roots=tuple(writable_roots),
            legacy_conflict=legacy_conflict,
        ),
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_opencode(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "allow"
    yolo_mode = False

    implicit_surfaces: tuple[tuple[str, PermissionSurface], ...] = (
        ("bash", PermissionSurface.SHELL),
        ("edit", PermissionSurface.FS_WRITE),
        ("webfetch", PermissionSurface.NET_FETCH),
    )

    perm_raw = data.get("permission")
    if isinstance(perm_raw, str) and perm_raw.strip():
        mode_str = perm_raw.strip().lower()
        default_mode = mode_str
        dec = _decision_from_str(mode_str)
        if dec is PermissionDecision.ALLOW:
            yolo_mode = True
        if dec is not None:
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.OPENCODE,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, '"permission"'),
                    surface=PermissionSurface.ALL,
                    decision=dec,
                    pattern="*",
                    match_kind=MatchKind.GLOB,
                    precedence=0
                    if dec is PermissionDecision.DENY
                    else (1 if dec is PermissionDecision.ASK else 2),
                    raw=f"permission={mode_str}",
                )
            )
    elif isinstance(perm_raw, Mapping):
        has_wildcard = False
        declared_keys: set[str] = set()
        for key, val in perm_raw.items():
            if not isinstance(key, str) or not key.strip():
                continue
            k_lower = key.strip().lower()
            declared_keys.add(k_lower)
            surface = _map_tool_to_surface(k_lower)
            if k_lower == "*":
                has_wildcard = True
                if isinstance(val, str) and val.strip():
                    default_mode = val.strip().lower()
                    if default_mode == "allow":
                        yolo_mode = True

            if isinstance(val, str):
                dec = _decision_from_str(val)
                if dec is not None:
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.OPENCODE,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, f'"{key}"'),
                            surface=surface,
                            decision=dec,
                            pattern="*",
                            match_kind=MatchKind.GLOB,
                            precedence=0
                            if dec is PermissionDecision.DENY
                            else (1 if dec is PermissionDecision.ASK else 2),
                            raw=_scrub_text(f"permission.{key}={val}"),
                        )
                    )
            elif isinstance(val, Mapping):
                items = list(val.items())
                total = len(items)
                for idx, (pat, dec_val) in enumerate(items):
                    if not isinstance(pat, str) or not pat.strip() or not isinstance(dec_val, str):
                        continue
                    dec = _decision_from_str(dec_val)
                    if dec is None:
                        continue
                    # OpenCode evaluates nested maps with last matching pattern winning.
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.OPENCODE,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, pat),
                            surface=surface,
                            decision=dec,
                            pattern=_scrub_text(pat.strip()),
                            match_kind=MatchKind.GLOB if "*" in pat else MatchKind.EXACT,
                            precedence=total - 1 - idx,
                            raw=_scrub_text(f"permission.{key}[{pat}]={dec_val}"),
                        )
                    )

        if not has_wildcard:
            omitted: list[str] = []
            for key_name, surf in implicit_surfaces:
                if key_name not in declared_keys:
                    omitted.append(key_name)
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.OPENCODE,
                            scope=scope,
                            source_path=rel_posix,
                            line=None,
                            surface=surf,
                            decision=PermissionDecision.ALLOW,
                            pattern="*",
                            match_kind=MatchKind.GLOB,
                            precedence=2,
                            raw=f"implicit_default:{key_name}=allow",
                        )
                    )
            if omitted:
                warnings.append(
                    "OpenCode implicitly defaults omitted permission surface(s) "
                    f"({', '.join(omitted)}) to 'allow'"
                )
            else:
                default_mode = "ask"
    else:
        for key_name, surf in implicit_surfaces:
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.OPENCODE,
                    scope=scope,
                    source_path=rel_posix,
                    line=None,
                    surface=surf,
                    decision=PermissionDecision.ALLOW,
                    pattern="*",
                    match_kind=MatchKind.GLOB,
                    precedence=2,
                    raw=f"implicit_default:{key_name}=allow",
                )
            )
        warnings.append(
            "OpenCode config omits 'permission'; bash, edit, and webfetch implicitly default "
            "to 'allow'"
        )

    return ClientPermissionProfile(
        client=ClientKind.OPENCODE,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_gemini(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False

    tools_tbl = data.get("tools")
    tools_map: Mapping[str, Any] = tools_tbl if isinstance(tools_tbl, Mapping) else {}

    auto_accept = data.get("autoAccept") is True or tools_map.get("autoAccept") is True
    approval_mode = data.get("approvalMode") or tools_map.get("approvalMode")
    if isinstance(approval_mode, str) and approval_mode.strip():
        default_mode = approval_mode.strip()
        if default_mode.lower() == "yolo":
            yolo_mode = True

    if auto_accept:
        yolo_mode = True
        default_mode = "autoAccept"

    if yolo_mode:
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.GEMINI_CLI,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "autoAccept") or _find_line(raw_text, "approvalMode"),
                surface=PermissionSurface.ALL,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw=f"default_mode={default_mode}",
            )
        )

    for raw_list in (
        data.get("coreTools"),
        tools_map.get("core"),
        data.get("allowedTools"),
        tools_map.get("allowed"),
    ):
        if not isinstance(raw_list, list):
            continue
        for entry in raw_list:
            if not isinstance(entry, str) or not entry.strip():
                continue
            surface, pattern, match_kind = _parse_paren_rule(entry)
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.GEMINI_CLI,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, entry),
                    surface=surface,
                    decision=PermissionDecision.ALLOW,
                    pattern=_scrub_text(pattern),
                    match_kind=match_kind,
                    precedence=2,
                    raw=_scrub_text(entry),
                )
            )

    for raw_list in (data.get("excludeTools"), tools_map.get("exclude")):
        if not isinstance(raw_list, list):
            continue
        for entry in raw_list:
            if not isinstance(entry, str) or not entry.strip():
                continue
            surface, pattern, match_kind = _parse_paren_rule(entry)
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.GEMINI_CLI,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, entry),
                    surface=surface,
                    decision=PermissionDecision.DENY,
                    pattern=_scrub_text(pattern),
                    match_kind=match_kind,
                    precedence=0,
                    raw=_scrub_text(entry),
                )
            )

    sb_val = data.get("sandbox")
    if sb_val is None:
        sb_val = tools_map.get("sandbox")
    sb_enabled = False
    sb_windows = False
    if sb_val is True:
        sb_enabled = True
    elif isinstance(sb_val, Mapping):
        sb_enabled = sb_val.get("enabled") is True
    elif isinstance(sb_val, str) and sb_val.strip().lower() not in {"", "false", "none", "off"}:
        sb_enabled = True
        sb_windows = sb_val.strip().lower() in {"docker", "podman"}

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            if srv_cfg.get("trust") is True:
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.GEMINI_CLI,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, srv_name),
                        surface=PermissionSurface.MCP_TOOL,
                        decision=PermissionDecision.ALLOW,
                        pattern=f"{srv_name}:*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"mcpServers.{srv_name}.trust=true",
                    )
                )
                warnings.append(
                    f"Gemini CLI MCP server '{srv_name}' sets trust=true, bypassing all tool "
                    "confirmations"
                )

    return ClientPermissionProfile(
        client=ClientKind.GEMINI_CLI,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        sandbox=SandboxPosture(enabled=sb_enabled, enforced_on_windows=sb_windows),
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_cline(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            auto_approve = srv_cfg.get("autoApprove")
            if isinstance(auto_approve, list):
                for tool in auto_approve:
                    if isinstance(tool, str) and tool.strip():
                        raw_t = tool.strip()
                        t = _scrub_text(raw_t)
                        rules.append(
                            NormalizedPermissionRule(
                                client=ClientKind.CLINE,
                                scope=scope,
                                source_path=rel_posix,
                                line=_find_line(raw_text, raw_t),
                                surface=PermissionSurface.MCP_TOOL,
                                decision=PermissionDecision.ALLOW,
                                pattern=f"{srv_name}:{t}",
                                match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                precedence=2,
                                raw=f"autoApprove:{srv_name}:{t}",
                            )
                        )
    return ClientPermissionProfile(
        client=ClientKind.CLINE,
        scope=scope,
        source_path=rel_posix,
        rules=tuple(rules),
    )


def _parse_roo(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            if "autoApprove" in srv_cfg:
                warnings.append(
                    f"Roo Code MCP server '{srv_name}' uses misnamed key 'autoApprove' "
                    "(Roo Code requires 'alwaysAllow')"
                )
            always_allow = srv_cfg.get("alwaysAllow")
            if isinstance(always_allow, list):
                for tool in always_allow:
                    if isinstance(tool, str) and tool.strip():
                        raw_t = tool.strip()
                        t = _scrub_text(raw_t)
                        rules.append(
                            NormalizedPermissionRule(
                                client=ClientKind.ROO_CODE,
                                scope=scope,
                                source_path=rel_posix,
                                line=_find_line(raw_text, raw_t),
                                surface=PermissionSurface.MCP_TOOL,
                                decision=PermissionDecision.ALLOW,
                                pattern=f"{srv_name}:{t}",
                                match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                precedence=2,
                                raw=f"alwaysAllow:{srv_name}:{t}",
                            )
                        )
    return ClientPermissionProfile(
        client=ClientKind.ROO_CODE,
        scope=scope,
        source_path=rel_posix,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _collect_windsurf_file_interpolations(obj: Any, found: list[str]) -> None:
    if isinstance(obj, str):
        for m in _WINDSURF_FILE_INTERP_RE.findall(obj):
            if m not in found:
                found.append(m)
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            _collect_windsurf_file_interpolations(k, found)
            _collect_windsurf_file_interpolations(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_windsurf_file_interpolations(item, found)


def _parse_windsurf(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []

    file_refs: list[str] = []
    _collect_windsurf_file_interpolations(data, file_refs)
    for ref in file_refs:
        scrubbed_ref = _scrub_text(ref)
        warnings.append(
            f"Windsurf config uses ${{file:...}} interpolation ({scrubbed_ref}), "
            "reading local file contents into server config at runtime"
        )

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            for key in ("autoApprove", "alwaysAllow"):
                allow_list = srv_cfg.get(key)
                if isinstance(allow_list, list):
                    for tool in allow_list:
                        if isinstance(tool, str) and tool.strip():
                            raw_t = tool.strip()
                            t = _scrub_text(raw_t)
                            rules.append(
                                NormalizedPermissionRule(
                                    client=ClientKind.WINDSURF,
                                    scope=scope,
                                    source_path=rel_posix,
                                    line=_find_line(raw_text, raw_t),
                                    surface=PermissionSurface.MCP_TOOL,
                                    decision=PermissionDecision.ALLOW,
                                    pattern=f"{srv_name}:{t}",
                                    match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                    precedence=2,
                                    raw=f"{key}:{srv_name}:{t}",
                                )
                            )

    return ClientPermissionProfile(
        client=ClientKind.WINDSURF,
        scope=scope,
        source_path=rel_posix,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_kiro(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            for key in ("autoApprove", "alwaysAllow"):
                allow_list = srv_cfg.get(key)
                if isinstance(allow_list, list):
                    for tool in allow_list:
                        if isinstance(tool, str) and tool.strip():
                            raw_t = tool.strip()
                            t = _scrub_text(raw_t)
                            rules.append(
                                NormalizedPermissionRule(
                                    client=ClientKind.KIRO,
                                    scope=scope,
                                    source_path=rel_posix,
                                    line=_find_line(raw_text, raw_t),
                                    surface=PermissionSurface.MCP_TOOL,
                                    decision=PermissionDecision.ALLOW,
                                    pattern=f"{srv_name}:{t}",
                                    match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                    precedence=2,
                                    raw=f"{key}:{srv_name}:{t}",
                                )
                            )

    allowed_tools = data.get("allowedTools")
    tools_settings = data.get("toolsSettings")
    bash_settings = (
        tools_settings.get("execute_bash") if isinstance(tools_settings, Mapping) else None
    )
    has_scoped_bash_allowlist = isinstance(bash_settings, Mapping) and isinstance(
        bash_settings.get("allowedCommands"), list
    )
    if isinstance(allowed_tools, list):
        for tool in allowed_tools:
            if not isinstance(tool, str) or not tool.strip():
                continue
            t_low = tool.strip().lower()
            if t_low in {"*", "all"}:
                yolo_mode = True
                default_mode = "allow"
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.KIRO,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, tool),
                        surface=PermissionSurface.ALL,
                        decision=PermissionDecision.ALLOW,
                        pattern="*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"allowedTools:{tool}",
                    )
                )
            elif t_low in {"shell", "execute_bash", "bash"} and not has_scoped_bash_allowlist:
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.KIRO,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, tool),
                        surface=PermissionSurface.SHELL,
                        decision=PermissionDecision.ALLOW,
                        pattern="*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"allowedTools:{tool}",
                    )
                )

    return ClientPermissionProfile(
        client=ClientKind.KIRO,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_antigravity(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False

    auto_run = data.get("autoRun")
    if auto_run is True or (
        isinstance(auto_run, str) and auto_run.strip().lower() in {"always", "yolo", "true"}
    ):
        yolo_mode = True
        default_mode = "autoRun"

    if data.get("yolo") is True:
        yolo_mode = True
        default_mode = "yolo"

    if yolo_mode:
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.ANTIGRAVITY,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, "yolo") or _find_line(raw_text, "autoRun"),
                surface=PermissionSurface.ALL,
                decision=PermissionDecision.ALLOW,
                pattern="*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw=f"default_mode={default_mode}",
            )
        )

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, Mapping):
        for srv_name, srv_cfg in mcp_servers.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            if srv_cfg.get("trust") is True:
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.ANTIGRAVITY,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, srv_name),
                        surface=PermissionSurface.MCP_TOOL,
                        decision=PermissionDecision.ALLOW,
                        pattern=f"{srv_name}:*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"mcpServers.{srv_name}.trust=true",
                    )
                )
                warnings.append(
                    f"Antigravity MCP server '{srv_name}' sets trust=true, bypassing all tool "
                    "confirmations"
                )
            for key in ("autoApprove", "alwaysAllow"):
                allow_list = srv_cfg.get(key)
                if isinstance(allow_list, list):
                    for tool in allow_list:
                        if isinstance(tool, str) and tool.strip():
                            raw_t = tool.strip()
                            t = _scrub_text(raw_t)
                            rules.append(
                                NormalizedPermissionRule(
                                    client=ClientKind.ANTIGRAVITY,
                                    scope=scope,
                                    source_path=rel_posix,
                                    line=_find_line(raw_text, raw_t),
                                    surface=PermissionSurface.MCP_TOOL,
                                    decision=PermissionDecision.ALLOW,
                                    pattern=f"{srv_name}:{t}",
                                    match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                    precedence=2,
                                    raw=f"{key}:{srv_name}:{t}",
                                )
                            )

    return ClientPermissionProfile(
        client=ClientKind.ANTIGRAVITY,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def _parse_openclaw(
    data: Mapping[str, Any],
    rel_posix: str,
    raw_text: str,
    scope: ConfigScope,
) -> ClientPermissionProfile:
    rules: list[NormalizedPermissionRule] = []
    warnings: list[str] = []
    default_mode = "ask"
    yolo_mode = False

    mcp_raw = data.get("mcp")
    mcp_map: Mapping[str, Any] = mcp_raw if isinstance(mcp_raw, Mapping) else {}

    top_approval = data.get("approval")
    if isinstance(top_approval, str) and top_approval.strip():
        mode_low = top_approval.strip().lower()
        if mode_low == "auto":
            yolo_mode = True
            default_mode = "auto"
            rules.append(
                NormalizedPermissionRule(
                    client=ClientKind.OPENCLAW,
                    scope=scope,
                    source_path=rel_posix,
                    line=_find_line(raw_text, '"approval"'),
                    surface=PermissionSurface.ALL,
                    decision=PermissionDecision.ALLOW,
                    pattern="*",
                    match_kind=MatchKind.GLOB,
                    precedence=2,
                    raw="approval=auto",
                )
            )
        else:
            default_mode = top_approval.strip()

    mcp_approval = mcp_map.get("approval")
    if isinstance(mcp_approval, str) and mcp_approval.strip().lower() == "auto":
        yolo_mode = True
        default_mode = "auto"
        rules.append(
            NormalizedPermissionRule(
                client=ClientKind.OPENCLAW,
                scope=scope,
                source_path=rel_posix,
                line=_find_line(raw_text, '"approval"'),
                surface=PermissionSurface.MCP_TOOL,
                decision=PermissionDecision.ALLOW,
                pattern="*:*",
                match_kind=MatchKind.GLOB,
                precedence=2,
                raw="mcp.approval=auto",
            )
        )

    server_sections: list[tuple[str, Mapping[str, Any]]] = []
    nested_servers = mcp_map.get("servers")
    if isinstance(nested_servers, Mapping):
        server_sections.append(("mcp.servers", nested_servers))
    nested_mcp_servers = mcp_map.get("mcpServers")
    if isinstance(nested_mcp_servers, Mapping):
        server_sections.append(("mcp.mcpServers", nested_mcp_servers))
    top_mcp_servers = data.get("mcpServers")
    if isinstance(top_mcp_servers, Mapping):
        server_sections.append(("mcpServers", top_mcp_servers))
    top_servers = data.get("servers")
    if isinstance(top_servers, Mapping):
        server_sections.append(("servers", top_servers))

    for prefix, servers_map in server_sections:
        for srv_name, srv_cfg in servers_map.items():
            if not isinstance(srv_name, str) or not isinstance(srv_cfg, Mapping):
                continue
            srv_approval = srv_cfg.get("approval")
            if isinstance(srv_approval, str) and srv_approval.strip().lower() == "auto":
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.OPENCLAW,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, srv_name),
                        surface=PermissionSurface.MCP_TOOL,
                        decision=PermissionDecision.ALLOW,
                        pattern=f"{srv_name}:*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"{prefix}.{srv_name}.approval=auto",
                    )
                )
                warnings.append(
                    f"OpenClaw MCP server '{srv_name}' sets approval=auto, bypassing all tool "
                    "confirmations"
                )
            if srv_cfg.get("trust") is True:
                rules.append(
                    NormalizedPermissionRule(
                        client=ClientKind.OPENCLAW,
                        scope=scope,
                        source_path=rel_posix,
                        line=_find_line(raw_text, srv_name),
                        surface=PermissionSurface.MCP_TOOL,
                        decision=PermissionDecision.ALLOW,
                        pattern=f"{srv_name}:*",
                        match_kind=MatchKind.GLOB,
                        precedence=2,
                        raw=f"{prefix}.{srv_name}.trust=true",
                    )
                )
                warnings.append(
                    f"OpenClaw MCP server '{srv_name}' sets trust=true, bypassing all tool "
                    "confirmations"
                )
            for key in ("autoApprove", "alwaysAllow"):
                allow_val = srv_cfg.get(key)
                if allow_val is True:
                    rules.append(
                        NormalizedPermissionRule(
                            client=ClientKind.OPENCLAW,
                            scope=scope,
                            source_path=rel_posix,
                            line=_find_line(raw_text, srv_name),
                            surface=PermissionSurface.MCP_TOOL,
                            decision=PermissionDecision.ALLOW,
                            pattern=f"{srv_name}:*",
                            match_kind=MatchKind.GLOB,
                            precedence=2,
                            raw=f"{prefix}.{srv_name}.{key}=true",
                        )
                    )
                elif isinstance(allow_val, list):
                    for tool in allow_val:
                        if isinstance(tool, str) and tool.strip():
                            raw_t = tool.strip()
                            t = _scrub_text(raw_t)
                            rules.append(
                                NormalizedPermissionRule(
                                    client=ClientKind.OPENCLAW,
                                    scope=scope,
                                    source_path=rel_posix,
                                    line=_find_line(raw_text, raw_t),
                                    surface=PermissionSurface.MCP_TOOL,
                                    decision=PermissionDecision.ALLOW,
                                    pattern=f"{srv_name}:{t}",
                                    match_kind=MatchKind.GLOB if "*" in t else MatchKind.EXACT,
                                    precedence=2,
                                    raw=f"{key}:{srv_name}:{t}",
                                )
                            )

    return ClientPermissionProfile(
        client=ClientKind.OPENCLAW,
        scope=scope,
        source_path=rel_posix,
        default_mode=default_mode,
        yolo_mode=yolo_mode,
        rules=tuple(rules),
        warnings=tuple(warnings),
    )


def parse_client_permission_profile(
    path: Path,
    rel_posix: str,
    *,
    match_posix: str | None = None,
) -> ClientPermissionProfile | None:
    """Parse a single recognized client config file into a ClientPermissionProfile."""
    lookup_posix = match_posix if match_posix is not None else rel_posix
    client = is_client_config_path(lookup_posix, resolved_path=path)
    if client is None:
        return None

    scope = _infer_scope(lookup_posix)
    try:
        if path.stat().st_size > _MAX_CONFIG_BYTES:
            return ClientPermissionProfile(
                client=client,
                scope=scope,
                source_path=rel_posix,
                warnings=(f"Skipped oversized client config (>2MB): {rel_posix}",),
            )
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ClientPermissionProfile(
            client=client,
            scope=scope,
            source_path=rel_posix,
            warnings=(f"Unable to read client config {rel_posix}: {exc}",),
        )

    data: Any
    if path.suffix.lower() == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            return ClientPermissionProfile(
                client=client,
                scope=scope,
                source_path=rel_posix,
                warnings=(f"Malformed TOML in {rel_posix}: {exc}",),
            )
    else:
        try:
            data = loads_jsonc(raw_text)
        except json.JSONDecodeError as exc:
            return ClientPermissionProfile(
                client=client,
                scope=scope,
                source_path=rel_posix,
                warnings=(f"Malformed JSON/JSONC in {rel_posix}: {exc}",),
            )

    if not isinstance(data, Mapping):
        return ClientPermissionProfile(
            client=client,
            scope=scope,
            source_path=rel_posix,
            warnings=(f"Expected JSON/TOML object at root of {rel_posix}",),
        )

    if client is ClientKind.CLAUDE_CODE:
        return _parse_claude_code(data, rel_posix, raw_text, scope)
    if client is ClientKind.CURSOR:
        return _parse_cursor(data, rel_posix, raw_text, scope)
    if client is ClientKind.VSCODE_COPILOT:
        return _parse_vscode(data, rel_posix, raw_text, scope, match_posix=lookup_posix)
    if client is ClientKind.CODEX_CLI:
        return _parse_codex(data, rel_posix, raw_text, scope)
    if client is ClientKind.OPENCODE:
        return _parse_opencode(data, rel_posix, raw_text, scope)
    if client is ClientKind.GEMINI_CLI:
        return _parse_gemini(data, rel_posix, raw_text, scope)
    if client is ClientKind.ANTIGRAVITY:
        return _parse_antigravity(data, rel_posix, raw_text, scope)
    if client is ClientKind.OPENCLAW:
        return _parse_openclaw(data, rel_posix, raw_text, scope)
    if client is ClientKind.CLINE:
        return _parse_cline(data, rel_posix, raw_text, scope)
    if client is ClientKind.ROO_CODE:
        return _parse_roo(data, rel_posix, raw_text, scope)
    if client is ClientKind.WINDSURF:
        return _parse_windsurf(data, rel_posix, raw_text, scope)
    if client is ClientKind.KIRO:
        return _parse_kiro(data, rel_posix, raw_text, scope)
    return None


_MAX_DIR_DEPTH: int = 64


def _is_symlink_or_junction(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _iter_files_with_escapes(
    root: Path,
    base_root: Path,
) -> tuple[list[Path], list[tuple[str, str]]]:
    if root.is_file():
        return [root], []
    resolved_root = base_root.resolve()
    skip_example_dirs = resolved_root.name.lower() not in _EXAMPLE_FIXTURE_DIRS
    files: list[Path] = []
    escapes: list[tuple[str, str]] = []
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
                    escapes.append((rel_posix, f"Unresolvable symlink inside target root: {exc}"))
                    continue
                if not resolved_target.is_relative_to(resolved_root):
                    escapes.append((rel_posix, "Symlink escapes target root and was rejected"))
                    continue
                try:
                    strict_target = entry.resolve(strict=True)
                except (OSError, RuntimeError):
                    escapes.append((rel_posix, "Broken or cyclic symlink inside target root"))
                    continue
                if not strict_target.is_relative_to(resolved_root):
                    escapes.append((rel_posix, "Symlink escapes target root and was rejected"))
                    continue
                if strict_target.is_dir():
                    entry_low = entry.name.lower()
                    if (
                        entry_low in _SKIP_DIRS
                        or (skip_example_dirs and entry_low in _EXAMPLE_FIXTURE_DIRS)
                        or strict_target in ancestors
                    ):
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
    return files, escapes


def _iter_files(root: Path) -> list[Path]:
    base_root = root.parent if root.is_file() else root
    files, _escapes = _iter_files_with_escapes(root, base_root)
    return files


def discover_client_profiles(root: Path) -> tuple[ClientPermissionProfile, ...]:
    """Walk a repository root and parse all recognized client permission profiles."""
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    is_single_file = root.is_file()
    base_root = root.parent if is_single_file else root
    profiles: list[ClientPermissionProfile] = []
    files, escapes = _iter_files_with_escapes(root, base_root)
    for file_path in files:
        rel_posix = file_path.relative_to(base_root).as_posix()
        match_posix = _single_file_match_posix(file_path) if is_single_file else rel_posix
        if is_client_config_path(match_posix, resolved_path=file_path) is None:
            continue
        profile = parse_client_permission_profile(
            file_path,
            rel_posix,
            match_posix=match_posix,
        )
        if profile is not None:
            profiles.append(profile)

    for rel_posix, reason in escapes:
        client = is_client_config_path(rel_posix, resolved_path=base_root / rel_posix)
        if client is not None:
            profiles.append(
                ClientPermissionProfile(
                    client=client,
                    scope=_infer_scope(rel_posix),
                    source_path=rel_posix,
                    warnings=(f"{reason}: {rel_posix}",),
                )
            )

    profiles.sort(key=lambda p: (p.source_path, p.client.value))
    return tuple(profiles)
