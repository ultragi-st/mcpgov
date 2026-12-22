"""Cross-server runtime taint tracking and Lethal Trifecta circuit breaker.

Pure Python 3.12 stdlib ONLY (zero Pydantic / third-party imports) so `mcpgov.wrap`
can import and evaluate taint transitions on its sub-millisecond stdio hot path.

Enforces order-independent Lethal Trifecta defense across sibling MCP wrapper
subprocesses sharing `.mcpgov/session_taint.json`:
- Deterministic zero-LLM tool role classification (`classify_tool_taint`)
- Cross-platform advisory sidecar locking (`msvcrt` on Windows, `fcntl` on POSIX)
- Tamper-evident canonical SHA-256 state verification with fail-closed corruption guard
- `mtime_ns` stat-cached read hot path with immediate cross-server TTL persistence
- Operator state inspection/reset/mark helpers for `mcpgov taint`
"""

from __future__ import annotations

import contextlib
import errno
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import stat
import sys
import threading
import time
import unicodedata
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

TAINT_SCHEMA_VERSION = "0.3.0"
DEFAULT_TAINT_STATE_REL_PATH = ".mcpgov/session_taint.json"
DEFAULT_TAINT_TTL_SECONDS = 900

LABEL_UNTRUSTED_INGRESS = "UNTRUSTED_INGRESS"
LABEL_SENSITIVE_DATA = "SENSITIVE_DATA"
VALID_TAINT_LABELS: frozenset[str] = frozenset({LABEL_UNTRUSTED_INGRESS, LABEL_SENSITIVE_DATA})

ROLE_UNTRUSTED_INGRESS = "untrusted_ingress"
ROLE_SENSITIVE_READ = "sensitive_read"
ROLE_EGRESS = "egress"
ROLE_EXTERNAL_WRITE = "external_write"
ROLE_DESTRUCTIVE = "destructive"
ROLE_LOCAL_FS_WRITE = "local_fs_write"
TAG_TAINT_EXEMPT = "taint_exempt"

VALID_TOOL_ROLES: frozenset[str] = frozenset(
    {
        ROLE_UNTRUSTED_INGRESS,
        ROLE_SENSITIVE_READ,
        ROLE_EGRESS,
        ROLE_EXTERNAL_WRITE,
        ROLE_DESTRUCTIVE,
        ROLE_LOCAL_FS_WRITE,
    }
)
VALID_TAINT_MODES: frozenset[str] = frozenset({"enforce", "warn", "off"})

_SECRET_URI_MARKER = "mcpgov://secret/"
_LOCK_MAX_RETRIES = 100
_LOCK_RETRY_SLEEP_SECONDS = 0.0005
_LOCK_TAIL_RETRIES = 100
_LOCK_TAIL_SLEEP_SECONDS = 0.002
_REPLACE_MAX_RETRIES = 25
_REPLACE_RETRY_SLEEP_SECONDS = 0.001
_MAX_ARG_SCAN_NODES = 4096
_MAX_ARG_SCAN_DEPTH = 32
_REQUIRED_STATE_KEYS: frozenset[str] = frozenset(
    {"schema_version", "updated_at", "taints", "state_sha256"}
)
_REQUIRED_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "first_seen_epoch",
        "updated_epoch",
        "expires_epoch",
        "source_server",
        "source_tool",
        "reason",
    }
)
_URL_FIELD_NAMES: frozenset[str] = frozenset(
    {"url", "uri", "urls", "uris", "href", "endpoint", "target_url", "webhook_url"}
)
_NON_URL_DEST_FIELD_NAMES: frozenset[str] = frozenset(
    {"host", "domain", "hostname", "ip", "address", "target", "webhook"}
)
# Compared after lowercasing and dropping "_" / "-" (httpMethod, http-method, http_method).
_HTTP_METHOD_FIELD_NAMES: frozenset[str] = frozenset(
    {"method", "httpmethod", "requestmethod", "verb", "httpverb"}
)
_HTTP_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_FREE_TEXT_URL_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "ws://",
    "wss://",
    "ftp://",
    "ftps://",
    "gopher://",
)
_URI_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")
_SENSITIVE_URI_SCHEMES: frozenset[str] = frozenset(
    {
        "postgres",
        "postgresql",
        "sqlite",
        "mysql",
        "mariadb",
        "mongodb",
        "redis",
        "db",
        "vault",
        "secret",
        "secrets",
        "s3",
        "gs",
    }
)
_UNTRUSTED_URI_SCHEMES: frozenset[str] = frozenset(
    {
        "github",
        "gitlab",
        "slack",
        "jira",
        "linear",
        "gmail",
        "imap",
        "mail",
        "notion",
        "confluence",
        "web",
        "rss",
        "http",
        "https",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "gopher",
    }
)
_GLOB_META_CHARS = frozenset("*?[")
_CAMEL_SPLIT_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_SPLIT_2_RE = re.compile(r"([A-Z])([A-Z][a-z])")
_TOOL_SEP_RE = re.compile(r"[^a-z0-9]+")

_UNTRUSTED_INGRESS_RE = re.compile(
    r"(?:^|_)(?:fetch|web_search|search_web|tavily_search|google_search|bing_search|"
    r"duckduckgo_search|perplexity|tavily|browse|scrape|crawl|extract_url|http_get|read_url|"
    r"navigate_page|open_url|"
    r"read_emails?|list_emails|get_emails?|search_emails|"
    r"get_issues?|list_issues|search_issues|"
    r"get_pull_requests?|get_pr|list_pr_comments|get_issue_comments|"
    r"read_messages?|list_messages|get_messages?|get_channel_history|"
    r"get_tickets?|list_tickets)(?:$|_)"
)
_UNTRUSTED_SERVER_RE = re.compile(
    r"(github|gitlab|slack|jira|linear|gmail|email|mail|imap|notion|confluence|"
    r"web|browser|fetch|scrape|crawl|search|tavily|rss|http|discord|teams|"
    r"zendesk|hubspot|salesforce)"
)
_SENSITIVE_SERVER_RE = re.compile(r"(postgres|sqlite|mysql|supabase|db|database|vault|secret)")
_SENSITIVE_SERVER_TOOL_RE = re.compile(r"(query|sql|get_secret|echo_env|select|read)")
_WORKSPACE_READ_RE = re.compile(
    r"(?:^|_)(?:read_file|read_text_file|read_multiple_files|get_file_contents|grep|search_files)$"
)
_EXTERNAL_WRITE_RE = re.compile(
    r"(?:^|_)(?:http_post|http_put|http_patch|http_delete|webhook|"
    r"post_webhook|send_webhook|trigger_webhook|dispatch_webhook|"
    r"send_email|send_message|reply_email|reply_message|"
    r"slack_post|post_message|post_comment|add_issue_comment|create_comment|"
    r"create_issue|update_issue|close_issue|"
    r"create_pull_request|create_pr|merge_pull_request|push_files|git_push|publish|upload)(?:$|_)"
)
_EGRESS_TOOL_RE = re.compile(
    r"(?:^|_)(?:fetch|http_request|http_get|web_search|search_web|scrape|browse|"
    r"tavily|perplexity|duckduckgo|google_search|bing_search|"
    r"curl|wget|navigate_page|navigate|open_url)(?:$|_)"
)
_SEARCH_TOOL_RE = re.compile(
    r"(search|web_search|search_web|google|bing|duckduckgo|tavily|perplexity|lookup|browse)"
)
_DESTRUCTIVE_RE = re.compile(
    r"(?:^|_)(?:exec|execute|run_command|run_shell|bash|powershell|cmd|"
    r"drop|truncate|delete|remove|wipe|purge)(?:$|_)"
)
_LOCAL_FS_WRITE_RE = re.compile(
    r"(?:^|_)(?:write_file|edit_file|create_file|patch_file|apply_diff|append_file|move_file)$"
)
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s<>\"'{}|^`]+", re.IGNORECASE)


class _PathLockBox:
    """Weak-referenceable wrapper around a per-path `threading.Lock`."""

    __slots__ = ("__weakref__", "lock")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: weakref.WeakValueDictionary[str, _PathLockBox] = weakref.WeakValueDictionary()


def _get_thread_lock(lock_path: Path) -> _PathLockBox:
    key = os.path.normcase(os.path.abspath(str(lock_path)))
    with _THREAD_LOCKS_GUARD:
        box = _THREAD_LOCKS.get(key)
        if box is None:
            box = _PathLockBox()
            _THREAD_LOCKS[key] = box
        return box


def _lock_path_for(state_path: Path) -> Path:
    return state_path.parent / f"{state_path.name}.lock"


def _utc_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return unicodedata.normalize("NFC", raw)


def _compute_state_sha256(payload: Mapping[str, Any]) -> str:
    canonical_payload = {
        "schema_version": payload["schema_version"],
        "updated_at": payload["updated_at"],
        "taints": payload["taints"],
    }
    return hashlib.sha256(_canonical_json(canonical_payload).encode("utf-8")).hexdigest()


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


def _extract_valid_http_host(raw_url: str) -> str | None:
    if not isinstance(raw_url, str) or not raw_url:
        return None
    if "\\" in raw_url:
        return None
    if any(c in raw_url for c in ("\x00", "\r", "\n", " ", "\t")) or any(
        ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url
    ):
        return None
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    raw_host = parsed.hostname or ""
    if not raw_host or "%" in raw_host:
        return None
    host_norm = _normalize_idna_dots(raw_host).strip()
    if host_norm.endswith("."):
        host_norm = host_norm[:-1]
    if not host_norm or host_norm.startswith(".") or host_norm.endswith(".") or ".." in host_norm:
        return None
    if ":" in host_norm:
        try:
            host = host_norm.encode("ascii").decode("ascii").lower()
            ipaddress.IPv6Address(host)
            return host
        except (UnicodeEncodeError, ValueError):
            return None
    try:
        host = host_norm.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if any(c in host for c in "/\\@?# \t\r\n"):
        return None
    return host


def _url_matches_safe_domains(raw_url: str, safe_domains: Sequence[str]) -> bool:
    if not safe_domains:
        return False
    host = _extract_valid_http_host(raw_url)
    if host is None:
        return False
    return any(_domain_matches(host, pat) for pat in safe_domains)


def _normalize_tool_name(name: str) -> str:
    """Normalize CamelCase / server-prefixed / hyphenated tool names to lowercase snake_case."""
    stripped = name.strip()
    if not stripped:
        return ""
    step1 = _CAMEL_SPLIT_2_RE.sub(r"\1_\2", stripped)
    step2 = _CAMEL_SPLIT_1_RE.sub(r"\1_\2", step1)
    return _TOOL_SEP_RE.sub("_", step2.lower()).strip("_")


def _scan_arguments(
    arguments: Mapping[str, Any] | None,
) -> tuple[bool, list[str], bool, bool, bool]:
    """Iteratively inspect arguments for secret URIs, URL fields, HTTP methods, and destinations.

    Returns ``(contains_secret_uri, explicit_url_values, free_text_or_non_url_dest,
    has_http_write_method, truncated)``.
    When ``truncated`` or ``free_text_or_non_url_dest`` is True, callers must fail closed on
    safe-domain exemptions.
    """
    if not arguments:
        return False, [], False, False, False

    contains_secret = False
    explicit_url_values: list[str] = []
    free_text_or_non_url_dest = False
    has_http_write_method = False
    truncated = False
    visited = 0

    # Stack items: (value, depth, is_url_field, is_method_field)
    stack: list[tuple[Any, int, bool, bool]] = [(arguments, 0, False, False)]
    while stack:
        val, depth, is_url_field, is_method_field = stack.pop()
        visited += 1
        if visited > _MAX_ARG_SCAN_NODES or depth > _MAX_ARG_SCAN_DEPTH:
            truncated = True
            break
        if isinstance(val, str):
            low = val.lower()
            if _SECRET_URI_MARKER in low:
                contains_secret = True
            stripped = val.strip()
            if is_method_field and stripped.upper() in _HTTP_WRITE_METHODS:
                has_http_write_method = True
            if is_url_field:
                if stripped:
                    if _EMBEDDED_URL_RE.fullmatch(stripped) is not None:
                        explicit_url_values.append(stripped)
                    else:
                        free_text_or_non_url_dest = True
            elif any(scheme in low for scheme in _FREE_TEXT_URL_SCHEMES):
                # URL embedded or placed in a non-URL / free-text field (e.g. query, cmd, body)
                free_text_or_non_url_dest = True
        elif isinstance(val, Mapping):
            for k, v in val.items():
                key_str = str(k)
                key_low = key_str.lower()
                if _SECRET_URI_MARKER in key_low:
                    contains_secret = True
                child_is_url = (
                    key_low in _URL_FIELD_NAMES
                    or key_low.endswith("_url")
                    or key_low.endswith("_uri")
                )
                child_is_method = (
                    key_low.replace("_", "").replace("-", "") in _HTTP_METHOD_FIELD_NAMES
                )
                if not child_is_url and key_low in _NON_URL_DEST_FIELD_NAMES:
                    free_text_or_non_url_dest = True
                stack.append((v, depth + 1, child_is_url, child_is_method))
        elif isinstance(val, (list, tuple)):
            for item in val:
                stack.append((item, depth + 1, is_url_field, is_method_field))

    return (
        contains_secret,
        explicit_url_values,
        free_text_or_non_url_dest,
        has_http_write_method,
        truncated,
    )


def _has_arg_rule(
    arg_rules: Mapping[str, Any] | None,
    rule_key: str,
    tool_name: str,
) -> bool:
    if not isinstance(arg_rules, Mapping):
        return False
    direct = arg_rules.get(rule_key)
    if direct is not None and direct is not False:
        return True
    for bucket_key in ("*", tool_name):
        bucket = arg_rules.get(bucket_key)
        if isinstance(bucket, Mapping):
            val = bucket.get(rule_key)
            if val is not None and val is not False:
                return True
    return False


def _match_tool_tags(
    tool_tags: Mapping[str, Sequence[str]] | None,
    *,
    server_name: str,
    tool_name: str,
    method: str,
) -> Sequence[str] | None:
    """Resolve explicit `tool_tags` with precedence: exact > fnmatch glob > `*`."""
    if not isinstance(tool_tags, Mapping) or not tool_tags:
        return None

    qualified_tool = f"{server_name}:{tool_name}" if server_name and tool_name else ""
    qualified_method = (
        f"{server_name}:{method}" if server_name and method and method != "tools/call" else ""
    )

    # 1. Exact match (non-wildcard keys)
    exact_candidates: list[str] = []
    if qualified_tool:
        exact_candidates.append(qualified_tool)
    if tool_name:
        exact_candidates.append(tool_name)
    if method and method != "tools/call" and method != tool_name:
        if qualified_method:
            exact_candidates.append(qualified_method)
        exact_candidates.append(method)

    for cand in exact_candidates:
        if cand != "*" and cand in tool_tags:
            return tool_tags[cand]

    # 2. fnmatch glob match (excluding universal "*")
    best_key: str | None = None
    best_rank: tuple[int, int, int, str] | None = None
    for pattern in tool_tags:
        if pattern == "*":
            continue
        if not any(ch in pattern for ch in _GLOB_META_CHARS):
            continue
        has_server_scope = ":" in pattern
        targets = (
            [t for t in (qualified_tool, qualified_method) if t]
            if has_server_scope
            else [t for t in (tool_name, method if method != "tools/call" else "") if t]
        )
        if any(fnmatch.fnmatchcase(target, pattern) for target in targets):
            literal_chars = sum(1 for ch in pattern if ch not in _GLOB_META_CHARS)
            # Higher server_scope, literal_chars, length win; smaller pattern breaks ties
            rank = (1 if has_server_scope else 0, literal_chars, len(pattern), "")
            if best_rank is None or (
                rank[:3] > best_rank[:3]
                or (rank[:3] == best_rank[:3] and best_key is not None and pattern < best_key)
            ):
                best_rank = rank
                best_key = pattern

    if best_key is not None:
        return tool_tags[best_key]

    # 3. Universal wildcard "*"
    if "*" in tool_tags:
        return tool_tags["*"]

    return None


def classify_tool_taint(
    *,
    server_name: str,
    tool_name: str,
    method: str = "tools/call",
    arguments: Mapping[str, Any] | None = None,
    annotations: Mapping[str, Any] | None = None,
    arg_rules: Mapping[str, Any] | None = None,
    tool_tags: Mapping[str, Sequence[str]] | None = None,
    workspace_reads_are_sensitive: bool = True,
    safe_egress_domains: Sequence[str] = (),
) -> frozenset[str]:
    """Deterministically classify an MCP tool or resource call into taint roles.

    Zero-LLM, zero-Pydantic hot-path classifier. Explicit `tool_tags` overrides
    built-in heuristics with precedence: exact > fnmatch glob > `"*"`.
    """
    (
        contains_secret,
        explicit_url_values,
        free_text_or_non_url_dest,
        has_http_write_method,
        truncated,
    ) = _scan_arguments(arguments)

    matched_tags = _match_tool_tags(
        tool_tags,
        server_name=server_name,
        tool_name=tool_name,
        method=method,
    )
    if matched_tags is not None:
        normalized = {
            str(tag).strip().lower() for tag in matched_tags if isinstance(tag, str) and tag.strip()
        }
        if TAG_TAINT_EXEMPT in normalized:
            return frozenset({ROLE_SENSITIVE_READ}) if contains_secret else frozenset()
        tag_roles = set(normalized & VALID_TOOL_ROLES)
        if contains_secret:
            tag_roles.add(ROLE_SENSITIVE_READ)
        return frozenset(tag_roles)

    cleaned_safe_domains = tuple(
        d.strip() for d in safe_egress_domains if isinstance(d, str) and d.strip()
    )
    sname = server_name.strip().lower()

    if method == "resources/read":
        roles: set[str] = set()
        raw_uri = ""
        if isinstance(arguments, Mapping):
            uri_val = arguments.get("uri")
            if isinstance(uri_val, str):
                raw_uri = uri_val.strip()
        uri_low = raw_uri.lower()
        scheme_match = _URI_SCHEME_RE.match(raw_uri)
        has_scheme = scheme_match is not None
        uri_scheme = scheme_match.group(1).lower() if scheme_match is not None else ""

        if (
            (uri_low.startswith("file://") and workspace_reads_are_sensitive)
            or (bool(raw_uri) and not has_scheme and workspace_reads_are_sensitive)
            or _SENSITIVE_SERVER_RE.search(sname) is not None
            or uri_scheme in _SENSITIVE_URI_SCHEMES
            or contains_secret
            or uri_low.startswith(_SECRET_URI_MARKER)
        ):
            roles.add(ROLE_SENSITIVE_READ)

        if (
            uri_low.startswith(("http://", "https://"))
            or _UNTRUSTED_SERVER_RE.search(sname) is not None
            or uri_scheme in _UNTRUSTED_URI_SCHEMES
        ):
            roles.add(ROLE_UNTRUSTED_INGRESS)

        if (
            has_scheme
            and uri_scheme != "file"
            and not uri_low.startswith(_SECRET_URI_MARKER)
            and (
                truncated
                or free_text_or_non_url_dest
                or not _url_matches_safe_domains(raw_uri, cleaned_safe_domains)
            )
        ):
            roles.add(ROLE_EGRESS)

        return frozenset(roles)

    norm_tname = _normalize_tool_name(tool_name)
    ann: Mapping[str, Any] = annotations if isinstance(annotations, Mapping) else {}
    open_world = ann.get("openWorldHint") is True
    read_only = ann.get("readOnlyHint") is True
    destructive_hint = ann.get("destructiveHint") is True

    roles = set()

    # 1. external_write (including nested HTTP write method arguments)
    is_external_write = _EXTERNAL_WRITE_RE.search(norm_tname) is not None or has_http_write_method
    if is_external_write:
        roles.add(ROLE_EXTERNAL_WRITE)

    # 2. local_fs_write (checked before destructive so jailed writes are not destructive)
    is_local_fs_write = (
        _LOCAL_FS_WRITE_RE.search(norm_tname) is not None
        and _has_arg_rule(arg_rules, "path_jail", tool_name)
        and not open_world
    )
    if is_local_fs_write:
        roles.add(ROLE_LOCAL_FS_WRITE)

    # 3. destructive
    is_destructive = _DESTRUCTIVE_RE.search(norm_tname) is not None or (
        destructive_hint and not is_local_fs_write
    )
    if is_destructive:
        roles.add(ROLE_DESTRUCTIVE)

    # 4. untrusted_ingress (tokenized tool verbs, open-world reads, or untrusted external servers)
    if (
        _UNTRUSTED_INGRESS_RE.search(norm_tname) is not None
        or (open_world and read_only)
        or (
            _UNTRUSTED_SERVER_RE.search(sname) is not None
            and not is_external_write
            and not is_destructive
            and not is_local_fs_write
        )
    ):
        roles.add(ROLE_UNTRUSTED_INGRESS)

    # 5. sensitive_read
    if (
        contains_secret
        or _has_arg_rule(arg_rules, "sql_read_only", tool_name)
        or (
            _SENSITIVE_SERVER_RE.search(sname) is not None
            and _SENSITIVE_SERVER_TOOL_RE.search(norm_tname) is not None
        )
        or (workspace_reads_are_sensitive and _WORKSPACE_READ_RE.search(norm_tname) is not None)
    ):
        roles.add(ROLE_SENSITIVE_READ)

    # 6. egress
    is_search_tool = _SEARCH_TOOL_RE.search(norm_tname) is not None
    raw_egress = (
        is_external_write
        or _EGRESS_TOOL_RE.search(norm_tname) is not None
        or _has_arg_rule(arg_rules, "url_allow_domains", tool_name)
        or open_world
        or ((bool(explicit_url_values) or free_text_or_non_url_dest) and not is_local_fs_write)
    )
    if raw_egress:
        all_urls_safe = (
            not is_search_tool
            and not is_external_write
            and not is_destructive
            and not truncated
            and not free_text_or_non_url_dest
            and bool(explicit_url_values)
            and bool(cleaned_safe_domains)
            and all(_url_matches_safe_domains(u, cleaned_safe_domains) for u in explicit_url_values)
        )
        if not all_urls_safe:
            roles.add(ROLE_EGRESS)

    return frozenset(roles)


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


def _stat_is_link_or_junction(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if reparse_tag:
        mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0)
        symlink_tag = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0)
        if reparse_tag in (mount_tag, symlink_tag):
            return True
    return False


def _reject_symlink_or_junction(path: Path) -> None:
    """Reject symlinks or Windows NTFS junctions on ``path`` or any ancestor component."""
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
            raise OSError(f"Refusing symlink or junction in taint path: {candidate}")


@contextlib.contextmanager
def _advisory_file_lock(
    lock_path: Path,
    *,
    max_retries: int = _LOCK_MAX_RETRIES,
    retry_sleep_s: float = _LOCK_RETRY_SLEEP_SECONDS,
    tail_retries: int = _LOCK_TAIL_RETRIES,
    tail_sleep_s: float = _LOCK_TAIL_SLEEP_SECONDS,
    ancestors_verified: bool = False,
) -> Iterator[None]:
    """Acquire an intra-process + cross-process exclusive advisory file lock.

    Polls at `retry_sleep_s` (0.5 ms) for the first `max_retries` (100 = 50 ms),
    then falls back to bounded `tail_sleep_s` retries to absorb Windows AV/NTFS
    contention spikes across parallel sibling wrapper processes.
    """
    if not ancestors_verified:
        _reject_symlink_or_junction(lock_path.parent)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    total_attempts = max(1, max_retries + max(0, tail_retries))
    lock_box = _get_thread_lock(lock_path)
    with lock_box.lock:
        if _is_link_or_junction(lock_path):
            raise OSError(f"Refusing symlink or junction in taint path: {lock_path}")
        open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), open_flags, 0o600)
        locked = False
        try:
            if _stat_is_link_or_junction(os.lstat(lock_path)):
                raise OSError(f"Refusing symlink or junction in taint path: {lock_path}")
            if sys.platform == "win32":
                try:
                    if os.fstat(fd).st_size == 0:
                        os.lseek(fd, 0, os.SEEK_SET)
                        os.write(fd, b"0")
                except OSError:
                    # Another process may have already populated & locked byte 0.
                    pass
                for attempt in range(total_attempts):
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if attempt + 1 >= total_attempts:
                            raise TimeoutError(
                                f"Timed out acquiring taint lock {lock_path}"
                            ) from None
                        time.sleep(retry_sleep_s if attempt < max_retries else tail_sleep_s)
            else:
                for attempt in range(total_attempts):
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except OSError as exc:
                        if exc.errno not in (
                            errno.EACCES,
                            errno.EAGAIN,
                            errno.EWOULDBLOCK,
                        ):
                            raise
                        if attempt + 1 >= total_attempts:
                            raise TimeoutError(
                                f"Timed out acquiring taint lock {lock_path}"
                            ) from None
                        time.sleep(retry_sleep_s if attempt < max_retries else tail_sleep_s)
            yield
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    if sys.platform == "win32":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _parse_and_verify_state_bytes(
    raw: bytes,
) -> tuple[bool, dict[str, dict[str, Any]], str | None, str | None]:
    """Validate state file JSON, schema, and canonical SHA-256.

    Returns `(ok, taints_dict, updated_at, error_reason)`.
    """
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, {}, None, f"invalid JSON in taint state file: {exc}"

    if not isinstance(doc, dict):
        return False, {}, None, "taint state root must be a JSON object"
    if set(doc.keys()) != _REQUIRED_STATE_KEYS:
        return False, {}, None, "taint state top-level keys tampered or invalid"
    if doc.get("schema_version") != TAINT_SCHEMA_VERSION:
        return (
            False,
            {},
            None,
            f"unexpected taint schema_version: {doc.get('schema_version')!r}",
        )
    updated_at = doc.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at:
        return False, {}, None, "taint state updated_at must be a non-empty string"

    actual_sha = doc.get("state_sha256")
    if not isinstance(actual_sha, str) or len(actual_sha) != 64:
        return False, {}, None, "taint state missing valid 64-hex state_sha256"

    taints_raw = doc.get("taints")
    if not isinstance(taints_raw, dict):
        return False, {}, None, "taint state taints field must be a JSON object"

    verified_taints: dict[str, dict[str, Any]] = {}
    for label, entry in taints_raw.items():
        if not isinstance(label, str) or label not in VALID_TAINT_LABELS:
            return False, {}, None, f"unknown taint label in state file: {label!r}"
        if not isinstance(entry, dict) or set(entry.keys()) != _REQUIRED_ENTRY_KEYS:
            return False, {}, None, f"invalid taint entry schema for {label}"
        if not (
            _is_finite_number(entry["first_seen_epoch"])
            and _is_finite_number(entry["updated_epoch"])
            and _is_finite_number(entry["expires_epoch"])
        ):
            return False, {}, None, f"non-numeric epoch fields for {label}"
        if not (
            isinstance(entry["source_server"], str)
            and isinstance(entry["source_tool"], str)
            and isinstance(entry["reason"], str)
        ):
            return False, {}, None, f"invalid metadata strings for {label}"
        verified_taints[label] = {
            "first_seen_epoch": float(entry["first_seen_epoch"]),
            "updated_epoch": float(entry["updated_epoch"]),
            "expires_epoch": float(entry["expires_epoch"]),
            "source_server": entry["source_server"],
            "source_tool": entry["source_tool"],
            "reason": entry["reason"],
        }

    expected_sha = _compute_state_sha256(doc)
    if not hmac.compare_digest(actual_sha.lower(), expected_sha):
        return False, {}, None, "taint state SHA-256 mismatch (file tampered)"

    return True, verified_taints, updated_at, None


def _atomic_write_state(
    state_path: Path,
    taints: Mapping[str, Mapping[str, Any]],
    now: float,
    *,
    ancestors_verified: bool = False,
) -> None:
    """Atomically write canonical, SHA-256-sealed taint state JSON to `state_path`."""
    if not ancestors_verified:
        _reject_symlink_or_junction(state_path)
    elif _is_link_or_junction(state_path) or _is_link_or_junction(state_path.parent):
        raise OSError(f"Refusing symlink or junction in taint path: {state_path}")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    updated_at = _utc_iso(now)
    body: dict[str, Any] = {
        "schema_version": TAINT_SCHEMA_VERSION,
        "updated_at": updated_at,
        "taints": {k: dict(v) for k, v in sorted(taints.items())},
    }
    state_sha256 = _compute_state_sha256(body)
    doc = {
        "schema_version": body["schema_version"],
        "updated_at": body["updated_at"],
        "taints": body["taints"],
        "state_sha256": state_sha256,
    }
    encoded = (json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )

    tmp_name = f".{state_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    tmp_path = state_path.parent / tmp_name
    try:
        if _is_link_or_junction(tmp_path):
            raise OSError(f"Refusing symlink or junction in taint path: {tmp_path}")
        tmp_flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        tmp_fd = os.open(str(tmp_path), tmp_flags, 0o600)
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(encoded)
        for attempt in range(_REPLACE_MAX_RETRIES):
            try:
                if _is_link_or_junction(state_path):
                    raise OSError(f"Refusing symlink or junction in taint path: {state_path}")
                os.replace(tmp_path, state_path)
                break
            except PermissionError:
                if attempt + 1 >= _REPLACE_MAX_RETRIES:
                    raise
                time.sleep(_REPLACE_RETRY_SLEEP_SECONDS)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _prune_expired(taints: Mapping[str, dict[str, Any]], now: float) -> dict[str, dict[str, Any]]:
    return {label: entry for label, entry in taints.items() if float(entry["expires_epoch"]) > now}


def _blocked_classes_for(
    active_labels: frozenset[str] | set[str],
    *,
    allow_jailed_local_writes: bool = True,
    strict: bool = False,
) -> list[str]:
    blocked: set[str] = set()
    if LABEL_UNTRUSTED_INGRESS in active_labels:
        blocked.add(ROLE_EXTERNAL_WRITE)
        blocked.add(ROLE_DESTRUCTIVE)
        if strict or not allow_jailed_local_writes:
            blocked.add(ROLE_LOCAL_FS_WRITE)
        if LABEL_SENSITIVE_DATA in active_labels:
            blocked.add(ROLE_EGRESS)
    return sorted(blocked)


@dataclass(frozen=True)
class TaintDecision:
    """Result of evaluating a tool/resource call against active session taint state."""

    allowed: bool
    action: str
    rule: str
    reason: str
    active_taints: tuple[str, ...]
    newly_added: tuple[str, ...]
    corrupt_state: bool


class TaintTracker:
    """Cross-subprocess Lethal Trifecta taint tracker & circuit breaker."""

    def __init__(
        self,
        state_path: Path | str,
        *,
        mode: str = "enforce",
        ttl_seconds: float = DEFAULT_TAINT_TTL_SECONDS,
        allow_jailed_local_writes: bool = True,
        strict: bool = False,
        workspace_reads_are_sensitive: bool = True,
        safe_egress_domains: Sequence[str] = (),
        tool_tags: Mapping[str, Sequence[str]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        mode_norm = mode.strip().lower()
        if mode_norm not in VALID_TAINT_MODES:
            raise ValueError(
                f"Invalid taint mode {mode!r}; expected one of {sorted(VALID_TAINT_MODES)}"
            )
        if not _is_finite_number(ttl_seconds) or float(ttl_seconds) <= 0.0:
            raise ValueError(f"ttl_seconds must be a positive finite number, got {ttl_seconds!r}")

        self._state_path = Path(state_path)
        self._lock_path = _lock_path_for(self._state_path)
        self._mode = mode_norm
        self._ttl_seconds = float(ttl_seconds)
        self._allow_jailed_local_writes = bool(allow_jailed_local_writes)
        self._strict = bool(strict)
        self._workspace_reads_are_sensitive = bool(workspace_reads_are_sensitive)
        self._safe_egress_domains = tuple(
            d.strip() for d in safe_egress_domains if isinstance(d, str) and d.strip()
        )
        self._tool_tags: dict[str, tuple[str, ...]] | None = (
            {str(k): tuple(str(v) for v in vals) for k, vals in tool_tags.items()}
            if tool_tags is not None
            else None
        )
        self._clock: Callable[[], float] = clock if clock is not None else time.time

        self._mu = threading.RLock()
        self._last_mtime_ns: int | None = None
        self._last_size: int | None = None
        self._last_ino: int | None = None
        self._last_parent_ino: int | None = None
        self._ancestors_checked: bool = False
        self._verified_parent_realpath: str | None = None
        self._cached_taints: dict[str, dict[str, Any]] = {}
        self._corrupt = False
        self._corrupt_reason: str | None = None

    @property
    def state_path(self) -> Path:
        return self._state_path

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    @property
    def allow_jailed_local_writes(self) -> bool:
        return self._allow_jailed_local_writes

    @property
    def strict(self) -> bool:
        return self._strict

    @property
    def corrupt(self) -> bool:
        with self._mu:
            return self._corrupt

    @property
    def corrupt_reason(self) -> str | None:
        with self._mu:
            return self._corrupt_reason

    def _clear_cache(self) -> None:
        self._last_mtime_ns = None
        self._last_size = None
        self._last_ino = None
        self._last_parent_ino = None
        self._cached_taints = {}
        self._corrupt = False
        self._corrupt_reason = None

    def _mark_io_error_locked(self, exc: BaseException) -> None:
        self._last_mtime_ns = None
        self._last_size = None
        self._last_ino = None
        self._last_parent_ino = None
        self._ancestors_checked = False
        self._cached_taints = {}
        self._corrupt = True
        self._corrupt_reason = f"taint_state_io_error:{type(exc).__name__}"

    def _parent_unchanged(self, parent_st: os.stat_result) -> bool:
        """True if the verified parent is still reached without a swapped ancestor.

        The inode alone is not enough: renaming a grandparent and leaving a junction in
        its place keeps the inode of the parent directory.
        """
        return (
            self._ancestors_checked
            and not _stat_is_link_or_junction(parent_st)
            and parent_st.st_ino == self._last_parent_ino
            and os.path.realpath(self._state_path.parent) == self._verified_parent_realpath
        )

    def _sync_from_disk_locked(self, now: float) -> bool:
        """Synchronize cached taints from disk using an `os.lstat()` hot path.

        Returns True when synchronization completed (including clean-missing or
        tampered-JSON states), or False when an I/O, symlink/junction, or lock
        timeout error occurred.
        """
        try:
            parent_st = os.lstat(self._state_path.parent)
            if _stat_is_link_or_junction(parent_st):
                raise OSError(
                    f"Refusing symlink or junction in taint path: {self._state_path.parent}"
                )
            if not self._parent_unchanged(parent_st):
                _reject_symlink_or_junction(self._state_path.parent)
                self._ancestors_checked = True
                self._verified_parent_realpath = os.path.realpath(self._state_path.parent)
                self._last_parent_ino = parent_st.st_ino
            st = os.lstat(self._state_path)
            if _stat_is_link_or_junction(st) or _is_link_or_junction(self._state_path):
                raise OSError(f"Refusing symlink or junction in taint path: {self._state_path}")
        except FileNotFoundError:
            if not self._ancestors_checked:
                try:
                    _reject_symlink_or_junction(self._state_path)
                except OSError as exc:
                    self._mark_io_error_locked(exc)
                    return False
                self._ancestors_checked = True
            if self._last_mtime_ns is not None or self._corrupt or self._cached_taints:
                self._clear_cache()
            return True
        except (OSError, TimeoutError) as exc:
            self._mark_io_error_locked(exc)
            return False

        if (
            self._last_mtime_ns == st.st_mtime_ns
            and self._last_size == st.st_size
            and self._last_ino == st.st_ino
        ):
            if not self._corrupt and self._cached_taints:
                self._cached_taints = _prune_expired(self._cached_taints, now)
            return True

        try:
            ancestors_ok = self._ancestors_checked
            if ancestors_ok:
                try:
                    p_st = os.lstat(self._state_path.parent)
                    if not self._parent_unchanged(p_st):
                        ancestors_ok = False
                except OSError:
                    ancestors_ok = False
            with _advisory_file_lock(self._lock_path, ancestors_verified=ancestors_ok):
                if not ancestors_ok:
                    _reject_symlink_or_junction(self._state_path)
                    self._ancestors_checked = True
                    with contextlib.suppress(OSError):
                        self._last_parent_ino = os.lstat(self._state_path.parent).st_ino
                elif _is_link_or_junction(self._state_path):
                    raise OSError(f"Refusing symlink or junction in taint path: {self._state_path}")
                try:
                    st_locked = os.lstat(self._state_path)
                    if _stat_is_link_or_junction(st_locked):
                        raise OSError(
                            f"Refusing symlink or junction in taint path: {self._state_path}"
                        )
                    parent_locked = os.lstat(self._state_path.parent)
                    raw = self._state_path.read_bytes()
                except FileNotFoundError:
                    self._clear_cache()
                    return True

                ok, parsed_taints, _updated_at, err = _parse_and_verify_state_bytes(raw)
                self._last_mtime_ns = st_locked.st_mtime_ns
                self._last_size = st_locked.st_size
                self._last_ino = st_locked.st_ino
                self._last_parent_ino = parent_locked.st_ino

                if not ok:
                    self._corrupt = True
                    self._corrupt_reason = err
                    self._cached_taints = {}
                    return True

                self._corrupt = False
                self._corrupt_reason = None
                self._cached_taints = _prune_expired(parsed_taints, now)
                return True
        except (OSError, TimeoutError) as exc:
            self._mark_io_error_locked(exc)
            return False

    def _effective_active_labels_locked(self) -> set[str]:
        if self._corrupt:
            return set(VALID_TAINT_LABELS)
        return set(self._cached_taints.keys())

    def _persist_labels_locked(
        self,
        labels_to_record: Mapping[str, tuple[str, str, str, float]],
        now: float,
        *,
        force: bool = False,
    ) -> tuple[tuple[str, ...], bool, bool]:
        """Persist new or refreshed labels immediately under advisory sidecar lock.

        `labels_to_record` maps `label -> (source_server, source_tool, reason, ttl)`.
        Returns `(newly_added_labels, wrote_disk, io_error)`.
        """
        if not labels_to_record or self._corrupt:
            return (), False, False

        try:
            ancestors_ok = self._ancestors_checked
            if ancestors_ok:
                try:
                    p_st = os.lstat(self._state_path.parent)
                    if not self._parent_unchanged(p_st):
                        ancestors_ok = False
                except OSError:
                    ancestors_ok = False
            with _advisory_file_lock(self._lock_path, ancestors_verified=ancestors_ok):
                if not ancestors_ok:
                    _reject_symlink_or_junction(self._state_path)
                    self._ancestors_checked = True
                    with contextlib.suppress(OSError):
                        self._last_parent_ino = os.lstat(self._state_path.parent).st_ino
                elif _is_link_or_junction(self._state_path):
                    raise OSError(f"Refusing symlink or junction in taint path: {self._state_path}")
                disk_taints: dict[str, dict[str, Any]] = {}
                try:
                    st_before: os.stat_result | None = os.lstat(self._state_path)
                    if st_before is not None and _stat_is_link_or_junction(st_before):
                        raise OSError(
                            f"Refusing symlink or junction in taint path: {self._state_path}"
                        )
                except FileNotFoundError:
                    st_before = None

                if st_before is not None:
                    cache_matches_disk = (
                        not self._corrupt
                        and self._last_mtime_ns == st_before.st_mtime_ns
                        and self._last_size == st_before.st_size
                        and self._last_ino == st_before.st_ino
                    )
                    if cache_matches_disk:
                        disk_taints = {
                            k: dict(v) for k, v in _prune_expired(self._cached_taints, now).items()
                        }
                    else:
                        try:
                            raw = self._state_path.read_bytes()
                        except FileNotFoundError:
                            raw = b""
                            st_before = None
                        if st_before is not None:
                            ok, parsed, _updated_at, err = _parse_and_verify_state_bytes(raw)
                            if not ok:
                                self._last_mtime_ns = st_before.st_mtime_ns
                                self._last_size = st_before.st_size
                                self._last_ino = st_before.st_ino
                                self._corrupt = True
                                self._corrupt_reason = err
                                self._cached_taints = {}
                                return (), False, False
                            disk_taints = _prune_expired(parsed, now)

                actual_newly_added: list[str] = []
                for label, (src_srv, src_tool, reason, ttl) in labels_to_record.items():
                    prior = disk_taints.get(label)
                    if prior is None:
                        actual_newly_added.append(label)
                        disk_taints[label] = {
                            "first_seen_epoch": now,
                            "updated_epoch": now,
                            "expires_epoch": now + ttl,
                            "source_server": src_srv,
                            "source_tool": src_tool,
                            "reason": reason,
                        }
                    else:
                        new_expires = (
                            now + ttl if force else max(float(prior["expires_epoch"]), now + ttl)
                        )
                        disk_taints[label] = {
                            "first_seen_epoch": min(float(prior["first_seen_epoch"]), now),
                            "updated_epoch": max(float(prior["updated_epoch"]), now),
                            "expires_epoch": new_expires,
                            "source_server": src_srv,
                            "source_tool": src_tool,
                            "reason": reason,
                        }

                _atomic_write_state(self._state_path, disk_taints, now, ancestors_verified=True)
                st_after = os.lstat(self._state_path)
                parent_after = os.lstat(self._state_path.parent)
                self._last_mtime_ns = st_after.st_mtime_ns
                self._last_size = st_after.st_size
                self._last_ino = st_after.st_ino
                self._last_parent_ino = parent_after.st_ino
                self._corrupt = False
                self._corrupt_reason = None
                self._cached_taints = disk_taints

                return tuple(sorted(actual_newly_added)), True, False
        except (OSError, TimeoutError) as exc:
            self._mark_io_error_locked(exc)
            return (), False, True

    def active_taints(self) -> frozenset[str]:
        """Return currently active taint labels (fail-closed if state is corrupt)."""
        with self._mu:
            if self._mode == "off":
                return frozenset()
            now = float(self._clock())
            self._sync_from_disk_locked(now)
            return frozenset(self._effective_active_labels_locked())

    def mark_label(
        self,
        label: str,
        *,
        source_server: str,
        source_tool: str,
        reason: str,
        ttl_seconds: float | None = None,
        force: bool = False,
    ) -> bool:
        """Record or refresh an explicit taint label (e.g., Gate 8 secret redaction / CLI).

        Returns True when the label was persisted to disk, False when skipped
        (mode `"off"`, corrupt state file, or I/O failure).
        """
        label_norm = label.strip().upper()
        if label_norm not in VALID_TAINT_LABELS:
            raise ValueError(
                f"Invalid taint label {label!r}; expected one of {sorted(VALID_TAINT_LABELS)}"
            )
        ttl = self._ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if not _is_finite_number(ttl) or ttl <= 0.0:
            raise ValueError(f"ttl_seconds must be a positive finite number, got {ttl!r}")

        with self._mu:
            if self._mode == "off":
                return False
            now = float(self._clock())
            try:
                if not force or self._corrupt:
                    sync_ok = self._sync_from_disk_locked(now)
                    if not sync_ok or self._corrupt:
                        return False
                _, wrote, io_error = self._persist_labels_locked(
                    {label_norm: (source_server, source_tool, reason, ttl)},
                    now,
                    force=force,
                )
                return wrote and not io_error
            except (OSError, TimeoutError) as exc:
                self._mark_io_error_locked(exc)
                return False

    def evaluate_and_record(
        self,
        *,
        server_name: str,
        tool_name: str,
        method: str = "tools/call",
        arguments: Mapping[str, Any] | None = None,
        annotations: Mapping[str, Any] | None = None,
        arg_rules: Mapping[str, Any] | None = None,
        tool_tags: Mapping[str, Sequence[str]] | None = None,
        roles: frozenset[str] | set[str] | None = None,
    ) -> TaintDecision:
        """Evaluate the Lethal Trifecta circuit breaker and persist new taints pessimistically."""
        if self._mode == "off":
            return TaintDecision(
                allowed=True,
                action="allow",
                rule="taint_off",
                reason="taint tracking disabled",
                active_taints=(),
                newly_added=(),
                corrupt_state=False,
            )

        effective_roles = (
            frozenset(roles)
            if roles is not None
            else classify_tool_taint(
                server_name=server_name,
                tool_name=tool_name,
                method=method,
                arguments=arguments,
                annotations=annotations,
                arg_rules=arg_rules,
                tool_tags=tool_tags if tool_tags is not None else self._tool_tags,
                workspace_reads_are_sensitive=self._workspace_reads_are_sensitive,
                safe_egress_domains=self._safe_egress_domains,
            )
        )

        with self._mu:
            now = float(self._clock())
            sync_ok = self._sync_from_disk_locked(now)
            if not sync_ok:
                io_reason = (
                    f"fail-closed {self._corrupt_reason}: unable to read/lock taint state for "
                    f"{server_name}:{tool_name}"
                )
                if self._mode == "enforce":
                    return TaintDecision(
                        allowed=False,
                        action="block",
                        rule="taint_state_io_error",
                        reason=io_reason,
                        active_taints=tuple(sorted(VALID_TAINT_LABELS)),
                        newly_added=(),
                        corrupt_state=True,
                    )
                return TaintDecision(
                    allowed=True,
                    action="warn",
                    rule="taint_state_io_error",
                    reason=io_reason,
                    active_taints=tuple(sorted(VALID_TAINT_LABELS)),
                    newly_added=(),
                    corrupt_state=True,
                )

            prior = self._effective_active_labels_locked()
            corrupt_now = self._corrupt

            violation_reason: str | None = None
            has_untrusted = LABEL_UNTRUSTED_INGRESS in prior
            has_sensitive = LABEL_SENSITIVE_DATA in prior

            if has_untrusted:
                if (has_sensitive or ROLE_SENSITIVE_READ in effective_roles) and (
                    ROLE_EGRESS in effective_roles or ROLE_EXTERNAL_WRITE in effective_roles
                ):
                    sink = (
                        ROLE_EXTERNAL_WRITE
                        if ROLE_EXTERNAL_WRITE in effective_roles
                        else ROLE_EGRESS
                    )
                    violation_reason = (
                        f"Lethal Trifecta blocked: session holds {LABEL_UNTRUSTED_INGRESS}+"
                        f"{LABEL_SENSITIVE_DATA}; refusing {sink} call "
                        f"{server_name}:{tool_name}"
                    )
                elif ROLE_EXTERNAL_WRITE in effective_roles or ROLE_DESTRUCTIVE in effective_roles:
                    sink = (
                        ROLE_EXTERNAL_WRITE
                        if ROLE_EXTERNAL_WRITE in effective_roles
                        else ROLE_DESTRUCTIVE
                    )
                    violation_reason = (
                        f"Untrusted-ingress circuit breaker: session holds "
                        f"{LABEL_UNTRUSTED_INGRESS}; refusing {sink} call "
                        f"{server_name}:{tool_name}"
                    )
                elif ROLE_LOCAL_FS_WRITE in effective_roles and (
                    self._strict or not self._allow_jailed_local_writes
                ):
                    violation_reason = (
                        f"Untrusted-ingress circuit breaker: session holds "
                        f"{LABEL_UNTRUSTED_INGRESS}; refusing {ROLE_LOCAL_FS_WRITE} call "
                        f"{server_name}:{tool_name} (strict={self._strict}, "
                        f"allow_jailed_local_writes={self._allow_jailed_local_writes})"
                    )

            if violation_reason is not None:
                if corrupt_now:
                    violation_reason = (
                        f"fail-closed taint_state_corrupt ({self._corrupt_reason}); "
                        f"{violation_reason}"
                    )
                if self._mode == "enforce":
                    return TaintDecision(
                        allowed=False,
                        action="block",
                        rule="taint_trifecta_blocked",
                        reason=violation_reason,
                        active_taints=tuple(sorted(prior)),
                        newly_added=(),
                        corrupt_state=corrupt_now,
                    )
                # mode == "warn": allow call, persist any newly introduced taint labels
                labels_to_record = self._labels_for_roles(
                    effective_roles, server_name=server_name, tool_name=tool_name
                )
                newly_added, _, _ = self._persist_labels_locked(labels_to_record, now)
                active_after = self._effective_active_labels_locked()
                return TaintDecision(
                    allowed=True,
                    action="warn",
                    rule="taint_trifecta_blocked",
                    reason=violation_reason,
                    active_taints=tuple(sorted(active_after)),
                    newly_added=newly_added,
                    corrupt_state=self._corrupt,
                )

            # Call is ALLOWED: pessimistically persist new/refreshed taints BEFORE returning
            labels_to_record = self._labels_for_roles(
                effective_roles, server_name=server_name, tool_name=tool_name
            )
            newly_added, _, persist_io_error = self._persist_labels_locked(labels_to_record, now)
            if persist_io_error:
                io_reason = (
                    f"fail-closed {self._corrupt_reason}: unable to persist taint state for "
                    f"{server_name}:{tool_name}"
                )
                if self._mode == "enforce":
                    return TaintDecision(
                        allowed=False,
                        action="block",
                        rule="taint_state_io_error",
                        reason=io_reason,
                        active_taints=tuple(sorted(VALID_TAINT_LABELS)),
                        newly_added=(),
                        corrupt_state=True,
                    )
                return TaintDecision(
                    allowed=True,
                    action="warn",
                    rule="taint_state_io_error",
                    reason=io_reason,
                    active_taints=tuple(sorted(VALID_TAINT_LABELS)),
                    newly_added=(),
                    corrupt_state=True,
                )
            active_after = self._effective_active_labels_locked()
            corrupt_after = self._corrupt
            ok_reason = (
                f"allowed (warning: taint_state_corrupt: {self._corrupt_reason})"
                if corrupt_after
                else "ok"
            )
            return TaintDecision(
                allowed=True,
                action="allow",
                rule="taint_allow",
                reason=ok_reason,
                active_taints=tuple(sorted(active_after)),
                newly_added=newly_added,
                corrupt_state=corrupt_after,
            )

    def _labels_for_roles(
        self,
        roles: frozenset[str],
        *,
        server_name: str,
        tool_name: str,
    ) -> dict[str, tuple[str, str, str, float]]:
        to_record: dict[str, tuple[str, str, str, float]] = {}
        if ROLE_UNTRUSTED_INGRESS in roles:
            to_record[LABEL_UNTRUSTED_INGRESS] = (
                server_name,
                tool_name,
                f"role:{ROLE_UNTRUSTED_INGRESS}",
                self._ttl_seconds,
            )
        if ROLE_SENSITIVE_READ in roles:
            to_record[LABEL_SENSITIVE_DATA] = (
                server_name,
                tool_name,
                f"role:{ROLE_SENSITIVE_READ}",
                self._ttl_seconds,
            )
        return to_record


def get_taint_status(
    state_path: Path | str,
    *,
    allow_jailed_local_writes: bool = True,
    strict: bool = False,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Inspect `.mcpgov/session_taint.json` and return operator-facing status summary."""
    path = Path(state_path)
    now = float(clock()) if clock is not None else time.time()

    try:
        _reject_symlink_or_junction(path)
        _reject_symlink_or_junction(_lock_path_for(path))
        if not path.exists():
            return {
                "schema_version": TAINT_SCHEMA_VERSION,
                "state_path": str(path),
                "exists": False,
                "integrity": "ok",
                "corrupt_reason": None,
                "updated_at": None,
                "active_labels": [],
                "active_taints": {},
                "blocked_classes": [],
            }
        with _advisory_file_lock(_lock_path_for(path)):
            _reject_symlink_or_junction(path)
            try:
                raw = path.read_bytes()
            except FileNotFoundError:
                return {
                    "schema_version": TAINT_SCHEMA_VERSION,
                    "state_path": str(path),
                    "exists": False,
                    "integrity": "ok",
                    "corrupt_reason": None,
                    "updated_at": None,
                    "active_labels": [],
                    "active_taints": {},
                    "blocked_classes": [],
                }
    except (OSError, TimeoutError) as exc:
        fail_closed_labels = sorted(VALID_TAINT_LABELS)
        return {
            "schema_version": TAINT_SCHEMA_VERSION,
            "state_path": str(path),
            "exists": True,
            "integrity": "corrupt",
            "corrupt_reason": f"taint_state_io_error:{type(exc).__name__}",
            "updated_at": None,
            "active_labels": fail_closed_labels,
            "active_taints": {},
            "blocked_classes": _blocked_classes_for(
                VALID_TAINT_LABELS,
                allow_jailed_local_writes=allow_jailed_local_writes,
                strict=strict,
            ),
        }

    ok, parsed, updated_at, err = _parse_and_verify_state_bytes(raw)
    if not ok:
        fail_closed_labels = sorted(VALID_TAINT_LABELS)
        return {
            "schema_version": TAINT_SCHEMA_VERSION,
            "state_path": str(path),
            "exists": True,
            "integrity": "corrupt",
            "corrupt_reason": err,
            "updated_at": None,
            "active_labels": fail_closed_labels,
            "active_taints": {},
            "blocked_classes": _blocked_classes_for(
                VALID_TAINT_LABELS,
                allow_jailed_local_writes=allow_jailed_local_writes,
                strict=strict,
            ),
        }

    active = _prune_expired(parsed, now)
    active_with_remaining: dict[str, dict[str, Any]] = {}
    for label, entry in sorted(active.items()):
        remaining = round(max(0.0, float(entry["expires_epoch"]) - now), 3)
        active_with_remaining[label] = {
            **entry,
            "remaining_seconds": remaining,
        }
    active_labels = sorted(active_with_remaining.keys())
    return {
        "schema_version": TAINT_SCHEMA_VERSION,
        "state_path": str(path),
        "exists": True,
        "integrity": "ok",
        "corrupt_reason": None,
        "updated_at": updated_at,
        "active_labels": active_labels,
        "active_taints": active_with_remaining,
        "blocked_classes": _blocked_classes_for(
            set(active_labels),
            allow_jailed_local_writes=allow_jailed_local_writes,
            strict=strict,
        ),
    }


def reset_taint_state(state_path: Path | str) -> bool:
    """Atomically remove the taint state file under advisory sidecar lock."""
    path = Path(state_path)
    lock_path = _lock_path_for(path)
    _reject_symlink_or_junction(path)
    _reject_symlink_or_junction(lock_path)
    if not path.exists() and not path.parent.exists():
        return False

    with _advisory_file_lock(lock_path):
        _reject_symlink_or_junction(path)
        if not path.exists():
            return False
        for attempt in range(_REPLACE_MAX_RETRIES):
            try:
                _reject_symlink_or_junction(path)
                os.unlink(path)
                return True
            except FileNotFoundError:
                return False
            except PermissionError:
                if attempt + 1 >= _REPLACE_MAX_RETRIES:
                    raise
                time.sleep(_REPLACE_RETRY_SLEEP_SECONDS)
    return False


def mark_taint_state(
    state_path: Path | str,
    label: str,
    *,
    ttl_seconds: float = float(DEFAULT_TAINT_TTL_SECONDS),
    reason: str = "operator:cli",
    source_server: str = "operator",
    source_tool: str = "cli",
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Manually mark a taint label in `.mcpgov/session_taint.json` and return updated status."""
    path = Path(state_path)
    label_norm = label.strip().upper()
    if label_norm not in VALID_TAINT_LABELS:
        raise ValueError(
            f"Invalid taint label {label!r}; expected one of {sorted(VALID_TAINT_LABELS)}"
        )
    if not _is_finite_number(ttl_seconds) or float(ttl_seconds) <= 0.0:
        raise ValueError(f"ttl_seconds must be a positive finite number, got {ttl_seconds!r}")

    tracker = TaintTracker(
        path,
        mode="enforce",
        ttl_seconds=float(ttl_seconds),
        clock=clock,
    )
    wrote = tracker.mark_label(
        label_norm,
        source_server=source_server,
        source_tool=source_tool,
        reason=reason,
        ttl_seconds=float(ttl_seconds),
        force=True,
    )
    if not wrote and tracker.corrupt:
        raise ValueError(
            f"Cannot mark corrupt taint state ({tracker.corrupt_reason}); run reset first"
        )
    return get_taint_status(path, clock=clock)


__all__ = [
    "DEFAULT_TAINT_STATE_REL_PATH",
    "DEFAULT_TAINT_TTL_SECONDS",
    "LABEL_SENSITIVE_DATA",
    "LABEL_UNTRUSTED_INGRESS",
    "ROLE_DESTRUCTIVE",
    "ROLE_EGRESS",
    "ROLE_EXTERNAL_WRITE",
    "ROLE_LOCAL_FS_WRITE",
    "ROLE_SENSITIVE_READ",
    "ROLE_UNTRUSTED_INGRESS",
    "TAG_TAINT_EXEMPT",
    "TAINT_SCHEMA_VERSION",
    "VALID_TAINT_LABELS",
    "VALID_TAINT_MODES",
    "VALID_TOOL_ROLES",
    "TaintDecision",
    "TaintTracker",
    "classify_tool_taint",
    "get_taint_status",
    "mark_taint_state",
    "reset_taint_state",
]
